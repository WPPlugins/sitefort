<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

use SiteFort\Includes\RequestInput;
use SiteFort\Modules\Auth\Auth;
use WP_Error;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Password and email recovery for a browser already at the sign-in challenge. */
final class ResetInterstitial {

	private const NONCE = 'sitefort_2fa_reset';
	private const MAX_ATTEMPTS = 5;

	/**
	 * Only authenticator-app enrollments can be reset this way. For email codes the
	 * reset would prove the same inbox the user can't use, so they need a recovery
	 * code or an administrator.
	 */
	public static function is_available_for( int $user_id ): bool {
		$user = get_userdata( $user_id );
		$row = EnrollmentStore::get_row( $user_id );
		return $user instanceof \WP_User && is_email( $user->user_email )
			&& EnrollmentStore::is_enrolled( $row ) && 'totp' === (string) ( $row->method ?? '' );
	}

	/** @return string|WP_Error New reset token; it cannot be finalized as a sign-in. */
	public static function start( string $token, string $password ) {
		$session = LoginSessionStore::get( $token );
		if ( ! self::is_pending( $session, 'two_factor' ) ) {
			return self::expired();
		}
		$user_id = (int) $session['user_id'];
		return EnrollmentStore::with_lock( $user_id, static function () use ( $token, $password, $user_id ) {
			$session = LoginSessionStore::get( $token );
			if ( ! self::is_pending( $session, 'two_factor' ) || ! TwoFactor::is_schema_current() ) {
				return self::expired();
			}
			$user = get_userdata( $user_id );
			$row = EnrollmentStore::get_row( $user_id );
			if ( ! $user instanceof \WP_User || ! self::is_available_for( $user_id ) ) {
				return self::unavailable();
			}
			$error = TwoFactorApi::verify_password_value( $password, $user_id );
			if ( is_wp_error( $error ) ) {
				return $error;
			}
			if ( self::is_locked( $user_id ) ) {
				return self::locked();
			}
			if ( ! self::reserve_email( $user_id ) ) {
				return self::wait();
			}
			$reset = LoginSessionStore::create_auth(
				$user_id, (string) $session['redirect_to'], false, 'email', [ 'two_factor_reset' ],
				(string) $session['source'], [ 'reset_identity' => self::identity( $user, $row ) ], '', ! empty( $session['secure_cookie'] )
			);
			if ( '' === $reset || ! LoginSessionStore::send_email_code( $reset, $user_id ) ) {
				if ( '' !== $reset ) {
					LoginSessionStore::delete( $reset );
				}
				return self::delivery_failed();
			}
			LoginSessionStore::delete( $token );
			return $reset;
		} );
	}

	/** @return true|WP_Error */
	public static function resend( string $token ) {
		$session = LoginSessionStore::get( $token );
		if ( ! self::is_pending( $session, 'two_factor_reset' ) ) {
			return self::expired();
		}
		return EnrollmentStore::with_lock( (int) $session['user_id'], static function () use ( $token ) {
			$session = LoginSessionStore::get( $token );
			if ( ! self::matches_identity( $session ) ) {
				return self::expired();
			}
			$user_id = (int) $session['user_id'];
			if ( self::is_locked( $user_id ) ) {
				return self::locked();
			}
			if ( ! self::reserve_email( $user_id ) ) {
				return self::wait();
			}
			return LoginSessionStore::send_email_code( $token, $user_id ) ? true : self::delivery_failed();
		} );
	}

	/** @return true|WP_Error */
	public static function confirm( string $token, string $code ) {
		$session = LoginSessionStore::get( $token );
		if ( ! self::is_pending( $session, 'two_factor_reset' ) ) {
			return self::expired();
		}
		return EnrollmentStore::with_lock( (int) $session['user_id'], static function () use ( $token, $code ) {
			$session = LoginSessionStore::get( $token );
			if ( ! TwoFactor::is_schema_current() || ! self::matches_identity( $session ) ) {
				return self::expired();
			}
			$user_id = (int) $session['user_id'];
			if ( self::is_locked( $user_id ) ) {
				return self::locked();
			}
			if ( ! preg_match( '/^[0-9]{6}$/D', $code ) ) {
				return new WP_Error( 'missing_code', __( 'Enter the 6-digit code.', 'sitefort' ) );
			}
			$attempt = LoginSessionStore::reserve_attempt( $token, self::MAX_ATTEMPTS );
			if ( is_wp_error( $attempt ) ) {
				return $attempt;
			}
			if ( null === $attempt ) {
				return self::locked();
			}
			$verified = LoginSessionStore::verify_email_code( $token, $code );
			if ( is_wp_error( $verified ) ) {
				LoginSessionStore::release_attempt( $token );
				return $verified;
			}
			if ( ! $verified ) {
				$count = (int) InstallationScope::get_transient( 'sitefort_2fa_reset_failures_' . $user_id ) + 1;
				InstallationScope::set_transient( 'sitefort_2fa_reset_failures_' . $user_id, $count, 10 * MINUTE_IN_SECONDS );
				$user = get_userdata( $user_id );
				if ( $user instanceof \WP_User ) {
					// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core WordPress hook; reset-code failures share the normal login lockout counters.
					do_action( 'wp_login_failed', $user->user_login, new WP_Error( 'sitefort_2fa_reset_invalid_code' ) );
				}
				return $count >= self::MAX_ATTEMPTS ? self::locked() : new WP_Error( 'invalid_code', __( 'That code isn’t correct. Try again.', 'sitefort' ) );
			}
			$user = get_userdata( $user_id );
			$row = EnrollmentStore::get_row( $user_id );
			if ( ! $user instanceof \WP_User || ! EnrollmentStore::is_enrolled( $row ) ) {
				return self::expired();
			}
			// Same as an administrator reset: required roles set up again at the next sign-in, with no new grace period.
			$required = EnrollmentStatus::is_role_enforced( $user, EnrollmentStatus::settings() );
			$deadline = $required ? time() : null;
			if ( ( null !== $deadline && ! EnrollmentStatus::set_deadline( $user_id, $deadline ) ) || ! EnrollmentStore::clear( $user_id ) ) {
				return new WP_Error( 'reset_failed', __( '2FA could not be reset. Sign in again and try another reset.', 'sitefort' ) );
			}
			if ( ! $required ) {
				EnrollmentStatus::clear_deadline( $user_id );
			}
			InstallationScope::delete_transient( 'sitefort_2fa_reset_failures_' . $user_id );
			\WP_Session_Tokens::get_instance( $user_id )->destroy_all();
			do_action( 'sitefort_2fa_disabled', $user_id, [
				'username' => $user->user_login,
				'previous_method' => EnrollmentStore::method_of( $row ),
				'recovery_codes_cleared' => true,
				'recovery_method' => 'password_email',
			] );
			AccountNotices::disabled( $user, $deadline );
			return true;
		} );
	}

	private static function identity( \WP_User $user, object $row ): string {
		return hash_hmac( 'sha256', wp_json_encode( [ $user->user_pass, $user->user_email, $row->method, $row->totp_secret, $row->confirmed_at ] ), wp_salt( 'auth' ) );
	}

	private static function is_pending( ?array $session, string $step ): bool {
		return is_array( $session ) && 'pending' === $session['status'] && $step === $session['current_step'];
	}

	private static function matches_identity( ?array $session ): bool {
		if ( ! self::is_pending( $session, 'two_factor_reset' ) ) {
			return false;
		}
		$user = get_userdata( (int) $session['user_id'] );
		$row = EnrollmentStore::get_row( (int) $session['user_id'] );
		return $user instanceof \WP_User && EnrollmentStore::is_enrolled( $row )
			&& hash_equals( self::identity( $user, $row ), (string) ( $session['context']['reset_identity'] ?? '' ) );
	}

	/** Called under the account lock; applies across browsers and sign-in attempts. */
	private static function reserve_email( int $user_id ): bool {
		$key = 'sitefort_2fa_reset_sent_' . $user_id;
		if ( (int) InstallationScope::get_transient( $key ) > time() - EmailOTPProvider::cooldown_seconds() ) {
			return false;
		}
		return InstallationScope::set_transient( $key, time(), EmailOTPProvider::cooldown_seconds() );
	}

	private static function is_locked( int $user_id ): bool {
		return (int) InstallationScope::get_transient( 'sitefort_2fa_reset_failures_' . $user_id ) >= self::MAX_ATTEMPTS;
	}

	private static function locked(): WP_Error {
		return new WP_Error( 'reset_locked', __( 'Too many incorrect reset codes. Try again in 10 minutes, or use a recovery code to sign in.', 'sitefort' ) );
	}

	private static function wait(): WP_Error {
		return new WP_Error( 'reset_wait', __( 'A reset code was just requested. Wait a minute before requesting another.', 'sitefort' ) );
	}

	private static function expired(): WP_Error {
		return new WP_Error( 'reset_expired', __( 'This reset session has expired. Sign in again to start a new request.', 'sitefort' ) );
	}

	private static function unavailable(): WP_Error {
		return new WP_Error( 'reset_unavailable', __( 'Reset by email is available for accounts using an authenticator app. Otherwise, use a recovery code or contact your site administrator.', 'sitefort' ) );
	}

	private static function delivery_failed(): WP_Error {
		return new WP_Error( 'reset_email_failed', __( 'We couldn’t send the reset code. Try again shortly, or contact your site administrator.', 'sitefort' ) );
	}

	public function handle_start(): void {
		$token = self::input( INPUT_POST, 'sitefort_2fa_token' );
		$session = LoginSessionStore::get( $token );
		if ( ! self::is_pending( $session, 'two_factor' ) ) {
			self::redirect( wp_login_url() );
		}
		if ( ! wp_verify_nonce( self::input( INPUT_POST, '_wpnonce' ), self::NONCE ) ) {
			$this->render_start( $token, $session, __( 'This request could not be verified. Try again.', 'sitefort' ) );
		}
		// Passwords must retain spaces and punctuation.
		$password = RequestInput::scalar( INPUT_POST, 'password' ) ?? '';
		$result = self::start( $token, $password );
		if ( is_wp_error( $result ) ) {
			$this->render_start( $token, $session, $result->get_error_message() );
		}
		self::redirect( Auth::challenge_url( 'two_factor_reset', $result ) );
	}

	public function render_start( string $token, array $session, string $error = '' ): void {
		$user = get_userdata( (int) $session['user_id'] );
		$available = self::is_available_for( (int) $session['user_id'] );
		$url = Auth::challenge_url( 'two_factor', $token );
		$reset_only = 'reset_required' === $session['notice_code'];
		ChallengePage::open( __( 'Reset two-factor authentication', 'sitefort' ), __( 'Reset two-factor authentication', 'sitefort' ), $available
			? esc_html__( 'Confirm your password to receive a reset code at your account email address.', 'sitefort' )
			: esc_html__( 'Reset by email is available for accounts using an authenticator app.', 'sitefort' ) );
		if ( '' !== $error ) {
			echo '<div class="sitefort-2fa-alert sitefort-2fa-alert-error" role="alert">' . esc_html( $error ) . '</div>';
		}
		if ( $available ) :
			?>
		<div class="sitefort-2fa-group">
		<p class="sitefort-2fa-remember-help"><?php esc_html_e( 'Your verification method, recovery codes, and trusted browser settings will be removed. You’ll be signed out on all devices.', 'sitefort' ); ?></p>
		<?php if ( $user instanceof \WP_User && EnrollmentStatus::is_role_enforced( $user, EnrollmentStatus::settings() ) ) : ?>
		<p class="sitefort-2fa-remember-help"><?php esc_html_e( 'You’ll need to set up 2FA again before continuing to protected pages.', 'sitefort' ); ?></p>
		<?php endif; ?>
		</div>
		<form id="sitefort_2fa_form" method="post" action="<?php echo esc_url( $url ); ?>">
			<div class="sitefort-2fa-group">
				<label for="password" class="sitefort-2fa-label"><?php esc_html_e( 'Password', 'sitefort' ); ?></label>
				<input class="sitefort-2fa-input" type="password" id="password" name="password" autocomplete="current-password" required autofocus />
			</div>
			<?php wp_nonce_field( self::NONCE ); ?>
			<input type="hidden" name="sitefort_2fa_token" value="<?php echo esc_attr( $token ); ?>" />
			<input type="hidden" name="sitefort_2fa_reset_start" value="1" />
			<button id="wp-submit" class="sitefort-2fa-btn" type="submit" data-busy-label="<?php esc_attr_e( 'Sending…', 'sitefort' ); ?>"><?php esc_html_e( 'Send reset code', 'sitefort' ); ?></button>
		</form>
		<?php else : ?>
		<p><?php esc_html_e( 'Use a recovery code, or contact your site administrator to reset 2FA.', 'sitefort' ); ?></p>
		<?php endif; ?>
		<div class="sitefort-2fa-alt"><a class="sitefort-2fa-link" href="<?php echo esc_url( $reset_only ? add_query_arg( 'cancel', '1', $url ) : $url ); ?>"><?php echo esc_html( $reset_only ? __( 'Back to sign in', 'sitefort' ) : __( 'Back to verification', 'sitefort' ) ); ?></a></div>
		<?php
		ChallengePage::close();
		exit;
	}

	/** Hooked to login_form_sitefort_2fa_reset. */
	public function render(): void {
		$post = 'POST' === strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) );
		$token = self::input( $post ? INPUT_POST : INPUT_GET, $post ? 'sitefort_2fa_token' : 'token' );
		$session = LoginSessionStore::get( $token );
		if ( ! self::matches_identity( $session ) ) {
			self::redirect( add_query_arg( 'sitefort_2fa_error', 'expired', wp_login_url() ) );
		}
		$url = Auth::challenge_url( 'two_factor_reset', $token );
		$error = '';
		if ( RequestInput::has( INPUT_GET, 'cancel' ) ) {
			LoginSessionStore::delete( $token );
			self::redirect( wp_login_url() );
		}
		if ( $post ) {
			if ( ! wp_verify_nonce( self::input( INPUT_POST, '_wpnonce' ), self::NONCE ) ) {
				$error = __( 'This request could not be verified. Try again.', 'sitefort' );
			} else {
				$result = RequestInput::has( INPUT_POST, 'resend_otp' ) ? self::resend( $token ) : self::confirm( $token, preg_replace( '/\D+/', '', self::input( INPUT_POST, 'email_otp_code' ) ) );
				if ( is_wp_error( $result ) ) {
					if ( 'reset_failed' === $result->get_error_code() ) {
						LoginSessionStore::delete( $token );
						self::redirect( add_query_arg( 'sitefort_2fa_error', 'reset_failed', wp_login_url() ) );
					}
					$error = $result->get_error_message();
				} elseif ( ! RequestInput::has( INPUT_POST, 'resend_otp' ) ) {
					LoginSessionStore::delete( $token );
					self::redirect( add_query_arg( 'sitefort_2fa_reset', 'done', wp_login_url( (string) $session['redirect_to'] ) ) );
				} else {
					self::redirect( $url );
				}
			}
		}
		$session = LoginSessionStore::get( $token ) ?? $session;
		$user = get_userdata( (int) $session['user_id'] );
		$wait = max( 0, EmailOTPProvider::cooldown_seconds() - ( time() - (int) ( $session['email_sent_at'] ?? 0 ) ) );
		ChallengePage::open( __( 'Confirm your 2FA reset', 'sitefort' ), __( 'Check your email', 'sitefort' ), esc_html( sprintf( /* translators: %s: masked account email. */ __( 'Enter the reset code sent to %s.', 'sitefort' ), ChallengePage::mask_email( $user->user_email ) ) ) );
		if ( '' !== $error ) {
			echo '<div class="sitefort-2fa-alert sitefort-2fa-alert-error" role="alert">' . esc_html( $error ) . '</div>';
		}
		?>
		<form id="sitefort_2fa_form" method="post" action="<?php echo esc_url( $url ); ?>">
			<div class="sitefort-2fa-group">
				<label for="email_otp_code" class="sitefort-2fa-sr"><?php esc_html_e( 'Verification code', 'sitefort' ); ?></label>
				<div class="sitefort-2fa-otp" data-sitefort-otp>
					<input class="sitefort-2fa-input sitefort-2fa-input-code" type="text" id="email_otp_code" name="email_otp_code" autocomplete="one-time-code" inputmode="numeric" maxlength="9" required autofocus data-sitefort-code />
					<div class="sitefort-2fa-otp-slots" aria-hidden="true">
						<span class="sitefort-2fa-otp-slot"></span><span class="sitefort-2fa-otp-slot"></span><span class="sitefort-2fa-otp-slot"></span><span class="sitefort-2fa-otp-sep"></span><span class="sitefort-2fa-otp-slot"></span><span class="sitefort-2fa-otp-slot"></span><span class="sitefort-2fa-otp-slot"></span>
					</div>
				</div>
			</div>
			<?php wp_nonce_field( self::NONCE ); ?>
			<input type="hidden" name="sitefort_2fa_token" value="<?php echo esc_attr( $token ); ?>" />
			<button id="wp-submit" class="sitefort-2fa-btn" type="submit" data-busy-label="<?php esc_attr_e( 'Resetting…', 'sitefort' ); ?>"><?php esc_html_e( 'Reset 2FA', 'sitefort' ); ?></button>
		</form>
		<p class="sitefort-2fa-resend"><button type="submit" form="sitefort_2fa_resend_form" class="sitefort-2fa-link" data-sitefort-resend data-wait="<?php echo esc_attr( (string) $wait ); ?>" data-wait-label="<?php /* translators: %d: seconds until another code can be requested. */ esc_attr_e( 'Resend in %ds', 'sitefort' ); ?>"><?php esc_html_e( 'Resend code', 'sitefort' ); ?></button></p>
		<form id="sitefort_2fa_resend_form" method="post" action="<?php echo esc_url( $url ); ?>" hidden>
			<?php wp_nonce_field( self::NONCE ); ?>
			<input type="hidden" name="sitefort_2fa_token" value="<?php echo esc_attr( $token ); ?>" />
			<input type="hidden" name="resend_otp" value="1" />
		</form>
		<div class="sitefort-2fa-alt"><a class="sitefort-2fa-link sitefort-2fa-link-muted" href="<?php echo esc_url( add_query_arg( 'cancel', '1', $url ) ); ?>"><?php esc_html_e( 'Back to sign in', 'sitefort' ); ?></a></div>
		<?php
		ChallengePage::close();
		exit;
	}

	private static function input( int $type, string $key ): string {
		return sanitize_text_field( RequestInput::scalar( $type, $key ) ?? '' );
	}

	private static function redirect( string $url ): void {
		wp_safe_redirect( $url );
		exit;
	}
}
