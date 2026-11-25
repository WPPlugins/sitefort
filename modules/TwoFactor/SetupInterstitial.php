<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

use SiteFort\Includes\RequestInput;
use SiteFort\Includes\SecretManager;
use SiteFort\Includes\SiteIdentity;
use SiteFort\Modules\Auth\Auth;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Sign-in step that requires an account past its setup deadline to turn on 2FA before a session is issued. */
final class SetupInterstitial {

	private const NONCE = 'sitefort_2fa_setup';

	/** Hooked to `login_form_sitefort_2fa_setup`. */
	public function render(): void {
		$is_post = 'POST' === strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) );
		$token   = self::input( $is_post ? INPUT_POST : INPUT_GET, $is_post ? 'sitefort_2fa_token' : 'token' );
		$session = '' !== $token ? LoginSessionStore::get( $token ) : null;
		$user    = is_array( $session ) && 'two_factor_setup' === $session['current_step'] ? get_userdata( (int) $session['user_id'] ) : null;
		if ( ! $user instanceof \WP_User ) {
			self::redirect( add_query_arg( 'sitefort_2fa_error', 'expired', wp_login_url() ) );
		}

		$completed = ! empty( $session['context']['setup_complete'] );
		// Enrolled elsewhere after this sign-in started: the next sign-in must pass the 2FA challenge.
		if ( ! $completed && LoginInterstitial::is_2fa_enabled_for_user( $user->ID ) ) {
			LoginSessionStore::delete( $token );
			self::redirect( add_query_arg( 'sitefort_2fa_error', 'expired', wp_login_url() ) );
		}

		$url = Auth::challenge_url( 'two_factor_setup', $token );
		if ( $is_post ) {
			$this->handle_post( $token, $user, $completed, $url );
		}

		if ( RequestInput::has( INPUT_GET, 'cancel' ) ) {
			LoginSessionStore::delete( $token );
			self::redirect( wp_login_url() );
		}

		$error = sanitize_key( self::input( INPUT_GET, 'error' ) );
		if ( $completed ) {
			$this->render_done( $token, $url );
		}

		$methods = EnrollmentActions::available_methods( $user );
		$row     = EnrollmentStore::get_row( $user->ID );
		$method  = EnrollmentStore::method_of( $row );
		$secret  = null;
		$pending = null !== $row && ! EnrollmentStore::is_enrolled( $row ) && ! empty( $row->pending_id ) && in_array( $method, $methods, true );
		if ( $pending && 'totp' === $method ) {
			$secret  = empty( $row->totp_secret ) ? false : SecretManager::decrypt( $row->totp_secret, TOTPProvider::SECRET_CONTEXT );
			$pending = false !== $secret;
		}

		if ( ! $pending || RequestInput::has( INPUT_GET, 'choose' ) ) {
			$this->render_choice( $token, $user, $methods, $error, $url );
		}
		$this->render_verify( $token, $user, $method, (string) $secret, $row, count( $methods ) > 1, $error, sanitize_key( self::input( INPUT_GET, 'resend' ) ), $url );
	}

	private function handle_post( string $token, \WP_User $user, bool $completed, string $url ): void {
		if ( ! wp_verify_nonce( self::input( INPUT_POST, '_wpnonce' ), self::NONCE ) ) {
			self::redirect( add_query_arg( 'error', 'nonce', $url ) );
		}

		switch ( sanitize_key( self::input( INPUT_POST, 'sitefort_2fa_setup' ) ) ) {
			case 'start':
				$method  = sanitize_key( self::input( INPUT_POST, 'method' ) );
				$started = EnrollmentStore::with_lock( $user->ID, static fn() => EnrollmentActions::begin_setup( $user, $method ) );
				if ( is_wp_error( $started ) ) {
					self::redirect( add_query_arg( [ 'choose' => '1', 'error' => 'start_failed' ], $url ) );
				}
				if ( null === $started['secret'] && ! EmailOTPProvider::send_setup_code( $user->ID ) ) {
					self::redirect( add_query_arg( 'error', 'email_failed', $url ) );
				}
				self::redirect( $url );
				break;

			case 'resend':
				$row = EnrollmentStore::get_row( $user->ID );
				if ( 'email' !== EnrollmentStore::method_of( $row ) || EnrollmentStore::is_enrolled( $row ) ) {
					self::redirect( $url );
				}
				self::redirect( add_query_arg( EmailOTPProvider::send_setup_code( $user->ID ) ? [ 'resend' => 'sent' ] : [ 'error' => 'email_failed' ], $url ) );
				break;

			case 'verify':
				$code = (string) preg_replace( '/\D+/', '', self::input( INPUT_POST, 'setup_code' ) );
				if ( '' === $code ) {
					self::redirect( add_query_arg( 'error', 'missing_code', $url ) );
				}
				$confirmed = EnrollmentStore::with_lock( $user->ID, static fn() => EnrollmentActions::confirm_setup( $user, $code ) );
				if ( is_wp_error( $confirmed ) ) {
					self::redirect( add_query_arg( 'error', 'sitefort_2fa_invalid_code' === $confirmed->get_error_code() ? 'invalid_code' : 'unavailable', $url ) );
				}
				LoginSessionStore::set_context_flag( $token, 'setup_complete', true );
				$codes = RecoveryCodes::generate();
				$this->render_codes( $token, $user, RecoveryCodes::save_codes( $user->ID, $codes ) ? $codes : [], $url );
				break;

			case 'continue':
				if ( $completed && LoginInterstitial::is_2fa_enabled_for_user( $user->ID ) ) {
					Auth::complete_and_continue( $token, 'two_factor_setup' );
				}
				break;
		}

		self::redirect( $url );
	}

	/** @param string[] $methods */
	private function render_choice( string $token, \WP_User $user, array $methods, string $error, string $url ): void {
		ChallengePage::open(
			self::document_title(),
			__( 'Set up two-factor authentication', 'sitefort' ),
			esc_html__( 'Two-factor authentication is required for this account. Turn it on to finish signing in.', 'sitefort' )
		);
		$masked = ChallengePage::mask_email( (string) $user->user_email );
		self::alert( $error );
		if ( empty( $methods ) ) {
			echo '<div class="sitefort-2fa-alert sitefort-2fa-alert-error" role="alert">' . esc_html__( 'No two-factor method is available for this account. Contact the site administrator.', 'sitefort' ) . '</div>';
		} else {
			?>
			<form method="post" action="<?php echo esc_url( $url ); ?>" class="sitefort-2fa-choices">
				<?php self::hidden_fields( $token, 'start' ); ?>
				<?php if ( in_array( 'totp', $methods, true ) ) : ?>
					<button type="submit" name="method" value="totp" class="sitefort-2fa-choice">
						<span class="sitefort-2fa-choice-title"><?php esc_html_e( 'Authenticator app', 'sitefort' ); ?></span>
						<span class="sitefort-2fa-choice-text"><?php esc_html_e( 'Enter a code from an authenticator app on a phone.', 'sitefort' ); ?></span>
					</button>
				<?php endif; ?>
				<?php if ( in_array( 'email', $methods, true ) ) : ?>
					<button type="submit" name="method" value="email" class="sitefort-2fa-choice">
						<span class="sitefort-2fa-choice-title"><?php esc_html_e( 'Email code', 'sitefort' ); ?></span>
						<span class="sitefort-2fa-choice-text"><?php echo esc_html( sprintf( /* translators: %s: masked email address, e.g. tu•••@example.com. */ __( 'Enter a code sent to %s.', 'sitefort' ), $masked ) ); ?></span>
					</button>
				<?php endif; ?>
			</form>
			<?php
		}
		self::footer_links( $url, false );
		ChallengePage::close();
		exit;
	}

	private function render_verify( string $token, \WP_User $user, string $method, string $secret, object $row, bool $can_switch, string $error, string $resend, string $url ): void {
		if ( 'totp' === $method ) {
			ChallengePage::open( self::document_title(), __( 'Scan the QR code', 'sitefort' ), esc_html__( 'Scan this code with an authenticator app, then enter the 6-digit code the app shows.', 'sitefort' ) );
			$qr = TOTPProvider::qr_data_uri( $secret, $user );
			if ( '' !== $qr ) {
				echo '<img class="sitefort-2fa-qr" src="' . esc_attr( $qr ) . '" alt="' . esc_attr__( 'QR code for the authenticator app', 'sitefort' ) . '" width="184" height="184" />';
			}
			echo '<p class="sitefort-2fa-key-label">' . esc_html__( 'Can’t scan? Enter this setup key in the app:', 'sitefort' ) . '</p>';
			echo '<p class="sitefort-2fa-key">' . esc_html( trim( chunk_split( $secret, 4, ' ' ) ) ) . '</p>';
		} else {
			$masked = ChallengePage::mask_email( (string) $user->user_email );
			ChallengePage::open(
				self::document_title(),
				__( 'Check your email', 'sitefort' ),
				sprintf( /* translators: %s: masked email address, e.g. tu•••@example.com. */ esc_html__( 'Enter the 6-digit code sent to %s.', 'sitefort' ), '<strong>' . esc_html( $masked ) . '</strong>' )
			);
		}

		$field_error = 'invalid_code' === $error ? __( 'That code isn’t correct. Try again.', 'sitefort' ) : ( 'missing_code' === $error ? __( 'Enter the 6-digit code.', 'sitefort' ) : '' );
		if ( '' === $field_error ) {
			self::alert( $error );
		}
		$sent_at = (int) ( $row->setup_email_sent_at ?? 0 );
		$wait    = 'email' === $method && ! empty( $row->setup_email_delivered ) && $sent_at > 0 ? max( 0, EmailOTPProvider::cooldown_seconds() - ( time() - $sent_at ) ) : 0;
		?>
		<form name="sitefort_2fa_form" id="sitefort_2fa_form" method="post" action="<?php echo esc_url( $url ); ?>">
			<div class="sitefort-2fa-group">
				<label for="setup_code" class="sitefort-2fa-sr"><?php esc_html_e( 'Verification code', 'sitefort' ); ?></label>
				<div class="sitefort-2fa-otp" data-sitefort-otp>
					<input type="text" name="setup_code" id="setup_code" class="sitefort-2fa-input sitefort-2fa-input-code" value="" maxlength="9" autocomplete="one-time-code" inputmode="numeric" spellcheck="false" required autofocus data-sitefort-code
						<?php echo '' !== $field_error ? 'aria-invalid="true" aria-describedby="sitefort-2fa-field-error"' : ''; ?> />
					<div class="sitefort-2fa-otp-slots" aria-hidden="true">
						<span class="sitefort-2fa-otp-slot"></span><span class="sitefort-2fa-otp-slot"></span><span class="sitefort-2fa-otp-slot"></span>
						<span class="sitefort-2fa-otp-sep"></span>
						<span class="sitefort-2fa-otp-slot"></span><span class="sitefort-2fa-otp-slot"></span><span class="sitefort-2fa-otp-slot"></span>
					</div>
				</div>
				<?php if ( '' !== $field_error ) : ?>
					<p id="sitefort-2fa-field-error" class="sitefort-2fa-field-error" role="alert"><?php echo esc_html( $field_error ); ?></p>
				<?php endif; ?>
				<?php if ( 'email' === $method ) : ?>
					<p class="sitefort-2fa-resend" role="status">
						<span class="sitefort-2fa-resend-text<?php echo 'sent' === $resend ? ' is-success' : ''; ?>">
							<?php
							if ( 'sent' === $resend ) {
								esc_html_e( 'A new code has been sent. Use the latest code.', 'sitefort' );
							} else {
								esc_html_e( 'Didn\'t get the email?', 'sitefort' );
							}
							?>
						</span>
						<button type="submit" form="sitefort_2fa_resend_form" class="sitefort-2fa-link"
							data-sitefort-resend
							data-wait="<?php echo esc_attr( (string) $wait ); ?>"
							data-wait-label="<?php /* translators: %d: seconds until another code can be requested. */ esc_attr_e( 'Resend in %ds', 'sitefort' ); ?>"><?php esc_html_e( 'Resend code', 'sitefort' ); ?></button>
					</p>
				<?php endif; ?>
			</div>
			<?php self::hidden_fields( $token, 'verify' ); ?>
			<button type="submit" id="wp-submit" class="sitefort-2fa-btn" data-busy-label="<?php esc_attr_e( 'Verifying…', 'sitefort' ); ?>"><?php esc_html_e( 'Verify and turn on', 'sitefort' ); ?></button>
		</form>
		<?php if ( 'email' === $method ) : ?>
			<form id="sitefort_2fa_resend_form" method="post" action="<?php echo esc_url( $url ); ?>" hidden>
				<?php self::hidden_fields( $token, 'resend' ); ?>
			</form>
		<?php endif; ?>
		<?php
		self::footer_links( $url, $can_switch );
		ChallengePage::close();
		exit;
	}

	/** @param string[] $codes Empty when the codes could not be saved. */
	private function render_codes( string $token, \WP_User $user, array $codes, string $url ): void {
		ChallengePage::open(
			self::document_title(),
			__( 'Save your recovery codes', 'sitefort' ),
			esc_html__( 'Two-factor authentication is on. Each code signs in once if the verification method is unavailable. The codes are not shown again.', 'sitefort' )
		);
		$file = sprintf( /* translators: %s: site name. */ __( 'Recovery codes for %s', 'sitefort' ), SiteIdentity::name() ) . "\n" . $user->user_login . "\n\n" . implode( "\n", $codes ) . "\n";
		?>
		<form name="sitefort_2fa_form" id="sitefort_2fa_form" method="post" action="<?php echo esc_url( $url ); ?>">
			<?php if ( empty( $codes ) ) : ?>
				<div class="sitefort-2fa-alert sitefort-2fa-alert-error" role="alert"><?php esc_html_e( 'Recovery codes could not be created. Generate them from the account security settings after signing in.', 'sitefort' ); ?></div>
			<?php else : ?>
				<ol class="sitefort-2fa-codes">
					<?php foreach ( $codes as $code ) : ?>
						<li><?php echo esc_html( $code ); ?></li>
					<?php endforeach; ?>
				</ol>
				<p class="sitefort-2fa-codes-actions">
					<a class="sitefort-2fa-link" href="<?php echo esc_attr( 'data:text/plain;charset=utf-8,' . rawurlencode( $file ) ); ?>" download="<?php echo esc_attr( sanitize_file_name( SiteIdentity::name() . '-recovery-codes.txt' ) ); ?>"><?php esc_html_e( 'Download codes', 'sitefort' ); ?></a>
				</p>
				<label class="sitefort-2fa-remember" for="sitefort_2fa_saved">
					<input type="checkbox" id="sitefort_2fa_saved" required />
					<span><?php esc_html_e( 'These recovery codes are saved somewhere safe.', 'sitefort' ); ?></span>
				</label>
			<?php endif; ?>
			<?php self::hidden_fields( $token, 'continue' ); ?>
			<button type="submit" id="wp-submit" class="sitefort-2fa-btn"><?php esc_html_e( 'Continue', 'sitefort' ); ?></button>
		</form>
		<?php
		ChallengePage::close();
		exit;
	}

	private function render_done( string $token, string $url ): void {
		ChallengePage::open( self::document_title(), __( 'Two-factor authentication is on', 'sitefort' ), esc_html__( 'Continue to finish signing in.', 'sitefort' ) );
		?>
		<form name="sitefort_2fa_form" id="sitefort_2fa_form" method="post" action="<?php echo esc_url( $url ); ?>">
			<?php self::hidden_fields( $token, 'continue' ); ?>
			<button type="submit" id="wp-submit" class="sitefort-2fa-btn"><?php esc_html_e( 'Continue', 'sitefort' ); ?></button>
		</form>
		<?php
		ChallengePage::close();
		exit;
	}

	private static function alert( string $error ): void {
		$messages = [
			'email_failed' => __( 'The verification code couldn’t be sent. Try again shortly.', 'sitefort' ),
			'start_failed' => __( 'Setup couldn\'t start with that method. Try again or choose another method.', 'sitefort' ),
			'unavailable'  => __( 'Setup is temporarily unavailable. Try again shortly.', 'sitefort' ),
			'nonce'        => __( 'This request could not be validated. Try again.', 'sitefort' ),
		];
		if ( isset( $messages[ $error ] ) ) {
			echo '<div class="sitefort-2fa-alert sitefort-2fa-alert-error" role="alert">' . esc_html( $messages[ $error ] ) . '</div>';
		}
	}

	private static function hidden_fields( string $token, string $action ): void {
		wp_nonce_field( self::NONCE );
		echo '<input type="hidden" name="sitefort_2fa_token" value="' . esc_attr( $token ) . '" />';
		echo '<input type="hidden" name="sitefort_2fa_setup" value="' . esc_attr( $action ) . '" />';
	}

	private static function footer_links( string $url, bool $can_switch ): void {
		?>
		<div class="sitefort-2fa-alt">
			<a class="sitefort-2fa-link sitefort-2fa-link-muted" href="<?php echo esc_url( add_query_arg( 'cancel', '1', $url ) ); ?>">&larr; <?php esc_html_e( 'Back to sign in', 'sitefort' ); ?></a>
			<?php if ( $can_switch ) : ?>
				<a class="sitefort-2fa-link" href="<?php echo esc_url( add_query_arg( 'choose', '1', $url ) ); ?>"><?php esc_html_e( 'Use a different method', 'sitefort' ); ?></a>
			<?php endif; ?>
		</div>
		<?php
	}

	private static function document_title(): string {
		return sprintf( /* translators: %s: site name shown in the browser title on the two-factor setup screen. */ __( 'Set up two-factor authentication - %s', 'sitefort' ), SiteIdentity::name() );
	}

	private static function input( int $type, string $key ): string {
		return trim( RequestInput::without_controls( RequestInput::scalar( $type, $key ) ) );
	}

	/** @return never */
	private static function redirect( string $location ): void {
		wp_safe_redirect( $location );
		exit;
	}
}
