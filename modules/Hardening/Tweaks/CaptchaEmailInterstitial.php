<?php

declare(strict_types=1);

namespace SiteFort\Modules\Hardening\Tweaks;

use SiteFort\Modules\Auth\Auth;
use SiteFort\Modules\Hardening\CaptchaTelemetry;
use SiteFort\Modules\Hardening\Hardening;
use SiteFort\Modules\TwoFactor\EmailOTPProvider;
use SiteFort\Modules\TwoFactor\LoginSessionStore;
use SiteFort\Modules\Firewall\RateLimiter\SlidingWindowStore;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Email verification fallback after valid credentials and a rejected CAPTCHA. */
final class CaptchaEmailInterstitial {
	private const MAX_ATTEMPTS = 5;
	private const SEND_LIMIT = 3;
	private const SEND_WINDOW_MINUTES = 15;

	public function render(): void {
		if ( 'POST' === strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) ) {
			$this->handle_submit();
			return;
		}
		$token = self::request_scalar( INPUT_GET, 'token' );
		$session = '' !== $token ? LoginSessionStore::get( $token ) : null;
		if ( ! is_array( $session ) || 'captcha_email' !== (string) ( $session['current_step'] ?? '' ) ) {
			$this->redirect_expired();
		}

		$delivery = $this->send_code( $token, (int) $session['user_id'], $session );
		$this->render_page( $token, self::request_scalar( INPUT_GET, 'error' ), 'failed' !== $delivery );
		exit;
	}

	private function handle_submit(): void {
		$token = self::request_scalar( INPUT_POST, 'sitefort_captcha_email_token' );
		if ( ! wp_verify_nonce( self::request_scalar( INPUT_POST, '_wpnonce' ), 'sitefort_captcha_email_verify' ) ) {
			wp_safe_redirect( '' !== $token ? add_query_arg( 'error', 'nonce', Auth::challenge_url( 'captcha_email', $token ) ) : wp_login_url() );
			exit;
		}
		$session = '' !== $token ? LoginSessionStore::get( $token ) : null;
		if ( ! is_array( $session ) || 'captcha_email' !== (string) ( $session['current_step'] ?? '' ) ) {
			$this->redirect_expired();
		}
		$user_id = (int) $session['user_id'];
		if ( isset( $_POST['resend_otp'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified above.
			$delivery = $this->send_code( $token, $user_id, $session );
			$error = 'sent' === $delivery ? 'resent' : ( 'recent' === $delivery ? 'cooldown' : 'delivery' );
			wp_safe_redirect( add_query_arg( 'error', $error, Auth::challenge_url( 'captcha_email', $token ) ) );
			exit;
		}

		$code = preg_replace( '/\D+/', '', self::request_scalar( INPUT_POST, 'email_code' ) );
		if ( ! is_string( $code ) || '' === $code ) {
			wp_safe_redirect( add_query_arg( 'error', 'missing', Auth::challenge_url( 'captcha_email', $token ) ) );
			exit;
		}
		$verified = LoginSessionStore::verify_email_code( $token, $code );
		if ( is_wp_error( $verified ) ) {
			wp_safe_redirect( add_query_arg( 'error', 'unavailable', Auth::challenge_url( 'captcha_email', $token ) ) );
			exit;
		}
		if ( true === $verified ) {
			$settings = Hardening::get_saved_settings();
			CaptchaTelemetry::record( (string) ( $settings['captcha_provider'] ?? 'recaptcha_v3' ), (string) ( $session['source'] ?? '' ) === 'woocommerce' ? 'woo_login' : 'core_login', 'email_verified' );
			\SiteFort\Modules\AuditLog\AuditLog::add_log(
				'CAPTCHA Email Verification Completed',
				[ 'source' => (string) ( $session['source'] ?? 'core' ) ],
				'info',
				'login'
			);
			Auth::complete_and_continue( $token, 'captcha_email' );
		}

		$fail_count = LoginSessionStore::increment_fail_count( $token );
		$user = get_userdata( $user_id );
		if ( $user instanceof \WP_User ) {
			do_action( 'wp_login_failed', $user->user_login, new \WP_Error( 'sitefort_captcha_email_failed', __( 'Login email verification failed.', 'sitefort' ) ) ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Share the normal brute-force counters.
		}
		if ( $fail_count >= self::MAX_ATTEMPTS ) {
			LoginSessionStore::delete( $token );
			wp_safe_redirect( add_query_arg( 'sitefort_auth_error', 'too_many_attempts', wp_login_url() ) );
			exit;
		}
		wp_safe_redirect( add_query_arg( 'error', 'invalid', Auth::challenge_url( 'captcha_email', $token ) ) );
		exit;
	}

	/** @param array<string,mixed> $session */
	private function send_code( string $token, int $user_id, array $session ): string {
		$sent_at = (int) ( $session['email_sent_at'] ?? 0 );
		if ( ! empty( $session['email_delivered'] ) && $sent_at > 0 && ( time() - $sent_at ) < EmailOTPProvider::cooldown_seconds() ) {
			return 'recent';
		}
		$subject = hash_hmac( 'sha256', 'captcha-email|' . $user_id, wp_salt( 'auth' ) );
		$store = new SlidingWindowStore();
		if ( $store->get_weighted_count( $subject, 'captcha_email', self::SEND_WINDOW_MINUTES ) >= self::SEND_LIMIT ) {
			return 'failed';
		}
		$sent = LoginSessionStore::send_email_code( $token, $user_id );
		if ( $sent ) {
			$store->increment( $subject, 'captcha_email' );
		}
		return $sent ? 'sent' : 'failed';
	}

	private function render_page( string $token, string $error, bool $sent ): void {
		nocache_headers();
		$message = __( 'We sent a verification code to the email address on this account. Enter it to continue signing in.', 'sitefort' );
		if ( ! $sent || 'delivery' === $error ) {
			$message = __( 'The verification email could not be sent or has been rate-limited. Wait a few minutes, then try again.', 'sitefort' );
		} elseif ( 'invalid' === $error ) {
			$message = __( 'That verification code was invalid. Check the latest email and try again.', 'sitefort' );
		} elseif ( 'nonce' === $error ) {
			$message = __( 'The verification form expired. Please try again.', 'sitefort' );
		} elseif ( 'unavailable' === $error ) {
			$message = __( 'Verification is temporarily unavailable. Try again shortly.', 'sitefort' );
		} elseif ( 'missing' === $error ) {
			$message = __( 'Enter the 6-digit code.', 'sitefort' );
		} elseif ( 'resent' === $error ) {
			$message = __( 'A new verification code was sent.', 'sitefort' );
		} elseif ( 'cooldown' === $error ) {
			$message = __( 'The most recent verification code is still valid. Wait briefly before requesting another email.', 'sitefort' );
		}
		login_header( __( 'Additional Verification Required', 'sitefort' ), '<p class="message">' . esc_html( $message ) . '</p>', null );
		?>
		<form name="sitefort_captcha_email_form" method="post" action="<?php echo esc_url( Auth::challenge_url( 'captcha_email', $token ) ); ?>">
			<p>
				<label for="sitefort-captcha-email-code"><?php esc_html_e( 'Email verification code', 'sitefort' ); ?></label>
				<input type="text" name="email_code" id="sitefort-captcha-email-code" class="input" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" />
			</p>
			<?php wp_nonce_field( 'sitefort_captcha_email_verify' ); ?>
			<input type="hidden" name="sitefort_captcha_email_token" value="<?php echo esc_attr( $token ); ?>" />
			<p class="submit">
				<input type="submit" class="button button-primary button-large" value="<?php esc_attr_e( 'Verify and continue', 'sitefort' ); ?>" />
				<button type="submit" name="resend_otp" value="1" class="button button-secondary"><?php esc_html_e( 'Send another code', 'sitefort' ); ?></button>
			</p>
		</form>
		<?php
		login_footer();
	}

	private function redirect_expired(): void {
		wp_safe_redirect( add_query_arg( 'sitefort_auth_error', 'expired', wp_login_url() ) );
		exit;
	}

	private static function request_scalar( int $type, string $key ): string {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The scalar is unslashed and sanitized below; state-changing callers verify the nonce before use.
		$value = INPUT_GET === $type ? ( $_GET[ $key ] ?? '' ) : ( $_POST[ $key ] ?? '' );
		if ( ! is_scalar( $value ) ) {
			return '';
		}
		return sanitize_text_field( wp_unslash( (string) $value ) );
	}
}
