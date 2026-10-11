<?php

declare(strict_types=1);

namespace SiteFort\Modules\Hardening\Tweaks;

use SiteFort\Includes\RequestInput;
use SiteFort\Modules\Hardening\Hardening;
use SiteFort\Modules\Auth\Auth;
use SiteFort\Modules\TwoFactor\LoginSessionStore;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Login interstitial for forced password changes.
 */
class PasswordChangeInterstitial {

	private array $settings;

	private WordPressTweaks $wp_tweaks;

	public function __construct( array $settings, WordPressTweaks $wp_tweaks ) {
		$this->settings = $settings;
		$this->wp_tweaks = $wp_tweaks;
	}

	private static function read_input_scalar( int $type, string $key ): string {
		return self::sanitize_interstitial_request_scalar( RequestInput::scalar( $type, $key ) );
	}

	// Core hashes and compares the slashed $_POST value; storing the unslashed one
	// produces a hash the login form can never reproduce.
	private static function read_password_field( string $key ): string {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		return isset( $_POST[ $key ] ) && is_scalar( $_POST[ $key ] ) ? (string) $_POST[ $key ] : '';
	}

	/**
	 * Preserve URL/token characters while removing invalid scalar request bytes.
	 *
	 * @param mixed $value
	 */
	public static function sanitize_interstitial_request_scalar( $value ): string {
		if ( ! is_scalar( $value ) ) {
			return '';
		}

		$value = str_replace( "\0", '', (string) $value );
		$value = preg_replace( '/[\x00-\x1F\x7F]/', '', $value );

		return is_string( $value ) ? trim( $value ) : '';
	}

	/**
	 * Surface the reasons handle_submit() can bounce back to wp-login.php.
	 */
	public function render_login_notice( $message ) {
		switch ( sanitize_key( self::read_input_scalar( INPUT_GET, 'sitefort_pw_error' ) ) ) {
			case 'expired':
				$text = __( 'That password change request expired before it was submitted. Sign in again to restart it.', 'sitefort' );
				break;
			case 'nonce':
				$text = __( 'That password change form was no longer valid. Sign in again to restart it.', 'sitefort' );
				break;
			default:
				return $message;
		}

		return $message . '<div id="login_error" class="notice notice-error"><p>' . esc_html( $text ) . '</p></div>';
	}

	/**
	 * Render the password change form.
	 *
	 * Hooked to `login_form_sitefort_password_change`.
	 */
	public function render_form(): void {
		// filter_input(INPUT_SERVER) is empty on some SAPIs, which would drop the submit.
		if ( 'POST' === strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) ) {
			$this->handle_submit();
			return;
		}

		$token = sanitize_text_field( self::read_input_scalar( INPUT_GET, 'token' ) );
		if ( empty( $token ) ) {
			wp_safe_redirect( add_query_arg( 'sitefort_pw_error', 'expired', wp_login_url() ) );
			exit;
		}

		$session = LoginSessionStore::get( $token );
		if ( ! is_array( $session ) || 'password_change' !== (string) ( $session['current_step'] ?? '' ) ) {
			wp_safe_redirect( add_query_arg( 'sitefort_pw_error', 'expired', wp_login_url() ) );
			exit;
		}

		$redirect_to = (string) ( $session['redirect_to'] ?? admin_url() );
		$error       = sanitize_text_field( self::read_input_scalar( INPUT_GET, 'error' ) );
		$reason      = (string) ( $session['password_reason'] ?? 'expired' );

		$this->render_form_page( $token, $redirect_to, $error, $reason );
		exit;
	}

	/**
	 * Process the password change form submission.
	 */
	private function handle_submit(): void {
		if ( ! wp_verify_nonce( sanitize_text_field( self::read_input_scalar( INPUT_POST, '_wpnonce' ) ), 'sitefort_password_change' ) ) {
			$nonce_token = sanitize_text_field( self::read_input_scalar( INPUT_POST, 'sitefort_pw_token' ) );
			wp_safe_redirect( '' !== $nonce_token ? add_query_arg( 'error', 'nonce', Auth::challenge_url( 'password_change', $nonce_token ) ) : wp_login_url() );
			exit;
		}

		$token = sanitize_text_field( self::read_input_scalar( INPUT_POST, 'sitefort_pw_token' ) );
		if ( empty( $token ) ) {
			wp_safe_redirect( wp_login_url() );
			exit;
		}

		$session = LoginSessionStore::get( $token );

		if ( ! is_array( $session ) || ! isset( $session['user_id'] ) || 'password_change' !== (string) ( $session['current_step'] ?? '' ) ) {
			wp_safe_redirect( add_query_arg( 'sitefort_pw_error', 'expired', wp_login_url() ) );
			exit;
		}

		$user_id     = (int) $session['user_id'];
		$redirect_to = (string) ( $session['redirect_to'] ?? admin_url() );
		$reason      = (string) ( $session['password_reason'] ?? 'expired' );

		$new_password     = self::read_password_field( 'pass1' );
		$confirm_password = self::read_password_field( 'pass2' );

		if ( $new_password !== $confirm_password ) {
			$this->redirect_with_error( $token, $redirect_to, 'mismatch' );
		}

		if ( empty( $new_password ) ) {
			$this->redirect_with_error( $token, $redirect_to, 'empty' );
		}

		$user = get_userdata( $user_id );
		if ( ! $user ) {
			wp_safe_redirect( wp_login_url() );
			exit;
		}

		if ( ! empty( $this->settings['enable_strong_passwords'] )
			&& WordPressTweaks::user_in_password_policy_scope( $this->settings, $user ) ) {
			if ( ! $this->wp_tweaks->is_password_strong_enough( $new_password, $user ) ) {
				$this->redirect_with_error( $token, $redirect_to, 'weak' );
			}
		}

		if ( Hardening::is_breached_password_login_reset_enabled( $this->settings ) ) {
			$checker = new BreachedPasswordChecker( $this->settings );
			$result  = $checker->check_password( $new_password );
			if ( $result['breached'] ) {
				$this->redirect_with_error( $token, $redirect_to, 'breached' );
			}
		}

		reset_password( $user, $new_password );
		LoginSessionStore::delete_for_user_except( $user_id, $token );

		\SiteFort\Modules\AuditLog\AuditLog::add_log(
			'Password Changed',
			[ 'username' => $user->user_login, 'reason' => $reason ],
			'warning',
			'user'
		);

		update_user_meta( $user_id, 'sitefort_last_password_change', time() );
		delete_user_meta( $user_id, Hardening::PASSWORD_CHANGE_REQUIRED_META );
		Hardening::clear_password_policy_state( $user_id );

		Auth::complete_and_continue( $token, 'password_change' );
	}

	/**
	 * Determine why the user needs to change their password.
	 *
	 * Shared by the browser interstitial and API authentication guard.
	 *
	 * @param \WP_User $user     The authenticated user.
	 * @param array    $settings Module settings.
	 * @return string|null Reason code, or null if no change required.
	 */
	public static function resolve_required_change_reason( \WP_User $user, array $settings ): ?string {
		// Only "weak" is role-scoped; every other reason applies to all users.
		$flagged = sanitize_key( (string) get_user_meta( $user->ID, Hardening::PASSWORD_CHANGE_REQUIRED_META, true ) );
		if ( $flagged !== '' && self::is_change_reason_enabled( $flagged, $settings ) ) {
			if ( $flagged !== 'weak' || WordPressTweaks::user_in_password_policy_scope( $settings, $user ) ) {
				return $flagged;
			}
		}

		$max_days = (int) ( $settings['password_expiration_days'] ?? 0 );
		if ( Hardening::is_password_expired( $user->ID, $max_days ) ) {
			return 'expired';
		}

		return null;
	}

	/**
	 * Determine whether a stored password-change reason is still backed by an active policy.
	 */
	private static function is_change_reason_enabled( string $reason, array $settings ): bool {
		switch ( $reason ) {
			case 'weak':
				return ! empty( $settings['enable_strong_passwords'] );
			case 'breached':
				return Hardening::is_breached_password_login_reset_enabled( $settings );
			case 'admin_forced':
				return true;
			default:
				return false;
		}
	}

	/**
	 * Redirect back to the form with an error code.
	 */
	private function redirect_with_error( string $token, string $redirect_to, string $error_code ): void {
		$url = add_query_arg( 'error', $error_code, Auth::challenge_url( 'password_change', $token ) );

		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * Enqueue password-change interstitial assets through WordPress.
	 */
	private function enqueue_form_assets(): void {
		$script_path = SITEFORT_PLUGIN_DIR . 'assets/password-change-interstitial.js';

		wp_enqueue_script( 'password-strength-meter' );
		wp_enqueue_script(
			'sitefort-password-change-interstitial',
			SITEFORT_PLUGIN_URL . 'assets/password-change-interstitial.js',
			[ 'password-strength-meter', 'wp-i18n' ],
			file_exists( $script_path ) ? (string) filemtime( $script_path ) : SITEFORT_VERSION,
			true
		);
		$labels   = WordPressTweaks::get_password_score_labels();
		wp_set_script_translations( 'sitefort-password-change-interstitial', 'sitefort', SITEFORT_PLUGIN_DIR . 'languages' );
		$required = WordPressTweaks::get_required_password_score();

		wp_localize_script(
			'sitefort-password-change-interstitial',
			'sitefortPasswordChange',
			[
				'labels'   => $labels,
				'required' => $required,

				'needs'    => sprintf( /* translators: %s: required password strength label. */ __( '%s or better required', 'sitefort' ), $labels[ $required ] ?? '' ),
				'mismatch' => __( 'Passwords do not match', 'sitefort' ),
			]
		);
	}

	/**
	 * Render the password change form page.
	 */
	private function render_form_page( string $token, string $redirect_to, string $error, string $reason ): void {
		nocache_headers();

		$labels         = WordPressTweaks::get_password_score_labels();
		$required_label = $labels[ WordPressTweaks::get_required_password_score() ] ?? '';

		$error_message = '';
		switch ( $error ) {
			case 'mismatch':
				$error_message = __( 'Passwords do not match. Please try again.', 'sitefort' );
				break;
			case 'empty':
				$error_message = __( 'Please enter a new password.', 'sitefort' );
				break;
			case 'weak':

				$error_message = sprintf( /* translators: %s: required password strength label. */ __( 'Password is not strong enough. The strength meter must reach "%s" before you can continue.', 'sitefort' ), $required_label );
				break;
			case 'breached':
				$error_message = __( 'This password has appeared in data breaches. Please choose a different password.', 'sitefort' );
				break;
			case 'expired':
				$error_message = __( 'Your session has expired. Please log in again.', 'sitefort' );
				break;
			case 'nonce':
				$error_message = __( 'This password change form could not be validated. Please sign in again.', 'sitefort' );
				break;
		}

			$reason_message = $this->get_reason_message( $reason );

			login_header(
				__( 'Password Change Required', 'sitefort' ),
				$error_message
					? '<div id="login_error" class="notice notice-error"><p>' . esc_html( $error_message ) . '</p></div>'
					: '<p class="message">' . esc_html( $reason_message ) . '</p>',
				null
			);

			$this->enqueue_form_assets();

		$action_url = Auth::challenge_url( 'password_change', $token );
		?>
		<form name="sitefort_password_change_form" id="sitefort_password_change_form" method="post"
			  action="<?php echo esc_url( $action_url ); ?>">

			<div class="user-pass1-wrap">
				<p>
					<label for="pass1"><?php esc_html_e( 'New Password', 'sitefort' ); ?></label>
				</p>
				<div class="wp-pwd">
					<input type="password" name="pass1" id="pass1" class="input password-input"
						   size="24" value="" autocomplete="new-password" autofocus="autofocus" />
				</div>
			</div>

			<div class="user-pass2-wrap">
				<p>
					<label for="pass2"><?php esc_html_e( 'Confirm New Password', 'sitefort' ); ?></label>
				</p>
				<input type="password" name="pass2" id="pass2" class="input"
					   size="24" value="" autocomplete="new-password" />
			</div>

			<div id="pass-strength-result" class="hide-if-no-js" aria-live="polite" style="margin: 12px 0;"></div>

			<p class="description" style="margin-bottom: 16px;">
				<?php

				echo esc_html( sprintf( /* translators: %s: required password strength label. */ __( 'The strength meter must read "%s" before this password is accepted. A long passphrase of several unrelated words reaches that faster than a short password with symbols.', 'sitefort' ), $required_label ) );
				?>
			</p>

			<?php wp_nonce_field( 'sitefort_password_change' ); ?>
			<input type="hidden" name="sitefort_pw_token" value="<?php echo esc_attr( $token ); ?>" />
			<input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redirect_to ); ?>" />

			<p class="submit">
				<input type="submit" name="wp-submit" id="wp-submit"
					   class="button button-primary button-large"
					   value="<?php esc_attr_e( 'Change Password', 'sitefort' ); ?>" />
			</p>
		</form>

		<?php
		login_footer();
	}

	/**
	 * Resolve the translated user-facing reason message.
	 *
	 * @param string $reason Reason code stored in the password change transient.
	 * @return string
	 */
	private function get_reason_message( string $reason ): string {
		switch ( $reason ) {
			case 'admin_forced':
				return __( 'An administrator has required you to change your password.', 'sitefort' );
			case 'weak':
				return __( 'Your current password no longer meets this site\'s password policy. Please choose a stronger password to continue.', 'sitefort' );
			case 'breached':
				return __( 'Your current password was found in a data breach. Please choose a new password.', 'sitefort' );
			case 'expired':
			default:
				return __( 'Your password has expired. Please choose a new password.', 'sitefort' );
		}
	}
}
