<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Includes\MasterKey;
use SiteFort\Includes\RequestInput;
use SiteFort\Includes\SecretManager;
use SiteFort\Includes\SiteIdentity;
use SiteFort\Modules\Auth\Auth;

/** Sign-in 2FA challenge and remember-device cookies. */
class LoginInterstitial {

	private const MAX_FAIL_COUNT = 5;

	private const REMEMBER_COOKIE = 'sitefort_2fa_remember';

	private const HMAC_ALGO = 'sha256';

	private array $settings;

	/**
	 * Remember-device cookies cleared during this request.
	 *
	 * @var array<string,bool>
	 */
	private array $cleared_remember_cookies = [];

	public function __construct( array $settings ) {
		$this->settings = $settings;
	}

	/** Hooked to `login_form_sitefort_2fa`. */
	public function render_2fa_form(): void {
		// filter_input(INPUT_SERVER) is empty on some SAPIs, which would drop the submit.
		if ( 'POST' === strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) ) {
			$this->handle_2fa_submit();
			return;
		}

		$token = sanitize_text_field( self::get_query_value( 'token' ) );
		if ( empty( $token ) ) {
			wp_safe_redirect( wp_login_url() );
			exit;
		}

		$session = LoginSessionStore::get( $token );
		if ( ! is_array( $session ) || 'two_factor' !== (string) ( $session['current_step'] ?? '' ) ) {
			wp_safe_redirect( add_query_arg( 'sitefort_2fa_error', 'expired', wp_login_url() ) );
			exit;
		}

		if ( self::has_query_value( 'cancel' ) ) {
			LoginSessionStore::delete( $token );
			wp_safe_redirect( wp_login_url() );
			exit;
		}

		if ( self::has_query_value( 'reset' ) || 'reset_required' === $session['notice_code'] ) {
			( new ResetInterstitial() )->render_start( $token, $session );
			return;
		}

		$user_id            = (int) ( $session['user_id'] ?? 0 );
		$method             = self::normalize_method( (string) ( $session['method'] ?? 'totp' ) );
		$recovery_available = $user_id > 0 && RecoveryCodes::get_remaining_count( $user_id ) > 0;
		$view               = $method !== 'recovery' && $recovery_available && self::has_query_value( 'recovery' ) ? 'recovery' : $method;

		$this->render_form_page(
			$token,
			$session,
			$view,
			sanitize_key( self::get_query_value( 'error' ) ),
			sanitize_key( self::get_query_value( 'resend' ) ),
			$recovery_available
		);
		exit;
	}

	/**
	 * login_message, not login_errors: hide_login_errors would swap this for a generic bad-credentials error.
	 *
	 * @param string $message
	 * @return string
	 */
	public function render_login_notice( $message ) {
		if ( 'done' === self::get_query_value( 'sitefort_2fa_reset' ) ) {
			return $message . '<div class="notice notice-success message" role="status"><p>' . esc_html__( '2FA has been reset. Sign in to continue.', 'sitefort' ) . '</p></div>';
		}
		$notice = self::get_login_error_message();
		if ( '' === $notice ) {
			return $message;
		}

		return $message . '<div class="notice notice-error message" role="alert"><p>' . esc_html( $notice ) . '</p></div>';
	}

	public function render_woocommerce_login_notice(): void {
		if ( 'done' === self::get_query_value( 'sitefort_2fa_reset' ) && function_exists( 'wc_print_notice' ) ) {
			wc_print_notice( esc_html__( '2FA has been reset. Sign in to continue.', 'sitefort' ), 'success' );
			return;
		}
		$message = self::get_login_error_message();
		if ( '' !== $message && function_exists( 'wc_print_notice' ) ) {
			wc_print_notice( esc_html( $message ), 'error' );
		}
	}

	private static function get_login_error_message(): string {
		switch ( sanitize_key( self::get_query_value( 'sitefort_2fa_error' ) ) ) {
			case 'expired':
				return __( 'Your verification session has expired. Sign in again to continue.', 'sitefort' );
			case 'too_many_attempts':
				return __( 'Too many incorrect verification codes. Sign in again to start a new verification.', 'sitefort' );
			case 'reset_failed':
				return __( '2FA could not be reset. Sign in again and try another reset.', 'sitefort' );
			default:
				return '';
		}
	}

	public function handle_2fa_submit(): void {
		if ( self::has_post_value( 'sitefort_2fa_reset_start' ) ) {
			( new ResetInterstitial() )->handle_start();
			return;
		}
		if ( ! wp_verify_nonce( sanitize_text_field( self::read_input_scalar( INPUT_POST, '_wpnonce' ) ), 'sitefort_2fa_verify' ) ) {
			$nonce_token = sanitize_text_field( self::read_input_scalar( INPUT_POST, 'sitefort_2fa_token' ) );
			wp_safe_redirect( '' !== $nonce_token ? add_query_arg( 'error', 'nonce', Auth::challenge_url( 'two_factor', $nonce_token ) ) : wp_login_url() );
			exit;
		}

		$token = sanitize_text_field( self::read_input_scalar( INPUT_POST, 'sitefort_2fa_token' ) );
		if ( empty( $token ) ) {
			wp_safe_redirect( wp_login_url() );
			exit;
		}

		$session = LoginSessionStore::get( $token );
		if ( ! is_array( $session ) || ! isset( $session['user_id'] ) || 'two_factor' !== (string) ( $session['current_step'] ?? '' ) ) {
			wp_safe_redirect( add_query_arg( 'sitefort_2fa_error', 'expired', wp_login_url() ) );
			exit;
		}

		$user_id = (int) $session['user_id'];
		$method  = self::normalize_method( (string) ( $session['method'] ?? 'totp' ) );

		$challenge_url = Auth::challenge_url( 'two_factor', $token );

		if ( $method === 'email' && self::has_post_value( 'resend_otp' ) ) {
			// send_email_code() reports success inside the cooldown without sending, so check it here.
			if ( self::resend_wait_seconds( $session ) > 0 ) {
				$resend_args = [ 'resend' => 'wait' ];
			} else {
				$resend_args = LoginSessionStore::send_email_code( $token, $user_id )
					? [ 'resend' => 'sent' ]
					: [ 'error' => 'email_delivery_failed' ];
			}

			wp_safe_redirect( add_query_arg( $resend_args, $challenge_url ) );
			exit;
		}

		// Authenticator apps and mail clients often copy codes as "123 456".
		$totp_code      = preg_replace( '/\D+/', '', self::read_input_scalar( INPUT_POST, 'totp_code' ) );
		$email_otp_code = preg_replace( '/\D+/', '', self::read_input_scalar( INPUT_POST, 'email_otp_code' ) );
		$recovery_code  = sanitize_text_field( self::read_input_scalar( INPUT_POST, 'recovery_code' ) );
		$view_args      = 'recovery' === self::read_input_scalar( INPUT_POST, 'sitefort_2fa_view' ) ? [ 'recovery' => '1' ] : [];

		// Don't spend an attempt on an empty submit.
		if ( '' === $totp_code && '' === $email_otp_code && '' === $recovery_code ) {
			wp_safe_redirect( add_query_arg( $view_args + [ 'error' => 'missing_code' ], $challenge_url ) );
			exit;
		}

		$fail_count = LoginSessionStore::reserve_attempt( $token, self::MAX_FAIL_COUNT );
		if ( is_wp_error( $fail_count ) ) {
			wp_safe_redirect( add_query_arg( $view_args + [ 'error' => 'verification_unavailable' ], $challenge_url ) );
			exit;
		}
		if ( null === $fail_count ) {
			LoginSessionStore::delete( $token );
			wp_safe_redirect( add_query_arg( 'sitefort_2fa_error', 'too_many_attempts', wp_login_url() ) );
			exit;
		}

		$verified = false;
		$verified_method = '';
		$configured_method = self::normalize_method( self::get_user_method( $user_id ) );

		if ( $method === 'email' && ! empty( $email_otp_code ) ) {
			$verified = LoginSessionStore::verify_email_code( $token, $email_otp_code );
			if ( true === $verified ) {
				$verified_method = 'email';
			}
		} elseif ( $method === 'totp' && ! empty( $totp_code ) ) {
			$secret = self::get_user_secret( $user_id );
			$verified = $secret ? TOTPProvider::verify_code_for_user( $user_id, $secret, $totp_code )
				: new \WP_Error( 'sitefort_2fa_storage_unavailable', __( 'Verification is temporarily unavailable. Try again shortly.', 'sitefort' ), [ 'status' => 503 ] );
			if ( true === $verified ) {
				$verified_method = 'totp';
			}
		}

		if ( ! is_wp_error( $verified ) && ! $verified && ! empty( $recovery_code ) ) {
			$verified = RecoveryCodes::verify_and_consume( $user_id, $recovery_code );
			if ( true === $verified ) {
				$verified_method = 'recovery';
			}
		}

		if ( is_wp_error( $verified ) ) {
			LoginSessionStore::release_attempt( $token );
			wp_safe_redirect( add_query_arg( $view_args + [ 'error' => 'verification_unavailable' ], $challenge_url ) );
			exit;
		}

		if ( ! $verified ) {
			$submitted_method = self::detect_submitted_method( $method, $totp_code, $email_otp_code, $recovery_code );

			// Count failed factors toward the site's login lockouts so new challenge
			// sessions cannot reset the IP/user attempt budget.
			$subject_user = get_userdata( $user_id );
			if ( $subject_user instanceof \WP_User ) {
				do_action( 'wp_login_failed', $subject_user->user_login, new \WP_Error( 'sitefort_2fa_failed', __( 'Two-factor verification failed.', 'sitefort' ) ) ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core WordPress hook, reused so 2FA failures count toward the same lockout thresholds as password failures.
			}

			$this->emit_audit_event(
				'sitefort_2fa_verification_failed',
				$user_id,
				[
					'configured_method' => $configured_method,
					'submitted_method'  => $submitted_method,
					'fail_count'        => $fail_count,
					'max_failures'      => self::MAX_FAIL_COUNT,
				]
			);
			if ( $fail_count >= self::MAX_FAIL_COUNT ) {
				$this->emit_audit_event(
					'sitefort_2fa_challenge_locked',
					$user_id,
					[
						'configured_method' => $configured_method,
						'submitted_method'  => $submitted_method,
						'fail_count'        => $fail_count,
					]
				);
				LoginSessionStore::delete( $token );
				wp_safe_redirect( add_query_arg( 'sitefort_2fa_error', 'too_many_attempts', wp_login_url() ) );
				exit;
			}

			wp_safe_redirect( add_query_arg( $view_args + [ 'error' => 'invalid_code' ], $challenge_url ) );
			exit;
		}

		self::update_last_used( $user_id );

		$remember_device = self::has_post_value( 'remember_device' );
		LoginSessionStore::set_context_flag( $token, 'remember_device', $remember_device );
		$this->emit_audit_event(
			'sitefort_2fa_verified',
			$user_id,
			[
				'configured_method'        => $configured_method,
				'method_used'              => '' !== $verified_method ? $verified_method : $method,
				'remember_device'          => $remember_device,
				'recovery_codes_remaining' => 'recovery' === $verified_method ? RecoveryCodes::get_remaining_count( $user_id ) : null,
			]
		);
		Auth::complete_and_continue( $token, 'two_factor' );
	}

	public function verify_remember_cookie( int $user_id ): bool {
		$cookie_name = self::REMEMBER_COOKIE . '_' . $user_id;

		if ( isset( $this->cleared_remember_cookies[ $cookie_name ] ) ) {
			return false;
		}

		if ( ! RequestInput::has( INPUT_COOKIE, $cookie_name ) ) {
			return false;
		}

		$cookie_value = sanitize_text_field( (string) RequestInput::scalar( INPUT_COOKIE, $cookie_name ) );
		$parts        = explode( '|', $cookie_value, 3 );

		if ( count( $parts ) !== 3 ) {
			return false;
		}

		[ $stored_user_id, $expires, $signature ] = $parts;

		if ( (int) $stored_user_id !== $user_id ) {
			return false;
		}

		if ( (int) $expires < time() ) {
			$this->clear_remember_cookie( $user_id );
			return false;
		}

		$expected_signature = self::generate_cookie_signature( $user_id, (int) $expires );
		if ( ! hash_equals( $expected_signature, $signature ) ) {
			$this->clear_remember_cookie( $user_id );
			return false;
		}

		global $wpdb;
		$table = $wpdb->prefix . 'sitefort_two_factor';

			// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$row = $wpdb->get_row(
				$wpdb->prepare(
					"SELECT is_enabled, remember_token, remember_expires FROM {$table} WHERE user_id = %d",
					$user_id
				)
			);
			// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		if ( ! $row || ! (int) $row->is_enabled ) {
			$this->clear_remember_cookie( $user_id );
			return false;
		}

		$db_expires = (int) ( $row->remember_expires ?? 0 );
		if ( $db_expires < time() || $db_expires < (int) $expires ) {
			$this->clear_remember_cookie( $user_id );
			return false;
		}

		$stored_hash = (string) ( $row->remember_token ?? '' );
		$cookie_hash = hash( 'sha256', $signature );
		if ( $stored_hash === '' || ! hash_equals( $stored_hash, $cookie_hash ) ) {
			$this->clear_remember_cookie( $user_id );
			return false;
		}

		return true;
	}

	public function record_remembered_device( int $user_id ): void {
		$this->emit_audit_event(
			'sitefort_2fa_remembered_device',
			$user_id,
			[ 'configured_method' => self::normalize_method( self::get_user_method( $user_id ) ) ]
		);
	}

	public function set_remember_cookie( int $user_id, int $days ): void {
		$days      = max( 1, min( 365, $days ) );
		$expires   = time() + ( $days * DAY_IN_SECONDS );
		$signature = self::generate_cookie_signature( $user_id, $expires );

		$cookie_value = $user_id . '|' . $expires . '|' . $signature;
		$cookie_name  = self::REMEMBER_COOKIE . '_' . $user_id;

		// The stored hash lets the server revoke trust.
		global $wpdb;
		$table = $wpdb->prefix . 'sitefort_two_factor';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update(
			$table,
			[
				'remember_token'   => hash( 'sha256', $signature ),
				'remember_expires' => $expires,
				'updated_at'       => time(),
			],
			[ 'user_id' => $user_id ],
			[ '%s', '%d', '%d' ],
			[ '%d' ]
		);

		$secure   = is_ssl();
		$path     = COOKIEPATH ?: '/';
		$domain   = COOKIE_DOMAIN ?: '';

		setcookie( $cookie_name, $cookie_value, [
			'expires'  => $expires,
			'path'     => $path,
			'domain'   => $domain,
			'secure'   => $secure,
			'httponly' => true,
			'samesite' => 'Lax',
		] );
	}

	/** Revoke server-side trust and clear this browser's trusted-device cookie. */
	public function revoke_remembered_device( int $user_id ): bool {
		global $wpdb;
		$table = $wpdb->prefix . 'sitefort_two_factor';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Revokes trust for one user.
		$updated = $wpdb->update(
			$table,
			[ 'remember_token' => null, 'remember_expires' => null, 'updated_at' => time() ],
			[ 'user_id' => $user_id ],
			[ null, null, '%d' ],
			[ '%d' ]
		);
		$this->clear_remember_cookie( $user_id );
		return false !== $updated;
	}

	public static function is_2fa_enabled_for_user( int $user_id ): bool {
		return true === self::read_enrollment( $user_id );
	}

	/**
	 * Enrollment for sign-in decisions, which must not treat a failed read as "not enrolled".
	 *
	 * @return bool|\WP_Error
	 */
	public static function read_enrollment( int $user_id ) {
		global $wpdb;

		$table = $wpdb->prefix . 'sitefort_two_factor';

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT is_enabled, confirmed_at FROM {$table} WHERE user_id = %d", $user_id ) );
		if ( null === $row && '' !== (string) $wpdb->last_error ) {
			// Only a confirmed missing table means no account can be enrolled yet.
			$exists = $wpdb->get_var( $wpdb->prepare( 'SELECT 1 FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = %s', $table ) );
			if ( null === $exists && '' === (string) $wpdb->last_error ) {
				return false;
			}

			return new \WP_Error( 'sitefort_2fa_storage_unavailable', __( 'Verification is temporarily unavailable. Try again shortly.', 'sitefort' ), [ 'status' => 503 ] );
		}
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		return null !== $row && (bool) $row->is_enabled && ! empty( $row->confirmed_at );
	}

	private static function get_user_secret( int $user_id ): ?string {
		global $wpdb;

		$table = $wpdb->prefix . 'sitefort_two_factor';

			// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$encrypted = $wpdb->get_var(
				$wpdb->prepare(
					"SELECT totp_secret FROM {$table} WHERE user_id = %d",
					$user_id
				)
			);
			// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		if ( empty( $encrypted ) ) {
			return null;
		}

		$decrypted = SecretManager::decrypt( $encrypted, TOTPProvider::SECRET_CONTEXT );

		return $decrypted !== false ? $decrypted : null;
	}

	public static function get_user_method( int $user_id ): string {
		global $wpdb;

		$table = $wpdb->prefix . 'sitefort_two_factor';

			// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$method = $wpdb->get_var(
				$wpdb->prepare(
					"SELECT method FROM {$table} WHERE user_id = %d",
					$user_id
				)
			);
			// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		return $method ?: 'totp';
	}

	private static function update_last_used( int $user_id ): void {
		global $wpdb;

		$table = $wpdb->prefix . 'sitefort_two_factor';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update(
			$table,
			[ 'last_used_at' => time() ],
			[ 'user_id' => $user_id ],
			[ '%d' ],
			[ '%d' ]
		);
	}

	private const COOKIE_SIGN_HKDF_INFO = 'sitefort-2fa-remember-v1';

	/** Falls back to the WordPress auth salt until the master key exists. */
	private static function generate_cookie_signature( int $user_id, int $expires ): string {
		try {
			if ( ! class_exists( 'SiteFort\\Includes\\MasterKey' ) ) {
				require_once dirname( __DIR__, 2 ) . '/includes/MasterKey.php';
			}
			$master = MasterKey::get();
			$key    = hash_hkdf( 'sha256', $master, 32, self::COOKIE_SIGN_HKDF_INFO );
		} catch ( \Throwable $e ) {
			$key = (string) wp_salt( 'auth' );
		}

		$data = $user_id . '|' . $expires . '|sitefort_2fa_remember';

		return hash_hmac( self::HMAC_ALGO, $data, $key );
	}

	private function clear_remember_cookie( int $user_id ): void {
		$cookie_name = self::REMEMBER_COOKIE . '_' . $user_id;
		$secure      = is_ssl();
		$path        = COOKIEPATH ?: '/';
		$domain      = COOKIE_DOMAIN ?: '';
		$this->cleared_remember_cookies[ $cookie_name ] = true;

		setcookie( $cookie_name, '', [
			'expires'  => time() - HOUR_IN_SECONDS,
			'path'     => $path,
			'domain'   => $domain,
			'secure'   => $secure,
			'httponly' => true,
			'samesite' => 'Lax',
		] );
	}

	/**
	 * Falls back to email or a recovery code when the configured method cannot be used.
	 *
	 * @return array<string,string>|\WP_Error
	 */
	public function prepare_challenge_session(
		int $user_id,
		string $redirect_to,
		bool $remember,
		string $configured_method,
		array $steps = [ 'two_factor' ],
		string $source = 'core',
		array $context = [],
		string $password_reason = '',
		bool $secure_cookie = false
	) {
		$configured_method = self::normalize_method( $configured_method );
		$recovery_ready    = RecoveryCodes::get_remaining_count( $user_id ) > 0;
		$totp_allowed      = in_array( 'totp', TwoFactor::allowed_methods( $this->settings ), true );
		$totp_ready        = $totp_allowed && self::is_totp_available_for_user( $user_id );
		$email_ready       = $this->is_email_method_available( $user_id );
		$session_method    = $configured_method;
		$notice_code       = '';
		$audit_reason      = '';

		if ( $configured_method === 'totp' ) {
			if ( $totp_ready ) {
				$session_method = 'totp';
			} elseif ( $email_ready ) {
				$session_method = 'email';
				$notice_code    = $totp_allowed ? 'totp_unavailable_email' : 'totp_disabled_email';
				$audit_reason   = $notice_code;
			} elseif ( $recovery_ready ) {
				$session_method = 'recovery';
				$notice_code    = $totp_allowed ? 'totp_unavailable_recovery' : 'totp_disabled_recovery';
				$audit_reason   = $notice_code;
			} else {
				$reason = $totp_allowed ? 'totp_unavailable_no_recovery' : 'totp_disabled_no_recovery';
				$this->emit_audit_event(
					'sitefort_2fa_unavailable',
					$user_id,
					[
						'configured_method' => $configured_method,
						'reason'            => $reason,
					]
				);
				$reset = $this->prepare_reset_challenge( $user_id, $redirect_to, $remember, $steps, $source, $context, $password_reason, $secure_cookie );
				if ( null !== $reset ) {
					return $reset;
				}
				return new \WP_Error(
					'sitefort_2fa_unavailable',
					$totp_allowed
						? __( 'Your configured two-factor method is unavailable and no recovery method is currently available. Please contact the site administrator.', 'sitefort' )
						: __( 'Your configured authenticator app method is no longer allowed by site policy and no recovery method is currently available. Please contact the site administrator.', 'sitefort' )
				);
			}
		} elseif ( $configured_method === 'email' ) {
			if ( $email_ready ) {
				$session_method = 'email';
			} elseif ( $recovery_ready ) {
				$session_method = 'recovery';
				$notice_code    = 'email_disabled_recovery';
				$audit_reason   = 'email_disabled_recovery';
			} else {
				$this->emit_audit_event(
					'sitefort_2fa_unavailable',
					$user_id,
					[
						'configured_method' => $configured_method,
						'reason'            => 'email_unavailable_no_recovery',
					]
				);
				$reset = $this->prepare_reset_challenge( $user_id, $redirect_to, $remember, $steps, $source, $context, $password_reason, $secure_cookie );
				if ( null !== $reset ) {
					return $reset;
				}
				return new \WP_Error(
					'sitefort_2fa_unavailable',
					__( 'Email verification is unavailable and no recovery code is currently available. Please contact the site administrator.', 'sitefort' )
				);
			}
		}

		$token = LoginSessionStore::create_auth( $user_id, $redirect_to, $remember, $session_method, $steps, $source, $context, $password_reason, $secure_cookie, $notice_code );
		if ( '' === $token ) {
			$this->emit_audit_event(
				'sitefort_2fa_unavailable',
				$user_id,
				[
					'configured_method' => $configured_method,
					'reason'            => 'session_storage_unavailable',
				]
			);
			return new \WP_Error(
				'sitefort_2fa_session_unavailable',
				__( 'Two-factor verification could not be prepared right now. Please try again in a moment.', 'sitefort' )
			);
		}

		if ( $session_method === 'email' && ! LoginSessionStore::send_email_code( $token, $user_id ) ) {
			LoginSessionStore::delete( $token );

			if ( ! $recovery_ready ) {
				$this->emit_audit_event(
					'sitefort_2fa_unavailable',
					$user_id,
					[
						'configured_method' => $configured_method,
						'reason'            => 'email_delivery_failed_no_recovery',
					]
				);
				$reset = $this->prepare_reset_challenge( $user_id, $redirect_to, $remember, $steps, $source, $context, $password_reason, $secure_cookie );
				if ( null !== $reset ) {
					return $reset;
				}
				return new \WP_Error(
					'sitefort_2fa_email_failed',
					__( 'Email verification is temporarily unavailable and no recovery code is currently available. Please contact the site administrator.', 'sitefort' )
				);
			}

			$notice_code    = $configured_method === 'totp' ? 'totp_unavailable_recovery' : 'email_unavailable_recovery';
			$session_method = 'recovery';
			$audit_reason   = 'email_unavailable_recovery';
			$token          = LoginSessionStore::create_auth( $user_id, $redirect_to, $remember, $session_method, $steps, $source, $context, $password_reason, $secure_cookie, $notice_code );
			if ( '' === $token ) {
				$this->emit_audit_event(
					'sitefort_2fa_unavailable',
					$user_id,
					[
						'configured_method' => $configured_method,
						'reason'            => 'session_storage_unavailable',
					]
				);
				return new \WP_Error(
					'sitefort_2fa_session_unavailable',
					__( 'Two-factor verification could not be prepared right now. Please try again in a moment.', 'sitefort' )
				);
			}
		}

		if ( $session_method !== $configured_method ) {
			$this->emit_audit_event(
				'sitefort_2fa_fallback_activated',
				$user_id,
				[
					'configured_method' => $configured_method,
					'effective_method'  => $session_method,
					'reason'            => '' !== $audit_reason ? $audit_reason : $notice_code,
				]
			);
		}

		return [
			'token'  => $token,
			'method' => $session_method,
		];
	}

	/** Offer email reset when an authenticator app can't be used; email-code users get the admin message instead. */
	private function prepare_reset_challenge( int $user_id, string $redirect_to, bool $remember, array $steps, string $source, array $context, string $password_reason, bool $secure_cookie ): ?array {
		if ( ! ResetInterstitial::is_available_for( $user_id ) ) {
			return null;
		}
		$token = LoginSessionStore::create_auth( $user_id, $redirect_to, $remember, 'recovery', $steps, $source, $context, $password_reason, $secure_cookie, 'reset_required' );
		return '' !== $token ? [ 'token' => $token, 'method' => 'recovery' ] : null;
	}

	private static function is_totp_available_for_user( int $user_id ): bool {
		return self::get_user_secret( $user_id ) !== null;
	}

	private function is_email_method_available( int $user_id ): bool {
		$allowed_methods = TwoFactor::allowed_methods( $this->settings );
		if ( ! in_array( 'email', $allowed_methods, true ) ) {
			return false;
		}

		$user = get_userdata( $user_id );
		return $user instanceof \WP_User && ! empty( $user->user_email );
	}

	private static function normalize_method( string $method ): string {
		return in_array( $method, [ 'totp', 'email', 'recovery' ], true ) ? $method : 'totp';
	}

	private static function get_query_value( string $key ): string {
		return self::read_input_scalar( INPUT_GET, $key );
	}

	private static function has_query_value( string $key ): bool {
		return RequestInput::has( INPUT_GET, $key );
	}

	private static function has_post_value( string $key ): bool {
		$value = self::read_input_scalar( INPUT_POST, $key );
		return $value !== '' && $value !== '0';
	}

	private static function read_input_scalar( int $type, string $key ): string {
		return self::sanitize_login_request_scalar( RequestInput::scalar( $type, $key ) );
	}

	/**
	 * Preserve URL/token characters while removing invalid scalar request bytes.
	 *
	 * @param mixed $value
	 */
	public static function sanitize_login_request_scalar( $value ): string {
		if ( ! is_scalar( $value ) ) {
			return '';
		}

		$value = str_replace( "\0", '', (string) $value );
		$value = preg_replace( '/[\x00-\x1F\x7F]/', '', $value );

		return is_string( $value ) ? trim( $value ) : '';
	}

	/** Runs before a WordPress session exists, so the subject user is passed to the audit log explicitly. */
	private function emit_audit_event( string $hook, int $user_id, array $details = [] ): void {
		$user = get_userdata( $user_id );
		if ( ! $user instanceof \WP_User ) {
			return;
		}

		if ( ! isset( $details['username'] ) || ! is_string( $details['username'] ) || '' === trim( $details['username'] ) ) {
			$details['username'] = $user->user_login;
		}

		$details['_actor_user_id'] = $user->ID;

		switch ( $hook ) {
			case 'sitefort_2fa_remembered_device':
				do_action( 'sitefort_2fa_remembered_device', $user->ID, $details );
				break;
			case 'sitefort_2fa_verification_failed':
				do_action( 'sitefort_2fa_verification_failed', $user->ID, $details );
				break;
			case 'sitefort_2fa_challenge_locked':
				do_action( 'sitefort_2fa_challenge_locked', $user->ID, $details );
				break;
			case 'sitefort_2fa_verified':
				do_action( 'sitefort_2fa_verified', $user->ID, $details );
				break;
			case 'sitefort_2fa_unavailable':
				do_action( 'sitefort_2fa_unavailable', $user->ID, $details );
				break;
			case 'sitefort_2fa_fallback_activated':
				do_action( 'sitefort_2fa_fallback_activated', $user->ID, $details );
				break;
		}
	}

	private static function detect_submitted_method( string $active_method, string $totp_code, string $email_otp_code, string $recovery_code ): string {
		if ( '' !== trim( $recovery_code ) ) {
			return 'recovery';
		}

		if ( '' !== trim( $email_otp_code ) ) {
			return 'email';
		}

		if ( '' !== trim( $totp_code ) ) {
			return 'totp';
		}

		return self::normalize_method( $active_method );
	}

	/**
	 * Seconds left before another email code may be sent for this session.
	 *
	 * @param array<string,mixed> $session
	 */
	private static function resend_wait_seconds( array $session ): int {
		$sent_at = (int) ( $session['email_sent_at'] ?? 0 );
		if ( empty( $session['email_delivered'] ) || $sent_at <= 0 ) {
			return 0;
		}

		return max( 0, EmailOTPProvider::cooldown_seconds() - ( time() - $sent_at ) );
	}

	/** @param array<string,mixed> $session */
	private function render_form_page( string $token, array $session, string $view, string $error, string $resend, bool $recovery_available ): void {
		$method          = self::normalize_method( (string) ( $session['method'] ?? 'totp' ) );
		$user            = get_userdata( (int) ( $session['user_id'] ?? 0 ) );
		$masked_email    = $user instanceof \WP_User ? ChallengePage::mask_email( (string) $user->user_email ) : '';
		$site_name       = SiteIdentity::name();
		$notice_message  = self::get_notice_message( (string) ( $session['notice_code'] ?? '' ) );
		$alert_message   = '';
		$field_error     = '';
		$remember_days   = max( 1, (int) ( $this->settings['remember_device_days'] ?? 30 ) );
		$action_url      = Auth::challenge_url( 'two_factor', $token );
		$resend_wait     = $method === 'email' ? self::resend_wait_seconds( $session ) : 0;
		$input_name      = $view === 'email' ? 'email_otp_code' : ( $view === 'recovery' ? 'recovery_code' : 'totp_code' );

		switch ( $error ) {
			case 'invalid_code':
				$attempts_left = max( 1, self::MAX_FAIL_COUNT - (int) ( $session['fail_count'] ?? 0 ) );
				$field_error   = sprintf(
					/* translators: %d: verification attempts left before the challenge is locked. */
					_n( 'That code isn\'t correct. Try again. %d attempt remaining.', 'That code isn\'t correct. Try again. %d attempts remaining.', $attempts_left, 'sitefort' ),
					$attempts_left
				);
				break;
			case 'missing_code':
				$field_error = $view === 'recovery'
					? __( 'Enter a recovery code.', 'sitefort' )
					: __( 'Enter the 6-digit code.', 'sitefort' );
				break;
			case 'email_delivery_failed':
				$alert_message = $recovery_available
					? __( 'We couldn\'t send the email. Try again shortly or use a recovery code.', 'sitefort' )
					: __( 'We couldn\'t send the email. Try again shortly.', 'sitefort' );
				break;
			case 'verification_unavailable':
				$alert_message = __( 'Verification is temporarily unavailable. Try again shortly.', 'sitefort' );
				break;
			case 'nonce':
				$alert_message = __( 'This verification request could not be validated. Sign in again to continue.', 'sitefort' );
				break;
		}

		$title       = $view === 'email' ? __( 'Check your email', 'sitefort' ) : __( 'Verify your identity', 'sitefort' );
		$field_label = $view === 'recovery' ? __( 'Recovery code', 'sitefort' ) : __( 'Verification code', 'sitefort' );
		if ( $view === 'recovery' ) {
			$lede = esc_html__( 'Enter one of your saved recovery codes. Each code works once.', 'sitefort' );
		} elseif ( $view === 'email' ) {
			$lede = '' !== $masked_email
				? sprintf(
					/* translators: %s: masked email address, e.g. tu•••@example.com. */
					esc_html__( 'Enter the 6-digit verification code sent to %s.', 'sitefort' ),
					'<strong>' . esc_html( $masked_email ) . '</strong>'
				)
				: esc_html__( 'Enter the 6-digit verification code sent to your email address.', 'sitefort' );
		} else {
			$lede = esc_html__( 'Open your authenticator app and enter the 6-digit code.', 'sitefort' );
		}

		$alt_link  = '';
		$alt_label = '';
		if ( $view === 'recovery' && $method !== 'recovery' ) {
			$alt_link  = $action_url;
			$alt_label = $method === 'email' ? __( 'Use email code', 'sitefort' ) : __( 'Use authenticator app', 'sitefort' );
		} elseif ( $view !== 'recovery' && $recovery_available ) {
			$alt_link  = add_query_arg( 'recovery', '1', $action_url );
			$alt_label = __( 'Use a recovery code', 'sitefort' );
		}

		ChallengePage::open(
			sprintf( /* translators: %s: site name shown in the browser title on the two-factor challenge screen. */ __( 'Verify your identity - %s', 'sitefort' ), $site_name ),
			$title,
			$lede
		);
		?>

					<?php if ( '' !== $alert_message ) : ?>
						<div class="sitefort-2fa-alert sitefort-2fa-alert-error" role="alert"><?php echo esc_html( $alert_message ); ?></div>
					<?php endif; ?>
					<?php if ( '' !== $notice_message ) : ?>
						<div class="sitefort-2fa-alert sitefort-2fa-alert-info"><?php echo esc_html( $notice_message ); ?></div>
					<?php endif; ?>

					<form name="sitefort_2fa_form" id="sitefort_2fa_form" method="post" action="<?php echo esc_url( $action_url ); ?>">
						<div class="sitefort-2fa-group">
							<label for="<?php echo esc_attr( $input_name ); ?>" class="sitefort-2fa-sr"><?php echo esc_html( $field_label ); ?></label>
							<?php if ( $view === 'recovery' ) : ?>
								<input type="text" name="recovery_code" id="recovery_code" class="sitefort-2fa-input sitefort-2fa-input-recovery" value="" placeholder="xxxx-xxxx-xxxx-xxxx" autocomplete="off" autocapitalize="off" spellcheck="false" required autofocus
									<?php echo '' !== $field_error ? 'aria-invalid="true" aria-describedby="sitefort-2fa-field-error"' : ''; ?> />
							<?php else : ?>
								<?php /* Keep one real input for native autofill and paste; the six visual slots sit beneath it. */ ?>
								<div class="sitefort-2fa-otp" data-sitefort-otp>
									<input type="text" name="<?php echo esc_attr( $input_name ); ?>" id="<?php echo esc_attr( $input_name ); ?>" class="sitefort-2fa-input sitefort-2fa-input-code" value="" maxlength="9" autocomplete="one-time-code" inputmode="numeric" spellcheck="false" required autofocus data-sitefort-code
										<?php echo '' !== $field_error ? 'aria-invalid="true" aria-describedby="sitefort-2fa-field-error"' : ''; ?> />
									<div class="sitefort-2fa-otp-slots" aria-hidden="true">
										<span class="sitefort-2fa-otp-slot"></span><span class="sitefort-2fa-otp-slot"></span><span class="sitefort-2fa-otp-slot"></span>
										<span class="sitefort-2fa-otp-sep"></span>
										<span class="sitefort-2fa-otp-slot"></span><span class="sitefort-2fa-otp-slot"></span><span class="sitefort-2fa-otp-slot"></span>
									</div>
								</div>
							<?php endif; ?>
							<?php if ( '' !== $field_error ) : ?>
								<p id="sitefort-2fa-field-error" class="sitefort-2fa-field-error" role="alert"><?php echo esc_html( $field_error ); ?></p>
							<?php endif; ?>

							<?php if ( $view === 'email' ) : ?>
								<p class="sitefort-2fa-resend" role="status">
									<span class="sitefort-2fa-resend-text<?php echo 'sent' === $resend ? ' is-success' : ''; ?>">
										<?php
										if ( 'sent' === $resend ) {
											esc_html_e( 'A new code has been sent. Use the latest code.', 'sitefort' );
										} elseif ( 'wait' === $resend ) {
											esc_html_e( 'A code was just sent.', 'sitefort' );
										} else {
											esc_html_e( 'Didn\'t get the email?', 'sitefort' );
										}
										?>
									</span>
									<?php /* Owned by the resend form so Enter in the code field still submits Verify. */ ?>
									<button type="submit" form="sitefort_2fa_resend_form" class="sitefort-2fa-link"
										data-sitefort-resend
										data-wait="<?php echo esc_attr( (string) $resend_wait ); ?>"
										data-wait-label="<?php /* translators: %d: seconds until another code can be requested. */ esc_attr_e( 'Resend in %ds', 'sitefort' ); ?>"><?php esc_html_e( 'Resend code', 'sitefort' ); ?></button>
								</p>
							<?php endif; ?>
						</div>

						<label class="sitefort-2fa-remember" for="remember_device">
							<input name="remember_device" type="checkbox" id="remember_device" value="1" />
							<span>
								<?php
								echo esc_html(
									sprintf(
										/* translators: %d: number of days to remember the device. */
										_n( 'Remember this device for %d day', 'Remember this device for %d days', $remember_days, 'sitefort' ),
										$remember_days
									)
								);
								?>
								<small class="sitefort-2fa-remember-help"><?php esc_html_e( 'Use this option only on a device you trust.', 'sitefort' ); ?></small>
							</span>
						</label>

						<?php wp_nonce_field( 'sitefort_2fa_verify' ); ?>
						<input type="hidden" name="sitefort_2fa_token" value="<?php echo esc_attr( $token ); ?>" />
						<input type="hidden" name="sitefort_2fa_view" value="<?php echo esc_attr( $view ); ?>" />

						<button type="submit" name="wp-submit" id="wp-submit" class="sitefort-2fa-btn" data-busy-label="<?php esc_attr_e( 'Verifying…', 'sitefort' ); ?>">
							<?php esc_html_e( 'Verify and continue', 'sitefort' ); ?>
						</button>
					</form>

					<?php if ( $view === 'email' ) : ?>
						<form id="sitefort_2fa_resend_form" method="post" action="<?php echo esc_url( $action_url ); ?>" hidden>
							<input type="hidden" name="_wpnonce" value="<?php echo esc_attr( wp_create_nonce( 'sitefort_2fa_verify' ) ); ?>" />
							<input type="hidden" name="sitefort_2fa_token" value="<?php echo esc_attr( $token ); ?>" />
							<input type="hidden" name="resend_otp" value="1" />
						</form>
					<?php endif; ?>

					<div class="sitefort-2fa-alt">
						<a class="sitefort-2fa-link sitefort-2fa-link-muted" href="<?php echo esc_url( add_query_arg( 'cancel', '1', $action_url ) ); ?>">&larr; <?php esc_html_e( 'Back to sign in', 'sitefort' ); ?></a>
						<?php if ( '' !== $alt_link ) : ?>
							<a class="sitefort-2fa-link" href="<?php echo esc_url( $alt_link ); ?>"><?php echo esc_html( $alt_label ); ?></a>
						<?php endif; ?>
					</div>
					<?php if ( $user instanceof \WP_User && ResetInterstitial::is_available_for( $user->ID ) ) : ?>
						<p class="sitefort-2fa-resend"><a class="sitefort-2fa-link sitefort-2fa-link-muted" href="<?php echo esc_url( add_query_arg( 'reset', '1', $action_url ) ); ?>"><?php esc_html_e( 'Lost access to your authenticator app?', 'sitefort' ); ?></a></p>
					<?php endif; ?>
		<?php
		ChallengePage::close();
		exit;
	}

	private static function get_notice_message( string $notice_code ): string {
		switch ( $notice_code ) {
			case 'totp_unavailable_email':
				return __( 'Authenticator app verification is temporarily unavailable. A one-time code was sent to your email instead.', 'sitefort' );
			case 'totp_disabled_email':
				return __( 'Authenticator app verification is not currently allowed by site policy. A one-time code was sent to your email instead.', 'sitefort' );
			case 'totp_unavailable_recovery':
				return __( 'Authenticator app verification is temporarily unavailable. Use a recovery code to continue.', 'sitefort' );
			case 'totp_disabled_recovery':
				return __( 'Authenticator app verification is not currently allowed by site policy. Use a recovery code to continue.', 'sitefort' );
			case 'email_unavailable_recovery':
				return __( 'Email verification is temporarily unavailable. Use a recovery code to continue.', 'sitefort' );
			case 'email_disabled_recovery':
				return __( 'Email verification is not currently allowed for this site. Use a recovery code to continue.', 'sitefort' );
			default:
				return '';
		}
	}
}
