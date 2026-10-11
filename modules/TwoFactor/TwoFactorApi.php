<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Core\Installer;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\SecretManager;
use WP_REST_Server;
use WP_REST_Request;
use WP_REST_Response;
use WP_Error;

/**
 * REST API endpoints for Two-Factor Authentication.
 *
 * Provides endpoints for 2FA setup, confirmation, disabling,
 * recovery code management, and admin settings.
 *
 */
class TwoFactorApi {

	/**
	 * REST namespace.
	 */
	private const NAMESPACE = 'sitefort/v1';

	/**
	 * Register all REST API routes.
	 */
	public function register_routes(): void {
		// Per-user endpoints (logged-in users).
		register_rest_route( self::NAMESPACE, '/2fa/status', [
			[
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => [ $this, 'get_status' ],
				'permission_callback' => [ $this, 'check_logged_in' ],
			],
		] );

		register_rest_route( self::NAMESPACE, '/2fa/setup', [
			[
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'setup' ],
				'permission_callback' => [ $this, 'check_logged_in' ],
				'args'                => [
					'method'   => [
						'required'          => false,
						'type'              => 'string',
						'sanitize_callback' => 'sanitize_key',
					],
					'password' => [
						'required'          => true,
						'type'              => 'string',
						'sanitize_callback' => function ( $value ) {
							return (string) $value;
						},
					],
				],
			],
		] );

		register_rest_route( self::NAMESPACE, '/2fa/confirm', [
			[
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'confirm' ],
				'permission_callback' => [ $this, 'check_logged_in' ],
				'args'                => [
					'code' => [
						'required'          => true,
						'type'              => 'string',
						'sanitize_callback' => 'sanitize_text_field',
					],
				],
			],
		] );

		register_rest_route( self::NAMESPACE, '/2fa/disable', [
			[
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'disable' ],
				'permission_callback' => [ $this, 'check_logged_in' ],
				'args'                => [
					'password' => [
						'required'          => true,
						'type'              => 'string',
						'sanitize_callback' => function ( $value ) {
							return (string) $value;
						},
					],
				],
			],
		] );

		register_rest_route( self::NAMESPACE, '/2fa/regenerate-codes', [
			[
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'regenerate_codes' ],
				'permission_callback' => [ $this, 'check_logged_in' ],
				'args'                => [
					'password' => [
						'required'          => true,
						'type'              => 'string',
						'sanitize_callback' => function ( $value ) {
							return (string) $value;
						},
					],
					'code' => [
						'required'          => true,
						'type'              => 'string',
						'sanitize_callback' => 'sanitize_text_field',
					],
				],
			],
		] );

		register_rest_route( self::NAMESPACE, '/2fa/send-email-otp', [
			[
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'send_email_otp' ],
				'permission_callback' => [ $this, 'check_logged_in' ],
				'args'                => [
					'context' => [
						'required'          => false,
						'type'              => 'string',
						'sanitize_callback' => 'sanitize_key',
					],
					'password' => [
						'required'          => false,
						'type'              => 'string',
						'sanitize_callback' => function ( $value ) {
							return (string) $value;
						},
					],
				],
			],
		] );

		// Admin-only settings endpoints.
		register_rest_route( self::NAMESPACE, '/2fa/overview', [
			[
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => [ $this, 'get_overview' ],
				'permission_callback' => [ $this, 'check_admin' ],
			],
		] );

		register_rest_route( self::NAMESPACE, '/2fa/settings', [
			[
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => [ $this, 'get_settings' ],
				'permission_callback' => [ $this, 'check_admin' ],
			],
			[
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'update_settings' ],
				'permission_callback' => [ $this, 'check_admin' ],
			],
		] );
	}

	/**
	 * Permission callback for per-user endpoints.
	 *
	 * @return bool True if the current user is logged in.
	 */
	public function check_logged_in(): bool {
		return is_user_logged_in();
	}

	/**
	 * Permission callback for admin-only endpoints.
	 *
	 * @return bool True if the current user can manage options.
	 */
	public function check_admin(): bool {
		return \SiteFort\Includes\Capabilities::can_manage_plugin();
	}

	/**
	 * GET /2fa/status - Get current user's 2FA status.
	 *
	 * @param WP_REST_Request $request The REST request.
	 * @return WP_REST_Response
	 */
	public function get_status( WP_REST_Request $request ): WP_REST_Response {
		return new WP_REST_Response( $this->build_status_payload( get_current_user_id() ), 200 );
	}

	public function get_overview( WP_REST_Request $request ): WP_REST_Response {
		$settings = $this->build_settings_payload();

		return new WP_REST_Response( [
			'status'   => $this->build_status_payload( get_current_user_id(), $settings ),
			'settings' => $settings,
		], 200 );
	}

	/**
	 * POST /2fa/setup - Generate a new 2FA setup state and recovery codes.
	 *
	 * Stores pending setup state after password re-authentication. Authenticator
	 * app secrets remain encrypted; email setup verification state is persisted
	 * in the plugin-owned 2FA row until the user confirms the code.
	 *
	 * @param WP_REST_Request $request The REST request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function setup( WP_REST_Request $request ) {
		$user_id = get_current_user_id();
		$user    = wp_get_current_user();
		$method  = sanitize_text_field( $request->get_param( 'method' ) ?? 'totp' );
		if ( ! in_array( $method, [ 'totp', 'email' ], true ) ) {
			return new WP_Error(
				'sitefort_2fa_invalid_method',
				__( 'Select a valid two-factor authentication method.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$module_error = $this->ensure_module_enabled();
		if ( is_wp_error( $module_error ) ) {
			return $module_error;
		}

		$storage_error = $this->ensure_setup_storage_ready();
		if ( is_wp_error( $storage_error ) ) {
			return $storage_error;
		}

		$pw_error = $this->verify_password( $request, $user_id );
		if ( is_wp_error( $pw_error ) ) {
			return $pw_error;
		}

		$allowed_methods = $this->get_allowed_methods();
		if ( ! in_array( $method, $allowed_methods, true ) ) {
			return new WP_Error(
				'sitefort_2fa_method_not_allowed',
				__( 'This two-factor method is not allowed by your administrator.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$existing = $this->get_user_row( $user_id );
		if ( $existing && ! empty( $existing->is_enabled ) && ! empty( $existing->confirmed_at ) ) {
			return new WP_Error(
				'sitefort_2fa_already_enabled',
				__( 'Two-factor authentication is already enabled for this account. Disable it before starting a new setup.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$secret           = null;
		$qr_data_uri      = null;
		$encrypted_secret = null;

		try {
			$recovery_codes = RecoveryCodes::generate();

			if ( $method === 'totp' ) {
				$secret           = TOTPProvider::generate_secret();
				$qr_data_uri      = self::generate_qr_data_uri( TOTPProvider::generate_otp_url( $secret, $user ) );
				$encrypted_secret = SecretManager::encrypt( $secret, TOTPProvider::SECRET_CONTEXT );
			}
		} catch ( \SodiumException|\RuntimeException $e ) {
			return new WP_Error(
				'sitefort_2fa_setup_error',
				__( 'Failed to generate 2FA credentials.', 'sitefort' ),
				[ 'status' => 500 ]
			);
		}

		global $wpdb;
		$table = $wpdb->prefix . 'sitefort_two_factor';
		$now   = time();

		if ( $existing ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$stored = $wpdb->update(
				$table,
				[
					'totp_secret'            => $encrypted_secret,
					'method'                 => $method,
					'is_enabled'             => 0,
					'confirmed_at'           => null,
					'setup_email_code_hash'  => null,
					'setup_email_attempts'   => 0,
					'setup_email_sent_at'    => null,
					'setup_email_delivered'  => 0,
					'updated_at'             => $now,
				],
				[ 'user_id' => $user_id ],
				[ '%s', '%s', '%d', null, null, '%d', null, '%d', '%d' ],
				[ '%d' ]
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$stored = $wpdb->insert(
				$table,
				[
					'user_id'               => $user_id,
					'totp_secret'           => $encrypted_secret,
					'method'                => $method,
					'is_enabled'            => 0,
					'setup_email_code_hash' => null,
					'setup_email_attempts'  => 0,
					'setup_email_sent_at'   => null,
					'setup_email_delivered' => 0,
					'created_at'            => $now,
					'updated_at'            => $now,
				],
				[ '%d', '%s', '%s', '%d', null, '%d', null, '%d', '%d', '%d' ]
			);
		}

		if ( false === $stored ) {
			return new WP_Error(
				'sitefort_2fa_setup_error',
				__( 'Two-factor setup could not be saved. Please try again.', 'sitefort' ),
				[ 'status' => 500 ]
			);
		}

		if ( ! RecoveryCodes::save_codes( $user_id, $recovery_codes ) ) {
			return new WP_Error(
				'sitefort_2fa_recovery_codes_error',
				__( 'Failed to store recovery codes. Please try again.', 'sitefort' ),
				[ 'status' => 500 ]
			);
		}

		$response = [
			'method'         => $method,
			'recovery_codes' => $recovery_codes,
		];

		if ( $method === 'totp' ) {
			$response['secret'] = $secret;
			$response['qr_svg'] = $qr_data_uri;
		}

		return new WP_REST_Response( $response, 200 );
	}

	/**
	 * POST /2fa/confirm - Verify the initial setup code and activate 2FA.
	 *
	 * @param WP_REST_Request $request The REST request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function confirm( WP_REST_Request $request ) {
		$user_id = get_current_user_id();
		$code    = $request->get_param( 'code' );
		$user    = wp_get_current_user();

		$module_error = $this->ensure_module_enabled();
		if ( is_wp_error( $module_error ) ) {
			return $module_error;
		}

		$row = $this->get_user_row( $user_id );

		if ( ! $row ) {
			return new WP_Error(
				'sitefort_2fa_not_setup',
				__( 'Two-factor authentication has not been set up. Please run setup first.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$method = $row->method ?? 'totp';
		if ( ! in_array( $method, $this->get_allowed_methods(), true ) ) {
			return new WP_Error(
				'sitefort_2fa_method_not_allowed',
				__( 'This two-factor method is no longer allowed by your administrator. Start setup again with an available method.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		if ( $method === 'totp' && empty( $row->totp_secret ) ) {
			return new WP_Error(
				'sitefort_2fa_not_setup',
				__( 'Two-factor authentication has not been set up. Please run setup first.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		if ( $row->is_enabled && ! empty( $row->confirmed_at ) ) {
			return new WP_Error(
				'sitefort_2fa_already_enabled',
				__( 'Two-factor authentication is already enabled.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$verified = false;

		if ( $method === 'email' ) {
			$verified = EmailOTPProvider::verify_setup_code( $user_id, $code );
		} else {
			$secret = SecretManager::decrypt( $row->totp_secret, TOTPProvider::SECRET_CONTEXT );
			if ( $secret === false ) {
				return new WP_Error(
					'sitefort_2fa_decrypt_error',
					__( 'Failed to decrypt TOTP secret.', 'sitefort' ),
					[ 'status' => 500 ]
				);
			}
			$verified = TOTPProvider::verify_code( $secret, $code );
		}

		if ( ! $verified ) {
			return new WP_Error(
				'sitefort_2fa_invalid_code',
				__( 'Invalid verification code. Please try again.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		global $wpdb;
		$table = $wpdb->prefix . 'sitefort_two_factor';
		$now   = time();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$updated = $wpdb->update(
			$table,
			[
				'is_enabled'   => 1,
				'confirmed_at' => $now,
				'updated_at'   => $now,
			],
			[ 'user_id' => $user_id ],
			[ '%d', '%d', '%d' ],
			[ '%d' ]
		);
		if ( 1 !== (int) $updated ) {
			return new WP_Error(
				'sitefort_2fa_activation_failed',
				__( 'Two-factor authentication could not be enabled. Please try again.', 'sitefort' ),
				[ 'status' => 500 ]
			);
		}

		LoginInterstitial::clear_enforcement_start( $user_id );

		do_action( 'sitefort_2fa_enrolled', $user_id, [
			'username'                 => $user instanceof \WP_User ? $user->user_login : '',
			'method'                   => $method,
			'recovery_codes_remaining' => RecoveryCodes::get_remaining_count( $user_id ),
		] );

		return new WP_REST_Response( [
			'success' => true,
			'message' => __( 'Two-factor authentication has been enabled.', 'sitefort' ),
		], 200 );
	}

	/**
	 * POST /2fa/disable - Disable 2FA after password verification.
	 *
	 * @param WP_REST_Request $request The REST request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function disable( WP_REST_Request $request ) {
		$user_id = get_current_user_id();
		$user    = wp_get_current_user();
		$row     = $this->get_user_row( $user_id );

		$module_error = $this->ensure_module_enabled();
		if ( is_wp_error( $module_error ) ) {
			return $module_error;
		}
		$settings = \SiteFort\Includes\SettingsStore::get( \SiteFort\Includes\SettingsStore::COL_TWOFA, TwoFactor::get_default_settings() );
		$enforced_roles = is_array( $settings['enforce_for_roles'] ?? null ) ? $settings['enforce_for_roles'] : [];
		if ( $user instanceof \WP_User && ! empty( array_intersect( (array) $user->roles, $enforced_roles ) ) ) {
			return new WP_Error(
				'sitefort_2fa_required_by_policy',
				__( 'Two-factor authentication is required for your account role and cannot be disabled.', 'sitefort' ),
				[ 'status' => 403 ]
			);
		}
		if ( ! $row || empty( $row->is_enabled ) || empty( $row->confirmed_at ) ) {
			return new WP_Error(
				'sitefort_2fa_not_enabled',
				__( 'Two-factor authentication is not enabled.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$pw_error = $this->verify_password( $request, $user_id );
		if ( is_wp_error( $pw_error ) ) {
			return $pw_error;
		}

		if ( ! TwoFactor::is_schema_current() ) {
			return new WP_Error(
				'sitefort_2fa_storage_unavailable',
				__( 'Two-factor storage is not ready yet. Please try again in a moment.', 'sitefort' ),
				[ 'status' => 503 ]
			);
		}

		global $wpdb;
		$table = $wpdb->prefix . 'sitefort_two_factor';
		$now   = time();
		$update_data = [
			'is_enabled'       => 0,
			'totp_secret'      => null,
			'method'           => 'totp',
			'confirmed_at'     => null,
			'remember_token'   => null,
			'remember_expires' => null,
			'updated_at'       => $now,
		];
		$update_format = [ '%d', null, '%s', null, null, null, '%d' ];

		if ( EmailOTPProvider::is_setup_schema_current() ) {
			$update_data['setup_email_code_hash'] = null;
			$update_data['setup_email_attempts']  = 0;
			$update_data['setup_email_sent_at']   = null;
			$update_data['setup_email_delivered'] = 0;

			$update_format[] = null;
			$update_format[] = '%d';
			$update_format[] = null;
			$update_format[] = '%d';
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$updated = $wpdb->update(
			$table,
			$update_data,
			[ 'user_id' => $user_id ],
			$update_format,
			[ '%d' ]
		);
		if ( 1 !== (int) $updated ) {
			return new WP_Error(
				'sitefort_2fa_disable_failed',
				__( 'Two-factor authentication could not be disabled. Refresh the page and try again.', 'sitefort' ),
				[ 'status' => 500 ]
			);
		}

		RecoveryCodes::clear_codes( $user_id );
		LoginSessionStore::delete_for_user( $user_id );

		do_action( 'sitefort_2fa_disabled', $user_id, [
			'username'               => $user->user_login,
			'previous_method'        => $row && isset( $row->method ) ? (string) $row->method : 'totp',
			'recovery_codes_cleared' => true,
		] );

		return new WP_REST_Response( [
			'success' => true,
			'message' => __( 'Two-factor authentication has been disabled.', 'sitefort' ),
		], 200 );
	}

	/**
	 * POST /2fa/regenerate-codes - Generate new recovery codes.
	 *
	 * @param WP_REST_Request $request The REST request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function regenerate_codes( WP_REST_Request $request ) {
		$user_id = get_current_user_id();

		$module_error = $this->ensure_module_enabled();
		if ( is_wp_error( $module_error ) ) {
			return $module_error;
		}

		$row = $this->get_user_row( $user_id );
		if ( ! $row || ! $row->is_enabled ) {
			return new WP_Error(
				'sitefort_2fa_not_enabled',
				__( 'Two-factor authentication is not enabled.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$pw_error = $this->verify_password( $request, $user_id );
		if ( is_wp_error( $pw_error ) ) {
			return $pw_error;
		}

		$code = sanitize_text_field( (string) $request->get_param( 'code' ) );
		if ( ! EmailOTPProvider::verify_account_action_code( $user_id, $code ) ) {
			return new WP_Error(
				'sitefort_2fa_confirmation_failed',
				__( 'Enter the current email verification code.', 'sitefort' ),
				[ 'status' => 403 ]
			);
		}

		try {
			$codes = RecoveryCodes::generate();
			if ( ! RecoveryCodes::save_codes( $user_id, $codes ) ) {
				return new WP_Error(
					'sitefort_2fa_codes_error',
					__( 'Failed to store recovery codes.', 'sitefort' ),
					[ 'status' => 500 ]
				);
			}
		} catch ( \SodiumException|\RuntimeException $e ) {
			return new WP_Error(
				'sitefort_2fa_codes_error',
				__( 'Failed to generate recovery codes.', 'sitefort' ),
				[ 'status' => 500 ]
			);
		}

		$user = wp_get_current_user();
		do_action( 'sitefort_2fa_recovery_codes_regenerated', $user_id, [
			'username'                 => $user instanceof \WP_User ? $user->user_login : '',
			'recovery_codes_remaining' => count( $codes ),
		] );

		return new WP_REST_Response( [
			'recovery_codes' => $codes,
		], 200 );
	}

	/**
	 * POST /2fa/send-email-otp - Send an authenticated email OTP code.
	 *
	 * @param WP_REST_Request $request The REST request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function send_email_otp( WP_REST_Request $request ) {
		$user_id = get_current_user_id();
		$context = sanitize_text_field( $request->get_param( 'context' ) ?? 'setup' );

		if ( ! in_array( $context, [ 'setup', 'recovery_codes' ], true ) ) {
			return new WP_Error(
				'sitefort_2fa_invalid_email_context',
				__( 'This email verification request is not supported.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$module_error = $this->ensure_module_enabled();
		if ( is_wp_error( $module_error ) ) {
			return $module_error;
		}

		$storage_error = $this->ensure_setup_storage_ready();
		if ( is_wp_error( $storage_error ) ) {
			return $storage_error;
		}

		if ( 'setup' === $context ) {
			$setup_error = $this->ensure_pending_email_setup( $user_id );
			if ( is_wp_error( $setup_error ) ) {
				return $setup_error;
			}
			$code_recent = EmailOTPProvider::has_recent_authenticated_code( $user_id );
			$sent        = EmailOTPProvider::send_setup_code( $user_id );
		} else {
			$row = $this->get_user_row( $user_id );
			if ( ! $row || empty( $row->is_enabled ) ) {
				return new WP_Error(
					'sitefort_2fa_not_enabled',
					__( 'Two-factor authentication is not enabled.', 'sitefort' ),
					[ 'status' => 400 ]
				);
			}

			$pw_error = $this->verify_password( $request, $user_id );
			if ( is_wp_error( $pw_error ) ) {
				return $pw_error;
			}

			$code_recent = EmailOTPProvider::has_recent_authenticated_code( $user_id );
			$sent        = EmailOTPProvider::send_account_action_code( $user_id );
		}
		if ( ! $sent ) {
			return new WP_Error(
				'sitefort_2fa_email_failed',
				__( 'The verification email could not be sent. Check the site email settings and try again.', 'sitefort' ),
				[ 'status' => 500 ]
			);
		}

		return new WP_REST_Response( [
			'success' => true,
			'message' => $code_recent
				? __( 'A verification code was sent recently. Use the latest code from your email.', 'sitefort' )
				: __( 'Verification code sent to your email.', 'sitefort' ),
		], 200 );
	}

	/**
	 * GET /2fa/settings - Retrieve admin 2FA settings.
	 *
	 * @param WP_REST_Request $request The REST request.
	 * @return WP_REST_Response
	 */
	public function get_settings( WP_REST_Request $request ): WP_REST_Response {
		return new WP_REST_Response( $this->build_settings_payload(), 200 );
	}

	private function build_status_payload( int $user_id, ?array $settings = null ): array {
		$settings        = is_array( $settings ) ? $settings : \SiteFort\Includes\SettingsStore::get( \SiteFort\Includes\SettingsStore::COL_TWOFA, TwoFactor::get_default_settings() );
		$row             = $this->get_user_row( $user_id );
		$user            = get_userdata( $user_id );
		$module_enabled  = ! empty( $settings['enabled'] );
		$allowed_methods = self::sanitize_allowed_methods( $settings['allowed_methods'] ?? [ 'totp', 'email' ] );
		$enforced_roles  = is_array( $settings['enforce_for_roles'] ?? null ) ? $settings['enforce_for_roles'] : [];
		$role_enforced   = $user instanceof \WP_User && ! empty( array_intersect( (array) $user->roles, $enforced_roles ) );

		if ( ! $row ) {
			return [
				'enabled'                  => false,
				'confirmed'                => false,
				'has_recovery_codes'       => false,
				'recovery_codes_remaining' => 0,
				'method'                   => 'totp',
				'module_enabled'           => $module_enabled,
				'allowed_methods'          => $allowed_methods,
				'can_disable'              => ! $role_enforced,
			];
		}

		$confirmed = ! empty( $row->confirmed_at );
		$enabled   = (bool) $row->is_enabled;
		$remaining = ( $enabled && $confirmed ) ? RecoveryCodes::get_remaining_count( $user_id ) : 0;
		$method    = in_array( (string) ( $row->method ?? '' ), [ 'totp', 'email' ], true ) ? (string) $row->method : 'totp';

		return [
			'enabled'                  => $enabled,
			'confirmed'                => $confirmed,
			'has_recovery_codes'       => $remaining > 0,
			'recovery_codes_remaining' => $remaining,
			'method'                   => $method,
			'module_enabled'           => $module_enabled,
			'allowed_methods'          => $allowed_methods,
			'can_disable'              => ! $role_enforced,
		];
	}

	private function build_settings_payload(): array {
		$defaults = TwoFactor::get_default_settings();
		$settings = \SiteFort\Includes\SettingsStore::get( \SiteFort\Includes\SettingsStore::COL_TWOFA, $defaults );
		if ( ! is_array( $settings ) ) {
			$settings = $defaults;
		}
		$settings = wp_parse_args( $settings, $defaults );
		$settings['allowed_methods'] = self::sanitize_allowed_methods( $settings['allowed_methods'] ?? $defaults['allowed_methods'] );
		if ( empty( $settings['allowed_methods'] ) ) {
			$settings['allowed_methods'] = $defaults['allowed_methods'];
		}
		$settings['enforce_for_roles'] = array_values(
			array_unique(
				array_filter(
					array_map(
						static fn( $role ): string => sanitize_key( (string) $role ),
						is_array( $settings['enforce_for_roles'] ?? null ) ? $settings['enforce_for_roles'] : []
					)
				)
			)
		);
		$settings['_available_roles'] = \SiteFort\Includes\Capabilities::get_selectable_roles();
		$settings['_conflicts'] = TwoFactor::detect_conflicts();

		return $settings;
	}

	/**
	 * POST /2fa/settings - Save admin 2FA settings.
	 *
	 * @param WP_REST_Request $request The REST request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function update_settings( WP_REST_Request $request ) {
		$params = $request->get_json_params();

		if ( ! is_array( $params ) ) {
			return new WP_Error(
				'sitefort_invalid_json',
				__( 'Invalid JSON payload.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$defaults  = TwoFactor::get_default_settings();
		$current   = \SiteFort\Includes\SettingsStore::get( \SiteFort\Includes\SettingsStore::COL_TWOFA, $defaults );
		$sanitized = $current;

		if ( array_key_exists( 'enabled', $params ) ) {
			$sanitized['enabled'] = rest_sanitize_boolean( $params['enabled'] );
		}

		if ( array_key_exists( 'enforce_for_roles', $params ) ) {
			if ( is_array( $params['enforce_for_roles'] ) ) {
				$raw_roles = array_map( 'sanitize_key', $params['enforce_for_roles'] );
				$wp_roles  = function_exists( 'wp_roles' ) ? wp_roles() : null;
				$valid_map = ( $wp_roles && is_array( $wp_roles->roles ) ) ? $wp_roles->roles : [];
				$sanitized['enforce_for_roles'] = array_values(
					array_unique(
						array_filter(
							$raw_roles,
							static function ( $role ) use ( $valid_map ) {
								return is_string( $role ) && $role !== '' && isset( $valid_map[ $role ] );
							}
						)
					)
				);
			}
		}

		if ( array_key_exists( 'remember_device_days', $params ) ) {
			$days = absint( $params['remember_device_days'] );
			$sanitized['remember_device_days'] = max( 1, min( 365, $days ) );
		}

		if ( array_key_exists( 'grace_period_days', $params ) ) {
			$days = absint( $params['grace_period_days'] );
			$sanitized['grace_period_days'] = max( 0, min( 30, $days ) );
		}

		if ( array_key_exists( 'allowed_methods', $params ) && is_array( $params['allowed_methods'] ) ) {
			$sanitized['allowed_methods'] = self::sanitize_allowed_methods( $params['allowed_methods'] );
			if ( empty( $sanitized['allowed_methods'] ) ) {
				$sanitized['allowed_methods'] = $defaults['allowed_methods'];
			}
		}

		if ( ! \SiteFort\Includes\SettingsStore::save( \SiteFort\Includes\SettingsStore::COL_TWOFA, $sanitized ) ) {
			return new WP_Error(
				'sitefort_2fa_settings_save_failed',
				__( 'Unable to save two-factor authentication settings right now.', 'sitefort' ),
				[ 'status' => 500 ]
			);
		}
		TwoFactor::apply_settings_side_effects( $current, $sanitized );

		return new WP_REST_Response( [
			'success'  => true,
			'message'  => __( 'Two-factor authentication settings saved.', 'sitefort' ),
			'settings' => $sanitized,
		], 200 );
	}

	/**
	 * Get the 2FA database row for a user.
	 *
	 * @param int $user_id The WordPress user ID.
	 * @return object|null The database row, or null if not found.
	 */
	private function get_user_row( int $user_id ): ?object {
		global $wpdb;

		$table = SchemaInspector::table_identifier( $wpdb->prefix . 'sitefort_two_factor' );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$sql = $wpdb->prepare(
			"SELECT * FROM {$table} WHERE user_id = %d",
			$user_id
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		if ( ! is_string( $sql ) || '' === $sql ) {
			return null;
		}

		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Executes the prepared 2FA row lookup against the plugin-owned table.
		$row = $wpdb->get_row( $sql );

		return $row ?: null;
	}

	/**
	 * Verify the user's password from the REST request.
	 *
	 * Returns null on success, WP_Error if the password is missing or incorrect.
	 *
	 * @param WP_REST_Request $request The REST request.
	 * @param int             $user_id The user ID to verify against.
	 * @return WP_Error|null Null on success, WP_Error on failure.
	 */
	private function verify_password( WP_REST_Request $request, int $user_id ): ?WP_Error {
		$password = $request->get_param( 'password' );
		if ( empty( $password ) ) {
			return new WP_Error(
				'sitefort_2fa_password_required',
				__( 'Password confirmation is required for this action.', 'sitefort' ),
				[ 'status' => 403 ]
			);
		}

		$user = get_userdata( $user_id );
		if ( ! $user || ! wp_check_password( $password, $user->user_pass, $user_id ) ) {
			return new WP_Error(
				'sitefort_2fa_invalid_password',
				__( 'Incorrect password.', 'sitefort' ),
				[ 'status' => 403 ]
			);
		}

		return null;
	}

	/**
	 * Generate a QR code as an SVG data URI for safe image rendering.
	 *
	 * @param string $data The data to encode (e.g. otpauth:// URI).
	 * @return string SVG data URI, or empty string on failure.
	 */
	private static function generate_qr_data_uri( string $data ): string {
		try {
			$options = new \SiteFort\Vendor\chillerlan\QRCode\QROptions( [
				'outputType'       => \SiteFort\Vendor\chillerlan\QRCode\QRCode::OUTPUT_MARKUP_SVG,
				'cssClass'         => '',
				'addQuietzone'     => true,
				'quietzoneSize'    => 2,
				'svgDefs'          => '',
			] );

			$qr = new \SiteFort\Vendor\chillerlan\QRCode\QRCode( $options );

			return $qr->render( $data );
		} catch ( \Throwable $e ) {
			return '';
		}
	}

	/**
	 * Normalize allowed method settings to known values only.
	 *
	 * @param mixed $methods Raw methods setting payload.
	 * @return array<int,string>
	 */
	private static function sanitize_allowed_methods( $methods ): array {
		$valid = TwoFactor::sanitize_allowed_methods( $methods );
		if ( ! empty( $valid ) ) {
			return $valid;
		}

		$defaults = TwoFactor::get_default_settings();
		return TwoFactor::sanitize_allowed_methods( $defaults['allowed_methods'] ?? [ 'totp', 'email' ] );
	}

	/**
	 * Return the current administrator-allowed method set.
	 *
	 * @return array<int,string>
	 */
	private function get_allowed_methods(): array {
		$settings = \SiteFort\Includes\SettingsStore::get(
			\SiteFort\Includes\SettingsStore::COL_TWOFA,
			TwoFactor::get_default_settings()
		);

		return self::sanitize_allowed_methods( $settings['allowed_methods'] ?? TwoFactor::get_default_settings()['allowed_methods'] );
	}

	/**
	 * Ensure the 2FA module is currently enabled before mutating setup state.
	 */
	private function ensure_module_enabled(): ?WP_Error {
		$settings = \SiteFort\Includes\SettingsStore::get(
			\SiteFort\Includes\SettingsStore::COL_TWOFA,
			TwoFactor::get_default_settings()
		);

		if ( ! empty( $settings['enabled'] ) ) {
			return null;
		}

		return new WP_Error(
			'sitefort_2fa_module_disabled',
			__( 'Two-factor authentication is currently disabled by the site administrator.', 'sitefort' ),
			[ 'status' => 400 ]
		);
	}

	/**
	 * Ensure setup-email delivery is only used for a valid pending email setup.
	 */
	private function ensure_pending_email_setup( int $user_id ): ?WP_Error {
		if ( ! in_array( 'email', $this->get_allowed_methods(), true ) ) {
			return new WP_Error(
				'sitefort_2fa_method_not_allowed',
				__( 'Email verification is not currently allowed by your administrator.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$row = $this->get_user_row( $user_id );
		if ( ! $row || ( $row->method ?? '' ) !== 'email' || ! empty( $row->is_enabled ) || ! empty( $row->confirmed_at ) ) {
			return new WP_Error(
				'sitefort_2fa_no_pending_email_setup',
				__( 'No pending email-based two-factor setup was found for this account.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		return null;
	}

	/**
	 * Ensure the database-backed setup email state is available before use.
	 */
	private function ensure_setup_storage_ready(): ?WP_Error {
		if ( EmailOTPProvider::is_setup_hash_schema_current() ) {
			return null;
		}

		return new WP_Error(
			'sitefort_2fa_setup_storage_unavailable',
			__( 'Two-factor setup storage is not ready yet. Please try again in a moment.', 'sitefort' ),
			[ 'status' => 503 ]
		);
	}
}
