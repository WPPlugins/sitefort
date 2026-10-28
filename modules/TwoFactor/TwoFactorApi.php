<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Includes\SecretManager;
use SiteFort\Includes\SettingsStore;
use SiteFort\Core\Database\MigrationManager;
use SiteFort\Modules\Hardening\Hardening;
use WP_REST_Server;
use WP_REST_Request;
use WP_REST_Response;
use WP_Error;
use SiteFort\Includes\InstallationScope;

class TwoFactorApi {

	private const NAMESPACE = 'sitefort/v1';

	public function register_routes(): void {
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
				'callback'            => $this->account_action( 'setup' ),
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
				'callback'            => $this->account_action( 'confirm' ),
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
				'callback'            => $this->account_action( 'disable' ),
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
				'callback'            => $this->account_action( 'regenerate_codes' ),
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
				'callback'            => $this->account_action( 'send_email_otp' ),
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

		register_rest_route( self::NAMESPACE, '/2fa/change-method', [
			[
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => $this->account_action( 'change_method_start' ),
				'permission_callback' => [ $this, 'check_logged_in' ],
				'args'                => [
					'method'   => [
						'required'          => true,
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

		register_rest_route( self::NAMESPACE, '/2fa/change-method/confirm', [
			[
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => $this->account_action( 'change_method_confirm' ),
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

		register_rest_route( self::NAMESPACE, '/2fa/change-method/cancel', [
			[
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => $this->account_action( 'change_method_cancel' ),
				'permission_callback' => [ $this, 'check_logged_in' ],
			],
		] );

		register_rest_route( self::NAMESPACE, '/2fa/trusted-device/revoke', [
			[
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => $this->account_action( 'revoke_trusted_device' ),
				'permission_callback' => [ $this, 'check_logged_in' ],
			],
		] );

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

	public function check_logged_in(): bool {
		return is_user_logged_in();
	}

	private function account_action( string $method ): callable {
		return function ( WP_REST_Request $request ) use ( $method ) {
			$storage_error = $this->ensure_setup_storage_ready();
			if ( is_wp_error( $storage_error ) ) {
				return $storage_error;
			}

			return EnrollmentStore::with_lock( get_current_user_id(), fn() => $this->$method( $request ) );
		};
	}

	public function check_admin(): bool {
		return \SiteFort\Includes\Capabilities::can_manage_plugin();
	}

	public function get_status( WP_REST_Request $request ): WP_REST_Response {
		return new WP_REST_Response( self::status_payload( get_current_user_id() ), 200 );
	}

	public function get_overview( WP_REST_Request $request ): WP_REST_Response {
		$settings = $this->build_settings_payload();

		return new WP_REST_Response( [
			'status'   => self::status_payload( get_current_user_id(), $settings ),
			'settings' => $settings,
		], 200 );
	}

	/** @return WP_REST_Response|WP_Error */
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

		$pw_error = self::verify_password( $request, $user_id );
		if ( is_wp_error( $pw_error ) ) {
			return $pw_error;
		}

		$started = EnrollmentActions::begin_setup( $user, $method );
		if ( is_wp_error( $started ) ) {
			return $started;
		}

		$recovery_codes = RecoveryCodes::generate();
		if ( ! RecoveryCodes::save_codes( $user_id, $recovery_codes ) ) {
			return new WP_Error(
				'sitefort_2fa_recovery_codes_error',
				__( 'Recovery codes couldn’t be saved. Try again.', 'sitefort' ),
				[ 'status' => 500 ]
			);
		}

		$response = [
			'method'         => $method,
			'recovery_codes' => $recovery_codes,
		];

		if ( null !== $started['secret'] ) {
			$response['secret'] = $started['secret'];
			$response['qr_svg'] = TOTPProvider::qr_data_uri( $started['secret'], $user );
		}

		return new WP_REST_Response( $response, 200 );
	}

	/** @return WP_REST_Response|WP_Error */
	public function confirm( WP_REST_Request $request ) {
		$module_error = $this->ensure_module_enabled();
		if ( is_wp_error( $module_error ) ) {
			return $module_error;
		}

		$confirmed = EnrollmentActions::confirm_setup( wp_get_current_user(), (string) $request->get_param( 'code' ) );
		if ( is_wp_error( $confirmed ) ) {
			return $confirmed;
		}

		return new WP_REST_Response( [
			'success' => true,
			'message' => __( 'Two-factor authentication has been enabled.', 'sitefort' ),
		], 200 );
	}

	/** @return WP_REST_Response|WP_Error */
	public function disable( WP_REST_Request $request ) {
		$user_id = get_current_user_id();
		$user    = wp_get_current_user();
		$row     = EnrollmentStore::get_row( $user_id );

		if ( ! EnrollmentStore::is_enrolled( $row ) ) {
			return new WP_Error(
				'sitefort_2fa_not_enabled',
				__( 'Two-factor authentication is not enabled.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$pw_error = self::verify_password( $request, $user_id );
		if ( is_wp_error( $pw_error ) ) {
			return $pw_error;
		}

		if ( ! TwoFactor::is_schema_current() ) {
			return new WP_Error(
				'sitefort_2fa_storage_unavailable',
				__( '2FA is temporarily unavailable. Try again shortly.', 'sitefort' ),
				[ 'status' => 503 ]
			);
		}

		$settings = EnrollmentStatus::settings();
		$required = EnrollmentStatus::is_role_enforced( $user, $settings );
		$deadline = $required ? time() + EnrollmentStatus::grace_seconds( $settings ) : null;
		if ( ( null !== $deadline && ! EnrollmentStatus::set_deadline( $user_id, $deadline ) ) || ! EnrollmentStore::clear( $user_id ) ) {
			return new WP_Error(
				'sitefort_2fa_disable_failed',
				__( 'Two-factor authentication could not be disabled. Refresh the page and try again.', 'sitefort' ),
				[ 'status' => 500 ]
			);
		}
		if ( ! $required ) {
			EnrollmentStatus::clear_deadline( $user_id );
		}

		do_action( 'sitefort_2fa_disabled', $user_id, [
			'username'               => $user->user_login,
			'previous_method'        => EnrollmentStore::method_of( $row ),
			'recovery_codes_cleared' => true,
		] );
		AccountNotices::disabled( $user, $deadline );

		return new WP_REST_Response( [
			'success' => true,
			'message' => $required
				? ( EnrollmentStatus::grace_seconds( $settings ) > 0
					? __( '2FA is off. Your setup period has restarted.', 'sitefort' )
					: __( '2FA is off. Set it up again before continuing to protected pages.', 'sitefort' ) )
				: __( 'Two-factor authentication has been disabled.', 'sitefort' ),
		], 200 );
	}

	/** @return WP_REST_Response|WP_Error */
	public function regenerate_codes( WP_REST_Request $request ) {
		$user_id = get_current_user_id();

		$module_error = $this->ensure_module_enabled();
		if ( is_wp_error( $module_error ) ) {
			return $module_error;
		}

		$row = EnrollmentStore::get_row( $user_id );
		if ( ! EnrollmentStore::is_enrolled( $row ) ) {
			return new WP_Error(
				'sitefort_2fa_not_enabled',
				__( 'Two-factor authentication is not enabled.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$pw_error = self::verify_password( $request, $user_id );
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
					__( 'Recovery codes couldn’t be saved. Try again.', 'sitefort' ),
					[ 'status' => 500 ]
				);
			}
		} catch ( \SodiumException|\RuntimeException $e ) {
			return new WP_Error(
				'sitefort_2fa_codes_error',
				__( 'Recovery codes couldn’t be generated. Try again.', 'sitefort' ),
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

	/** @return WP_REST_Response|WP_Error */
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
			$row = EnrollmentStore::get_row( $user_id );
			if ( ! EnrollmentStore::is_enrolled( $row ) ) {
				return new WP_Error(
					'sitefort_2fa_not_enabled',
					__( 'Two-factor authentication is not enabled.', 'sitefort' ),
					[ 'status' => 400 ]
				);
			}

			$pw_error = self::verify_password( $request, $user_id );
			if ( is_wp_error( $pw_error ) ) {
				return $pw_error;
			}

			$code_recent = EmailOTPProvider::has_recent_authenticated_code( $user_id, 'account' );
			$sent        = EmailOTPProvider::send_account_action_code( $user_id );
		}
		if ( ! $sent ) {
			return new WP_Error(
				'sitefort_2fa_email_failed',
				__( 'The verification email couldn’t be sent. Try again or contact your site administrator.', 'sitefort' ),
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

	public function change_method_start( WP_REST_Request $request ) {
		$user_id = get_current_user_id();
		$user    = wp_get_current_user();
		$method  = sanitize_key( (string) $request->get_param( 'method' ) );

		$module_error = $this->ensure_module_enabled();
		if ( is_wp_error( $module_error ) ) {
			return $module_error;
		}
		if ( ! EnrollmentStore::is_confirmation_schema_current() || ! EmailOTPProvider::is_authenticated_schema_current() ) {
			return new WP_Error(
				'sitefort_2fa_storage_unavailable',
				__( '2FA is temporarily unavailable. Try again shortly.', 'sitefort' ),
				[ 'status' => 503 ]
			);
		}

		$pw_error = self::verify_password( $request, $user_id );
		if ( is_wp_error( $pw_error ) ) {
			return $pw_error;
		}

		$row = EnrollmentStore::get_row( $user_id );
		if ( ! EnrollmentStore::is_enrolled( $row ) ) {
			return new WP_Error(
				'sitefort_2fa_not_enabled',
				__( 'Two-factor authentication is not enabled.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}
		if ( ! in_array( $method, TwoFactor::allowed_methods( EnrollmentStatus::settings() ), true ) ) {
			return new WP_Error(
				'sitefort_2fa_method_not_allowed',
				__( 'This two-factor method is not allowed by your administrator.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}
		if ( 'email' === $method && 'email' === EnrollmentStore::method_of( $row ) ) {
			return new WP_Error(
				'sitefort_2fa_method_unchanged',
				__( 'Email codes are already the sign-in method for this account.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$response = [ 'method' => $method ];
		$secret   = 'totp' === $method ? TOTPProvider::generate_secret() : null;
		try {
			$saved = \SiteFort\Includes\MasterKey::encryption_scope( static fn(): bool => EnrollmentStore::start_pending(
				$user_id,
				$method,
				null === $secret ? null : SecretManager::encrypt( $secret, TOTPProvider::SECRET_CONTEXT )
			) );
		} catch ( \SodiumException|\RuntimeException $e ) {
			return new WP_Error(
				'sitefort_2fa_setup_error',
				__( '2FA setup couldn’t start. Try again.', 'sitefort' ),
				[ 'status' => 500 ]
			);
		}
		if ( null !== $secret ) {
			$response['secret'] = $secret;
			$response['qr_svg'] = TOTPProvider::qr_data_uri( $secret, $user );
		}

		if ( ! $saved ) {
			return new WP_Error(
				'sitefort_2fa_setup_error',
				__( 'Two-factor setup could not be saved. Please try again.', 'sitefort' ),
				[ 'status' => 500 ]
			);
		}

		if ( 'email' === $method && ! EmailOTPProvider::send_setup_code( $user_id ) ) {
			EnrollmentStore::clear_pending( $user_id );
			return new WP_Error(
				'sitefort_2fa_email_failed',
				__( 'The verification email couldn’t be sent. Try again or contact your site administrator.', 'sitefort' ),
				[ 'status' => 500 ]
			);
		}

		return new WP_REST_Response( $response, 200 );
	}

	public function change_method_confirm( WP_REST_Request $request ) {
		$user_id = get_current_user_id();
		$user    = wp_get_current_user();
		$code    = (string) $request->get_param( 'code' );

		$module_error = $this->ensure_module_enabled();
		if ( is_wp_error( $module_error ) ) {
			return $module_error;
		}

		$row     = EnrollmentStore::get_row( $user_id );
		$pending = EnrollmentStore::pending( $row );
		if ( null === $pending || ! EnrollmentStore::is_enrolled( $row ) ) {
			return new WP_Error(
				'sitefort_2fa_no_pending_change',
				__( 'The method change expired. Start again.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}
		if ( ! in_array( $pending['method'], TwoFactor::allowed_methods( EnrollmentStatus::settings() ), true ) ) {
			EnrollmentStore::clear_pending( $user_id );
			return new WP_Error(
				'sitefort_2fa_method_not_allowed',
				__( 'This two-factor method is no longer allowed by your administrator.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		if ( 'email' === $pending['method'] ) {
			$verified = EmailOTPProvider::verify_setup_code( $user_id, $code );
		} else {
			$secret   = null !== $pending['secret'] ? SecretManager::decrypt( $pending['secret'], TOTPProvider::SECRET_CONTEXT ) : false;
			$verified = false !== $secret && TOTPProvider::verify_code( $secret, $code );
		}
		if ( ! $verified ) {
			return new WP_Error(
				'sitefort_2fa_invalid_code',
				__( 'Invalid verification code. Please try again.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$previous = EnrollmentStore::method_of( $row );
		if ( ! EnrollmentStore::promote_pending( $user_id, $pending['id'] ) ) {
			return new WP_Error(
				'sitefort_2fa_change_failed',
				__( 'The sign-in method could not be changed. Refresh the page and try again.', 'sitefort' ),
				[ 'status' => 500 ]
			);
		}
		SessionAssurance::mark_current_session( $user_id );

		do_action( 'sitefort_2fa_method_changed', $user_id, [
			'username'        => $user->user_login,
			'previous_method' => $previous,
			'method'          => $pending['method'],
		] );
		AccountNotices::method_changed( $user, $previous, $pending['method'] );

		return new WP_REST_Response( [
			'success' => true,
			'message' => __( 'Sign-in method changed.', 'sitefort' ),
		], 200 );
	}

	public function change_method_cancel( WP_REST_Request $request ) {
		if ( ! EnrollmentStore::clear_pending( get_current_user_id() ) ) {
			return new WP_Error( 'sitefort_2fa_cancel_failed', __( '2FA is temporarily unavailable. Try again shortly.', 'sitefort' ), [ 'status' => 503 ] );
		}

		return new WP_REST_Response( [ 'success' => true ], 200 );
	}

	public function revoke_trusted_device( WP_REST_Request $request ) {
		if ( ! ( new LoginInterstitial( EnrollmentStatus::settings() ) )->revoke_remembered_device( get_current_user_id() ) ) {
			return new WP_Error( 'sitefort_2fa_revoke_failed', __( 'The trusted browser could not be removed.', 'sitefort' ), [ 'status' => 500 ] );
		}

		return new WP_REST_Response( [
			'success' => true,
			'message' => __( 'Browser trust removed. The next sign-in requires verification.', 'sitefort' ),
		], 200 );
	}

	public function get_settings( WP_REST_Request $request ): WP_REST_Response {
		return new WP_REST_Response( $this->build_settings_payload(), 200 );
	}

	public static function status_payload( int $user_id, ?array $settings = null ): array {
		$settings = is_array( $settings ) ? $settings : EnrollmentStatus::settings();
		$row      = EnrollmentStore::get_row( $user_id );
		$user     = get_userdata( $user_id );
		$enrolled = EnrollmentStore::is_enrolled( $row );
		$status   = $user instanceof \WP_User
			? EnrollmentStatus::for_user( $user, $settings, $row )
			: EnrollmentStatus::resolve( $enrolled, false, null, $settings );
		$remaining = $enrolled ? RecoveryCodes::get_remaining_count( $user_id ) : 0;
		$trusted   = $enrolled ? (int) ( $row->remember_expires ?? 0 ) : 0;

		return [
			'enabled'                  => $row !== null && (bool) $row->is_enabled,
			'confirmed'                => $row !== null && ! empty( $row->confirmed_at ),
			'has_recovery_codes'       => $remaining > 0,
			'recovery_codes_remaining' => $remaining,
			'method'                   => EnrollmentStore::method_of( $row ),
			'module_enabled'           => ! empty( $settings['enabled'] ),
			'allowed_methods'          => TwoFactor::allowed_methods( $settings ),
			'status'                   => $status['status'],
			'required'                 => $status['required'],
			'deadline'                 => $status['deadline'],
			'enrolled_at'              => $enrolled ? (int) $row->confirmed_at : null,
			'last_verified_at'         => $enrolled && ! empty( $row->last_used_at ) ? (int) $row->last_used_at : null,
			'trusted_until'            => $trusted > time() ? $trusted : null,
			'can_change_method'        => $enrolled && EnrollmentStore::is_confirmation_schema_current() && EmailOTPProvider::is_authenticated_schema_current(),
			'account'                  => $user instanceof \WP_User ? $user->user_login : '',
			'email'                    => $user instanceof \WP_User ? $user->user_email : '',
		];
	}

	private function build_settings_payload(): array {
		$settings = EnrollmentStatus::settings();
		$settings['allowed_methods'] = TwoFactor::allowed_methods( $settings );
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
		$wordfence = ( new \SiteFort\Modules\Tools\ToolsApi() )->check_user_management_permission() ? \SiteFort\Modules\Tools\WordfenceTwoFactorImport::status() : null;
		$settings['_wordfence_import'] = (int) ( $wordfence['pending'] ?? 0 );
		$settings['_woocommerce_active'] = function_exists( 'WC' );

		return $settings;
	}

	/** @return WP_REST_Response|WP_Error */
	public function update_settings( WP_REST_Request $request ) {
		$params = $request->get_json_params();

		if ( ! is_array( $params ) ) {
			return new WP_Error(
				'sitefort_invalid_json',
				__( 'Invalid JSON payload.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$current   = EnrollmentStatus::settings();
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
			$sanitized['allowed_methods'] = TwoFactor::allowed_methods( $params );
		}

		if ( ! SettingsStore::save( SettingsStore::COL_TWOFA, $sanitized ) ) {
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

	/** Confirm the account password, limited by the site's per-account login attempt settings. */
	public static function verify_password( WP_REST_Request $request, int $user_id ): ?WP_Error {
		return self::verify_password_value( (string) $request->get_param( 'password' ), $user_id );
	}

	public static function verify_password_value( string $password, int $user_id ): ?WP_Error {
		if ( '' === $password ) {
			return new WP_Error(
				'sitefort_2fa_password_required',
				__( 'Password confirmation is required for this action.', 'sitefort' ),
				[ 'status' => 403 ]
			);
		}

		$user = get_userdata( $user_id );
		if ( ! $user instanceof \WP_User ) {
			return new WP_Error( 'sitefort_2fa_invalid_password', __( 'Incorrect password.', 'sitefort' ), [ 'status' => 403 ] );
		}

		return EnrollmentStore::with_lock( $user_id, static fn() => self::check_password_attempt( $user, $password ) );
	}

	private static function check_password_attempt( \WP_User $user, string $password ): ?WP_Error {
		$limits  = Hardening::get_saved_settings();
		$max     = max( 1, absint( $limits['limit_login_attempts_max_user'] ?? 10 ) );
		$window  = max( MINUTE_IN_SECONDS, absint( $limits['limit_login_attempts_window'] ?? 300 ) );
		$lockout = max( MINUTE_IN_SECONDS, absint( $limits['limit_login_attempts_lockout'] ?? 1800 ) );
		$key     = 'sitefort_2fa_pw_attempts_' . $user->ID;
		$state   = InstallationScope::get_transient( $key );
		$state   = is_array( $state ) ? $state : [ 'count' => 0, 'locked_until' => 0 ];

		if ( (int) $state['locked_until'] > time() ) {
			return self::password_locked_error( (int) $state['locked_until'] );
		}

		if ( wp_check_password( $password, $user->user_pass, $user->ID ) ) {
			InstallationScope::delete_transient( $key );
			return null;
		}

		$state['count'] = (int) $state['count'] + 1;
		if ( $state['count'] >= $max ) {
			$state['locked_until'] = time() + $lockout;
			InstallationScope::set_transient( $key, $state, $lockout );
			return self::password_locked_error( (int) $state['locked_until'] );
		}
		InstallationScope::set_transient( $key, $state, $window );

		return new WP_Error( 'sitefort_2fa_invalid_password', __( 'Incorrect password.', 'sitefort' ), [ 'status' => 403 ] );
	}

	private static function password_locked_error( int $locked_until ): WP_Error {
		return new WP_Error(
			'sitefort_2fa_password_locked',
			sprintf(
				/* translators: %s: human-readable time until password confirmation is available again, e.g. "25 mins". */
				__( 'Too many incorrect passwords. Try again in %s.', 'sitefort' ),
				human_time_diff( time(), $locked_until )
			),
			[ 'status' => 429 ]
		);
	}

	private function ensure_module_enabled(): ?WP_Error {
		if ( ! empty( EnrollmentStatus::settings()['enabled'] ) ) {
			return null;
		}

		return new WP_Error(
			'sitefort_2fa_module_disabled',
			__( 'Two-factor authentication is currently disabled by the site administrator.', 'sitefort' ),
			[ 'status' => 400 ]
		);
	}

	private function ensure_pending_email_setup( int $user_id ): ?WP_Error {
		if ( ! in_array( 'email', TwoFactor::allowed_methods( EnrollmentStatus::settings() ), true ) ) {
			return new WP_Error(
				'sitefort_2fa_method_not_allowed',
				__( 'Email verification is not currently allowed by your administrator.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		$row = EnrollmentStore::get_row( $user_id );
		$pending = EnrollmentStore::pending( $row );
		$initial_setup = $row && ( $row->method ?? '' ) === 'email' && empty( $row->is_enabled ) && empty( $row->confirmed_at );
		$method_change = EnrollmentStore::is_enrolled( $row ) && null !== $pending && 'email' === $pending['method'];
		if ( ! $initial_setup && ! $method_change ) {
			return new WP_Error(
				'sitefort_2fa_no_pending_email_setup',
				__( 'No pending email-based two-factor setup was found for this account.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}

		return null;
	}

	private function ensure_setup_storage_ready(): ?WP_Error {
		if ( MigrationManager::ensure_module_current( 'two_factor', 'two-factor-account' ) ) {
			return null;
		}

		return new WP_Error(
			'sitefort_2fa_setup_storage_unavailable',
			__( '2FA is temporarily unavailable. Try again shortly.', 'sitefort' ),
			[ 'status' => 503 ]
		);
	}
}
