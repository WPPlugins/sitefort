<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

use SiteFort\Includes\Capabilities;
use WP_Error;
use WP_REST_Request;
use WP_REST_Response;
use WP_REST_Server;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Administrator actions on other users' 2FA enrollment. */
class TwoFactorUsersApi {

	private const NAMESPACE           = 'sitefort/v1';
	private const MAX_REMINDER_BATCH  = 100;
	private const USERS_PER_PAGE      = 20;

	public function register_routes(): void {
		register_rest_route( self::NAMESPACE, '/2fa/users', [
			[
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => [ $this, 'list_users' ],
				'permission_callback' => [ $this, 'check_admin' ],
				'args'                => [
					'required_only' => [ 'type' => 'boolean', 'default' => false ],
					'status' => [ 'type' => 'string', 'enum' => UserDirectory::STATUS_FILTERS, 'default' => 'all' ],
					'role'   => [ 'type' => 'string', 'sanitize_callback' => 'sanitize_key', 'default' => '' ],
					'search' => [ 'type' => 'string', 'sanitize_callback' => 'sanitize_text_field', 'default' => '' ],
					'page'   => [ 'type' => 'integer', 'minimum' => 1, 'default' => 1 ],
				],
			],
		] );

		register_rest_route( self::NAMESPACE, '/2fa/coverage', [
			[
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => [ $this, 'get_coverage' ],
				'permission_callback' => [ $this, 'check_admin' ],
			],
		] );

		register_rest_route( self::NAMESPACE, '/2fa/users/(?P<id>\d+)', [
			[
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => [ $this, 'get_user' ],
				'permission_callback' => [ $this, 'check_admin' ],
			],
		] );

		register_rest_route( self::NAMESPACE, '/2fa/users/(?P<id>\d+)/reset', [
			[
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'reset_user' ],
				'permission_callback' => [ $this, 'check_admin' ],
				'args'                => [
					'password' => [
						'required'          => true,
						'type'              => 'string',
						'sanitize_callback' => static fn( $value ): string => (string) $value,
					],
				],
			],
		] );

		register_rest_route( self::NAMESPACE, '/2fa/users/(?P<id>\d+)/grace', [
			[
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'extend_grace' ],
				'permission_callback' => [ $this, 'check_admin' ],
				'args'                => [
					'days' => [ 'required' => true, 'type' => 'integer', 'minimum' => 1, 'maximum' => 30 ],
				],
			],
		] );

		register_rest_route( self::NAMESPACE, '/2fa/trusted-devices/revoke-all', [
			[
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'revoke_all_trusted_devices' ],
				'permission_callback' => [ $this, 'check_admin' ],
			],
		] );

		register_rest_route( self::NAMESPACE, '/2fa/users/reminders', [
			[
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'send_reminders' ],
				'permission_callback' => [ $this, 'check_admin' ],
				'args'                => [
					'user_ids' => [ 'required' => true, 'type' => 'array', 'items' => [ 'type' => 'integer' ], 'minItems' => 1, 'maxItems' => self::MAX_REMINDER_BATCH ],
				],
			],
		] );
	}

	public function check_admin(): bool {
		return Capabilities::can_manage_plugin();
	}

	public function list_users( WP_REST_Request $request ): WP_REST_Response {
		return new WP_REST_Response( UserDirectory::list( [
			'required_only' => (bool) $request->get_param( 'required_only' ),
			'status'   => (string) $request->get_param( 'status' ),
			'role'     => (string) $request->get_param( 'role' ),
			'search'   => (string) $request->get_param( 'search' ),
			'page'     => (int) $request->get_param( 'page' ),
			'per_page' => self::USERS_PER_PAGE,
			'primary_role' => true,
		] ), 200 );
	}

	public function get_coverage(): WP_REST_Response {
		// Read outside the coverage cache so a policy change shows immediately.
		$settings = EnrollmentStatus::settings();

		return new WP_REST_Response( UserDirectory::coverage() + [ 'grace_days' => max( 0, (int) ( $settings['grace_period_days'] ?? 3 ) ) ], 200 );
	}

	public function get_user( WP_REST_Request $request ) {
		$user = get_userdata( (int) $request->get_param( 'id' ) );
		if ( ! $user instanceof \WP_User || ! Capabilities::can_edit_user_account( $user->ID ) ) {
			return new WP_Error( 'sitefort_2fa_user_not_found', __( 'User not found.', 'sitefort' ), [ 'status' => 404 ] );
		}

		return $this->user_response( $user, '' );
	}

	public function reset_user( WP_REST_Request $request ) {
		$target = $this->target_user( $request );
		if ( is_wp_error( $target ) ) {
			return $target;
		}

		$pw_error = TwoFactorApi::verify_password( $request, get_current_user_id() );
		if ( is_wp_error( $pw_error ) ) {
			return $pw_error;
		}

		$result = EnrollmentActions::reset( $target, wp_get_current_user() );
		if ( is_wp_error( $result ) ) {
			return $result;
		}

		return $this->user_response( $target, $result['enforced']
			? __( 'Two-factor authentication reset. Setup is required before continuing at the next sign-in or visit to a protected page.', 'sitefort' )
			: __( 'Two-factor authentication reset. The account signs in with a password only until it is set up again.', 'sitefort' ) );
	}

	public function extend_grace( WP_REST_Request $request ) {
		$target = $this->target_user( $request );
		if ( is_wp_error( $target ) ) {
			return $target;
		}

		$days   = (int) $request->get_param( 'days' );
		$result = EnrollmentActions::set_deadline( $target, $days, wp_get_current_user() );
		if ( is_wp_error( $result ) ) {
			return $result;
		}

		return $this->user_response( $target, sprintf(
			/* translators: %d: number of days. */
			_n( 'Grace period set to %d day from now.', 'Grace period set to %d days from now.', $days, 'sitefort' ),
			$days
		) );
	}

	public function revoke_all_trusted_devices() {
		if ( ! TwoFactor::clear_all_remembered_devices() ) {
			return new WP_Error( 'sitefort_2fa_revoke_failed', __( '2FA is temporarily unavailable. Try again shortly.', 'sitefort' ), [ 'status' => 503 ] );
		}
		UserDirectory::flush_coverage();

		return new WP_REST_Response( [
			'success' => true,
			'message' => __( 'All trusted devices revoked. Accounts with two-factor authentication enabled must verify again at their next sign-in.', 'sitefort' ),
		], 200 );
	}

	public function send_reminders( WP_REST_Request $request ): WP_REST_Response {
		$counts = EnrollmentActions::remind_many( (array) $request->get_param( 'user_ids' ), EnrollmentStatus::settings() );

		return new WP_REST_Response( [
			'sent'    => $counts['sent'],
			'skipped' => array_sum( $counts ) - $counts['sent'],
			'failed'  => $counts['failed'],
			'message' => EnrollmentActions::reminder_summary( $counts ),
		], 200 );
	}

	/** @return \WP_User|WP_Error */
	private function target_user( WP_REST_Request $request ) {
		$user_id = (int) $request->get_param( 'id' );
		$user    = get_userdata( $user_id );
		if ( ! $user instanceof \WP_User ) {
			return new WP_Error( 'sitefort_2fa_user_not_found', __( 'User not found.', 'sitefort' ), [ 'status' => 404 ] );
		}
		if ( get_current_user_id() === $user_id ) {
			return new WP_Error(
				'sitefort_2fa_self_target',
				__( 'Manage two-factor authentication for the current account from the profile page.', 'sitefort' ),
				[ 'status' => 400 ]
			);
		}
		if ( ! Capabilities::can_edit_user_account( $user_id ) ) {
			return new WP_Error( 'sitefort_2fa_forbidden', __( 'This account cannot be managed with the current permissions.', 'sitefort' ), [ 'status' => 403 ] );
		}

		return $user;
	}

	private function user_response( \WP_User $user, string $message ): WP_REST_Response {
		$row = EnrollmentStore::get_row( $user->ID );

		return new WP_REST_Response( [
			'success' => true,
			'message' => $message,
			'user'    => UserDirectory::present( $user, $row, RecoveryCodes::get_remaining_count( $user->ID ), EnrollmentStatus::settings() ),
		], 200 );
	}
}
