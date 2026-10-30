<?php

declare(strict_types=1);

namespace SiteFort\Modules\Tools;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use WP_REST_Request;
use WP_REST_Response;
use WP_REST_Server;
use SiteFort\Includes\IpDetector;
use SiteFort\Includes\AdminFilesystemCredentials;
use SiteFort\Includes\DataDirectoryProtection;
use SiteFort\Includes\MasterKey;
use SiteFort\Includes\ServerConfigWriter;
use SiteFort\Includes\Capabilities;
use SiteFort\Modules\Hardening\Hardening;
use SiteFort\Modules\Cloud\Service\CloudSettings;
use SiteFort\Modules\Firewall\ExtendedProtection\Manager as ExtendedProtectionManager;
use SiteFort\Modules\Firewall\FirewallConfigService;
use SiteFort\Includes\InstallationScope;

/**
 * REST API endpoints for the Security Tools module.
 *
 * Registers and handles all tool-related REST routes including salts
 * regeneration, database prefix change, admin ID change, and status retrieval.
 *
 */
class ToolsApi {

	/**
	 * Register all REST API routes for the Tools module.
	 *
	 * @return void
	 */
	public function register_routes(): void {
		// POST /sitefort/v1/tools/regenerate-salts -- regenerate salts.
		register_rest_route( 'sitefort/v1', '/tools/regenerate-salts', [
			'methods'             => WP_REST_Server::CREATABLE,
			'callback'            => [ $this, 'handle_regenerate_salts' ],
			'permission_callback' => [ $this, 'check_config_write_permission' ],
			'args'                => [
				'redirect_to' => [
					'required'          => false,
					'type'              => 'string',
					'sanitize_callback' => 'esc_url_raw',
				],
			],
		] );

		// POST /sitefort/v1/tools/change-prefix -- change DB table prefix.
		register_rest_route( 'sitefort/v1', '/tools/change-prefix', [
			'methods'             => WP_REST_Server::CREATABLE,
			'callback'            => [ $this, 'handle_change_prefix' ],
			'permission_callback' => [ $this, 'check_database_prefix_permission' ],
			'args'                => [
				'new_prefix' => [
					'required'          => true,
					'type'              => 'string',
					'sanitize_callback' => 'sanitize_text_field',
				],
			],
		] );

		// POST /sitefort/v1/tools/change-admin-id -- change user ID 1.
		register_rest_route( 'sitefort/v1', '/tools/change-admin-id', [
			'methods'             => WP_REST_Server::CREATABLE,
			'callback'            => [ $this, 'handle_change_admin_id' ],
			'permission_callback' => [ $this, 'check_admin_id_permission' ],
			'args'                => [
				'new_id' => [
					'required'          => true,
					'type'              => 'integer',
					'sanitize_callback' => 'absint',
				],
				'redirect_to' => [
					'required'          => false,
					'type'              => 'string',
					'sanitize_callback' => 'esc_url_raw',
				],
			],
		] );

		// POST /sitefort/v1/tools/change-admin-username -- change the default admin username.
		register_rest_route( 'sitefort/v1', '/tools/change-admin-username', [
			'methods'             => WP_REST_Server::CREATABLE,
			'callback'            => [ $this, 'handle_change_admin_username' ],
			'permission_callback' => [ $this, 'check_admin_username_permission' ],
			'args'                => [
				'new_username' => [
					'required' => true,
					'type'     => 'string',
				],
				'redirect_to' => [
					'required'          => false,
					'type'              => 'string',
					'sanitize_callback' => 'esc_url_raw',
				],
			],
		] );

		// GET /sitefort/v1/tools/generate-admin-id -- generate a safe, unused user ID.
		register_rest_route( 'sitefort/v1', '/tools/generate-admin-id', [
			'methods'             => WP_REST_Server::READABLE,
			'callback'            => [ $this, 'handle_generate_admin_id' ],
			'permission_callback' => [ $this, 'check_user_management_permission' ],
		] );

		// POST /sitefort/v1/tools/rotate-encryption-key -- rotate encryption key.
		register_rest_route( 'sitefort/v1', '/tools/rotate-encryption-key', [
			'methods'             => WP_REST_Server::CREATABLE,
			'callback'            => [ $this, 'handle_rotate_encryption_key' ],
			'permission_callback' => [ $this, 'check_key_rotation_permission' ],
		] );

		// GET /sitefort/v1/tools/wordfence-2fa -- review one batch of Wordfence 2FA accounts.
		register_rest_route( 'sitefort/v1', '/tools/wordfence-2fa', [
			'methods'             => WP_REST_Server::READABLE,
			'callback'            => [ $this, 'handle_wordfence_2fa_preview' ],
			'permission_callback' => [ $this, 'check_user_management_permission' ],
			'args'                => [
				'after_id' => [
					'type'    => 'integer',
					'minimum' => 0,
					'default' => 0,
				],
			],
		] );

		// POST /sitefort/v1/tools/wordfence-2fa/import -- import one batch of Wordfence 2FA accounts.
		register_rest_route( 'sitefort/v1', '/tools/wordfence-2fa/import', [
			'methods'             => WP_REST_Server::CREATABLE,
			'callback'            => [ $this, 'handle_wordfence_2fa_import' ],
			'permission_callback' => [ $this, 'check_user_management_permission' ],
			'args'                => [
				'after_id' => [
					'type'    => 'integer',
					'minimum' => 0,
					'default' => 0,
				],
				'run_id'   => [
					'type'    => 'string',
					'pattern' => '^([a-f0-9]{32})?$',
					'default' => '',
				],
				'request_id' => [
					'type'    => 'string',
					'pattern' => '^([a-f0-9]{32})?$',
					'default' => '',
				],
			],
		] );

		// GET /sitefort/v1/tools/status -- get current status of tools.
		register_rest_route( 'sitefort/v1', '/tools/status', [
			'methods'             => WP_REST_Server::READABLE,
			'callback'            => [ $this, 'handle_status' ],
			'permission_callback' => [ $this, 'check_permission' ],
		] );

		// GET /sitefort/v1/tools/diagnostics -- operational diagnostics (scanner pipeline excluded).
		register_rest_route( 'sitefort/v1', '/tools/diagnostics', [
			'methods'             => WP_REST_Server::READABLE,
			'callback'            => [ $this, 'handle_diagnostics' ],
			'permission_callback' => [ $this, 'check_permission' ],
		] );
	}

	/**
	 * Permission check for all tools endpoints.
	 *
	 * @return bool True if the current user can manage SiteFort.
	 */
	public function check_permission(): bool {
		return Capabilities::can_manage_plugin();
	}

	/**
	 * Require access to mutate wp-config.php or plugin-owned secrets.
	 */
	public function check_config_write_permission(): bool {
		return $this->check_permission()
			&& function_exists( 'current_user_can' )
			&& current_user_can( 'update_core' );
	}

	/**
	 * Require wp-config rights only when the active key source is wp-config.php.
	 */
	public function check_key_rotation_permission(): bool {
		if ( MasterKey::get_source() === 'constant' ) {
			return $this->check_config_write_permission();
		}

		return $this->check_permission();
	}

	/**
	 * Require network-level access before mutating shared database structure.
	 */
	public function check_database_prefix_permission(): bool {
		if ( is_multisite() && ! current_user_can( 'manage_network_options' ) ) {
			return false;
		}

		return $this->check_config_write_permission();
	}

	/**
	 * Require user-management privileges.
	 */
	public function check_user_management_permission(): bool {
		if ( ! $this->check_permission() || ! function_exists( 'current_user_can' ) ) {
			return false;
		}

		if ( is_multisite() && ! current_user_can( 'manage_network_users' ) ) {
			return false;
		}

		return current_user_can( 'edit_users' );
	}

	/**
	 * Require permission to edit the account being migrated.
	 */
	public function check_admin_id_permission(): bool {
		return $this->check_user_management_permission()
			&& Capabilities::can_edit_user_account( 1 );
	}

	/**
	 * Require permission to edit the account currently using the admin username.
	 */
	public function check_admin_username_permission(): bool {
		if ( ! $this->check_user_management_permission() ) {
			return false;
		}

		$admin_user_id = (int) username_exists( 'admin' );
		if ( $admin_user_id <= 0 ) {
			return true;
		}

		return Capabilities::can_edit_user_account( $admin_user_id );
	}

	/**
	 * Handle the salts regeneration request.
	 *
	 * @param WP_REST_Request $request The REST request object.
	 * @return WP_REST_Response
	 */
	public function handle_regenerate_salts( WP_REST_Request $request ): WP_REST_Response {
		$fs_error = AdminFilesystemCredentials::ensure_rest_access(
			$request,
			'salts_regeneration',
			[ SaltsRegeneration::class, 'can_regenerate_without_credentials' ]
		);
		if ( $fs_error ) {
			return $fs_error;
		}

		$salts  = new SaltsRegeneration();
		$result = $salts->regenerate();

		if ( is_wp_error( $result ) ) {
			$error_code = $result->get_error_code();

			if ( 'cooldown' === $error_code ) {
				$status = 429;
			} elseif ( 'locked' === $error_code ) {
				$status = 409;
			} elseif ( in_array(
				$error_code,
				[ 'writes_disabled', 'config_not_found', 'not_writable', 'dir_not_writable' ],
				true
			) ) {
				$status = 400;
			} else {
				$status = 500;
			}

			return new WP_REST_Response(
				[
					'success' => false,
					'message' => $result->get_error_message(),
					'error'   => $result->get_error_message(),
					'code'    => $error_code,
				],
				$status
			);
		}

		do_action( 'sitefort_tools_action_completed', 'regenerate_salts' );

		return new WP_REST_Response( [
			'success'         => true,
			'message'         => __( 'Security salts regenerated successfully. All existing sessions have been invalidated. Please log in again.', 'sitefort' ),
			'reauth_required' => true,
			'login_url'       => wp_login_url( $this->resolve_post_login_redirect( $request->get_param( 'redirect_to' ) ) ),
		] );
	}

	/**
	 * Handle the database prefix change request.
	 *
	 * @param WP_REST_Request $request The REST request object.
	 * @return WP_REST_Response
	 */
	public function handle_change_prefix( WP_REST_Request $request ): WP_REST_Response {
		if ( is_multisite() && ! current_user_can( 'manage_network_options' ) ) {
			return new WP_REST_Response(
				[
					'success' => false,
					'message' => __( 'Network Administrator permission is required to change the database prefix in multisite.', 'sitefort' ),
					'error'   => __( 'Network Administrator permission is required to change the database prefix in multisite.', 'sitefort' ),
					'code'    => 'insufficient_network_permissions',
				],
				403
			);
		}

		$fs_error = AdminFilesystemCredentials::ensure_rest_access(
			$request,
			'database_prefix_change',
			[ DatabasePrefixChanger::class, 'can_change_without_credentials' ]
		);
		if ( $fs_error ) {
			return $fs_error;
		}

		$new_prefix = $request->get_param( 'new_prefix' );
		if ( empty( $new_prefix ) ) {
			return new WP_REST_Response(
				[
					'success' => false,
					'message' => __( 'The new_prefix parameter is required.', 'sitefort' ),
					'error'   => __( 'The new_prefix parameter is required.', 'sitefort' ),
				],
				400
			);
		}

		$changer = new DatabasePrefixChanger();
		$result  = $changer->change( $new_prefix );

		if ( is_wp_error( $result ) ) {
			$status = in_array(
				$result->get_error_code(),
				[
					'invalid_prefix',
					'same_prefix',
					'writes_disabled',
					'no_tables',
					'table_collision',
					'locked',
					'config_not_found',
					'config_not_writable',
					'dir_not_writable',
					'config_pattern_not_found',
				],
				true
			) ? 400 : 500;

			return new WP_REST_Response(
				[
					'success' => false,
					'message' => $result->get_error_message(),
					'error'   => $result->get_error_message(),
					'code'    => $result->get_error_code(),
				],
				$status
			);
		}

		do_action( 'sitefort_tools_action_completed', 'change_prefix' );
		$warnings = $changer->get_last_warnings();

		return new WP_REST_Response( [
			'success'    => true,
			'message'    => empty( $warnings )
				? sprintf( /* translators: %1$s: new database table prefix. */ __('Database prefix changed successfully to "%1$s".', 'sitefort'), $new_prefix)
				: sprintf( /* translators: %1$s: new database table prefix. */ __('Database prefix changed to "%1$s" with review warnings.', 'sitefort'), $new_prefix),
			'new_prefix' => $new_prefix,
			'warnings'   => $warnings,
		] );
	}

	/**
	 * Handle the admin user ID change request.
	 *
	 * @param WP_REST_Request $request The REST request object.
	 * @return WP_REST_Response
	 */
	public function handle_change_admin_id( WP_REST_Request $request ): WP_REST_Response {
		$new_id          = (int) $request->get_param( 'new_id' );
		$reauth_required = 1 === get_current_user_id();
		if ( $new_id < 1 ) {
			return new WP_REST_Response(
				[
					'success' => false,
					'error'   => __( 'The new_id parameter is required and must be a positive integer.', 'sitefort' ),
				],
				400
			);
		}

		$changer = new AdminIdChanger();
		$result  = $changer->change( $new_id );

		if ( is_wp_error( $result ) ) {
			$code   = $result->get_error_code();
			$status = 400;

			if ( in_array( $code, [ 'locked', 'concurrent_change', 'id_taken', 'non_transactional_tables' ], true ) ) {
				$status = 409;
			}

			if ( 'no_user' === $code ) {
				$status = 404;
			}

			if ( in_array( $code, [ 'db_error', 'transaction_start_failed', 'transaction_commit_failed' ], true ) ) {
				$status = 500;
			}

			return new WP_REST_Response(
				[
					'success' => false,
					'error'   => $result->get_error_message(),
					'code'    => $result->get_error_code(),
				],
				$status
			);
		}

		do_action( 'sitefort_tools_action_completed', 'change_admin_id' );

		return new WP_REST_Response( [
			'success'         => true,
			'message'         => $reauth_required
				? sprintf( /* translators: %1$s: new administrator user ID. */ __('Admin user ID changed from 1 to %1$s. Your current session has been signed out. Please log in again.', 'sitefort'), $new_id)
				: sprintf( /* translators: %1$s: new administrator user ID. */ __('Admin user ID changed from 1 to %1$s.', 'sitefort'), $new_id),
			'new_id'          => $new_id,
			'reauth_required' => $reauth_required,
			'login_url'       => $reauth_required
				? wp_login_url( $this->resolve_post_login_redirect( $request->get_param( 'redirect_to' ) ) )
				: null,
		] );
	}

	/**
	 * Handle the default admin username change request.
	 *
	 * @param WP_REST_Request $request The REST request object.
	 * @return WP_REST_Response
	 */
	public function handle_change_admin_username( WP_REST_Request $request ): WP_REST_Response {
		$new_username = $request->get_param( 'new_username' );
		if ( ! is_string( $new_username ) || trim( $new_username ) === '' ) {
			return new WP_REST_Response(
				[
					'success' => false,
					'message' => __( 'The new_username parameter is required.', 'sitefort' ),
					'error'   => __( 'The new_username parameter is required.', 'sitefort' ),
					'code'    => 'missing_username',
				],
				400
			);
		}

		$admin_user_id   = (int) username_exists( 'admin' );
		$reauth_required = $admin_user_id > 0 && $admin_user_id === get_current_user_id();

		if ( $admin_user_id > 0 && ! Capabilities::can_edit_user_account( $admin_user_id ) ) {
			return new WP_REST_Response(
				[
					'success' => false,
					'message' => __( 'You do not have permission to edit the admin user account.', 'sitefort' ),
					'error'   => __( 'You do not have permission to edit the admin user account.', 'sitefort' ),
					'code'    => 'insufficient_user_permissions',
				],
				403
			);
		}

		$changer = new AdminUsernameChanger();
		$result  = $changer->change( $new_username );

		if ( is_wp_error( $result ) ) {
			$code   = $result->get_error_code();
			$status = 400;

			if ( in_array( $code, [ 'locked', 'concurrent_change', 'username_taken', 'ambiguous_admin_username', 'invalid_super_admin_metadata', 'non_transactional_tables' ], true ) ) {
				$status = 409;
			}

			if ( 'no_user' === $code ) {
				$status = 404;
			}

			if ( in_array( $code, [ 'db_error', 'transaction_start_failed', 'transaction_commit_failed', 'verification_failed' ], true ) ) {
				$status = 500;
			}

			return new WP_REST_Response(
				[
					'success' => false,
					'message' => $result->get_error_message(),
					'error'   => $result->get_error_message(),
					'code'    => $result->get_error_code(),
				],
				$status
			);
		}

		do_action( 'sitefort_tools_action_completed', 'change_admin_username' );

		return new WP_REST_Response( [
			'success'         => true,
			'message'         => $reauth_required
				? sprintf( /* translators: 1: previous administrator username, 2: new administrator username. */ __('Admin username changed from "%1$s" to "%2$s". Your current session has been signed out. Please log in again.', 'sitefort'), $result['old_username'], $result['new_username'])
				: sprintf( /* translators: 1: previous administrator username, 2: new administrator username. */ __('Admin username changed from "%1$s" to "%2$s".', 'sitefort'), $result['old_username'], $result['new_username']),
			'user_id'         => $result['user_id'],
			'old_username'    => $result['old_username'],
			'new_username'    => $result['new_username'],
			'reauth_required' => $reauth_required,
			'login_url'       => $reauth_required
				? wp_login_url( $this->resolve_post_login_redirect( $request->get_param( 'redirect_to' ) ) )
				: null,
		] );
	}

	/**
	 * Resolve a safe post-login redirect target for reauthentication flows.
	 *
	 * @param mixed $redirect_to Requested redirect target.
	 * @return string
	 */
	private function resolve_post_login_redirect( $redirect_to ): string {
		$default_redirect = admin_url();

		if ( ! is_string( $redirect_to ) || '' === $redirect_to ) {
			return $default_redirect;
		}

		$validated_redirect = wp_validate_redirect( $redirect_to, $default_redirect );

		return is_string( $validated_redirect ) && '' !== $validated_redirect
			? $validated_redirect
			: $default_redirect;
	}

	/**
	 * Handle the generate admin ID request.
	 *
	 * Returns a safe, unused user ID starting from the next sequential ID.
	 *
	 * @param WP_REST_Request $request The REST request object.
	 * @return WP_REST_Response
	 */
	public function handle_generate_admin_id( WP_REST_Request $request ): WP_REST_Response {
		$changer = new AdminIdChanger();

		return new WP_REST_Response( [
			'success'      => true,
			'suggested_id' => $changer->generate_safe_id(),
		] );
	}

	/**
	 * Handle the encryption key rotation request.
	 *
	 * @param WP_REST_Request $request The REST request object.
	 * @return WP_REST_Response
	 */
	public function handle_rotate_encryption_key( WP_REST_Request $request ): WP_REST_Response {
		$fs_error = AdminFilesystemCredentials::ensure_rest_access(
			$request,
			'key_rotation',
			[ MasterKey::class, 'can_mutate_key_store_without_credentials' ]
		);
		if ( $fs_error ) {
			return $fs_error;
		}

		$rotation = new KeyRotation();
		$result   = $rotation->rotate();

		if ( is_wp_error( $result ) ) {
			$code = $result->get_error_code();
			$conflicts = [ 'rotation_in_progress', 'rotation_multisite_unsupported', 'previous_rotation_incomplete', 'scan_active', 'rotation_recovery_required', 'rotation_quarantine_retained', 'rotation_storage_unsupported', 'rotation_secret_invalid', 'rotation_limit' ];
			$status = in_array( $code, $conflicts, true ) ? 409 : 500;
			if ( in_array( $code, [ 'writes_disabled', 'config_not_found', 'config_not_writable', 'dir_not_writable' ], true ) ) {
				$status = 400;
			}

			return new WP_REST_Response(
				[
					'success' => false,
					'error'   => $result->get_error_message(),
					'code'    => $result->get_error_code(),
				],
				$status
			);
		}

		if ( ! empty( $result['rotated'] ) ) {
			do_action( 'sitefort_tools_action_completed', 'rotate_encryption_key' );
		}

		$message = empty( $result['rotated'] )
			? __( 'The interrupted encryption key rotation was rolled back safely. Retry to start a new rotation.', 'sitefort' )
			: __( 'Encryption key rotated successfully. All stored credentials have been re-encrypted.', 'sitefort' );
		if ( ! empty( $result['rotated'] ) && empty( $result['runtime_ready'] ) ) {
			$message .= ' ' . __( 'The early firewall configuration still needs to refresh.', 'sitefort' );
		}
		return new WP_REST_Response( [
			'success' => true,
			'message' => $message,
			'source'  => $result['source'],
			'rotated' => ! empty( $result['rotated'] ),
			'runtime_ready' => ! empty( $result['runtime_ready'] ),
		] );
	}

	/**
	 * Handle the tools status request.
	 *
	 * Returns current database prefix, whether user ID 1 exists,
	 * wp-config.php writability, and salt age info.
	 *
	 * @param WP_REST_Request $request The REST request object.
	 * @return WP_REST_Response
	 */
	public function handle_status( WP_REST_Request $request ): WP_REST_Response {
		// Current database prefix.
		$current_prefix = InstallationScope::table_prefix();

		// Whether default administrator identifiers still exist.
		$user_id_1_exists      = (bool) get_user_by( 'id', 1 );
		$admin_username_user_id = (int) username_exists( 'admin' );

		// wp-config.php status (resolved path + global write policy).
		$config_status      = ConfigFilePolicy::get_wp_config_status();
		$wp_config_path     = $config_status['path'];
		$wp_config_writable = (bool) $config_status['writable'];
		$wp_config_modified = ( is_string( $wp_config_path ) && file_exists( $wp_config_path ) ) ? filemtime( $wp_config_path ) : null;

		// Encryption key source.
		$key_source = \SiteFort\Includes\MasterKey::get_source();

		return new WP_REST_Response( [
			'success' => true,
			'data'    => [
				'db_prefix'              => $current_prefix,
				'user_id_1_exists'       => $user_id_1_exists,
				'admin_username_exists'  => $admin_username_user_id > 0,
				'admin_username_user_id' => $admin_username_user_id > 0 ? $admin_username_user_id : null,
				'wp_config_writable'     => $wp_config_writable,
				'wp_config_modified'     => $wp_config_modified,
				'write_to_files'         => (bool) $config_status['write_enabled'],
				'wp_config_age_human'    => $wp_config_modified
					? human_time_diff( $wp_config_modified, time() ) . ' ago'
					: null,
				'key_source'             => $key_source,
				'wordfence_2fa'          => $this->check_user_management_permission() ? WordfenceTwoFactorImport::status() : null,
			],
		] );
	}

	/** @return WP_REST_Response|\WP_Error */
	public function handle_wordfence_2fa_preview( WP_REST_Request $request ) {
		$result = ( new WordfenceTwoFactorImport( wp_get_current_user() ) )->preview( (int) $request->get_param( 'after_id' ) );

		return is_wp_error( $result ) ? $result : new WP_REST_Response( [ 'success' => true, 'data' => $result ] );
	}

	/** @return WP_REST_Response|\WP_Error */
	public function handle_wordfence_2fa_import( WP_REST_Request $request ) {
		$result = ( new WordfenceTwoFactorImport( wp_get_current_user() ) )->import(
			(int) $request->get_param( 'after_id' ),
			(string) $request->get_param( 'run_id' ),
			(string) $request->get_param( 'request_id' )
		);

		return is_wp_error( $result ) ? $result : new WP_REST_Response( [ 'success' => true, 'data' => $result ] );
	}

	/**
	 * Handle diagnostics request.
	 *
	 * Builds a security-plugin-style diagnostics payload focused on operational and
	 * security readiness. Scanner pipeline internals are intentionally excluded.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 */
	public function handle_diagnostics( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;

		$now           = time();
		$hardening     = Hardening::get_saved_settings();
		$firewall      = FirewallConfigService::load_effective_settings();
		$cloud         = CloudSettings::get_all();
		$config_status = ConfigFilePolicy::get_wp_config_status();

		$sections = [];

		$php_version            = PHP_VERSION;
		$php_sapi               = (string) php_sapi_name();
		$php_ok                 = version_compare( $php_version, '8.1.0', '>=' );
		$php_memory_limit       = (string) ini_get( 'memory_limit' );
		$process_owner          = $this->detect_process_owner();
		$openssl_available      = function_exists( 'openssl_verify' );
		$openssl_version_text   = defined( 'OPENSSL_VERSION_TEXT' ) ? (string) OPENSSL_VERSION_TEXT : __('Unknown', 'sitefort');
		$curl_available         = is_callable( 'curl_version' );
		$curl_info              = $curl_available ? (array) curl_version() : [];
		$curl_version           = (string) ( $curl_info['version'] ?? __('Unavailable', 'sitefort') );
		$curl_version_number    = isset( $curl_info['version_number'] ) ? (int) $curl_info['version_number'] : 0;
		$curl_host              = (string) ( $curl_info['host'] ?? __('Unknown', 'sitefort') );
		$curl_features_code     = isset( $curl_info['features'] ) ? (int) $curl_info['features'] : 0;
		$curl_ssl_version       = (string) ( $curl_info['ssl_version'] ?? __('Unknown', 'sitefort') );
		$curl_protocols         = isset( $curl_info['protocols'] ) && is_array( $curl_info['protocols'] )
			? $this->format_curl_protocols( $curl_info['protocols'] )
			: __('Unavailable', 'sitefort');
		$db_version             = (string) $wpdb->db_version();
		if ( $db_version === '' ) {
			$db_version = __('Unknown', 'sitefort');
		}
		$display_errors_enabled = $this->ini_flag_enabled( (string) ini_get( 'display_errors' ) );

		$sections[] = [
			'id'          => 'runtime',
			'title'       => __( 'Runtime Environment', 'sitefort' ),
			'description' => __( 'Core PHP, WordPress, and extension health checks.', 'sitefort' ),
			'checks'      => [
				$this->build_check(
					'php_version',
					'PHP version',
					$php_ok ? 'ok' : 'warning',
					$php_version . ( $php_sapi !== '' ? ' (' . $php_sapi . ')' : '' ),
					$php_ok ? __('Meets recommended baseline (8.1+).', 'sitefort') : __('Below recommended baseline (8.1+).', 'sitefort')
				),
				$this->build_check(
					'php_memory_limit',
					'PHP memory limit',
					'info',
					$php_memory_limit !== '' ? $php_memory_limit : __('Unknown', 'sitefort'),
					__('Configured PHP memory ceiling.', 'sitefort')
				),
				$this->build_check(
					'process_owner',
					__('Process owner', 'sitefort'),
					$process_owner === 'Unknown' ? 'warning' : 'info',
					$process_owner,
					__('Effective OS user executing PHP.', 'sitefort')
				),
				$this->build_check(
					'wordpress_version',
					'WordPress version',
					'info',
					get_bloginfo( 'version' ),
					__('Current application version.', 'sitefort')
				),
				$this->build_check(
					'database_version',
					__('Database version', 'sitefort'),
					'info',
					$db_version,
					__('Database engine version reported by WordPress.', 'sitefort')
				),
				$this->build_check(
					'curl_support',
					'cURL support',
					$curl_available ? 'ok' : 'critical',
					$curl_available
						? $curl_version . ( $curl_version_number > 0 ? ' (0x' . dechex( $curl_version_number ) . ')' : '' )
						: __('Unavailable', 'sitefort'),
					$curl_available ? __('Outbound HTTP transport available.', 'sitefort') : __('Required for stable external API connectivity.', 'sitefort')
				),
				$this->build_check(
					'openssl_support',
					'OpenSSL support',
					$openssl_available ? 'ok' : 'critical',
					$openssl_available ? __('Available', 'sitefort') : __('Unavailable', 'sitefort'),
					$openssl_available ? 'TLS cryptography is available.' : 'TLS features are not available in this PHP runtime.'
				),
				$this->build_check(
					'openssl_version',
					'OpenSSL version',
					$openssl_available ? 'info' : 'critical',
					$openssl_available ? $openssl_version_text : __('Unavailable', 'sitefort'),
					'OpenSSL runtime version used by PHP.'
				),
				$this->build_check(
					'curl_ssl_version',
					'cURL SSL backend',
					$curl_available ? 'info' : 'critical',
					$curl_available ? $curl_ssl_version : __('Unavailable', 'sitefort'),
					'SSL backend reported by cURL.'
				),
				$this->build_check(
					'curl_host',
					'cURL host target',
					$curl_available ? 'info' : 'critical',
					$curl_available ? $curl_host : __('Unavailable', 'sitefort'),
					__('Host tuple reported by cURL build.', 'sitefort')
				),
				$this->build_check(
					'curl_features',
					'cURL features code',
					$curl_available ? 'info' : 'critical',
					$curl_available ? '0x' . dechex( $curl_features_code ) : __('Unavailable', 'sitefort'),
					__('Bitmask of cURL build capabilities.', 'sitefort')
				),
				$this->build_check(
					'curl_protocols',
					'cURL supported protocols',
					$curl_available ? 'info' : 'critical',
					$curl_protocols,
					__('Protocols available to cURL in this runtime.', 'sitefort')
				),
				$this->build_check(
					'display_errors',
					'PHP display_errors',
					$display_errors_enabled ? 'warning' : 'ok',
					$display_errors_enabled ? __('Enabled', 'sitefort') : __('Disabled', 'sitefort'),
					$display_errors_enabled ? __('Disable on production to avoid leaking runtime details.', 'sitefort') : 'Production-safe.'
				),
			],
		];

		$wp_debug         = defined( 'WP_DEBUG' ) && WP_DEBUG;
		$wp_debug_log     = defined( 'WP_DEBUG_LOG' ) ? WP_DEBUG_LOG : false;
		$wp_debug_display = defined( 'WP_DEBUG_DISPLAY' ) ? WP_DEBUG_DISPLAY : true;

		$disallow_file_edit = ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) || ! empty( $hardening['disable_file_editor'] );
		$xmlrpc_mode         = (string) ( $hardening['disable_xmlrpc'] ?? Hardening::get_default_settings()['disable_xmlrpc'] );
		$login_limit_enabled = ! empty( $hardening['limit_login_attempts_enabled'] );

		$wp_debug_log_state = __('Disabled', 'sitefort');
		if ( $wp_debug_log === true ) {
			$wp_debug_log_state = sprintf( /* translators: %1$s: WordPress content directory path. */ __('Enabled (%1$s/debug.log)', 'sitefort'), WP_CONTENT_DIR);
		} elseif ( is_string( $wp_debug_log ) && $wp_debug_log !== '' ) {
			$wp_debug_log_state = sprintf( /* translators: %1$s: WordPress debug log file path. */ __('Enabled (%1$s)', 'sitefort'), $wp_debug_log);
		}

		$sections[] = [
			'id'          => 'wordpress_security',
			'title'       => __( 'WordPress Security Posture', 'sitefort' ),
			'description' => __( 'Production safety flags and hardening controls.', 'sitefort' ),
			'checks'      => [
				$this->build_check(
					'wp_debug',
					'WP_DEBUG',
					$wp_debug ? 'warning' : 'ok',
					$wp_debug ? __('Enabled', 'sitefort') : __('Disabled', 'sitefort'),
					$wp_debug ? __('Debug mode should be disabled on production.', 'sitefort') : 'Production-safe.'
				),
				$this->build_check(
					'wp_debug_log',
					'WP_DEBUG_LOG',
					$wp_debug ? 'warning' : 'info',
					$wp_debug_log_state,
					$wp_debug ? __('Debug logging is active while WP_DEBUG is enabled.', 'sitefort') : __('Debug logging state.', 'sitefort')
				),
				$this->build_check(
					'wp_debug_display',
					'WP_DEBUG_DISPLAY',
					$wp_debug && (bool) $wp_debug_display ? 'warning' : 'ok',
					$wp_debug_display ? __('Enabled', 'sitefort') : __('Disabled', 'sitefort'),
					$wp_debug && (bool) $wp_debug_display ? __('Visible runtime errors can leak sensitive details.', 'sitefort') : __('Runtime errors are not shown publicly.', 'sitefort')
				),
				$this->build_check(
					'file_editor_lock',
					'Theme/Plugin editor lock',
					$disallow_file_edit ? 'ok' : 'warning',
					$disallow_file_edit ? __('Locked', 'sitefort') : __('Unlocked', 'sitefort'),
					$disallow_file_edit ? 'In-dashboard editor is disabled.' : __('Enable DISALLOW_FILE_EDIT or SiteFort file editor hardening.', 'sitefort')
				),
				$this->build_check(
					'xmlrpc_mode',
					'XML-RPC hardening',
					$xmlrpc_mode === 'enable' ? 'warning' : 'ok',
					$xmlrpc_mode,
					$xmlrpc_mode === 'enable' ? 'XML-RPC remains fully enabled.' : 'XML-RPC hardening is active.'
				),
				$this->build_check(
					'login_rate_limit',
					__('Login attempt limiting', 'sitefort'),
					$login_limit_enabled ? 'ok' : 'warning',
					$login_limit_enabled
						? sprintf(
							/* translators: 1: failed-login attempt limit, 2: observation window in seconds. */ __('Enabled (%1$d attempts / %2$ds)', 'sitefort'),
							(int) ( $hardening['limit_login_attempts_max'] ?? 5 ),
							(int) ( $hardening['limit_login_attempts_window'] ?? 300 )
						)
						: __('Disabled', 'sitefort'),
					$login_limit_enabled ? 'Brute-force protection is active.' : __('Enable login attempt limits to reduce brute-force risk.', 'sitefort')
				),
			],
		];

		$firewall_enabled = FirewallConfigService::is_origin_enforcement_active( $firewall );
		$firewall_mode    = FirewallConfigService::get_origin_enforcement_mode( $firewall );
		switch ( $firewall_mode ) {
			case FirewallConfigService::MODE_ENFORCE:
				$firewall_label  = __( 'Enabled', 'sitefort' );
				$firewall_detail = __( 'Runtime request filtering is active.', 'sitefort' );
				break;
			case FirewallConfigService::MODE_PENDING_VALIDATION:
				$firewall_label  = __( 'Pending validation', 'sitefort' );
				$firewall_detail = __( 'Firewall is enabled, but origin enforcement is waiting for IP validation in a real browser request.', 'sitefort' );
				break;
			case FirewallConfigService::MODE_MONITOR:
				$firewall_label  = __( 'Safe mode', 'sitefort' );
				$firewall_detail = __( 'Origin enforcement is paused because visitor IP detection is not reliable yet.', 'sitefort' );
				break;
			default:
				$firewall_label  = __( 'Disabled', 'sitefort' );
				$firewall_detail = __( 'Firewall protections are currently disabled.', 'sitefort' );
				break;
		}
		$proxy_mode       = (string) ( $firewall['proxy_detection'] ?? 'automatic' );
		$proxy_header     = (string) ( $firewall['proxy_header'] ?? '' );
		$proxy_value      = $proxy_mode;
		if ( $proxy_mode === 'manual' ) {
			$proxy_value .= $proxy_header !== '' ? ' (' . $proxy_header . ')' : ' (header missing)';
		}
		$proxy_warning = $proxy_mode === 'manual' && $proxy_header === '';
		$ip_readiness  = InstallationScope::get_transient( IpDetector::READINESS_TRANSIENT );
		$proxy_detail  = $proxy_warning
			? __('Manual mode requires a trusted header selection.', 'sitefort')
			: 'Proxy/IP detection configuration is valid.';
		if ( is_array( $ip_readiness ) && isset( $ip_readiness['ready'] ) && empty( $ip_readiness['ready'] ) ) {
			$proxy_warning = true;
			$proxy_detail  = sanitize_text_field( (string) ( $ip_readiness['reason'] ?? $proxy_detail ) );
		}

		$cloud_has_creds = ! empty( $cloud['site_token'] ) && ! empty( $cloud['site_secret'] );
		$license_status  = (string) ( $cloud['license_status'] ?? '' );
		$license_plan    = (string) ( $cloud['license_plan'] ?? 'free' );
		$console_access  = \SiteFort\Modules\Cloud\Service\ConsoleGate::access_allowed( $cloud );
		$cloud_level     = ( $cloud_has_creds && in_array( $license_status, [ 'active', 'valid' ], true ) )
			? 'ok'
			: 'warning';
		$cloud_value = $cloud_has_creds
			? sprintf( /* translators: 1: license plan name, 2: license status. */ __('Connected (%1$s / %2$s)', 'sitefort'), $license_plan, $license_status !== '' ? $license_status : 'unknown' )
			: __('Not connected', 'sitefort');

		$waf_checks = [];
		if ( class_exists( '\SiteFort\Modules\Firewall\ExtendedProtection\Manager' ) ) {
			$extended = ExtendedProtectionManager::get_status();
			$active   = ! empty( $extended['active'] );
			$pending_activation = ! empty( $extended['pending_activation'] ) || ( ! empty( $extended['cooldown_active'] ) && (string) ( $extended['transition_operation'] ?? '' ) === 'install' );
			$activation_failed  = ! empty( $extended['activation_failed'] );
			$installed_on_disk  = ! empty( $extended['installed_on_disk'] );
			$bootstrap_exists = ! empty( $extended['bootstrap_exists'] );
			$config_exists    = ! empty( $extended['config_exists'] );
			$waf_level        = $active ? 'ok' : 'warning';
			$waf_value        = $active ? __('Active', 'sitefort') : __('Inactive', 'sitefort');

			if ( $active && ( ! $bootstrap_exists || ! $config_exists ) ) {
				$waf_level = 'critical';
			}
			if ( $pending_activation ) {
				$waf_level = 'warning';
				$waf_value = __('Pending activation', 'sitefort');
			} elseif ( $activation_failed && ( $installed_on_disk || $bootstrap_exists ) ) {
				$waf_level = 'warning';
				$waf_value = 'Installed, unconfirmed';
			} elseif ( $activation_failed ) {
				$waf_level = 'critical';
				$waf_value = __('Activation failed', 'sitefort');
			}
			if ( ! empty( $extended['user_ini_public_protection_required'] ) ) {
				$waf_level = 'warning';
			}
			$waf_detail = __( 'Server-Level WAF is not currently active.', 'sitefort' );
			if ( $active ) {
				$waf_detail = __( 'Server-Level WAF enforcement is active.', 'sitefort' );
			} elseif ( $pending_activation ) {
				$waf_detail = (string) ( $extended['pending_message'] ?? $extended['cooldown_message'] ?? __( 'Server-Level WAF has been activated. The server is still applying the PHP startup configuration.', 'sitefort' ) );
			} elseif ( $activation_failed ) {
				$waf_detail = (string) ( $extended['activation_failure_message'] ?? __( 'Server-Level WAF activation could not be confirmed.', 'sitefort' ) );
			} elseif ( $installed_on_disk ) {
				$waf_detail = __( 'Server-Level WAF files are installed, but runtime enforcement has not been confirmed.', 'sitefort' );
			}
			if ( ! empty( $extended['user_ini_public_protection_required'] ) ) {
				$waf_detail = (string) ( $extended['user_ini_public_protection_message'] ?? __('Additional Nginx configuration is required to protect the Server-Level WAF configuration file from public access.', 'sitefort') );
			}

			$waf_checks[] = $this->build_check(
				'extended_waf',
				__('Extended WAF bootstrap', 'sitefort'),
				$waf_level,
				$waf_value,
				$waf_detail
			);
			$waf_checks[] = $this->build_check(
				'extended_waf_server',
				__('Extended WAF server mode', 'sitefort'),
				'info',
				(string) ( $extended['server_type'] ?? 'unknown' ),
				__('Detected server profile for bootstrap mode.', 'sitefort')
			);
		} else {
			$waf_checks[] = $this->build_check(
				'extended_waf',
				__('Extended WAF bootstrap', 'sitefort'),
				'info',
				__('Unavailable', 'sitefort'),
				__('Extended WAF manager class is not loaded in this runtime.', 'sitefort')
			);
		}

		$sections[] = [
			'id'          => 'firewall_cloud',
			'title'       => __( 'Firewall & Console Connectivity', 'sitefort' ),
			'description' => __( 'Firewall enforcement and SiteFort Console link status.', 'sitefort' ),
			'checks'      => array_merge(
				[
					$this->build_check(
						'firewall_enabled',
						__('Firewall module', 'sitefort'),
						$firewall_enabled ? 'ok' : 'warning',
						$firewall_label,
						$firewall_detail
					),
					$this->build_check(
						'proxy_detection',
						__('Real IP detection mode', 'sitefort'),
						$proxy_warning ? 'warning' : 'ok',
						$proxy_value,
						$proxy_detail
					),
					$this->build_check(
						'console_link',
						__('Console link status', 'sitefort'),
						$cloud_level,
						$cloud_value,
						$cloud_has_creds
							? ( $console_access ? __('Remote management commands are enabled.', 'sitefort') : __('Credentials present, but remote command channel is disabled.', 'sitefort') )
							: __('Connect this site to Console for centralized policy and license sync.', 'sitefort')
					),
				],
				$waf_checks
			),
		];

		$wp_config_path     = is_string( $config_status['path'] ) ? $config_status['path'] : '';
		$wp_config_exists   = ! empty( $config_status['file_exists'] );
		$wp_config_writable = ! empty( $config_status['writable'] );
		$write_enabled      = ! empty( $config_status['write_enabled'] );
		$wp_config_level    = ! $wp_config_exists ? 'critical' : 'ok';
		$wp_config_message  = ! $wp_config_exists
			? 'wp-config.php could not be resolved through WordPress path rules.'
			: ( $wp_config_writable
				? __('Writable for managed updates.', 'sitefort')
				: 'Read-only is a hardened state. SiteFort will use manual mode for wp-config changes.' );

		$filesystem_checks = [
			$this->build_check(
				'file_write_policy',
				'SiteFort file write policy',
				$write_enabled ? 'ok' : 'warning',
				$write_enabled ? __('Automatic writes enabled', 'sitefort') : 'Manual-only mode',
				$write_enabled ? __('Automatic file operations are allowed.', 'sitefort') : __('Automatic writes are disabled; manual rule mode is required.', 'sitefort')
			),
			$this->build_check(
				'wp_config_status',
				'wp-config.php access',
				$wp_config_level,
				$wp_config_exists ? ( $wp_config_writable ? __('Writable', 'sitefort') : 'Read-only' ) : __('Missing', 'sitefort'),
				$wp_config_exists
					? ( $wp_config_path !== '' ? $wp_config_path : $wp_config_message )
					: $wp_config_message
			),
			$this->build_check(
				'wp_content_writable',
				'wp-content writable',
				wp_is_writable( WP_CONTENT_DIR ) ? 'ok' : 'warning',
				( wp_is_writable( WP_CONTENT_DIR ) ? __('Writable', 'sitefort') : 'Read-only' ) . ' (' . WP_CONTENT_DIR . ')',
				WP_CONTENT_DIR
			),
			$this->build_runtime_storage_dir_check(),
			$this->build_runtime_storage_writes_check(),
		];

		$server_rule_state        = ServerConfigWriter::get_state();
		$server_config_path       = is_string( $server_rule_state['managed_target_path'] ?? null ) ? (string) $server_rule_state['managed_target_path'] : '';
		$server_inspection_path   = is_string( $server_rule_state['inspection_path'] ?? null ) ? (string) $server_rule_state['inspection_path'] : '';
		$server_config_exists     = ! empty( $server_rule_state['file_exists'] );
		$server_config_writable   = ! empty( $server_rule_state['writable'] );
		$server_verification      = is_array( $server_rule_state['verification'] ?? null ) ? (array) $server_rule_state['verification'] : [];
		$verification_status      = is_string( $server_verification['status'] ?? null ) ? (string) $server_verification['status'] : 'pending';
		$verification_reason      = is_string( $server_verification['reason'] ?? null ) ? (string) $server_verification['reason'] : '';
		$verification_level       = 'info';
		$verification_value       = __('Pending', 'sitefort');
		$verification_message     = is_string( $server_verification['message'] ?? null ) ? (string) $server_verification['message'] : __('Activation has not been verified yet.', 'sitefort');

		switch ( $verification_status ) {
			case 'passed':
				$verification_level = 'ok';
				if ( $verification_reason === 'persisted_config' ) {
					$verification_value = __('Applied', 'sitefort');
				} else {
					$verification_value = __('Verified', 'sitefort');
				}
				break;
			case 'partial':
				$verification_level = 'ok';
				$verification_value = __('Verified (partial coverage)', 'sitefort');
				break;
			case 'failed':
				$verification_level = 'critical';
				$verification_value = __('Activation failed', 'sitefort');
				break;
			case 'unavailable':
				$verification_level = 'warning';
				$verification_value = __('Unavailable', 'sitefort');
				break;
			case 'unsupported':
				$verification_value = __('Unsupported', 'sitefort');
				break;
			case 'not_required':
				$verification_value = __('Not required', 'sitefort');
				break;
			default:
				$verification_value = __('Pending', 'sitefort');
				break;
		}

		$server_config_level = ! empty( $server_rule_state['desired_rules_present'] )
			? ( $server_config_writable ? 'ok' : 'warning' )
			: 'info';
		$server_config_value = $server_config_exists
			? ( $server_config_writable ? __('Writable', 'sitefort') : 'Read-only' )
			: __('Not present', 'sitefort');
		$server_config_note  = $server_config_path !== ''
			? $server_config_path
			: ( $server_inspection_path !== ''
				? 'SiteFort is inspecting ' . $server_inspection_path . __(' for existing managed rules, but no automatic server config target is available for this environment.', 'sitefort')
				: 'SiteFort could not resolve a server config target for this environment.' );

		$filesystem_checks[] = $this->build_check(
			'server_config_file',
			__('Hardening server config target', 'sitefort'),
			$server_config_level,
			$server_config_value . ( $server_config_path !== '' ? ' (' . $server_config_path . ')' : '' ),
			$server_config_note
		);
		$server_rule_mode = (string) ( $server_rule_state['mode'] ?? 'none' );
		switch ( $server_rule_mode ) {
			case 'persisted':
				$server_rule_level = 'ok';
				break;
			case 'none':
				$server_rule_level = 'info';
				break;
			case 'sync_pending':
			case 'repair_pending':
			case 'manual_only':
			case 'unsupported_server':
				$server_rule_level = 'warning';
				break;
			default:
				$server_rule_level = 'critical';
				break;
		}
		$filesystem_checks[] = $this->build_check(
			'server_rule_state',
			__('Hardening server rule state', 'sitefort'),
			$server_rule_level,
			$server_rule_mode,
			(string) ( $server_rule_state['message'] ?? __('Unknown server rule state.', 'sitefort') )
		);
		$filesystem_checks[] = $this->build_check(
			'server_rule_verification',
			__('Hardening activation verification', 'sitefort'),
			$verification_level,
			$verification_value,
			$verification_message
		);

		$sections[] = [
			'id'          => 'filesystem',
			'title'       => __( 'Filesystem Access', 'sitefort' ),
			'description' => __( 'Config file access and write policy checks.', 'sitefort' ),
			'checks'      => $filesystem_checks,
		];

		$settings_table  = InstallationScope::table_prefix() . 'sitefort_settings';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- SHOW TABLES verifies that the plugin's settings table exists.
		$settings_exists = (string) $wpdb->get_var(
			$wpdb->prepare( 'SHOW TABLES LIKE %s', $settings_table )
		) === $settings_table;

		$sections[] = [
			'id'          => 'database',
			'title'       => __( 'Database Integrity', 'sitefort' ),
			'description' => __( 'Prefix, schema, and SiteFort table checks.', 'sitefort' ),
			'checks'      => array_merge(
				[
					$this->build_check(
						'db_prefix',
						__('Database prefix', 'sitefort'),
						$wpdb->prefix === 'wp_' ? 'warning' : 'ok',
						$wpdb->prefix,
						$wpdb->prefix === 'wp_'
							? __('Default prefix is easier to target in automated attacks.', 'sitefort')
							: __('Custom prefix is in use.', 'sitefort')
					),
					$this->build_check(
						'settings_table',
						'SiteFort settings table',
						$settings_exists ? 'ok' : 'critical',
						$settings_exists ? __('Present', 'sitefort') : __('Missing', 'sitefort'),
						$settings_exists ? $settings_table : __('Core plugin table is missing.', 'sitefort')
					),
				],
				$this->build_schema_checks()
			),
		];

		$disable_wp_cron = defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON;
		$cron_array      = _get_cron_array();
		$overdue_jobs    = 0;
		if ( is_array( $cron_array ) ) {
			foreach ( $cron_array as $timestamp => $hooks ) {
				if ( ! is_numeric( $timestamp ) || $timestamp >= ( $now - 1800 ) ) {
					continue;
				}
				if ( is_array( $hooks ) ) {
					foreach ( $hooks as $instances ) {
						if ( is_array( $instances ) ) {
							$overdue_jobs += count( $instances );
						}
					}
				}
			}
		}

		$loopback_result = wp_remote_get(
			home_url( '/wp-login.php' ),
			[
				'timeout'     => 8,
				'redirection' => 2,
			]
		);

		$loopback_level   = 'ok';
		$loopback_value   = 'HTTP 200';
		$loopback_message = __( 'Local loopback HTTP request succeeded.', 'sitefort' );

		if ( is_wp_error( $loopback_result ) ) {
			$loopback_level   = 'warning';
			$loopback_value   = __('Request failed', 'sitefort');
			$loopback_message = $loopback_result->get_error_message();
		} else {
			$code = (int) wp_remote_retrieve_response_code( $loopback_result );
			$loopback_value = 'HTTP ' . $code;
			if ( $code < 200 || $code >= 400 ) {
				$loopback_level   = 'warning';
				$loopback_message = __( 'Loopback request did not return a successful response.', 'sitefort' );
			}
		}

		$debug_log_path = WP_CONTENT_DIR . '/debug.log';
		$debug_log_size = file_exists( $debug_log_path ) ? (int) filesize( $debug_log_path ) : 0;
		$debug_log_mb   = $debug_log_size > 0 ? round( $debug_log_size / 1024 / 1024, 2 ) : 0.0;
		$debug_log_lvl  = ( $wp_debug && $debug_log_size > 5 * 1024 * 1024 ) ? 'warning' : 'info';
		$debug_log_val  = file_exists( $debug_log_path ) ? sprintf( '%.2f MB', $debug_log_mb ) : __('Not present', 'sitefort');
		$debug_log_msg  = file_exists( $debug_log_path ) ? $debug_log_path : __('Debug log file is not present.', 'sitefort');

		$sections[] = [
			'id'          => 'jobs_logs',
			'title'       => __( 'Jobs & Logging', 'sitefort' ),
			'description' => __( 'Cron execution and log health checks.', 'sitefort' ),
			'checks'      => [
				$this->build_check(
					'wp_cron_flag',
					'DISABLE_WP_CRON',
					$disable_wp_cron ? 'info' : 'ok',
					$disable_wp_cron ? __('Enabled', 'sitefort') : __('Disabled', 'sitefort'),
					$disable_wp_cron
						? 'WordPress cron is disabled; server-level cron must trigger wp-cron.php.'
						: 'WordPress cron runner is enabled.'
				),
				$this->build_check(
					'overdue_cron_jobs',
					__('Overdue cron jobs (>30m)', 'sitefort'),
					$overdue_jobs > 0 ? 'warning' : 'ok',
					(string) $overdue_jobs,
					$overdue_jobs > 0 ? __('Some scheduled tasks are overdue.', 'sitefort') : __('No overdue cron tasks detected.', 'sitefort')
				),
				$this->build_check(
					'loopback_http',
					__('Loopback HTTP request', 'sitefort'),
					$loopback_level,
					$loopback_value,
					$loopback_message
				),
				$this->build_check(
					'debug_log_file',
					'wp-content/debug.log',
					$debug_log_lvl,
					$debug_log_val,
					$debug_log_msg
				),
			],
		];

		return new WP_REST_Response(
			[
				'success' => true,
				'data'    => [
					'generated_at' => $now,
					'summary'      => $this->build_summary( $sections ),
					'sections'     => $sections,
				],
			]
		);
	}

	/**
	 * Build diagnostics summary by severity.
	 *
	 * @param array<int,array<string,mixed>> $sections Section list.
	 * @return array<string,int>
	 */
	private function build_summary( array $sections ): array {
		$summary = [
			'ok'       => 0,
			'warning'  => 0,
			'critical' => 0,
			'info'     => 0,
			'total'    => 0,
		];

		foreach ( $sections as $section ) {
			$checks = is_array( $section['checks'] ?? null ) ? $section['checks'] : [];
			foreach ( $checks as $check ) {
				$level = (string) ( $check['level'] ?? 'info' );
				if ( ! isset( $summary[ $level ] ) ) {
					$level = 'info';
				}
				$summary[ $level ]++;
				$summary['total']++;
			}
		}

		return $summary;
	}

	/**
	 * Schema-level checks: migration state, last failure, and table engines.
	 *
	 * @return array<int,array<string,string>>
	 */
	private function build_schema_checks(): array {
		global $wpdb;

		$checks = [];

		$pending = [];
		$total   = 0;
		foreach ( \SiteFort\Core\Database\MigrationRegistry::all() as $migration ) {
			$total++;
			if ( ! $migration->is_applied() ) {
				$pending[] = $migration->module_key();
			}
		}

		$checks[] = $this->build_check(
			'schema_migrations',
			__('Schema migrations', 'sitefort'),
			empty( $pending ) ? 'ok' : 'critical',
			sprintf( /* translators: 1: applied schema module count, 2: total schema module count. */ __('%1$d/%2$d applied', 'sitefort'), $total - count( $pending ), $total ),
			empty( $pending )
				? __('All registered schema modules are current.', 'sitefort')
				: sprintf( /* translators: %1$s: comma-separated pending or failed module names. */ __('Pending or failed modules: %1$s.', 'sitefort'), implode(', ', $pending))
		);

		$last_error = \SiteFort\Core\Database\MigrationManager::last_error();
		$checks[]   = $this->build_check(
			'schema_migration_error',
			__('Last migration failure', 'sitefort'),
			$last_error ? 'critical' : 'ok',
			$last_error ? gmdate( 'Y-m-d H:i', (int) ( $last_error['failed_at'] ?? 0 ) ) . ' UTC' : __('None', 'sitefort'),
			$last_error
				? sanitize_text_field( (string) $last_error['message'] )
				: __('No migration failures recorded.', 'sitefort')
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Enumerates plugin-owned tables with engines for the diagnostic report.
		$engine_rows = $wpdb->get_results(
			$wpdb->prepare(
				'SHOW TABLE STATUS LIKE %s',
				$wpdb->esc_like( InstallationScope::table_prefix() . 'sitefort_' ) . '%'
			),
			ARRAY_A
		);

		$table_count = is_array( $engine_rows ) ? count( $engine_rows ) : 0;
		$non_innodb  = [];
		foreach ( (array) $engine_rows as $row ) {
			if ( 'innodb' !== strtolower( (string) ( $row['Engine'] ?? '' ) ) ) {
				$non_innodb[] = (string) ( $row['Name'] ?? '' );
			}
		}

		if ( ! \SiteFort\Core\Database\SchemaInspector::innodb_supported() ) {
			$engine_level   = 'warning';
			$engine_message = __( 'This database server does not provide InnoDB; tables use the server default engine and transactional integrity is reduced.', 'sitefort' );
		} elseif ( ! empty( $non_innodb ) ) {
			$engine_level   = 'warning';
			$visible_tables = implode( ', ', array_slice( $non_innodb, 0, 5 ) );
			$remaining      = max( 0, count( $non_innodb ) - 5 );
			if ( $remaining > 0 ) {
				$visible_tables .= ' ' . sprintf(
					/* translators: %d: number of additional database tables. */
					_n( 'and %d more', 'and %d more', $remaining, 'sitefort' ),
					$remaining
				);
			}

			$engine_message = sprintf( /* translators: %s: comma-separated database table names. */ __( 'Tables not on InnoDB: %s. They will be converted on the next migration pass.', 'sitefort' ), $visible_tables );
		} else {
			$engine_level   = 'ok';
			$engine_message = __( 'All SiteFort tables use the InnoDB engine.', 'sitefort' );
		}

		$checks[] = $this->build_check(
			'table_engines',
			sprintf( /* translators: %d: number of SiteFort database tables. */ __( 'SiteFort tables (%d)', 'sitefort' ), $table_count ),
			$table_count > 0 ? $engine_level : 'warning',
			$table_count > 0 ? ( empty( $non_innodb ) ? 'InnoDB' : sprintf( /* translators: %d: number of non-InnoDB tables. */ __( '%d non-InnoDB', 'sitefort' ), count( $non_innodb ) ) ) : __( 'None found', 'sitefort' ),
			$table_count > 0 ? $engine_message : __( 'No SiteFort tables were detected.', 'sitefort' )
		);

		return $checks;
	}

	/**
	 * Create a normalized diagnostics check row.
	 *
	 * @param string $id      Check identifier.
	 * @param string $label   Display label.
	 * @param string $level   ok|warning|critical|info.
	 * @param string $value   Current value.
	 * @param string $message Supporting message.
	 * @return array<string,string>
	 */
	/**
	 * Live state of the sitefort-data runtime storage directory.
	 */
	private function build_runtime_storage_dir_check(): array {
		$data_dir = DataDirectoryProtection::get_data_dir_path();

		if ( ! is_dir( $data_dir ) ) {
			return $this->build_check(
				'runtime_storage_dir',
				'SiteFort runtime storage',
				'warning',
				sprintf( /* translators: %1$s: SiteFort data directory path. */ __('Missing (%1$s)', 'sitefort'), $data_dir),
				__('Runtime storage directory does not exist yet. It is recreated automatically on the next firewall or log write.', 'sitefort')
			);
		}

		clearstatcache( true, $data_dir );
		$perms  = @fileperms( $data_dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Diagnostic probe; failures map to a warning row.
		$mode   = is_int( $perms ) ? ( $perms & 0777 ) : null;
		$usable = is_int( $mode ) && DataDirectoryProtection::runtime_mode_is_usable( $mode, $data_dir );

		return $this->build_check(
			'runtime_storage_dir',
			'SiteFort runtime storage',
			$usable ? 'ok' : 'critical',
			( is_int( $mode ) ? sprintf( '%o', $mode ) : __('Unknown mode', 'sitefort') ) . ' (' . $data_dir . ')',
			$usable
				? 'PHP can traverse and write SiteFort runtime storage.'
				: __('Runtime storage is not fully usable by PHP. Firewall config, blocklist, and log updates may be degraded. Expected a non-world-writable mode of at least 755 with owner write access.', 'sitefort')
		);
	}

	/**
	 * Last recorded runtime storage write outcome.
	 */
	private function build_runtime_storage_writes_check(): array {
		$health = DataDirectoryProtection::get_runtime_storage_health();

		if ( 'error' === $health['status'] ) {
			$reasons = [
				'directory_create_failed' => __('Runtime storage directory could not be created', 'sitefort'),
				'directory_mode_unusable' => __('Runtime storage permissions could not be repaired', 'sitefort'),
				'waf_config_write_failed' => __('Firewall configuration could not be written', 'sitefort'),
			];
			$label   = $reasons[ $health['reason'] ] ?? __('Runtime storage write failed', 'sitefort');
			$when    = $health['time'] > 0 ? ' (' . human_time_diff( $health['time'], time() ) . ' ago)' : '';

			return $this->build_check(
				'runtime_storage_writes',
				__('Runtime storage writes', 'sitefort'),
				'critical',
				$label . $when,
				trim( $label . '. ' . ( $health['path'] !== '' ? sprintf( /* translators: %1$s: firewall configuration file path. */ __('Path: %1$s. ', 'sitefort'), $health['path']) : '' ) . __('The server-level firewall may be running with stale rules until this is resolved.', 'sitefort') )
			);
		}

		return $this->build_check(
			'runtime_storage_writes',
			__('Runtime storage writes', 'sitefort'),
			'ok' === $health['status'] ? 'ok' : 'info',
			'ok' === $health['status'] ? __('Healthy (recovered)', 'sitefort') : __('No failures recorded', 'sitefort'),
			'ok' === $health['status']
				? __('A previous runtime storage failure has recovered. Writes are succeeding again.', 'sitefort')
				: __('No runtime storage write failures have been recorded on this site.', 'sitefort')
		);
	}

	private function build_check( string $id, string $label, string $level, string $value, string $message ): array {
		$normalized_level = in_array( $level, [ 'ok', 'warning', 'critical', 'info' ], true ) ? $level : 'info';

		return [
			'id'      => $id,
			'label'   => $label,
			'level'   => $normalized_level,
			'value'   => $value,
			'message' => $message,
		];
	}

	/**
	 * Resolve effective OS user for the current PHP process.
	 *
	 * @return string
	 */
	private function detect_process_owner(): string {
		if ( function_exists( 'posix_geteuid' ) && function_exists( 'posix_getpwuid' ) ) {
			$uid = posix_geteuid();
			if ( is_int( $uid ) ) {
				$pw = posix_getpwuid( $uid );
				if ( is_array( $pw ) && ! empty( $pw['name'] ) ) {
					return (string) $pw['name'];
				}
			}
		}

		$env_user = getenv( 'USERNAME' );
		if ( ! is_string( $env_user ) || $env_user === '' ) {
			$env_user = getenv( 'USER' );
		}
		if ( is_string( $env_user ) && $env_user !== '' ) {
			return $env_user;
		}

		if ( function_exists( 'get_current_user' ) ) {
			$current_user = get_current_user();
			if ( is_string( $current_user ) && $current_user !== '' ) {
				return $current_user;
			}
		}

		if ( ! empty( $_SERVER['LOGON_USER'] ) && is_string( $_SERVER['LOGON_USER'] ) ) {
			return sanitize_text_field( wp_unslash( $_SERVER['LOGON_USER'] ) );
		}

		return __('Unknown', 'sitefort');
	}

	/**
	 * Compress cURL protocol list for concise diagnostics rendering.
	 *
	 * @param array<int,string> $protocols Protocol list from curl_version().
	 * @return string
	 */
	private function format_curl_protocols( array $protocols ): string {
		if ( empty( $protocols ) ) {
			return __('Unavailable', 'sitefort');
		}

		$visible = array_slice( array_values( $protocols ), 0, 10 );
		$result  = implode( ', ', $visible );
		if ( count( $protocols ) > 10 ) {
			$result .= ', ...';
		}
		return $result;
	}

	/**
	 * Convert php.ini boolean-like values into a strict boolean.
	 *
	 * @param string $value Raw ini value.
	 * @return bool
	 */
	private function ini_flag_enabled( string $value ): bool {
		$normalized = strtolower( trim( $value ) );
		return in_array( $normalized, [ '1', 'on', 'true', 'yes' ], true );
	}
}
