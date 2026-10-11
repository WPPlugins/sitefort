<?php

declare(strict_types=1);

namespace SiteFort\Modules\Settings;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

require_once __DIR__ . '/ImportExport.php';
require_once __DIR__ . '/ImportExportApi.php';

use SiteFort\Core\Module;
use SiteFort\Includes\RequestInput;
use SiteFort\Includes\SettingsStore;
use SiteFort\Includes\TransientCleanup;
use SiteFort\Modules\Firewall\ExtendedProtection\Manager as ExtendedProtectionManager;
use SiteFort\Modules\Hardening\Hardening;
use SiteFort\Modules\Scanner\Queue\ScanCron;
use SiteFort\Modules\Settings\SettingsService;

/**
 * Settings module - aggregates global plugin settings from all providers.
 *
 * Exposes REST + backward-compatible AJAX endpoints.
 * REST endpoints will become the sole API in a future release.
 */
class Settings extends Module {

	private SettingsService $service;

	private ImportExportApi $import_export_api;

	public function run(): void {
		$this->service = new SettingsService();
		$this->import_export_api = new ImportExportApi();
		$this->register_builtin_providers();

		// REST API routes.
		add_action( 'rest_api_init', [ $this, 'register_rest_routes' ] );

		// Backward-compatible AJAX handlers (will be removed when frontend switches to REST).
		add_action( 'wp_ajax_sitefort_get_settings', [ $this, 'handle_get_settings' ] );
		add_action( 'wp_ajax_sitefort_save_settings', [ $this, 'handle_save_settings' ] );
		add_action( 'wp_ajax_sitefort_reset_settings', [ $this, 'handle_reset_settings' ] );
	}

	public function get_name(): string {
		return __('Settings', 'sitefort');
	}

	/**
	 * Get the SettingsService instance (used by other modules to register providers).
	 */
	public function get_service(): SettingsService {
		return $this->service;
	}


	public function register_rest_routes(): void {
		$ns = 'sitefort/v1';

		register_rest_route( $ns, '/settings', [
			[
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => [ $this, 'rest_get_settings' ],
				'permission_callback' => [ $this, 'check_rest_permission' ],
			],
			[
				'methods'             => \WP_REST_Server::EDITABLE,
				'callback'            => [ $this, 'rest_save_settings' ],
				'permission_callback' => [ $this, 'check_rest_permission' ],
			],
		] );

		// Import/Export REST routes.
		$this->import_export_api->register_routes();

		// Setup widget routes.
		register_rest_route( $ns, '/setup/dismiss', [
			[
				'methods'             => \WP_REST_Server::EDITABLE,
				'callback'            => [ $this, 'rest_setup_dismiss' ],
				'permission_callback' => [ $this, 'check_rest_permission' ],
			],
		] );
	}

	public function check_rest_permission(): bool {
		return \SiteFort\Includes\Capabilities::can_manage_plugin();
	}

	public function rest_get_settings( \WP_REST_Request $request ): \WP_REST_Response {
		return new \WP_REST_Response( $this->service->get_context( $this->get_rest_settings_context( $request ) ), 200 );
	}

	public function rest_save_settings( \WP_REST_Request $request ): \WP_REST_Response {
		$input  = $request->get_json_params();
		$result = $this->service->save( is_array( $input ) ? $input : [] );

		if ( is_wp_error( $result ) ) {
			return new \WP_REST_Response(
				[ 'message' => $result->get_error_message() ],
				(int) ( $result->get_error_data()['status'] ?? 400 )
			);
		}

		return new \WP_REST_Response( [
			'message'  => __( 'Settings saved successfully.', 'sitefort' ),
			'settings' => $this->service->get_context( $this->get_rest_settings_context( $request ) ),
		], 200 );
	}


	public function handle_get_settings(): void {
		check_ajax_referer( 'sitefort_nonce', '_ajax_nonce' );
		if ( ! \SiteFort\Includes\Capabilities::can_manage_plugin() ) {
			wp_send_json_error( [ 'message' => __( 'Unauthorized', 'sitefort' ) ] );
			return;
		}

		wp_send_json_success( $this->service->get_context( $this->get_ajax_settings_context() ) );
	}

	public function handle_save_settings(): void {
		check_ajax_referer( 'sitefort_nonce', '_ajax_nonce' );
		if ( ! \SiteFort\Includes\Capabilities::can_manage_plugin() ) {
			wp_send_json_error( [ 'message' => __( 'Unauthorized', 'sitefort' ) ] );
			return;
		}

		$raw = $this->get_ajax_json_payload( 'settings', '' );
		if ( empty( $raw ) ) {
			wp_send_json_error( [ 'message' => __( 'No settings provided.', 'sitefort' ) ] );
			return;
		}

		$data = $this->decode_ajax_json_array( $raw );
		if ( null === $data || empty( $data ) ) {
			wp_send_json_error( [ 'message' => __( 'Invalid settings payload.', 'sitefort' ) ] );
			return;
		}

		$result = $this->service->save( $data );

		if ( is_wp_error( $result ) ) {
			wp_send_json_error( [ 'message' => $result->get_error_message() ] );
			return;
		}

		wp_send_json_success( [ 'message' => __( 'Settings saved successfully.', 'sitefort' ) ] );
	}

	public function handle_reset_settings(): void {
		check_ajax_referer( 'sitefort_nonce', '_ajax_nonce' );
		if ( ! \SiteFort\Includes\Capabilities::can_manage_plugin() ) {
			wp_send_json_error( [ 'message' => __( 'Unauthorized', 'sitefort' ) ] );
			return;
		}

		$waf_error = $this->disable_server_level_waf_for_reset();
		if ( null !== $waf_error ) {
			wp_send_json_error( [ 'message' => $waf_error ] );
			return;
		}

		// Close any active cloud scan before its queue and admission state are removed.
		if ( class_exists( ScanCron::class ) ) {
			ScanCron::cleanup( __('Plugin settings reset', 'sitefort'), 'plugin_reset' );
		}

		// Clear module settings. Bail on the first failure so the caller knows.
		$columns = [
			SettingsStore::COL_FIREWALL,
			SettingsStore::COL_HARDENING,
			SettingsStore::COL_GLOBAL,
			SettingsStore::COL_TWOFA,
			SettingsStore::COL_HEADERS,
			SettingsStore::COL_NOTIFICATIONS,
			SettingsStore::COL_CLOUDFLARE,
			SettingsStore::COL_BRANDING,
			SettingsStore::COL_STATE,
		];

		foreach ( $columns as $column ) {
			$saved = $column === SettingsStore::COL_HARDENING
				? Hardening::persist_non_interactive_settings( Hardening::get_default_settings() )
				: SettingsStore::save( $column, [] );
			if ( ! $saved ) {

				wp_send_json_error( [ 'message' => sprintf( /* translators: %s: database settings column name. */ __( 'Failed to clear settings column: %s.', 'sitefort' ), $column ) ] );
				return;
			}
		}

		// Reset scanner preferences while retaining the site connection and license.
		if ( ! SettingsStore::save_service_settings( 'settings', [] ) ) {
			wp_send_json_error( [ 'message' => __( 'Failed to clear settings column: settings.', 'sitefort' ) ] );
			return;
		}

		SettingsStore::reset_cache();

		// Truncate scan, audit, and cache tables (preserve schema, remove data).
		global $wpdb;
		$options_table = $this->table_identifier( $wpdb->options );
		$truncate_tables = [
			'sitefort_audit_log',
			'sitefort_scan_queue',
			'sitefort_task_queue',
			'sitefort_file_states',
			'sitefort_cloud_jobs',
			'sitefort_file_index',
			'sitefort_hash_cache',
			'sitefort_discovery_state',
			'sitefort_discovery_stack',
			'sitefort_issues',
			'sitefort_issue_instances',
			'sitefort_ignored_issues',
			'sitefort_scan_runs',
			'sitefort_scan_status',
			'sitefort_request_nonces',
			'sitefort_two_factor',
			'sitefort_captcha_stats',
			'sitefort_rate_limits',
			'sitefort_blocklist',
			'sitefort_blocklist_ranges',
			'sitefort_waf_runtime',
		];

		foreach ( $truncate_tables as $table ) {
			$full = $wpdb->prefix . $table;
			if ( ! $this->clear_table_data( $full ) ) {

				wp_send_json_error( [ 'message' => sprintf( /* translators: %s: database table name. */ __( 'Failed to clear table: %s.', 'sitefort' ), $full ) ] );
				return;
			}
		}

		// Clear scalar wp_options that are not in the settings table.
		$options_to_delete = [
			'sitefort_scan_ignore_list',
			'sitefort_inflight_cloud_jobs',
			'sitefort_hash_cache_keys',
			'sitefort_audit_log_file_token',
			'sitefort_adaptive_batch_size',
		];

		foreach ( $options_to_delete as $option ) {
			delete_option( $option );
		}

		// Clear wildcard options: IP bans, lockouts, encrypted values, AIMD/pressure state.
		$wildcard_prefixes = [
			'sitefort_ban_',
			'sitefort_lock_',
			'sitefort_encrypted_',
			'sitefort_pressure_state_',
			'sitefort_aimd_state_',
		];

		foreach ( $wildcard_prefixes as $prefix ) {
			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$sql = $wpdb->prepare(
				"DELETE FROM {$options_table} WHERE option_name LIKE %s",
				$wpdb->esc_like( $prefix ) . '%'
			);
			// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared

			if ( is_string( $sql ) && '' !== $sql ) {
					// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Removes plugin-owned wildcard options from wp_options using a prepared prefix match.
					$wpdb->query( $sql );
			}
		}

		// Clear plugin transients.
		$transient_prefixes = [
			'_transient_sitefort_',
			'_transient_timeout_sitefort_',
		];

		foreach ( $transient_prefixes as $prefix ) {
			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$sql = $wpdb->prepare(
				"DELETE FROM {$options_table} WHERE option_name LIKE %s",
				$wpdb->esc_like( $prefix ) . '%'
			);
			// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared

			if ( is_string( $sql ) && '' !== $sql ) {
					// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Removes plugin-owned transients from wp_options using a prepared prefix match.
					$wpdb->query( $sql );
			}
		}

		TransientCleanup::clear_reset_runtime_state();

		do_action( 'sitefort_plugin_reset' );

		wp_send_json_success( [ 'message' => __( 'Plugin reset successfully.', 'sitefort' ) ] );
	}

	private function disable_server_level_waf_for_reset(): ?string {
		if ( ! class_exists( ExtendedProtectionManager::class ) ) {
			return null;
		}

		$result = ExtendedProtectionManager::uninstall( true );
		if ( ! is_array( $result ) || empty( $result['success'] ) ) {
			$error = is_array( $result ) && isset( $result['error'] )
				? sanitize_text_field( (string) $result['error'] )
				: __('Unknown WAF cleanup error.', 'sitefort');

			return sprintf( /* translators: %1$s: WAF deactivation error message. */ __('Failed to disable Server-Level WAF before reset: %1$s', 'sitefort'), $error);
		}

		return null;
	}

	/**
	 * Clear table contents reliably across different DB engines/permissions.
	 *
	 * Uses TRUNCATE first, then falls back to DELETE when TRUNCATE is blocked.
	 *
	 * @param string $table_name Full table name with prefix.
	 * @return bool
	 */
	private function clear_table_data( string $table_name ): bool {
		global $wpdb;
		$plugin_table_prefix = $wpdb->prefix . 'sitefort_';

		if ( ! str_starts_with( $table_name, $plugin_table_prefix ) ) {
			return false;
		}

		$table_identifier = $this->table_identifier( $table_name );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- SHOW TABLES is used to detect whether the plugin-owned table exists before clearing it.
		$exists = (string) $wpdb->get_var(
			$wpdb->prepare(
				'SHOW TABLES LIKE %s',
				$wpdb->esc_like( $table_name )
			)
		);

		if ( $exists !== $table_name ) {
			return true;
		}

			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- TRUNCATE targets a validated plugin-owned table identifier.
			$truncated  = $wpdb->query( "TRUNCATE TABLE {$table_identifier}" );
		if ( $truncated !== false ) {
			return true;
		}

			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- DELETE fallback targets a validated plugin-owned table identifier.
			$deleted = $wpdb->query( "DELETE FROM {$table_identifier}" );
		return $deleted !== false;
	}


	public function rest_setup_dismiss( \WP_REST_Request $request ): \WP_REST_Response {
		SettingsStore::set_field( SettingsStore::COL_STATE, 'setup_dismissed', '1' );
		return new \WP_REST_Response( [ 'success' => true ] );
	}


	private function register_builtin_providers(): void {
		$this->service->register_provider( 'cloud', new CloudSettingsProvider() );
		$this->service->register_provider( 'scanner', new ScannerSettingsProvider() );
	}

	private function get_rest_settings_context( \WP_REST_Request $request ): string {
		$context = $request->get_param( 'context' );
		if ( ! is_string( $context ) || '' === trim( $context ) ) {
			return 'full';
		}

		return sanitize_key( $context );
	}

	private function get_ajax_settings_context(): string {
		$context = RequestInput::scalar( INPUT_POST, 'context' );
		if ( null === $context ) {
			return 'full';
		}

		$context = sanitize_key( self::sanitize_ajax_scalar_payload( $context ) );
		return '' !== $context ? $context : 'full';
	}

	private function get_ajax_json_payload( string $key, string $default ): string {
		if ( ! RequestInput::has( INPUT_POST, $key ) ) {
			return $default;
		}

		return self::sanitize_ajax_json_payload( RequestInput::scalar( INPUT_POST, $key ) );
	}

	/**
	 * @param mixed $value
	 */
	public static function sanitize_ajax_scalar_payload( $value ): string {
		return is_scalar( $value ) ? sanitize_text_field( (string) $value ) : '';
	}

	/**
	 * JSON is decoded and provider-normalized after this read.
	 *
	 * @param mixed $value
	 */
	public static function sanitize_ajax_json_payload( $value ): string {
		return is_scalar( $value ) ? str_replace( "\0", '', (string) $value ) : '';
	}

	/**
	 * Decode and structurally sanitize an AJAX JSON settings payload before
	 * schema/provider-specific sanitizers receive it.
	 *
	 * @return array<mixed>|null
	 */
	private function decode_ajax_json_array( string $raw ): ?array {
		$decoded = json_decode( $raw, true );
		if ( ! is_array( $decoded ) ) {
			return null;
		}

		return self::sanitize_decoded_json_payload( $decoded );
	}

	/**
	 * @param mixed $value
	 * @return mixed
	 */
	private static function sanitize_decoded_json_payload( $value ) {
		if ( is_array( $value ) ) {
			$sanitized = [];
			foreach ( $value as $key => $item ) {
				$clean_key = is_int( $key )
					? $key
					: (string) preg_replace( '/[\x00-\x1F\x7F]/', '', sanitize_text_field( wp_check_invalid_utf8( (string) $key ) ) );
				if ( ! is_int( $key ) && '' === $clean_key ) {
					continue;
				}

				$sanitized[ $clean_key ] = self::sanitize_decoded_json_payload( $item );
			}

			return $sanitized;
		}

		if ( is_string( $value ) ) {
			return str_replace( "\0", '', wp_check_invalid_utf8( $value ) );
		}

		return is_scalar( $value ) || null === $value ? $value : null;
	}

	private function table_identifier( string $table_name ): string {
		if ( $table_name === '' || strlen( $table_name ) > 64 || ! preg_match( '/^[A-Za-z0-9_]+$/', $table_name ) ) {
			throw new \InvalidArgumentException( 'Invalid table identifier.' );
		}

		return '`' . $table_name . '`';
	}
}
