<?php

declare(strict_types=1);

namespace SiteFort\Core;

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\DataDirectoryProtection;
use SiteFort\Includes\SettingsStore;
use SiteFort\Modules\Hardening\Hardening;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Provision plugin-owned storage and cleanup tasks during lifecycle events.
 */
class Installer {
	/** @var array<string,true> Failed DDL in the current provisioning pass. */
	private static array $provision_failures = [];
	private static bool $upgrade_checked = false;
	public const UPGRADE_STATE_OPTION = 'sitefort_multisite_upgrade_state';
	public const LEGACY_SITES_OPTION = 'sitefort_legacy_storage_sites';
	public const TABLE_SUFFIXES = [
		'scan_queue', 'task_queue', 'commands', 'outbound_events', 'audit_log',
		'file_states', 'cloud_jobs', 'file_index', 'hash_cache', 'verdict_cache_v2',
		'reputation', 'discovery_state', 'discovery_stack', 'issues', 'issue_instances',
		'ignored_issues', 'quarantine_items', 'scan_runs', 'scan_status', 'settings',
		'request_nonces', 'two_factor', 'two_factor_recovery_codes', 'two_factor_sessions',
		'login_attempts', 'captcha_stats', 'rate_limits', 'blocklist', 'blocklist_ranges',
		'waf_runtime', 'firewall_events', 'vpatch_counts',
	];
	/** Tables a plugin reset keeps. It clears every other entry in TABLE_SUFFIXES. */
	public const RESET_PRESERVED_TABLES = [
		'settings',         // Reset per column so the site connection and license survive.
		'commands',         // The console still tracks these command IDs.
		'outbound_events',  // Pending console events, including the reset audit event, must still deliver.
		'quarantine_items', // Each row maps to a quarantined file; clearing it would orphan the file.
		'firewall_events',  // Firewall record with its own retention and purge accounting.
	];
	private const SCHEDULED_HOOKS = [
		'sitefort_daily_scan_cron',
		'sitefort_weekly_report_cron',
		'sitefort_telemetry_heartbeat',
		'sitefort_daily_event',
		'sitefort_periodic_sync_retry',
		'sitefort_entitlement_refresh',
		'sitefort_exploit_sync',
		'sitefort_exploit_maintain',
		'sitefort_exploit_followup',
		'sitefort_state_push',
		'sitefort_keepalive',
		'sitefort_state_dispatch',
		'sitefort_state_dispatch_low',
		'sitefort_state_notification_dispatch',
		'sitefort_state_audit_dispatch',
		'sitefort_scheduled_scan_job',
		'sitefort_scheduled_scan_admission_retry',
		'sitefort_scan_admission_finish_retry',
		'sitefort_scan_cron_check',
		'sitefort_scan_worker_fallback',
		'sitefort_scanner_maintenance',
		'sitefort_scanner_watchdog',
		'sitefort_blocklist_sync',
		'sitefort_geoip_update',
		'sitefort_safe_network_ranges_update',
		'sitefort_safe_network_ranges_retry',
		'sitefort_verified_bot_ranges_update',
		'sitefort_login_attempt_cleanup',
		'sitefort_captcha_stats_cleanup',
		'sitefort_rate_limit_cleanup',
		'sitefort_rest_rate_limit_cleanup',
		'sitefort_firewall_lockout_cleanup',
		'sitefort_audit_log_cleanup',
		'sitefort_db_migration_runner',
		'sitefort_quarantine_purge',
		'sitefort_firewall_log_cleanup',
		'sitefort_firewall_waf_log_ingest',
		'sitefort_email_digest',
		'sitefort_fw_block_digest_send',
		'sitefort_webhook_retry',
		'sitefort_metrics_push',
		'sitefort_cf_reconcile',
		'sitefort_vulnerability_refresh',
		'sitefort_command_execute',
		'sitefort_command_queue_maintenance',
		'sitefort_server_rule_reconcile',
		'sitefort_server_rule_maintenance',
		'sitefort_server_rule_verify',
		'sitefort_user_nicename_remediation',
	];

	public static function ensure_runtime_directories(): void {
		self::create_data_directory();
	}

	public static function ensure_file_states_table_schema(): void {
		self::create_file_states_table();
	}

	public static function ensure_two_factor_table_schema(): void {
		self::create_two_factor_table();
	}

	public static function ensure_two_factor_recovery_codes_table_schema(): void {
		self::create_two_factor_recovery_codes_table();
	}

	public static function ensure_two_factor_sessions_table_schema(): void {
		self::create_two_factor_sessions_table();
	}

	public static function ensure_audit_table_schema(): void {
		self::create_audit_table();
	}

	public static function ensure_login_attempts_table_schema(): void {
		self::create_login_attempts_table();
	}

	public static function ensure_captcha_stats_table_schema(): void {
		self::create_captcha_stats_table();
	}

	public static function ensure_firewall_events_table_schema(): void {
		self::create_firewall_events_table();
	}

	public static function ensure_waf_runtime_table_schema(): void {
		self::create_waf_runtime_table();
	}

	public static function ensure_vpatch_counts_table_schema(): void {
		self::create_vpatch_counts_table();
	}

	public static function ensure_command_queue_table_schema(): void {
		\SiteFort\Modules\Cloud\Services\CommandQueue::ensure_table();
	}

	public static function ensure_outbound_events_table_schema(): void {
		self::create_outbound_events_table();
	}

	public static function ensure_reputation_table_schema(): void {
		self::create_reputation_table();
	}

	/**
	 * Return every plugin-owned scheduled hook that may exist in WP-Cron or Action Scheduler.
	 *
	 * @return array<int,string>
	 */
	public static function scheduled_hooks(): array {
		return self::SCHEDULED_HOOKS;
	}

	/**
	 * Remove a scheduled hook from both WP-Cron and Action Scheduler, including argument variants.
	 */
	public static function clear_scheduled_hook_everywhere( string $hook ): void {
		InstallationScope::wp_unschedule_hook( $hook );

		if ( function_exists( 'as_unschedule_all_actions' ) ) {
			InstallationScope::as_unschedule_all_actions( $hook );
		}
	}

	/** Provision installation storage and schedules on activation. */
	public static function activate( bool $network_wide = false ): void {
		if ( is_multisite() ) {
			if ( ! $network_wide ) {
				wp_die( esc_html__( 'Activate SiteFort from Network Admin to protect the shared WordPress installation.', 'sitefort' ) );
			}
			if ( (int) get_current_network_id() !== (int) get_main_network_id() ) {
				$owner_plugins = get_network_option( get_main_network_id(), 'active_sitewide_plugins', [] );
				if ( ! isset( $owner_plugins[ plugin_basename( SITEFORT_PLUGIN_FILE ) ] ) ) {
					wp_die( esc_html__( 'Activate SiteFort on the primary WordPress network first. It owns the shared security workers and cloud connection.', 'sitefort' ) );
				}
			}
			try {
				self::adopt_network_storage( 'network_activation' );
			} catch ( \RuntimeException $error ) {
				wp_die( esc_html( $error->getMessage() ) );
			}
			return;
		}

		self::provision_current_site( 'activation' );
		self::schedule_cloudflare_reconcile_if_enabled();
	}

	/** Upgrade already-active networks without requiring deactivation/reactivation. */
	public static function maybe_upgrade_network_installation(): void {
		if ( ! is_multisite() || InstallationScope::is_network_installation() || self::$upgrade_checked ) {
			return;
		}
		self::$upgrade_checked = true;
		$plugins = get_network_option( get_main_network_id(), 'active_sitewide_plugins', [] );
		if ( ! isset( $plugins[ plugin_basename( SITEFORT_PLUGIN_FILE ) ] ) ) {
			return;
		}
		$state = get_blog_option( InstallationScope::owner_blog_id(), self::UPGRADE_STATE_OPTION, [] );
		if ( is_array( $state ) && (int) ( $state['retry_at'] ?? 0 ) > time() ) {
			return;
		}
		try {
			self::adopt_network_storage( 'network_upgrade' );
		} catch ( \RuntimeException $error ) {
			InstallationScope::invalidate_option_cache( 'sitefort_multisite_schema' );
			if ( InstallationScope::is_network_installation() ) {
				return;
			}
			update_blog_option( InstallationScope::owner_blog_id(), self::UPGRADE_STATE_OPTION, [
				'status' => 'blocked', 'message' => $error->getMessage(), 'retry_at' => time() + MINUTE_IN_SECONDS,
			] );
		}
	}

	private static function adopt_network_storage( string $runner ): void {
		InstallationScope::provision_shared( static function () use ( $runner ): void {
			global $wpdb;
			$lock = 'sf_adopt_' . substr( hash( 'sha256', DB_NAME . '|' . $wpdb->base_prefix ), 0, 48 );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Named lock serializes the one-time storage adoption.
			if ( '1' !== (string) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 2)', $lock ) ) ) {
				throw new \RuntimeException( esc_html__( 'Another request is upgrading SiteFort storage. Existing per-site protection remains active; retry shortly.', 'sitefort' ) );
			}
			try {
				InstallationScope::invalidate_option_cache( 'sitefort_multisite_schema' );
				if ( 'network_upgrade' === $runner && InstallationScope::is_network_installation() ) {
					return;
				}
				$legacy_sites = self::assert_adoptable_storage();
				$previous = InstallationScope::get_option( self::LEGACY_SITES_OPTION, [] );
				$legacy_sites = array_values( array_unique( array_merge( (array) $previous, $legacy_sites ) ) );
				if ( ! InstallationScope::update_option( self::LEGACY_SITES_OPTION, $legacy_sites, false )
					&& InstallationScope::get_option( self::LEGACY_SITES_OPTION ) !== $legacy_sites ) {
					throw new \RuntimeException( esc_html__( 'SiteFort could not save its legacy storage inventory. Existing data has been preserved.', 'sitefort' ) );
				}
				if ( ! InstallationScope::get_option( 'sitefort_installation_id' ) ) {
					InstallationScope::add_option( 'sitefort_installation_id', wp_generate_uuid4(), '', false );
				}
				self::provision_current_site( $runner );
				self::schedule_cloudflare_reconcile_if_enabled();
				InstallationScope::update_option( 'sitefort_multisite_schema', 1, false );
				if ( ! InstallationScope::is_network_installation() ) {
					throw new \RuntimeException( esc_html__( 'SiteFort could not confirm its shared storage upgrade. Existing data has been preserved.', 'sitefort' ) );
				}
				InstallationScope::update_option( self::UPGRADE_STATE_OPTION, [ 'status' => 'ready', 'completed_at' => time() ], false );
			} finally {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Releases the adoption lock.
				$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );
			}
		} );
		InstallationScope::use_shared_storage();
	}

	/**
	 * Deactivation clears the Cloudflare edge rule; reactivation restores it.
	 */
	private static function schedule_cloudflare_reconcile_if_enabled(): void {
		if ( ! class_exists( '\SiteFort\Includes\SettingsStore' ) ) {
			return;
		}

		try {
			$cloudflare = \SiteFort\Includes\SettingsStore::get( \SiteFort\Includes\SettingsStore::COL_CLOUDFLARE, [] );
		} catch ( \Throwable $e ) {
			return;
		}

		if ( ! is_array( $cloudflare ) || empty( $cloudflare['enabled'] ) ) {
			return;
		}

		if ( ! InstallationScope::wp_next_scheduled( 'sitefort_cf_reconcile' ) ) {
			InstallationScope::wp_schedule_single_event( time() + 30, 'sitefort_cf_reconcile' );
		}
	}

	/**
	 * Persist the default hardening baseline before the first manual save.
	 */
	private static function seed_hardening_defaults(): void {
		$defaults = Hardening::get_default_settings();
		$stored   = SettingsStore::get( SettingsStore::COL_HARDENING );
		$stored   = is_array( $stored ) ? $stored : [];
		$merged   = wp_parse_args( $stored, $defaults );

		if ( $merged !== $stored ) {
			SettingsStore::save( SettingsStore::COL_HARDENING, $merged );
		}
	}

	/** Stop shared workers when the last active network deactivates SiteFort. */
	public static function deactivate( bool $network_wide = false ) {
		if ( is_multisite() ) {
			global $wpdb;
			$plugin = plugin_basename( SITEFORT_PLUGIN_FILE );
			$needle = '%' . $wpdb->esc_like( 's:' . strlen( $plugin ) . ':"' . $plugin . '";' ) . '%';
			// Another network still enforces the shared policy; keep its storage and schedules.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Live activation state across networks; no API covers other networks.
			$other_active = $wpdb->get_var( $wpdb->prepare( "SELECT meta_id FROM {$wpdb->sitemeta} WHERE meta_key = 'active_sitewide_plugins' AND site_id <> %d AND meta_value LIKE %s LIMIT 1", get_current_network_id(), $needle ) );
			if ( (int) get_current_network_id() === (int) get_main_network_id() && ( $other_active || $wpdb->last_error !== '' ) ) {
				wp_die( esc_html__( 'Deactivate SiteFort on the secondary networks first. The primary network runs the shared scans, cloud sync and maintenance workers.', 'sitefort' ) );
			}
			if ( $other_active ) {
				return;
			}
		}
		InstallationScope::on_owner( static function (): void { self::deactivate_shared(); } );
	}

	private static function deactivate_shared(): void {
		// Fire notification before cleanup (modules are loaded via plugins_loaded).
		do_action( 'sitefort_plugin_deactivating' );

		// Deactivated SiteFort must not keep visitors blocked at the edge.
		if ( class_exists( '\SiteFort\Modules\Cloudflare\Manager' ) ) {
			( new \SiteFort\Modules\Cloudflare\Manager() )->clear_edge_enforcement();
		}

		if ( class_exists( '\SiteFort\Modules\Scanner\Queue\ScanCron' ) ) {
			\SiteFort\Modules\Scanner\Queue\ScanCron::cleanup();
		}

		foreach ( self::scheduled_hooks() as $hook ) {
			self::clear_scheduled_hook_everywhere( $hook );
		}
		\SiteFort\Modules\Cloud\Services\PeriodicSync::clear_schedule_cache();

		// Remove the auto_prepend_file WAF hook before the plugin is deleted.
		if ( class_exists( '\SiteFort\Modules\Firewall\ExtendedProtection\Manager' ) ) {
			\SiteFort\Modules\Firewall\ExtendedProtection\Manager::uninstall( true );
		}

		// Remove server config rules (.htaccess markers / nginx conf).
		\SiteFort\Includes\ServerConfigWriter::remove();

		// Remove wp-config.php rules that are explicitly managed by Hardening.
		if ( class_exists( '\SiteFort\Modules\Hardening\Hardening' ) ) {
			\SiteFort\Modules\Hardening\Hardening::remove_wp_config_rules_on_deactivation();
		}

		// Flush rewrite rules
		flush_rewrite_rules();
	}

	/**
	 * Provision the current site with plugin-owned schema and default posture.
	 */
	private static function provision_current_site( string $runner ): void {
		self::$provision_failures = [];
		self::ensure_runtime_directories();
		\SiteFort\Modules\Firewall\Firewall::invalidate_runtime_assets_reconcile_cache();

		self::create_queue_table();
		self::create_task_queue_table();
		self::create_audit_table();
		self::create_scan_status_table();
		self::create_settings_table();
		self::create_request_nonces_table();

		self::create_file_states_table();
		self::create_cloud_jobs_table();
		self::create_file_index_table();

		\SiteFort\Modules\Scanner\Schema\IssueStoreSchema::ensure();
		self::create_reputation_table();
		\SiteFort\Modules\Scanner\Repository\QuarantineRepository::ensure_table();

		self::create_two_factor_table();
		self::create_two_factor_recovery_codes_table();
		self::create_two_factor_sessions_table();
		self::create_login_attempts_table();
		self::create_captcha_stats_table();
		self::create_rate_limits_table();
		self::create_vpatch_counts_table();
		self::ensure_command_queue_table_schema();
		self::ensure_outbound_events_table_schema();
		self::ensure_firewall_events_table_schema();

		\SiteFort\Includes\SettingsStore::maybe_migrate();
		self::seed_hardening_defaults();
		\SiteFort\Modules\Firewall\FirewallLogger::reset_table_state();

		$migrated = \SiteFort\Core\Database\MigrationManager::run_migrations( $runner );
		if ( is_multisite() && ( ! $migrated || self::$provision_failures ) ) {
			throw new \RuntimeException( esc_html__( 'SiteFort could not finish creating its shared security storage. Check database permissions and retry network activation. Existing data has been preserved.', 'sitefort' ) );
		}

		$hardening = Hardening::get_saved_settings();
		if ( ! empty( $hardening['rename_login_url_enabled'] ) ) {
			flush_rewrite_rules();
		}
	}

	private static function apply_table_schema( string $table_name, string $sql ): bool {
		global $wpdb;

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		dbDelta( $sql );
		SchemaInspector::flush_cache( $table_name );

		if ( SchemaInspector::table_exists( $table_name ) ) {
			$ready = SchemaInspector::ensure_table_uses_innodb( $table_name );
			if ( ! $ready ) {
				self::$provision_failures[ $table_name ] = true;
			}
			return $ready;
		}

		sitefort_log(
			'[SiteFort] Table provisioning failed for '
			. $table_name
			. ( $wpdb->last_error !== '' ? ': ' . sanitize_text_field( $wpdb->last_error ) : '' )
		);
		self::$provision_failures[ $table_name ] = true;

		return false;
	}

	/**
	 * The main site's storage becomes the installation's. Subsite tables left by
	 * older releases are ignored unless they hold a connection or enrollments.
	 */
	private static function assert_adoptable_storage(): array {
		if ( InstallationScope::is_network_installation() ) {
			return [];
		}
		global $wpdb;
		$base = (string) $wpdb->base_prefix;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- One-time inventory of legacy per-site tables during activation.
		$tables = $wpdb->get_col( $wpdb->prepare( 'SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME LIKE %s', $wpdb->esc_like( $base ) . '%sitefort_%' ) );
		if ( $wpdb->last_error !== '' ) {
			throw new \RuntimeException( esc_html__( 'SiteFort could not inspect existing site storage. Check database permissions and retry network activation.', 'sitefort' ) );
		}
		$conflicts = [];
		$legacy_sites = [];
		foreach ( (array) $tables as $table ) {
			// Other base prefixes, such as Plugin Check's pc_ tables, never match.
			if ( ! preg_match( '/^' . preg_quote( $base, '/' ) . '([0-9]+)_sitefort_([a-z0-9_]+)$/D', (string) $table, $match )
				|| ! in_array( $match[2], self::TABLE_SUFFIXES, true ) ) {
				continue;
			}
			$legacy_sites[ (int) $match[1] ] = true;
			if ( ! in_array( $match[2], [ 'settings', 'two_factor' ], true ) ) {
				continue;
			}
			$identifier = SchemaInspector::table_identifier( (string) $table );
			if ( 'settings' === $match[2] ) {
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Validated plugin table identifier.
				$cloud = json_decode( (string) $wpdb->get_var( "SELECT cloud_settings FROM {$identifier} WHERE id = 1" ), true );
				$held = is_array( $cloud ) && ( ! empty( $cloud['site_token_enc'] ) || ! empty( $cloud['site_secret_enc'] ) || ! empty( $cloud['license_key'] ) );
			} else {
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Validated plugin table identifier.
				$held = (bool) $wpdb->get_var( "SELECT 1 FROM {$identifier} WHERE is_enabled = 1 AND confirmed_at IS NOT NULL LIMIT 1" );
			}
			if ( $wpdb->last_error !== '' ) {
				throw new \RuntimeException( esc_html__( 'SiteFort could not inspect existing site storage. Check database permissions and retry network activation.', 'sitefort' ) );
			}
			if ( $held ) {
				$conflicts[ (int) $match[1] ] = true;
			}
		}
		if ( $conflicts ) {
			throw new \RuntimeException( esc_html( sprintf(
				/* translators: %s: comma-separated site IDs. */
				_n(
					'Site %s has its own SiteFort connection or two-factor enrollments from an earlier per-site setup. Contact SiteFort support to migrate it before network activation. No data has been changed.',
					'Sites %s have their own SiteFort connection or two-factor enrollments from an earlier per-site setup. Contact SiteFort support to migrate them before network activation. No data has been changed.',
					count( $conflicts ),
					'sitefort'
				),
				implode( ', ', array_keys( $conflicts ) )
			) ) );
		}
		return array_keys( $legacy_sites );
	}

	/**
	 * Create the scan queue table.
	 */
	private static function create_queue_table() {
		global $wpdb;

		$table_name = InstallationScope::table_prefix() . 'sitefort_scan_queue';
		$charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

		$sql = "CREATE TABLE $table_name (
			id bigint(20) NOT NULL AUTO_INCREMENT,
			job_id varchar(64) NOT NULL,
			scan_type varchar(50) NOT NULL,
			source varchar(20) DEFAULT 'local',
			status varchar(20) NOT NULL,
			processed_count int(11) DEFAULT 0,
			total_count int(11) DEFAULT 0,
			cloud_stats longtext DEFAULT NULL,
			component_status longtext DEFAULT NULL,
			cloud_error_count int(10) UNSIGNED DEFAULT 0,
			malware_signature_version varchar(20) DEFAULT NULL COMMENT 'Current signature version for this scan',
			next_run_at int(11) DEFAULT 0,
			last_dispatch_at int(11) DEFAULT 0,
			task_runner_lease_token varchar(64) DEFAULT '',
			task_runner_lease_until int(11) NOT NULL DEFAULT 0,
			last_ping int(11) DEFAULT 0,
			created_at int(11) NOT NULL,
			updated_at int(11) NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY job_id (job_id),
			KEY status (status),
			KEY created_at (created_at),
			KEY idx_runtime_cleanup (status, updated_at, job_id)
		) $charset_collate;";

		self::apply_table_schema( $table_name, $sql );
	}

	/**
	 * Create the durable scanner task queue table.
	 */
	private static function create_task_queue_table() {
		global $wpdb;

		$table_name = InstallationScope::table_prefix() . 'sitefort_task_queue';
		$charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

		$sql = "CREATE TABLE $table_name (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			scan_id varchar(64) NOT NULL,
			task_type varchar(40) NOT NULL,
			status varchar(20) NOT NULL DEFAULT 'pending',
			payload longtext DEFAULT NULL,
			result longtext DEFAULT NULL,
			available_at int(11) NOT NULL DEFAULT 0,
			lease_until int(11) NOT NULL DEFAULT 0,
			attempts tinyint unsigned NOT NULL DEFAULT 0,
			max_attempts tinyint unsigned NOT NULL DEFAULT 5,
			priority tinyint unsigned NOT NULL DEFAULT 100,
			created_at int(11) NOT NULL,
			updated_at int(11) NOT NULL,
			dedupe_key varchar(64) DEFAULT NULL,
			PRIMARY KEY  (id),
			KEY idx_claim (scan_id, status, available_at, priority),
			KEY idx_scan_type (scan_id, task_type, status),
			KEY idx_lease (status, lease_until),
			KEY idx_runtime_cleanup (updated_at, scan_id),
			UNIQUE KEY idx_dedupe (scan_id, dedupe_key)
		) $charset_collate;";

		self::apply_table_schema( $table_name, $sql );
	}

	/**
	 * Create the durable, scanner-independent outbound event table.
	 */
	private static function create_outbound_events_table(): void {
		global $wpdb;

		$table_name      = InstallationScope::table_prefix() . 'sitefort_outbound_events';
		$charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

		$sql = "CREATE TABLE $table_name (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			destination varchar(16) NOT NULL,
			event_id varchar(36) NOT NULL,
			event_type varchar(64) NOT NULL,
			event_data longtext NOT NULL,
			payload_bytes int unsigned NOT NULL DEFAULT 0,
			status varchar(16) NOT NULL DEFAULT 'pending',
			priority tinyint unsigned NOT NULL DEFAULT 100,
			attempts smallint unsigned NOT NULL DEFAULT 0,
			max_attempts smallint unsigned NOT NULL DEFAULT 8,
			available_at bigint(20) unsigned NOT NULL DEFAULT 0,
			lease_token varchar(64) NOT NULL DEFAULT '',
			lease_until bigint(20) unsigned NOT NULL DEFAULT 0,
			last_error text DEFAULT NULL,
			last_http_code smallint unsigned NOT NULL DEFAULT 0,
			created_at bigint(20) unsigned NOT NULL,
			updated_at bigint(20) unsigned NOT NULL,
			sent_at bigint(20) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (id),
			UNIQUE KEY destination_event (destination, event_id),
			KEY idx_claim (destination, status, available_at, priority, id),
			KEY idx_capacity (destination, status, payload_bytes),
			KEY idx_lease (status, lease_until),
			KEY idx_cleanup (status, updated_at)
		) $charset_collate;";

		self::apply_table_schema( $table_name, $sql );
		if ( SchemaInspector::has_columns( $table_name, [ 'payload_bytes' ] ) ) {
			$table = SchemaInspector::table_identifier( $table_name );
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Validated plugin table identifier.
			$wpdb->query( "UPDATE {$table} SET payload_bytes = OCTET_LENGTH(event_data) WHERE payload_bytes = 0" );
		}
	}

	/**
	 * Create the audit log table.
	 */
	private static function create_audit_table() {
		global $wpdb;

		$table_name       = InstallationScope::table_prefix() . 'sitefort_audit_log';
		$charset_collate  = SchemaInspector::validated_charset_collate( $wpdb );

		$sql = "CREATE TABLE $table_name (
			id bigint(20) NOT NULL AUTO_INCREMENT,
			event varchar(50) NOT NULL,
			message text NOT NULL,
			user_id bigint(20) NOT NULL DEFAULT 0,
			ip_address varchar(45) NOT NULL DEFAULT '',
			level varchar(20) NOT NULL DEFAULT 'info',
			category varchar(32) NOT NULL DEFAULT 'general',
			meta longtext NOT NULL,
			created_at int(11) DEFAULT 0 NOT NULL,
			PRIMARY KEY  (id),
			KEY event (event),
			KEY user_id (user_id),
			KEY created_at (created_at),
			KEY category (category)
		) $charset_collate;";

		self::apply_table_schema( $table_name, $sql );
	}

	/**
	 * Create the transient file-state table used during a scan run.
	 */
	private static function create_file_states_table() {
		global $wpdb;

		$table_name      = InstallationScope::table_prefix() . 'sitefort_file_states';
		$charset_collate = SchemaInspector::validated_charset_collate( $wpdb );
		$scan_file_unique_key = SchemaInspector::table_exists( $table_name )
			? ''
			: ",
			UNIQUE KEY uk_scan_file (scan_id, file_path_hash)";

		$sql = "CREATE TABLE $table_name (
			id bigint(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			scan_id varchar(64) NOT NULL COMMENT 'scan_xxx UUID from scan_queue',
			file_path varchar(512) NOT NULL COMMENT 'Relative path from ABSPATH',
			file_path_hash char(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '' COMMENT 'SHA-256 of relative path for portable uniqueness',
			file_hash varchar(64) DEFAULT NULL COMMENT 'SHA-256 hash',
			file_size bigint(20) UNSIGNED DEFAULT NULL,
			state varchar(32) NOT NULL DEFAULT 'discovered',
			file_type varchar(32) NOT NULL,
			component_slug varchar(191) DEFAULT NULL COMMENT 'Plugin/theme/core slug captured with the file hash',
			component_version varchar(100) DEFAULT NULL COMMENT 'Component version captured with the file hash',
			component_locale varchar(20) DEFAULT NULL COMMENT 'Core locale captured with the file hash',
			file_mtime_at_hash int(10) UNSIGNED DEFAULT NULL COMMENT 'File modification time captured with the file hash',
			cloud_job_id varchar(64) DEFAULT NULL COMMENT 'Intel Engine job ID',
			upload_attempt int(10) UNSIGNED DEFAULT 0,
			hash_status varchar(32) DEFAULT 'unknown' COMMENT 'Cloud hash check result',
			scanned_with_signature varchar(20) DEFAULT NULL COMMENT 'Malware signature version',
			error_code varchar(32) DEFAULT NULL,
			error_message text DEFAULT NULL,
			scan_result longtext DEFAULT NULL COMMENT 'Serialized scan result payload (optional)',
			skip_reason varchar(50) DEFAULT NULL COMMENT 'Reason file was skipped (e.g. credit_exhausted)',
			created_at int(10) UNSIGNED NOT NULL,
			updated_at int(10) UNSIGNED NOT NULL,
			available_at int(10) UNSIGNED NOT NULL DEFAULT 0 COMMENT 'Earliest time a deferred file-state row may be processed',
			PRIMARY KEY  (id),
			KEY idx_scan_state_created (scan_id, state, created_at),
			KEY idx_scan_state_available (scan_id, state, available_at, created_at),
			KEY idx_scan_state_manifest_wait (scan_id, state, error_code, available_at),
			KEY idx_scan_state_upload_ready (scan_id, state, upload_attempt, updated_at, created_at),
			KEY idx_scan_created (scan_id, created_at),
			KEY idx_scan_skip_reason (scan_id, skip_reason),
			KEY idx_runtime_cleanup (updated_at, scan_id),
			KEY idx_file_path (file_path(191)),
			KEY idx_cloud_job (cloud_job_id)$scan_file_unique_key
		) $charset_collate;";

		self::apply_table_schema( $table_name, $sql );
	}

	/**
	 * Create scan settings table for scanner configuration.
	 */
	private static function create_settings_table() {
		global $wpdb;

		$table_name = InstallationScope::table_prefix() . 'sitefort_settings';
		$charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

		// Activation and runtime provisioning use the same settings schema.
		$sql = \SiteFort\Includes\SettingsStore::settings_table_schema_sql( $table_name, $charset_collate );

		if ( self::apply_table_schema( $table_name, $sql ) ) {
			// Mark the schema current so the first post-activation request does not
			// re-run dbDelta on the table we just provisioned.
			\SiteFort\Includes\SettingsStore::mark_schema_current();
		}
	}

	/**
	 * Create targeted WAF runtime key-value storage.
	 */
	private static function create_waf_runtime_table(): void {
		global $wpdb;

		$table_name      = InstallationScope::table_prefix() . 'sitefort_waf_runtime';
		$charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

		$sql = "CREATE TABLE $table_name (
			runtime_key varchar(64) NOT NULL,
			payload longtext NULL,
			payload_hash char(64) NOT NULL DEFAULT '',
			updated_at int(10) unsigned NOT NULL,
			expires_at int(10) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (runtime_key),
			KEY idx_expires_at (expires_at)
		) $charset_collate;";

		self::apply_table_schema( $table_name, $sql );
	}

	/** Exploit Protection outcome counts per hour, rule revision and outcome, until reported. */
	private static function create_vpatch_counts_table(): void {
		global $wpdb;

		$table_name      = InstallationScope::table_prefix() . 'sitefort_vpatch_counts';
		$charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

		$sql = "CREATE TABLE $table_name (
			hour int(10) unsigned NOT NULL,
			rule_ref varchar(64) NOT NULL,
			outcome varchar(20) NOT NULL,
			n int(10) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (hour,rule_ref,outcome)
		) $charset_collate;";

		self::apply_table_schema( $table_name, $sql );
	}

	/**
	 * Create request nonce table for inbound C2 replay protection.
	 */
	private static function create_request_nonces_table() {
		global $wpdb;

		$table_name = InstallationScope::table_prefix() . 'sitefort_request_nonces';
		$charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

		$sql = "CREATE TABLE $table_name (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			site_token varchar(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
			nonce varchar(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
			request_id varchar(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
			created_at int(10) unsigned NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY uk_site_nonce (site_token, nonce),
			UNIQUE KEY uk_site_request (site_token, request_id),
			KEY idx_created (created_at)
		) $charset_collate;";

		self::apply_table_schema( $table_name, $sql );
	}

    /**
     * Create cloud_jobs table for tracking Intel Engine scan jobs (v2.1).
     */
    private static function create_cloud_jobs_table() {
        global $wpdb;

        $table_name = InstallationScope::table_prefix() . 'sitefort_cloud_jobs';
        $charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

        $sql = "CREATE TABLE $table_name (
            id bigint(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            job_id varchar(64) NOT NULL,
            scan_id varchar(64) NOT NULL,
            status varchar(32) NOT NULL DEFAULT 'queued',
            error_message text DEFAULT NULL,
            retry_count int(10) UNSIGNED DEFAULT 0,
            max_retries int(10) UNSIGNED DEFAULT 3,
            created_at int(10) UNSIGNED NOT NULL,
            submitted_at int(10) UNSIGNED DEFAULT NULL,
            completed_at int(10) UNSIGNED DEFAULT NULL,
            timeout_at int(10) UNSIGNED DEFAULT NULL,
            last_poll_at int(10) UNSIGNED DEFAULT NULL,
            PRIMARY KEY  (id),
            UNIQUE KEY uk_job_id (job_id),
            KEY idx_scan_id (scan_id),
            KEY idx_scan_status (scan_id, status),
            KEY idx_status (status),
            KEY idx_timeout (timeout_at),
            KEY idx_runtime_cleanup (created_at, scan_id)
        ) $charset_collate;";

        self::apply_table_schema( $table_name, $sql );
    }

    /**
     * Create scan_status table for logging scan activity.
     */
    private static function create_scan_status_table() {
        global $wpdb;

        $table_name = InstallationScope::table_prefix() . 'sitefort_scan_status';
        $charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

        $sql = "CREATE TABLE $table_name (
            id bigint(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            scan_id varchar(64) NOT NULL,
            ctime varchar(20) NOT NULL COMMENT 'Microtime with decimal precision',
            level int(10) UNSIGNED DEFAULT 1 COMMENT '1=info, 2=warning, 3=error',
            type varchar(32) NOT NULL DEFAULT 'info',
            message text NOT NULL,
            created_at int(10) UNSIGNED DEFAULT 0 NOT NULL,
            PRIMARY KEY  (id),
            KEY idx_scan_id (scan_id),
            KEY idx_ctime (ctime),
            KEY idx_level (level)
        ) $charset_collate;";

        self::apply_table_schema( $table_name, $sql );
    }

    /**
     * Create the two-factor authentication table.
     */
    private static function create_two_factor_table() {
        global $wpdb;

        $table_name = InstallationScope::table_prefix() . 'sitefort_two_factor';
        $charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

        $sql = "CREATE TABLE $table_name (
            user_id bigint(20) UNSIGNED NOT NULL,
            totp_secret text DEFAULT NULL,
            setup_email_code_hash varchar(255) DEFAULT NULL,
            setup_email_context varchar(10) DEFAULT NULL,
            setup_email_attempts int(10) UNSIGNED NOT NULL DEFAULT 0,
            setup_email_sent_at int(10) UNSIGNED DEFAULT NULL,
            setup_email_delivered tinyint(1) NOT NULL DEFAULT 0,
            method varchar(10) NOT NULL DEFAULT 'totp',
            is_enabled tinyint(1) NOT NULL DEFAULT 0,
            confirmed_at int(10) UNSIGNED DEFAULT NULL,
            last_used_at int(10) UNSIGNED DEFAULT NULL,
            remember_token varchar(64) DEFAULT NULL,
            remember_expires int(10) UNSIGNED DEFAULT NULL,
            pending_method varchar(10) DEFAULT NULL,
            pending_id varchar(64) DEFAULT NULL,
            pending_totp_secret text DEFAULT NULL,
            pending_started_at int(10) UNSIGNED DEFAULT NULL,
            created_at int(10) UNSIGNED NOT NULL,
            updated_at int(10) UNSIGNED NOT NULL,
            PRIMARY KEY (user_id)
        ) $charset_collate;";

        self::apply_table_schema( $table_name, $sql );
    }

    /**
     * Create the hashed recovery-code table for 2FA.
     */
    private static function create_two_factor_recovery_codes_table() {
        global $wpdb;

        $table_name = InstallationScope::table_prefix() . 'sitefort_two_factor_recovery_codes';
        $charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

        $sql = "CREATE TABLE $table_name (
            id bigint(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            user_id bigint(20) UNSIGNED NOT NULL,
            code_hash varchar(255) NOT NULL,
            batch_id varchar(36) NOT NULL,
            created_at int(10) UNSIGNED NOT NULL,
            used_at int(10) UNSIGNED DEFAULT NULL,
            PRIMARY KEY (id),
            KEY idx_user_active (user_id, used_at),
            KEY idx_batch_id (batch_id)
        ) $charset_collate;";

        self::apply_table_schema( $table_name, $sql );
    }

    /**
     * Create the DB-backed ordered pre-auth challenge table.
     */
    private static function create_two_factor_sessions_table() {
        global $wpdb;

        $table_name = InstallationScope::table_prefix() . 'sitefort_two_factor_sessions';
        $charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

        $sql = "CREATE TABLE $table_name (
            id bigint(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            token_hash varchar(64) NOT NULL,
            user_id bigint(20) UNSIGNED NOT NULL,
            method varchar(12) NOT NULL,
            notice_code varchar(40) NOT NULL DEFAULT '',
            redirect_to text DEFAULT NULL,
            remember tinyint(1) NOT NULL DEFAULT 0,
            fail_count int(10) UNSIGNED NOT NULL DEFAULT 0,
            email_code_hash varchar(255) DEFAULT NULL,
            email_attempts int(10) UNSIGNED NOT NULL DEFAULT 0,
            email_sent_at int(10) UNSIGNED DEFAULT NULL,
            email_delivered tinyint(1) NOT NULL DEFAULT 0,
            steps_json text DEFAULT NULL,
            completed_json text DEFAULT NULL,
            current_step varchar(32) NOT NULL DEFAULT '',
            source varchar(24) NOT NULL DEFAULT 'core',
            context_json longtext DEFAULT NULL,
            browser_hash varchar(64) NOT NULL DEFAULT '',
            status varchar(16) NOT NULL DEFAULT 'pending',
            password_reason varchar(40) NOT NULL DEFAULT '',
            secure_cookie tinyint(1) NOT NULL DEFAULT 0,
            interim tinyint(1) NOT NULL DEFAULT 0,
            reauth tinyint(1) NOT NULL DEFAULT 0,
            expires_at int(10) UNSIGNED NOT NULL,
            created_at int(10) UNSIGNED NOT NULL,
            updated_at int(10) UNSIGNED NOT NULL,
            PRIMARY KEY (id),
            UNIQUE KEY uk_token_hash (token_hash),
            KEY idx_expires_at (expires_at),
            KEY idx_user_id (user_id),
            KEY idx_status_expires (status, expires_at)
        ) $charset_collate;";

        self::apply_table_schema( $table_name, $sql );
    }

    /**
     * Create the login attempt counter table.
     *
     * Keeps failed-login counters in a plugin-owned table so lockout logic
     * remains correct on hosts that use persistent object caches.
     */
    private static function create_login_attempts_table() {
        global $wpdb;

        $table_name = InstallationScope::table_prefix() . 'sitefort_login_attempts';
        $charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

        $sql = "CREATE TABLE $table_name (
            id bigint(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            subject_type varchar(10) NOT NULL,
            subject_hash varchar(64) NOT NULL,
            first_attempt_at int(10) UNSIGNED NOT NULL,
            last_attempt_at int(10) UNSIGNED NOT NULL,
            attempt_count int(10) UNSIGNED NOT NULL DEFAULT 1,
            expires_at int(10) UNSIGNED NOT NULL,
            PRIMARY KEY (id),
            UNIQUE KEY uk_subject (subject_type, subject_hash),
            KEY idx_expires_at (expires_at),
            KEY idx_last_attempt_at (last_attempt_at)
        ) $charset_collate;";

        self::apply_table_schema( $table_name, $sql );
    }

	/** Create the bounded daily CAPTCHA aggregate table. */
	private static function create_captcha_stats_table(): void {
		global $wpdb;

		$table_name = InstallationScope::table_prefix() . 'sitefort_captcha_stats';
		$charset_collate = SchemaInspector::validated_charset_collate( $wpdb );
		$sql = "CREATE TABLE $table_name (
			id bigint(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			stat_date date NOT NULL,
			provider varchar(32) NOT NULL,
			surface varchar(32) NOT NULL,
			outcome varchar(32) NOT NULL,
			score_bucket tinyint(4) NOT NULL DEFAULT -1,
			event_count bigint(20) UNSIGNED NOT NULL DEFAULT 0,
			updated_at int(10) UNSIGNED NOT NULL,
			PRIMARY KEY (id),
			UNIQUE KEY uk_captcha_stat (stat_date, provider, surface, outcome, score_bucket),
			KEY idx_stat_date (stat_date)
		) $charset_collate;";

		self::apply_table_schema( $table_name, $sql );
	}

    /**
     * Create the rate limits table for sliding window counters.
     */
    private static function create_rate_limits_table() {
        global $wpdb;

        $table_name = InstallationScope::table_prefix() . 'sitefort_rate_limits';
        $charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

        $sql = "CREATE TABLE $table_name (
            id bigint(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            ip_hash varchar(64) NOT NULL,
            hit_type varchar(20) NOT NULL,
            minute_bucket int(10) UNSIGNED NOT NULL,
            hits int(10) UNSIGNED NOT NULL DEFAULT 1,
            PRIMARY KEY (id),
            UNIQUE KEY uk_ip_type_minute (ip_hash, hit_type, minute_bucket),
            KEY idx_bucket (minute_bucket)
        ) $charset_collate;";

        self::apply_table_schema( $table_name, $sql );
    }

    /**
     * Create the firewall events log table.
     *
     * Records every blocked request with full context for dashboard analytics,
     * live traffic feed, and security auditing. Provisioned during activation,
     * site initialization, and database migrations.
     */
    public static function create_firewall_events_table(): void {
        global $wpdb;

        $table           = InstallationScope::table_prefix() . 'sitefort_firewall_events';
        $charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

        $sql = "CREATE TABLE $table (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            event_time int(11) unsigned NOT NULL,
            ip_address varchar(45) NOT NULL DEFAULT '',
            request_uri varchar(500) NOT NULL DEFAULT '',
            http_method varchar(10) NOT NULL DEFAULT '',
            http_status smallint(5) unsigned NOT NULL DEFAULT 403,
            attack_type varchar(100) NOT NULL DEFAULT '',
            user_agent varchar(500) NOT NULL DEFAULT '',
            user_id bigint(20) unsigned NOT NULL DEFAULT 0,
            blog_id bigint(20) unsigned NOT NULL DEFAULT 1,
            rule_ref varchar(100) NOT NULL DEFAULT '',
            rule_flags tinyint(3) unsigned NOT NULL DEFAULT 0,
            rule_endpoint varchar(220) NOT NULL DEFAULT '',
            PRIMARY KEY  (id),
            KEY idx_event_time (event_time),
            KEY idx_ip_address (ip_address(20)),
            KEY idx_attack_type (attack_type(20)),
            KEY idx_ip_time (ip_address(20), event_time),
            KEY idx_blog_time (blog_id, event_time)
        ) $charset_collate;";

        self::apply_table_schema( $table, $sql );
    }

    /**
     * Create the data directory for WAF config, GeoIP database, etc.
     */
    private static function create_data_directory() {
        $data_dir = DataDirectoryProtection::get_data_dir_path();
        DataDirectoryProtection::ensure_local_protection( $data_dir );

        $geoip_dir = $data_dir . '/geoip';
        DataDirectoryProtection::ensure_local_protection( $geoip_dir );

        $logs_dir = $data_dir . '/logs';
        DataDirectoryProtection::ensure_local_protection( $logs_dir );

        $scan_logs_dir = $data_dir . '/scan-logs';
        DataDirectoryProtection::ensure_local_protection( $scan_logs_dir );

        $quarantine_dir = $data_dir . '/quarantine';
        DataDirectoryProtection::ensure_local_protection( $quarantine_dir );

        self::cleanup_retired_firewall_directory( $data_dir . '/firewall' );
    }

    /**
     * Remove the deprecated cloud firewall rules directory when it only
     * contains boilerplate protection files from older versions.
     */
    private static function cleanup_retired_firewall_directory( string $firewall_dir ): void {
        if ( ! is_dir( $firewall_dir ) ) {
            return;
        }

        $entries = @scandir( $firewall_dir );
        if ( ! is_array( $entries ) ) {
            return;
        }

        $entries = array_values(
            array_diff(
                $entries,
                [ '.', '..', '.htaccess', 'index.php' ]
            )
        );

        if ( ! empty( $entries ) ) {
            return;
        }

        $htaccess = trailingslashit( $firewall_dir ) . '.htaccess';
        $index    = trailingslashit( $firewall_dir ) . 'index.php';

        if ( is_file( $htaccess ) ) {
            wp_delete_file( $htaccess );
        }

        if ( is_file( $index ) ) {
            wp_delete_file( $index );
        }

        @rmdir( $firewall_dir ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
    }

    /**
     * Create file index table for persistent enumeration (v2.5).
     */
    private static function create_file_index_table() {
        global $wpdb;

        $table_name = InstallationScope::table_prefix() . 'sitefort_file_index';
        $charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

        $sql = "CREATE TABLE $table_name (
            scan_id varchar(64) NOT NULL,
            stack longtext DEFAULT NULL,
            total_files int(10) UNSIGNED NOT NULL DEFAULT 0,
            is_complete tinyint(1) NOT NULL DEFAULT 0,
            created_at int(10) UNSIGNED NOT NULL,
            updated_at int(10) UNSIGNED NOT NULL,
            PRIMARY KEY  (scan_id),
            KEY idx_complete (is_complete),
            KEY idx_updated (updated_at)
        ) $charset_collate;";

        self::apply_table_schema( $table_name, $sql );
    }

	private static function create_reputation_table(): void {
		global $wpdb;

		$table_name      = InstallationScope::table_prefix() . 'sitefort_reputation';
		$charset_collate = SchemaInspector::validated_charset_collate( $wpdb );

		$sql = "CREATE TABLE $table_name (
			id bigint(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			scan_id binary(32) NOT NULL,
			record_type char(1) NOT NULL,
			entity_key varchar(64) NOT NULL DEFAULT '',
			domain varchar(253) NOT NULL DEFAULT '',
			domain_hash binary(32) NOT NULL,
			severity varchar(10) NOT NULL DEFAULT '',
            candidates longtext NULL,
            finding longtext NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY record_unique (scan_id, record_type, entity_key, domain_hash),
			KEY domain_page (scan_id, record_type, domain_hash),
			KEY listed_domains (scan_id, record_type, severity, domain_hash),
			KEY scan_cleanup (scan_id, id)
		) $charset_collate;";

		self::apply_table_schema( $table_name, $sql );
	}

}
