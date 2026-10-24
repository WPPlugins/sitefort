<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Queue;

use SiteFort\Modules\Scanner\Service\ScannerMaintenanceService;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Migrates legacy watchdog schedules.
 */
class WatchdogService {

	private const LEGACY_HOOK = 'sitefort_scanner_watchdog';
	private const MIGRATION_OPTION = 'sitefort_scanner_scheduler_arch_version';
	private const MIGRATION_VERSION = 2;
	private const PROBE_TRANSIENT = 'sitefort_scanner_scheduler_legacy_probe';

	public static function init(): void {
		add_action( self::LEGACY_HOOK, [ __CLASS__, 'run' ] );

		if ( did_action( 'init' ) > 0 ) {
			self::reconcile_legacy_schedules();
			return;
		}

		add_action( 'init', [ __CLASS__, 'reconcile_legacy_schedules' ], 7 );
	}

	public static function run(): void {
		do_action( 'sitefort_watchdog_start' );

		$restarted = 0;
		$queue = ScanQueue::get();
		if ( is_array( $queue ) && in_array( (string) ( $queue['status'] ?? '' ), [ 'pending', 'running' ], true ) ) {
			$scan_id = (string) ( $queue['id'] ?? '' );
			if ( '' !== $scan_id && ScanCron::ensure_active_scan_ticker( $scan_id ) ) {
				if ( ! class_exists( TaskScheduler::class ) ) {
					require_once __DIR__ . '/TaskScheduler.php';
				}
				try {
					$restarted = TaskScheduler::ensure_progress( $scan_id );
				} catch ( \Throwable $e ) {
					sitefort_log( 'SiteFort legacy scanner recovery failed: ' . sanitize_text_field( $e->getMessage() ) );
				}
			}
		}

		self::load_maintenance_service();
		ScannerMaintenanceService::run();
		self::reconcile_legacy_schedules( true );
		add_action(
			'shutdown',
			static function(): void {
				self::reconcile_legacy_schedules( true );
			},
			PHP_INT_MAX
		);

		do_action( 'sitefort_watchdog_complete', [ 'worker_restarts' => $restarted ] );
	}

	/**
	 * Replace legacy schedules after their recovery coverage is active.
	 */
	public static function reconcile_legacy_schedules( bool $force = false ): void {
		if ( ! self::is_management_context() && ! $force ) {
			return;
		}

		$migrated = (int) InstallationScope::get_option( self::MIGRATION_OPTION, 0 ) >= self::MIGRATION_VERSION;
		if ( $migrated && ! $force && InstallationScope::get_transient( self::PROBE_TRANSIENT ) ) {
			return;
		}
		InstallationScope::set_transient( self::PROBE_TRANSIENT, 1, DAY_IN_SECONDS );

		self::load_maintenance_service();
		if ( ! ScannerMaintenanceService::ensure_scheduled() ) {
			return;
		}

		$queue = ScanQueue::get();
		if ( is_array( $queue ) && in_array( (string) ( $queue['status'] ?? '' ), [ 'pending', 'running' ], true ) ) {
			$active_scan_id = (string) ( $queue['id'] ?? '' );
			if ( '' === $active_scan_id || ! ScanCron::ensure_active_scan_ticker( $active_scan_id ) ) {
				return;
			}
		}

		if ( ! class_exists( ScannerScheduleManager::class ) ) {
			require_once __DIR__ . '/ScannerScheduleManager.php';
		}

		$legacy_ticker_cleared = ScanCron::clear_legacy_ticker();
		$watchdog_cleared = ScannerScheduleManager::clear_all_variants( self::LEGACY_HOOK );
		if ( ! $legacy_ticker_cleared || ! $watchdog_cleared ) {
			return;
		}

		if ( ScannerScheduleManager::wp_has_any_variant( self::LEGACY_HOOK ) ) {
			return;
		}

		InstallationScope::update_option( self::MIGRATION_OPTION, self::MIGRATION_VERSION, false );
	}

	private static function load_maintenance_service(): void {
		if ( ! class_exists( ScannerMaintenanceService::class ) ) {
			require_once dirname( __DIR__ ) . '/Service/ScannerMaintenanceService.php';
		}
	}

	private static function is_management_context(): bool {
		return is_admin()
			|| wp_doing_cron()
			|| ( defined( 'WP_CLI' ) && WP_CLI );
	}
}
