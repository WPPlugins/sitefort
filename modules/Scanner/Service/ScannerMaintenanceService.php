<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Service;

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Modules\Scanner\Queue\ScanCron;
use SiteFort\Modules\Scanner\Queue\ScannerScheduleManager;
use SiteFort\Modules\Scanner\Queue\TaskScheduler;
use SiteFort\Modules\Scanner\Repository\CloudJobRepository;
use SiteFort\Modules\Scanner\Repository\FileIndexRepository;
use SiteFort\Modules\Scanner\Repository\FileStateRepository;
use SiteFort\Modules\Scanner\Repository\VerdictCacheRepository;
use SiteFort\Modules\Scanner\Repository\ReputationRepository;
use SiteFort\Modules\Scanner\Repository\TaskQueueRepository;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Bounded retention for scanner runtime state.
 */
final class ScannerMaintenanceService {

	public const HOOK = 'sitefort_scanner_maintenance';
	public const GROUP = 'sitefort_scanner';

	private const LAST_RUN_OPTION = 'sitefort_last_scan_cleanup';
	private const LOCK_OPTION = 'sitefort_scanner_maintenance_lock';
	private const RETENTION_DAYS = 7;
	private const BATCH_SIZE = 50;
	private const LOCK_SECONDS = 5 * MINUTE_IN_SECONDS;
	private const POST_SCAN_MODE = 'post_scan';
	private const PURGE_BATCH_ROWS = 2000;
	private const PURGE_SECONDS = 10.0;
	private const SEAL_NS = 8000000000;

	/** @var string */
	private static $lock_token = '';

	public static function init(): void {
		add_action( self::HOOK, [ __CLASS__, 'run' ], 10, 1 );

		if ( did_action( 'init' ) > 0 ) {
			self::reconcile_schedule();
			return;
		}

		add_action( 'init', [ __CLASS__, 'reconcile_schedule' ], 6 );
	}

	public static function reconcile_schedule(): void {
		if ( ! self::is_management_context() ) {
			return;
		}

		self::ensure_scheduled();
	}

	public static function ensure_scheduled(): bool {
		self::load_scheduler();

		return ScannerScheduleManager::ensure_recurring(
			self::HOOK,
			[],
			time() + 5 * MINUTE_IN_SECONDS,
			DAY_IN_SECONDS,
			'daily',
			self::GROUP
		);
	}

	/**
	 * Run scheduled maintenance or a bounded continuation.
	 *
	 * @param string $mode Empty for the daily recurrence, continuation or post_scan otherwise.
	 */
	public static function run( $mode = '' ): void {
		$mode = sanitize_key( (string) $mode );
		if ( self::POST_SCAN_MODE === $mode ) {
			self::run_post_scan_purge();
			return;
		}
		if ( 'continuation' !== $mode ) {
			$last_run = (int) InstallationScope::get_option( self::LAST_RUN_OPTION, 0 );
			if ( $last_run > 0 && ( time() - $last_run ) < DAY_IN_SECONDS ) {
				return;
			}
		}

		if ( ! self::acquire_lock() ) {
			return;
		}

		try {
			$result = self::perform_batch( self::RETENTION_DAYS, self::BATCH_SIZE );
			if ( $result['hash_cleaned'] > 0 || $result['scans_cleaned'] > 0 ) {
				sitefort_log(
					sprintf(
						'SiteFort scanner maintenance removed %d runtime scan(s) and %d expired hash-cache row(s).',
						$result['scans_cleaned'],
						$result['hash_cleaned']
					)
				);
			}

			if ( $result['has_more'] ) {
				self::schedule_continuation();
			} elseif ( 0 === $result['failures'] ) {
				InstallationScope::update_option( self::LAST_RUN_OPTION, time(), false );
			}
		} finally {
			self::release_lock();
		}
	}

	/**
	 * @return array{scans_cleaned:int,hash_cleaned:int,failures:int,has_more:bool}
	 */
	private static function perform_batch( int $days_old, int $limit ): array {
		$hash_cleaned = self::cleanup_hash_cache();
		$failures     = $hash_cleaned < 0 ? 1 : 0;
		$hash_cleaned = max( 0, $hash_cleaned );
		$candidates   = self::find_candidates( $days_old, $limit );

		if ( null === $candidates ) {
			return [
				'scans_cleaned' => 0,
				'hash_cleaned'  => $hash_cleaned,
				'failures'      => $failures + 1,
				'has_more'      => false,
			];
		}

		$cleaned = 0;
		$attempted = 0;
		$started = microtime( true );
		foreach ( $candidates as $scan_id ) {
			if ( ( microtime( true ) - $started ) >= 12.0 ) {
				break;
			}

			$attempted++;
			if ( self::delete_runtime_scan( $scan_id ) ) {
				$cleaned++;
			} else {
				$failures++;
			}
		}

		if ( $cleaned > 0 ) {
			do_action( 'sitefort_old_scans_cleaned', $cleaned, $days_old );
		}
		$orphans_swept = self::sweep_reputation_orphans();
		if ( null === $orphans_swept ) {
			$failures++;
		}
		return [
			'scans_cleaned' => $cleaned,
			'hash_cleaned'  => $hash_cleaned,
			'failures'      => $failures,
			'has_more'      => ( count( $candidates ) >= $limit && $cleaned > 0 ) || $attempted < count( $candidates ) || false === $orphans_swept,
		];
	}

	/**
	 * Reputation rows are keyed by a hashed scan ID, so the child-table orphan join cannot see them.
	 *
	 * @return bool|null True when done, false when more remain, null on error.
	 */
	private static function sweep_reputation_orphans(): ?bool {
		global $wpdb;
		$scan_table = InstallationScope::table_prefix() . 'sitefort_scan_queue';
		if ( ! SchemaInspector::table_exists( $scan_table ) ) {
			return true;
		}
		$scan_identifier = self::table_identifier( $scan_table );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Validated plugin table.
		$live = $wpdb->get_col( "SELECT job_id FROM {$scan_identifier}" );
		if ( ! is_array( $live ) || '' !== $wpdb->last_error ) {
			self::log_error( 'reputation orphan discovery', $wpdb->last_error );
			return null;
		}
		try {
			return ReputationRepository::sweep_orphans( $live );
		} catch ( \Throwable $e ) {
			self::log_error( 'reputation orphan cleanup', $e->getMessage() );
			return null;
		}
	}

	private static function cleanup_hash_cache(): int {
		global $wpdb;
		try {
			$cleaned = ( new VerdictCacheRepository() )->cleanup();
			if ( '' !== $wpdb->last_error ) {
				self::log_error( 'hash cache cleanup', $wpdb->last_error );
				return -1;
			}

			return $cleaned;
		} catch ( \Throwable $e ) {
			self::log_error( 'hash cache cleanup', $e->getMessage() );
			return -1;
		}
	}

	/**
	 * Find terminal scan rows and orphaned child rows without touching active scans.
	 *
	 * @return array<int,string>|null
	 */
	private static function find_candidates( int $days_old, int $limit ): ?array {
		global $wpdb;
		$scan_table = InstallationScope::table_prefix() . 'sitefort_scan_queue';
		if ( ! SchemaInspector::table_exists( $scan_table ) ) {
			return null;
		}

		$cutoff = time() - max( DAY_IN_SECONDS, $days_old * DAY_IN_SECONDS );
		$limit  = max( 1, min( 100, $limit ) );
		$scan_identifier = self::table_identifier( $scan_table );

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$terminal = $wpdb->get_col(
			$wpdb->prepare(
				"SELECT job_id FROM {$scan_identifier}
				WHERE status IN ('complete', 'completed', 'failed', 'stopped')
				AND updated_at < %d
				ORDER BY updated_at ASC
				LIMIT %d",
				$cutoff,
				$limit
			)
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		if ( ! is_array( $terminal ) ) {
			self::log_error( 'terminal scan discovery', $wpdb->last_error );
			return null;
		}

		$candidates = [];
		foreach ( $terminal as $scan_id ) {
			$scan_id = sanitize_text_field( (string) $scan_id );
			if ( '' !== $scan_id ) {
				$candidates[ $scan_id ] = true;
			}
		}

		if ( count( $candidates ) < $limit ) {
			// Orphan discovery can scan large runtime tables. Defer it while a scan
			// is active so maintenance never competes with scanner hot paths.
			// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$active_scan = $wpdb->get_var(
				"SELECT job_id FROM {$scan_identifier}
				WHERE status IN ('pending', 'running')
				LIMIT 1"
			);
			// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			if ( '' !== $wpdb->last_error ) {
				self::log_error( 'active scan discovery', $wpdb->last_error );
				return null;
			}

			if ( null !== $active_scan ) {
				return array_slice( array_keys( $candidates ), 0, $limit );
			}
		}

		$orphan_sources = [
			[ InstallationScope::table_prefix() . 'sitefort_file_states', 'scan_id', 'updated_at' ],
			[ InstallationScope::table_prefix() . 'sitefort_file_index', 'scan_id', 'updated_at' ],
			[ InstallationScope::table_prefix() . 'sitefort_task_queue', 'scan_id', 'updated_at' ],
			[ InstallationScope::table_prefix() . 'sitefort_cloud_jobs', 'scan_id', 'created_at' ],
		];

		foreach ( $orphan_sources as $source ) {
			if ( count( $candidates ) >= $limit || ! SchemaInspector::table_exists( $source[0] ) ) {
				continue;
			}

			$remaining = $limit - count( $candidates );
			$table_identifier = self::table_identifier( $source[0] );
			$id_column = self::column_identifier( $source[1] );
			$time_column = self::column_identifier( $source[2] );

			// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$orphans = $wpdb->get_col(
				$wpdb->prepare(
					"SELECT DISTINCT child.{$id_column}
					FROM {$table_identifier} child
					LEFT JOIN {$scan_identifier} parent ON child.{$id_column} = parent.job_id
					WHERE parent.job_id IS NULL
					AND child.{$time_column} < %d
					LIMIT %d",
					$cutoff,
					$remaining
				)
			);
			// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			if ( ! is_array( $orphans ) ) {
				self::log_error( 'orphan scan discovery', $wpdb->last_error );
				return null;
			}

			foreach ( $orphans as $scan_id ) {
				$scan_id = sanitize_text_field( (string) $scan_id );
				if ( '' !== $scan_id ) {
					$candidates[ $scan_id ] = true;
				}
			}
		}

		return array_slice( array_keys( $candidates ), 0, $limit );
	}

	private static function delete_runtime_scan( string $scan_id ): bool {
		global $wpdb;
		$scan_id = sanitize_text_field( $scan_id );
		if ( '' === $scan_id ) {
			return false;
		}

		$scan_table = InstallationScope::table_prefix() . 'sitefort_scan_queue';
		$scan_identifier = self::table_identifier( $scan_table );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$status = $wpdb->get_var( $wpdb->prepare( "SELECT status FROM {$scan_identifier} WHERE job_id = %s", $scan_id ) );
		if ( '' !== $wpdb->last_error ) {
			self::log_error( 'runtime scan status check', $wpdb->last_error );
			return false;
		}
		if ( null !== $status && ! in_array( (string) $status, [ 'complete', 'completed', 'failed', 'stopped' ], true ) ) {
			return false;
		}

		try {
			$success = true;
			if ( SchemaInspector::table_exists( InstallationScope::table_prefix() . 'sitefort_file_states' ) ) {
				$success = ( new FileStateRepository() )->delete_by_scan_id( $scan_id ) && $success;
			}
			if ( SchemaInspector::table_exists( InstallationScope::table_prefix() . 'sitefort_cloud_jobs' ) ) {
				$success = ( new CloudJobRepository() )->delete_by_scan_id( $scan_id ) && $success;
			}
			if ( SchemaInspector::table_exists( InstallationScope::table_prefix() . 'sitefort_task_queue' ) ) {
				$success = ( new TaskQueueRepository() )->delete_by_scan_id( $scan_id ) && $success;
			}
			if ( SchemaInspector::table_exists( InstallationScope::table_prefix() . 'sitefort_file_index' ) ) {
				$deleted = ( new FileIndexRepository() )->delete_by_scan_id( $scan_id );
				$success = false !== $deleted && '' === $wpdb->last_error && $success;
			}

			if ( ! $success ) {
				return false;
			}

			self::clear_runtime_schedules( $scan_id );
			DomainScanState::clear( $scan_id );
			DatabaseDomainDiscovery::reset( $scan_id );
			\SiteFort\Modules\Scanner\ContentScanner::clear_progress( $scan_id );
			if ( ! ReputationRepository::cleanup_scan( $scan_id ) ) {
				return false;
			}

			if ( null !== $status ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Deletes a plugin-owned terminal queue row after its child state is removed.
				$deleted = $wpdb->delete( $scan_table, [ 'job_id' => $scan_id ], [ '%s' ] );
				if ( false === $deleted ) {
					return false;
				}
			}

			return true;
		} catch ( \Throwable $e ) {
			self::log_error( 'runtime scan cleanup', $e->getMessage() );
			return false;
		}
	}

	private static function clear_runtime_schedules( string $scan_id ): void {
		if ( ! class_exists( TaskScheduler::class ) ) {
			require_once dirname( __DIR__ ) . '/Queue/TaskScheduler.php';
		}
		TaskScheduler::clear_wakeups( $scan_id );

		if ( ! class_exists( ScanCron::class ) ) {
			require_once dirname( __DIR__ ) . '/Queue/ScanCron.php';
		}
		ScanCron::unschedule( $scan_id );

		if ( ! class_exists( ResourcePressure::class ) ) {
			require_once __DIR__ . '/ResourcePressure.php';
		}
		if ( class_exists( ResourcePressure::class ) ) {
			ResourcePressure::clear_state( $scan_id );
		}
	}

	/** Queue post-scan purge and hash-cache sealing off the request that finished the scan. */
	public static function schedule_post_scan_purge( int $delay = 5 * MINUTE_IN_SECONDS ): void {
		self::load_scheduler();
		ScannerScheduleManager::ensure_single(
			self::HOOK,
			[ self::POST_SCAN_MODE ],
			time() + $delay,
			self::GROUP
		);
	}

	private static function run_post_scan_purge(): void {
		if ( ! self::acquire_lock() ) {
			self::schedule_post_scan_purge( MINUTE_IN_SECONDS );
			return;
		}

		try {
			// Errors are left to the daily 7-day retention instead of retrying every minute.
			$done = self::purge_completed_scan_rows();
			if ( false !== $done ) {
				$done = self::seal_hash_cache();
			}
			if ( false === $done ) {
				self::schedule_post_scan_purge( MINUTE_IN_SECONDS );
			}
		} finally {
			self::release_lock();
		}
	}

	/** @return bool|null True when done, false when the time budget ran out, null on error. */
	private static function seal_hash_cache(): ?bool {
		global $wpdb;
		try {
			$done = ( new VerdictCacheRepository() )->seal_pending( self::SEAL_NS );
			if ( null === $done ) {
				self::log_error( 'hash cache sealing', $wpdb->last_error );
			}
			return $done;
		} catch ( \Throwable $e ) {
			self::log_error( 'hash cache sealing', $e->getMessage() );
			return null;
		}
	}

	/**
	 * Remove file-state, cloud-job and file-index rows of completed scans. Failed and
	 * stopped scans keep theirs: the status endpoint reports their progress from them.
	 *
	 * @return bool|null True when done, false when the time budget ran out, null on error.
	 */
	private static function purge_completed_scan_rows(): ?bool {
		global $wpdb;
		$scan_table = InstallationScope::table_prefix() . 'sitefort_scan_queue';
		if ( ! SchemaInspector::table_exists( $scan_table ) || ! SchemaInspector::table_exists( InstallationScope::table_prefix() . 'sitefort_file_states' ) ) {
			return true;
		}

		$scan_identifier = self::table_identifier( $scan_table );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Validated plugin table; fixed statuses.
		$completed = $wpdb->get_col( "SELECT job_id FROM {$scan_identifier} WHERE status IN ('complete', 'completed') ORDER BY id DESC LIMIT 20" );
		if ( ! is_array( $completed ) || '' !== $wpdb->last_error ) {
			self::log_error( 'post-scan purge discovery', $wpdb->last_error );
			return null;
		}

		$state      = \SiteFort\Includes\SettingsStore::COL_STATE;
		$summary    = \SiteFort\Includes\SettingsStore::get_field( $state, \SiteFort\Modules\Scanner\Queue\ScanQueue::FILE_SUMMARY_FIELD, [] );
		$summarized = is_array( $summary ) ? (string) ( $summary['scan_id'] ?? '' ) : '';
		$published  = (string) \SiteFort\Includes\SettingsStore::get_field( $state, 'published_scan_id', '' );
		$files      = new FileStateRepository( false );
		$started    = microtime( true );
		$removed    = 0;

		try {
			foreach ( $completed as $scan_id ) {
				$scan_id = (string) $scan_id;
				// Scans published before the summary existed still need their rows for the credit banner.
				if ( '' === $scan_id || ( $scan_id === $published && $scan_id !== $summarized ) ) {
					continue;
				}

				do {
					if ( ( microtime( true ) - $started ) >= self::PURGE_SECONDS ) {
						return false;
					}
					$deleted = $files->delete_batch_by_scan_id( $scan_id, self::PURGE_BATCH_ROWS );
					if ( false === $deleted ) {
						self::log_error( 'post-scan file-state purge', $wpdb->last_error );
						return null;
					}
					$removed += $deleted;
				} while ( $deleted >= self::PURGE_BATCH_ROWS );

				if ( ! ( new CloudJobRepository() )->delete_by_scan_id( $scan_id ) ) {
					self::log_error( 'post-scan cloud-job purge', $wpdb->last_error );
					return null;
				}
				( new FileIndexRepository() )->delete_by_scan_id( $scan_id );
			}
		} finally {
			if ( $removed > 0 ) {
				sitefort_log( sprintf( 'SiteFort scanner maintenance purged %d file-state row(s) of completed scans.', $removed ) );
			}
		}

		return true;
	}

	private static function schedule_continuation(): void {
		self::load_scheduler();
		ScannerScheduleManager::ensure_single(
			self::HOOK,
			[ 'continuation' ],
			time() + 5 * MINUTE_IN_SECONDS,
			self::GROUP
		);
	}

	private static function acquire_lock(): bool {
		$token = wp_generate_uuid4();
		$value = [
			'token'      => $token,
			'expires_at' => time() + self::LOCK_SECONDS,
		];

		if ( InstallationScope::add_option( self::LOCK_OPTION, $value, '', false ) ) {
			self::$lock_token = $token;
			return true;
		}

		$current = InstallationScope::get_option( self::LOCK_OPTION, [] );
		if ( ! is_array( $current ) || (int) ( $current['expires_at'] ?? 0 ) >= time() ) {
			return false;
		}

		InstallationScope::delete_option( self::LOCK_OPTION );
		if ( ! InstallationScope::add_option( self::LOCK_OPTION, $value, '', false ) ) {
			return false;
		}

		self::$lock_token = $token;
		return true;
	}

	private static function release_lock(): void {
		if ( '' === self::$lock_token ) {
			return;
		}

		$current = InstallationScope::get_option( self::LOCK_OPTION, [] );
		if ( is_array( $current ) && hash_equals( self::$lock_token, (string) ( $current['token'] ?? '' ) ) ) {
			InstallationScope::delete_option( self::LOCK_OPTION );
		}
		self::$lock_token = '';
	}

	private static function load_scheduler(): void {
		if ( ! class_exists( ScannerScheduleManager::class ) ) {
			require_once dirname( __DIR__ ) . '/Queue/ScannerScheduleManager.php';
		}
	}

	private static function is_management_context(): bool {
		return is_admin()
			|| wp_doing_cron()
			|| ( defined( 'WP_CLI' ) && WP_CLI );
	}

	private static function table_identifier( string $table ): string {
		if ( '' === $table || strlen( $table ) > 64 || ! preg_match( '/^[A-Za-z0-9_]+$/', $table ) ) {
			throw new \InvalidArgumentException( 'Invalid scanner table identifier.' );
		}

		return '`' . $table . '`';
	}

	private static function column_identifier( string $column ): string {
		if ( '' === $column || ! preg_match( '/^[A-Za-z0-9_]+$/', $column ) ) {
			throw new \InvalidArgumentException( 'Invalid scanner column identifier.' );
		}

		return '`' . $column . '`';
	}

	private static function log_error( string $operation, string $message ): void {
		$key = 'sitefort_scanner_maintenance_error_' . md5( $operation . '|' . $message );
		if ( InstallationScope::get_transient( $key ) ) {
			return;
		}

		InstallationScope::set_transient( $key, 1, 15 * MINUTE_IN_SECONDS );
		sitefort_log( 'SiteFort scanner ' . $operation . ' failed: ' . sanitize_text_field( $message ) );
	}
}
