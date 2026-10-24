<?php

declare(strict_types=1);

namespace SiteFort\Modules\Cloud\Services;

use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Schedules and gates Console state delivery.
 */
final class PeriodicSync {
	public const RETRY_HOOK = 'sitefort_periodic_sync_retry';
	public const MAINTENANCE_HOOK = 'sitefort_daily_maintenance';
	private const GROUP = 'sitefort_cloud';
	private const REPAIR_BATCH_SIZE = 100;
	private const LEASE_SECONDS = 600;
	private const RETRY_SECONDS = 300;
	// Interval, recurrence, initial delay, shared lease, retry failures.
	private const JOBS = [
		'sitefort_daily_event'  => [ DAY_IN_SECONDS, 'daily', 120, '', false ],
		'sitefort_daily_state_push' => [ DAY_IN_SECONDS, '', 0 ],
		'sitefort_metrics_push' => [ HOUR_IN_SECONDS, 'hourly', 300 ],
		'sitefort_state_dispatch' => [ 10, '', 10, 'state_delivery' ],
		'sitefort_state_dispatch_low' => [ 1800, '', 1800, 'state_delivery' ],
	];

	public static function clear_schedule_cache(): void {
		foreach ( self::JOBS as $hook => $job ) {
			if ( $job[1] !== '' ) {
				InstallationScope::delete_transient( 'sitefort_cloud_periodic_checked_' . $hook );
			}
		}
	}

	public static function ensure( string $hook, bool $enabled = true ): void {
		if ( ! InstallationScope::is_owner() ) {
			InstallationScope::on_owner( [ self::class, __FUNCTION__ ], $hook, $enabled );
			return;
		}
		if ( ! isset( self::JOBS[ $hook ] ) || self::JOBS[ $hook ][1] === '' ) {
			return;
		}
		[ $interval, $recurrence, $delay ] = self::JOBS[ $hook ];
		$key = 'sitefort_cloud_periodic_schedule_' . $hook;
		$owner = null;
		$check_key = 'sitefort_cloud_periodic_checked_' . $hook;
		try {
			$check = (int) $enabled . ':' . ( self::action_scheduler_ready() ? 'as' : 'wp' ) . ':' . $interval;
			if ( InstallationScope::get_transient( $check_key ) === $check ) {
				return;
			}
			$owner = self::acquire( $key );
			if ( $owner === null ) {
				return;
			}
			if ( ! $enabled ) {
				self::clear_retry( $hook );
			}
			if ( self::action_scheduler_ready() ) {
				$actions = InstallationScope::as_get_scheduled_actions( [
					'hook'     => $hook,
					'status'   => 'pending',
					'claimed'  => false,
					'per_page' => self::REPAIR_BATCH_SIZE,
					'orderby'  => 'date',
					'order'    => 'ASC',
				] );
				$kept = false;
				foreach ( $actions as $id => $action ) {
					// The job may have started since the query.
					if ( \ActionScheduler::store()->get_status( $id ) !== 'pending' ) {
						continue;
					}
					$schedule = $action->get_schedule();
					$canonical = $enabled && ! $kept
						&& $action->get_args() === []
						&& $action->get_group() === self::GROUP
						&& $schedule->is_recurring()
						&& (int) $schedule->get_recurrence() === $interval;
					if ( $canonical ) {
						$kept = true;
					} else {
						\ActionScheduler::store()->cancel_action( $id );
					}
				}

				if ( $enabled ) {
					if ( ! InstallationScope::as_has_scheduled_action( $hook, [], self::GROUP ) ) {
						InstallationScope::as_schedule_recurring_action( time() + $delay, $interval, $hook, [], self::GROUP, true );
					}
					// Keep WP-Cron until an Action Scheduler job exists.
					if ( ! InstallationScope::as_has_scheduled_action( $hook, [], self::GROUP ) ) {
						self::ensure_wp_cron( $hook, $interval, $recurrence, $delay );
						InstallationScope::set_transient( $check_key, $check, 30 );
						return;
					}
				}

				self::check_cron_result( InstallationScope::wp_unschedule_hook( $hook, true ) );
				if ( count( $actions ) < self::REPAIR_BATCH_SIZE ) {
					InstallationScope::set_transient( $check_key, $check, 300 );
				}
				return;
			}

			if ( $enabled ) {
				self::ensure_wp_cron( $hook, $interval, $recurrence, $delay );
			} else {
				self::check_cron_result( InstallationScope::wp_unschedule_hook( $hook, true ) );
			}
			InstallationScope::set_transient( $check_key, $check, 300 );
		} catch ( \Throwable $error ) {
			self::log_failure( $hook, $error );
			// Both schedulers use run() to prevent duplicate sends during fallback.
			if ( $owner !== null ) {
				try {
					if ( $enabled ) {
						self::ensure_wp_cron( $hook, $interval, $recurrence, $delay );
					} else {
						self::check_cron_result( InstallationScope::wp_unschedule_hook( $hook, true ) );
					}
					InstallationScope::set_transient( $check_key, $check, 30 );
				} catch ( \Throwable $fallback_error ) {
					self::log_failure( $hook, $fallback_error );
				}
			}
		} finally {
			if ( $owner !== null ) {
				self::release( $key, $owner );
			}
		}
	}

	/**
	 * Run a due sync under a database lease.
	 */
	public static function run( string $hook, callable $callback ): bool {
		if ( ! isset( self::JOBS[ $hook ] ) ) {
			return false;
		}
		$key = 'sitefort_cloud_periodic_run_' . $hook;
		try {
			$interval = self::JOBS[ $hook ][0];
			$started = time();
			$current = self::read( $key );
			// owner|lease expiry|next run|consecutive failures
			$parts = explode( '|', $current ?? '' );
			$lease_until = (int) ( $parts[1] ?? 0 );
			$due = (int) ( $parts[2] ?? 0 );
			$failures = max( 0, min( 10, (int) ( $parts[3] ?? 0 ) ) );
			if ( $lease_until > $started || $due > $started ) {
				// Catch up when due if the retained recurring job fires early.
				self::schedule_retry( $hook, max( $lease_until, $due ) );
				return false;
			}

			$lease_until = $started + self::LEASE_SECONDS;
			$base_delay = min( self::RETRY_SECONDS, $interval );
			$owner = wp_generate_uuid4() . '|' . $lease_until . '|' . ( $started + $base_delay ) . '|' . $failures;
			if ( ! self::write( $key, $current, $owner ) ) {
				return false;
			}
			// Retry after lease expiry if this process exits.
			self::schedule_retry( $hook, $lease_until );
			$shared_owner = null;
			$shared_key = empty( self::JOBS[ $hook ][3] ) ? '' : 'sitefort_cloud_periodic_shared_' . self::JOBS[ $hook ][3];
			try {
				$shared_owner = $shared_key === '' ? null : self::acquire( $shared_key );
				$result = $shared_key !== '' && $shared_owner === null
					? [ 'success' => false, 'retryable' => true, 'retry_after' => 10 ]
					: $callback();
			} catch ( \Throwable $error ) {
				self::log_failure( $hook, $error );
				$result = false;
			} finally {
				if ( $shared_owner !== null ) {
					self::release( $shared_key, $shared_owner );
				}
			}

			$success = is_array( $result ) ? ! empty( $result['success'] ) : $result !== false;
			$retryable = is_array( $result ) ? ! empty( $result['retryable'] ) : ! $success;
			$code = is_array( $result ) ? (int) ( $result['http_code'] ?? 0 ) : 0;
			if ( ( $code >= 400 && $code < 500 && $code !== 429 ) || ( self::JOBS[ $hook ][4] ?? true ) === false ) {
				$retryable = false;
			}
			$retry_after = is_array( $result ) ? max( 0, (int) ( $result['retry_after'] ?? 0 ) ) : 0;
			$retry_delay = max( $retry_after, min( HOUR_IN_SECONDS, $base_delay * ( 2 ** min( $failures, 10 ) ) ) );
			$jitter = min( MINUTE_IN_SECONDS, intdiv( $interval, 60 ) );
			$retry = ! $success && $retryable;
			$due = $retry ? time() + $retry_delay : $started + $interval - $jitter;
			$failures = $retry ? $failures + 1 : 0;
			if ( ! self::write( $key, $owner, '|0|' . $due . '|' . $failures ) ) {
				return false;
			}
			self::clear_retry( $hook );
			if ( $retry ) {
				self::schedule_retry( $hook, $due );
			}
			return $success;
		} catch ( \Throwable $error ) {
			self::log_failure( $hook, $error );
			return false;
		}
	}

	private static function schedule_retry( string $hook, int $timestamp ): void {
		self::schedule_single( self::RETRY_HOOK, [ $hook ], $timestamp );
	}

	public static function schedule_dispatch( string $hook, int $delay ): void {
		if ( in_array( $hook, [ 'sitefort_state_dispatch', 'sitefort_state_dispatch_low' ], true ) ) {
			self::schedule_single( $hook, [], time() + $delay );
		}
	}

	private static function schedule_single( string $hook, array $args, int $timestamp ): void {
		$key = 'sitefort_cloud_periodic_single_' . md5( $hook . serialize( $args ) );
		$owner = null;
		try {
			$use_as = self::action_scheduler_ready() && function_exists( '\\as_schedule_single_action' );
			$query = [ 'hook' => $hook, 'args' => $args, 'group' => self::GROUP, 'status' => 'pending', 'per_page' => 1 ];
			try {
				if ( $use_as ) {
					if ( InstallationScope::as_get_scheduled_actions( $query, 'ids' ) && ! InstallationScope::wp_next_scheduled( $hook, $args ) ) {
						return;
					}
				} elseif ( InstallationScope::wp_next_scheduled( $hook, $args ) ) {
					return;
				}
			} catch ( \Throwable $error ) {
				self::log_failure( $hook, $error );
				$use_as = false;
			}
			$owner = self::acquire( $key );
			if ( $owner === null ) {
				return;
			}
			try {
				if ( $use_as ) {
					if ( ! InstallationScope::as_get_scheduled_actions( $query, 'ids' ) ) {
						// The mutex permits a successor while the current callback is running.
						InstallationScope::as_schedule_single_action( max( time() + 1, $timestamp ), $hook, $args, self::GROUP, false );
					}
					if ( InstallationScope::as_get_scheduled_actions( $query, 'ids' ) ) {
						self::check_cron_result( InstallationScope::wp_clear_scheduled_hook( $hook, $args, true ) );
						return;
					}
				}
			} catch ( \Throwable $error ) {
				self::log_failure( $hook, $error );
			}
			if ( ! InstallationScope::wp_next_scheduled( $hook, $args ) ) {
				self::check_cron_result( InstallationScope::wp_schedule_single_event( max( time() + 1, $timestamp ), $hook, $args, true ) );
			}
		} catch ( \Throwable $error ) {
			self::log_failure( $hook, $error );
		} finally {
			if ( $owner !== null ) {
				self::release( $key, $owner );
			}
		}
	}

	private static function clear_retry( string $hook ): void {
		$key = 'sitefort_cloud_periodic_single_' . md5( self::RETRY_HOOK . serialize( [ $hook ] ) );
		$owner = null;
		try {
			$owner = self::acquire( $key );
			if ( $owner === null ) {
				return;
			}
			try {
				if ( self::action_scheduler_ready() && function_exists( '\\as_unschedule_all_actions' ) ) {
					InstallationScope::as_unschedule_all_actions( self::RETRY_HOOK, [ $hook ], self::GROUP );
				}
			} catch ( \Throwable $error ) {
				self::log_failure( $hook, $error );
			}
			self::check_cron_result( InstallationScope::wp_clear_scheduled_hook( self::RETRY_HOOK, [ $hook ], true ) );
		} catch ( \Throwable $error ) {
			self::log_failure( $hook, $error );
		} finally {
			if ( $owner !== null ) {
				self::release( $key, $owner );
			}
		}
	}

	private static function action_scheduler_ready(): bool {
		return function_exists( '\\as_has_scheduled_action' )
			&& function_exists( '\\as_get_scheduled_actions' )
			&& function_exists( '\\as_schedule_recurring_action' )
			&& class_exists( '\\ActionScheduler' )
			&& \ActionScheduler::is_initialized();
	}

	private static function ensure_wp_cron( string $hook, int $interval, string $recurrence, int $delay ): void {
		$kept = false;
		foreach ( _get_cron_array() ?: [] as $timestamp => $hooks ) {
			foreach ( $hooks[ $hook ] ?? [] as $event ) {
				$args = $event['args'] ?? [];
				if ( ! $kept && $args === [] && ( $event['schedule'] ?? '' ) === $recurrence
					&& (int) ( $event['interval'] ?? 0 ) === $interval ) {
					$kept = true;
					continue;
				}
				self::check_cron_result( InstallationScope::wp_unschedule_event( (int) $timestamp, $hook, $args, true ) );
			}
		}
		if ( ! $kept ) {
			self::check_cron_result( InstallationScope::wp_schedule_event( time() + $delay, $recurrence, $hook, [], true ) );
			if ( ! InstallationScope::wp_next_scheduled( $hook ) ) {
				throw new \RuntimeException( 'WP-Cron did not persist the recurring sync.' );
			}
		}
	}

	private static function check_cron_result( $result ): void {
		if ( is_wp_error( $result ) || $result === false ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Caught and logged by the scheduler.
			throw new \RuntimeException( is_wp_error( $result ) ? $result->get_error_message() : 'WP-Cron rejected the schedule change.' );
		}
	}

	/**
	 * Read locks from SQL; add_option() can overwrite another owner after a stale cache read.
	 */
	private static function acquire( string $key ): ?string {
		$owner = wp_generate_uuid4() . '|' . ( time() + self::LEASE_SECONDS );
		$current = self::read( $key );
		$parts = explode( '|', $current ?? '' );
		if ( (int) ( $parts[1] ?? 0 ) > time() ) {
			return null;
		}
		return self::write( $key, $current, $owner ) ? $owner : null;
	}

	private static function release( string $key, string $owner ): void {
		global $wpdb;
		$sitefort_options_table = InstallationScope::options_table();
		try {
			// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Owner-specific lock release in the installation's options table.
			$result = $wpdb->query( $wpdb->prepare(
				"DELETE FROM `{$sitefort_options_table}` WHERE option_name = %s AND BINARY option_value = %s",
				$key, $owner
			) );
			// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
			self::flush( $key );
			if ( $result === false ) {
				throw new \RuntimeException( 'Could not release the periodic sync lease.' );
			}
		} catch ( \Throwable $error ) {
			self::log_failure( $key, $error );
		}
	}

	private static function read( string $key ): ?string {
		global $wpdb;
		$sitefort_options_table = InstallationScope::options_table();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Read the current database lease.
		$value = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM `{$sitefort_options_table}` WHERE option_name = %s", $key ) );
		if ( $wpdb->last_error ) {
			throw new \RuntimeException( 'Could not read the periodic sync lease.' );
		}
		return $value === null ? null : (string) $value;
	}

	private static function write( string $key, ?string $expected, string $value ): bool {
		global $wpdb;
		$sitefort_options_table = InstallationScope::options_table();
		if ( $expected === null ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Prepared values; table name comes from wpdb.
			$sql = $wpdb->prepare( "INSERT IGNORE INTO `{$sitefort_options_table}` (option_name, option_value, autoload) VALUES (%s, %s, 'no')", $key, $value );
		} else {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Compare the current owner before updating.
			$sql = $wpdb->prepare( "UPDATE `{$sitefort_options_table}` SET option_value = %s WHERE option_name = %s AND BINARY option_value = %s", $value, $key, $expected );
		}
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Atomic lease write.
		$result = $wpdb->query( $sql );
		self::flush( $key );
		if ( $result === false ) {
			throw new \RuntimeException( 'Could not persist the periodic sync lease.' );
		}
		return $result === 1;
	}

	private static function flush( string $key ): void {
		InstallationScope::invalidate_option_cache( $key );
		InstallationScope::invalidate_option_cache( 'notoptions' );
	}

	private static function log_failure( string $hook, \Throwable $error ): void {
		if ( function_exists( 'sitefort_log' ) ) {
			sitefort_log( 'SiteFort periodic sync failed for ' . $hook . ': ' . $error->getMessage() );
		}
	}
}
