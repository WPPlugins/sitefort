<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Queue;

use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Schedules scanner work without depending on a specific background runner.
 */
final class ScannerScheduleManager {

	/**
	 * Whether Action Scheduler's datastore is ready for API calls.
	 */
	public static function action_scheduler_ready(): bool {
		if (
			! function_exists( '\\as_has_scheduled_action' )
			|| ! function_exists( '\\as_get_scheduled_actions' )
			|| ! function_exists( '\\as_schedule_recurring_action' )
			|| ! function_exists( '\\as_schedule_single_action' )
			|| ! function_exists( '\\as_unschedule_all_actions' )
		) {
			return false;
		}

		if ( class_exists( '\\ActionScheduler' ) && method_exists( '\\ActionScheduler', 'is_initialized' ) ) {
			return (bool) \ActionScheduler::is_initialized();
		}

		return did_action( 'action_scheduler_init' ) > 0;
	}

	/**
	 * Ensure a recurring scanner action exists on the best available backend.
	 */
	public static function ensure_recurring(
		string $hook,
		array $args,
		int $first_run,
		int $interval,
		string $wp_recurrence,
		string $group
	): bool {
		$first_run = max( time() + 1, $first_run );
		$interval  = max( MINUTE_IN_SECONDS, $interval );

		if ( self::action_scheduler_ready() ) {
			try {
				if ( ! InstallationScope::as_has_scheduled_action( $hook, $args, $group ) ) {
					$action_id = InstallationScope::as_schedule_recurring_action(
						$first_run,
						$interval,
						$hook,
						$args,
						$group,
						true
					);
					if ( ! $action_id ) {
						throw new \RuntimeException( 'Action Scheduler rejected the recurring action.' );
					}
				}

				if ( InstallationScope::as_has_scheduled_action( $hook, $args, $group ) ) {
					self::clear_wp_exact( $hook, $args );
					return true;
				}
			} catch ( \Throwable $e ) {
				self::log_failure( $hook, $e->getMessage() );
			}
		}

		if ( InstallationScope::wp_next_scheduled( $hook, $args ) ) {
			return true;
		}

		$result = InstallationScope::wp_schedule_event( $first_run, $wp_recurrence, $hook, $args, true );
		if ( is_wp_error( $result ) ) {
			self::log_failure( $hook, $result->get_error_message() );
			return false;
		}

		if ( true !== $result || ! InstallationScope::wp_next_scheduled( $hook, $args ) ) {
			self::log_failure( $hook, 'WordPress did not persist the recurring event.' );
			return false;
		}

		return true;
	}

	/**
	 * Ensure a one-time scanner action exists on the best available backend.
	 */
	public static function ensure_single(
		string $hook,
		array $args,
		int $timestamp,
		string $group
	): bool {
		$timestamp = max( time() + 1, $timestamp );

		if ( self::action_scheduler_ready() ) {
			try {
				// Ignore the running callback; only pending actions count as successors.
				if ( ! self::action_scheduler_has_pending( $hook, $args, $group ) ) {
					$action_id = InstallationScope::as_schedule_single_action( $timestamp, $hook, $args, $group, false );
					if ( ! $action_id ) {
						throw new \RuntimeException( 'Action Scheduler rejected the single action.' );
					}
				}

				if ( self::action_scheduler_has_pending( $hook, $args, $group ) ) {
					self::clear_wp_exact( $hook, $args );
					return true;
				}
			} catch ( \Throwable $e ) {
				self::log_failure( $hook, $e->getMessage() );
			}
		}

		if ( InstallationScope::wp_next_scheduled( $hook, $args ) ) {
			return true;
		}

		$result = InstallationScope::wp_schedule_single_event( $timestamp, $hook, $args, true );
		if ( is_wp_error( $result ) ) {
			self::log_failure( $hook, $result->get_error_message() );
			return false;
		}

		if ( true !== $result || ! InstallationScope::wp_next_scheduled( $hook, $args ) ) {
			self::log_failure( $hook, 'WordPress did not persist the single event.' );
			return false;
		}

		return true;
	}

	/**
	 * Replace a pending one-time action without cancelling the running callback.
	 */
	public static function replace_pending_single(
		string $hook,
		array $args,
		int $timestamp,
		string $group
	): bool {
		$timestamp = max( time() + 1, $timestamp );

		if ( self::action_scheduler_ready() ) {
			try {
				InstallationScope::as_unschedule_all_actions( $hook, $args, $group );
				if ( self::action_scheduler_has_pending( $hook, $args, $group ) ) {
					throw new \RuntimeException( 'Action Scheduler did not clear the pending action.' );
				}

				$action_id = InstallationScope::as_schedule_single_action( $timestamp, $hook, $args, $group, false );
				if ( ! $action_id || ! self::action_scheduler_has_pending( $hook, $args, $group ) ) {
					throw new \RuntimeException( 'Action Scheduler rejected the replacement action.' );
				}

				self::clear_wp_exact( $hook, $args );
				return true;
			} catch ( \Throwable $e ) {
				self::log_failure( $hook, $e->getMessage() );
				// Avoid a WP-Cron duplicate if the original action still exists.
				try {
					if ( self::action_scheduler_has_pending( $hook, $args, $group ) ) {
						return false;
					}
				} catch ( \Throwable $query_error ) {
					self::log_failure( $hook, $query_error->getMessage() );
					return false;
				}
			}
		}

		if ( ! self::clear_wp_exact( $hook, $args ) ) {
			return false;
		}

		$result = InstallationScope::wp_schedule_single_event( $timestamp, $hook, $args, true );
		if ( is_wp_error( $result ) ) {
			self::log_failure( $hook, $result->get_error_message() );
			return false;
		}

		if ( true !== $result || ! InstallationScope::wp_next_scheduled( $hook, $args ) ) {
			self::log_failure( $hook, 'WordPress did not persist the replacement event.' );
			return false;
		}

		return true;
	}

	/**
	 * Check for a pending action without matching the running callback.
	 */
	private static function action_scheduler_has_pending( string $hook, array $args, string $group ): bool {
		if ( ! function_exists( '\\as_get_scheduled_actions' ) ) {
			return false;
		}

		$action_ids = InstallationScope::as_get_scheduled_actions(
			[
				'hook'     => $hook,
				'args'     => $args,
				'group'    => $group,
				'status'   => 'pending',
				'per_page' => 1,
			],
			'ids'
		);

		return ! empty( $action_ids );
	}

	/**
	 * Remove an exact action identity from both schedulers.
	 */
	public static function clear_exact( string $hook, array $args, string $group ): bool {
		$success = self::clear_wp_exact( $hook, $args );

		if ( self::action_scheduler_ready() ) {
			try {
				InstallationScope::as_unschedule_all_actions( $hook, $args, $group );
				if ( InstallationScope::as_has_scheduled_action( $hook, $args, $group ) ) {
					$success = false;
				}
			} catch ( \Throwable $e ) {
				self::log_failure( $hook, $e->getMessage() );
				$success = false;
			}
		}

		return $success;
	}

	/**
	 * Remove every argument and group variant of a retired plugin hook.
	 */
	public static function clear_all_variants( string $hook ): bool {
		$success = true;
		$crons   = function_exists( '_get_cron_array' ) ? _get_cron_array() : [];

		if ( is_array( $crons ) ) {
			foreach ( $crons as $timestamp => $cron_hooks ) {
				if ( ! isset( $cron_hooks[ $hook ] ) || ! is_array( $cron_hooks[ $hook ] ) ) {
					continue;
				}

				foreach ( $cron_hooks[ $hook ] as $event ) {
					$args   = is_array( $event ) && isset( $event['args'] ) && is_array( $event['args'] ) ? $event['args'] : [];
					$result = InstallationScope::wp_unschedule_event( (int) $timestamp, $hook, $args, true );
					if ( is_wp_error( $result ) || false === $result ) {
						$success = false;
					}
				}
			}
		}

		if ( self::action_scheduler_ready() ) {
			try {
				InstallationScope::as_unschedule_all_actions( $hook );
			} catch ( \Throwable $e ) {
				self::log_failure( $hook, $e->getMessage() );
				$success = false;
			}
		}

		return $success
			&& ! self::wp_has_any_variant( $hook )
			&& ! self::action_scheduler_has_any_variant( $hook );
	}

	/**
	 * Whether WP-Cron still contains any argument variant of a hook.
	 */
	public static function wp_has_any_variant( string $hook ): bool {
		$crons = function_exists( '_get_cron_array' ) ? _get_cron_array() : [];
		if ( ! is_array( $crons ) ) {
			return false;
		}

		foreach ( $crons as $cron_hooks ) {
			if ( isset( $cron_hooks[ $hook ] ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Whether Action Scheduler still has a pending or running hook variant.
	 */
	public static function action_scheduler_has_any_variant( string $hook ): bool {
		if ( ! self::action_scheduler_ready() || ! function_exists( '\\as_get_scheduled_actions' ) ) {
			return false;
		}

		try {
			$statuses = [ 'pending', 'in-progress' ];
			foreach ( $statuses as $status ) {
				$actions = InstallationScope::as_get_scheduled_actions(
					[
						'hook'     => $hook,
						'status'   => $status,
						'per_page' => 1,
					],
					'ids'
				);
				if ( ! empty( $actions ) ) {
					return true;
				}
			}
		} catch ( \Throwable $e ) {
			self::log_failure( $hook, $e->getMessage() );
			return true;
		}

		return false;
	}

	private static function clear_wp_exact( string $hook, array $args ): bool {
		$result = InstallationScope::wp_clear_scheduled_hook( $hook, $args, true );
		if ( is_wp_error( $result ) || false === $result ) {
			if ( is_wp_error( $result ) ) {
				self::log_failure( $hook, $result->get_error_message() );
			}
			return false;
		}

		return ! InstallationScope::wp_next_scheduled( $hook, $args );
	}

	private static function log_failure( string $hook, string $message ): void {
		$key = 'sitefort_scanner_schedule_error_' . md5( $hook . '|' . $message );
		if ( InstallationScope::get_transient( $key ) ) {
			return;
		}

		InstallationScope::set_transient( $key, 1, 15 * MINUTE_IN_SECONDS );
		sitefort_log( 'SiteFort scanner scheduling failed for ' . $hook . ': ' . sanitize_text_field( $message ) );
	}
}
