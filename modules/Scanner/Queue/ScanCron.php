<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Queue;

use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class ScanCron {

    public const HOOK = 'sitefort_scan_cron_check';
    public const SCHEDULED_SCAN_HOOK = 'sitefort_scheduled_scan_job';
    public const SCHEDULED_ADMISSION_RETRY_HOOK = 'sitefort_scheduled_scan_admission_retry';
    public const GROUP = 'sitefort_scanner';

    private const SCHEDULED_PENDING_TRANSIENT = 'sitefort_scheduled_scan_pending';

    private const SUPPORTED_SCHEDULES = [
        'every_6_hours'  => true,
        'every_12_hours' => true,
        'daily'          => true,
        'weekly'         => true,
    ];

    public static function init(): void {
        self::schedule();

        if ( did_action( 'init' ) > 0 ) {
            self::reconcile_runtime_schedules();
            return;
        }

        add_action( 'init', [ __CLASS__, 'reconcile_runtime_schedules' ], 5 );
    }

    /**
     * Reconcile schedules after optional scheduling libraries initialize.
     */
    public static function reconcile_runtime_schedules(): void {
        if ( ! is_admin() && ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
            return;
        }

        self::reconcile_scheduled_scan();

        if ( ScanQueue::is_active() ) {
            self::ensure_active_scan_ticker();
        }
    }

    public static function schedule(): void {
        add_filter( 'cron_schedules', [ __CLASS__, 'add_cron_interval' ] );
        add_action( self::HOOK, [ __CLASS__, 'check_and_resume' ], 10, 1 );
        add_action( self::SCHEDULED_SCAN_HOOK, [ __CLASS__, 'handle_scheduled_scan' ] );
        add_action( self::SCHEDULED_ADMISSION_RETRY_HOOK, [ __CLASS__, 'retry_scheduled_scan' ], 10, 4 );
    }

    /**
     * Ensure the active scan has a one-minute recovery ticker.
     */
    public static function ensure_active_scan_ticker( string $scan_id = '' ): bool {
        if ( '' === $scan_id ) {
            $queue = ScanQueue::get();
            $scan_id = is_array( $queue ) ? (string) ( $queue['id'] ?? '' ) : '';
        }

        $scan_id = sanitize_text_field( $scan_id );
        if ( '' === $scan_id ) {
            return false;
        }

        $queue = ScanQueue::get_job( $scan_id );
        if ( ! is_array( $queue ) || ! in_array( (string) ( $queue['status'] ?? '' ), [ 'pending', 'running' ], true ) ) {
            return false;
        }

        if ( ! class_exists( ScannerScheduleManager::class ) ) {
            require_once __DIR__ . '/ScannerScheduleManager.php';
        }

        return ScannerScheduleManager::ensure_recurring(
            self::HOOK,
            [ $scan_id ],
            time() + MINUTE_IN_SECONDS,
            MINUTE_IN_SECONDS,
            'every_minute',
            self::GROUP
        );
    }

    public static function unschedule( string $scan_id = '' ): bool {
        if ( ! class_exists( ScannerScheduleManager::class ) ) {
            require_once __DIR__ . '/ScannerScheduleManager.php';
        }

        $args = '' === $scan_id ? [] : [ sanitize_text_field( $scan_id ) ];
        return ScannerScheduleManager::clear_exact( self::HOOK, $args, self::GROUP );
    }

    /**
     * Remove the legacy ticker that has no scan identity.
     */
    public static function clear_legacy_ticker(): bool {
        return self::unschedule( '' );
    }

    public static function add_cron_interval( array $schedules ): array {
        $schedules['every_minute'] = [
            'interval' => MINUTE_IN_SECONDS,
            'display'  => __( 'Every Minute', 'sitefort' ),
        ];

        return $schedules;
    }

    /**
     * @param array<string,mixed>|null $settings
     * @return true|\WP_Error
     */
    public static function reconcile_scheduled_scan( ?array $settings = null, ?bool $scheduled_scans_allowed = null, bool $force = false ) {
        if ( null === $settings ) {
            $settings = self::get_scanner_settings();
        }

        if ( ! is_array( $settings ) ) {
            self::clear_scheduled_work();
            return true;
        }

        $schedule = self::normalize_schedule_name( $settings['schedule'] ?? 'none' );
        $allowed  = null === $scheduled_scans_allowed ? self::allows_scheduled_scans() : $scheduled_scans_allowed;

        if ( 'none' === $schedule || ! $allowed ) {
            self::clear_scheduled_work();
            return true;
        }

        if ( ! self::is_supported_schedule( $schedule ) ) {
            self::clear_scheduled_work();
            return new \WP_Error( 'sitefort_invalid_scan_schedule', __( 'Scanner schedule is not supported.', 'sitefort' ) );
        }

        $pending = InstallationScope::get_transient( self::SCHEDULED_PENDING_TRANSIENT );
        if ( is_array( $pending ) && (string) ( $pending['cadence'] ?? '' ) !== $schedule ) {
            self::clear_scheduled_admission_retry();
        }

        $next_run = self::next_run_timestamp( $schedule );
        $existing = InstallationScope::wp_get_scheduled_event( self::SCHEDULED_SCAN_HOOK );
        if ( ! $force && $existing && empty( $existing->schedule ) && isset( $existing->timestamp ) ) {
            $existing_timestamp = (int) $existing->timestamp;
            if ( $existing_timestamp <= time() || $existing_timestamp === $next_run ) {
                return true;
            }
        }

        self::clear_scheduled_scan();

        $scheduled = InstallationScope::wp_schedule_single_event(
            $next_run,
            self::SCHEDULED_SCAN_HOOK,
            [],
            true
        );

        if ( is_wp_error( $scheduled ) ) {
            return $scheduled;
        }

        if ( true !== $scheduled ) {
            return new \WP_Error( 'sitefort_scan_schedule_failed', __( 'WordPress could not schedule the next automated scan.', 'sitefort' ) );
        }

        return true;
    }

    public static function handle_scheduled_scan(): void {
        $settings = self::get_scanner_settings();
        $schedule = is_array( $settings ) ? self::normalize_schedule_name( $settings['schedule'] ?? 'none' ) : 'none';
        if (
            ! is_array( $settings )
            || 'none' === $schedule
            || ! self::is_supported_schedule( $schedule )
            || ! self::allows_scheduled_scans()
        ) {
            self::clear_scheduled_work();
            return;
        }

        $next_schedule = self::reconcile_scheduled_scan( $settings, true, true );
        if ( is_wp_error( $next_schedule ) ) {
            sitefort_log( 'SiteFort: Scheduled scan next-run scheduling failed: ' . $next_schedule->get_error_message() );
        }

        $intensity = (string) ( $settings['scanIntensity'] ?? 'standard' );
        $type      = ( $intensity === 'deep' ) ? 'deep' : 'standard';
        $pending   = InstallationScope::get_transient( self::SCHEDULED_PENDING_TRANSIENT );
        $now       = time();
        if (
            ! is_array( $pending )
            || (string) ( $pending['cadence'] ?? '' ) !== $schedule
            || $now - (int) ( $pending['due_at'] ?? 0 ) >= self::schedule_interval_seconds( $schedule )
        ) {
            self::clear_scheduled_admission_retry();
            $pending = [
                'scan_id' => 'scan_' . wp_generate_uuid4(),
                'type'    => $type,
                'cadence' => $schedule,
                'due_at'  => $now,
            ];
        }

        self::attempt_scheduled_scan(
            (string) $pending['scan_id'],
            (string) $pending['type'],
            (string) $pending['cadence'],
            (int) $pending['due_at']
        );
    }

    public static function retry_scheduled_scan( $scan_id, $type, $cadence, $due_at ): void {
        self::attempt_scheduled_scan(
            sanitize_text_field( (string) $scan_id ),
            'deep' === (string) $type ? 'deep' : 'standard',
            self::normalize_schedule_name( $cadence ),
            (int) $due_at
        );
    }

    private static function attempt_scheduled_scan( string $scan_id, string $type, string $cadence, int $due_at ): void {
        $settings = self::get_scanner_settings();
        $current_schedule = is_array( $settings ) ? self::normalize_schedule_name( $settings['schedule'] ?? 'none' ) : 'none';
        if (
            '' === $scan_id
            || ! self::is_supported_schedule( $cadence )
            || $current_schedule !== $cadence
            || ! self::allows_scheduled_scans()
        ) {
            self::clear_scheduled_admission_retry();
            return;
        }

        $due_at = $due_at > 0 ? $due_at : time();
        if ( time() - $due_at >= self::schedule_interval_seconds( $cadence ) ) {
            sitefort_log( 'SiteFort: Deferred scheduled scan expired at the next cadence window.' );
            self::clear_scheduled_admission_retry();
            return;
        }

        $pending = [ 'scan_id' => $scan_id, 'type' => $type, 'cadence' => $cadence, 'due_at' => $due_at ];
        InstallationScope::set_transient( self::SCHEDULED_PENDING_TRANSIENT, $pending, self::schedule_interval_seconds( $cadence ) + HOUR_IN_SECONDS );

        if ( ScanQueue::is_active() ) {
            self::schedule_admission_retry( $pending, 5 * MINUTE_IN_SECONDS );
            return;
        }

        $key_error = \SiteFort\Modules\Cloud\Service\CloudSettings::get_key_error();
        if ( $key_error ) {
            sitefort_log( 'SiteFort: Scheduled scan skipped - encryption key issue (' . ( $key_error['code'] ?? 'unknown' ) . '). Resolve via the SiteFort admin panel.' );
            self::clear_scheduled_admission_retry();
            return;
        }

        $cloud_settings = \SiteFort\Modules\Cloud\Service\CloudSettings::get_all();
        if ( empty( $cloud_settings['site_token'] ) || empty( $cloud_settings['site_secret'] ) ) {
            self::clear_scheduled_admission_retry();
            return;
        }

        // Schedule crash recovery before requesting admission.
        if ( ! self::schedule_admission_retry( $pending, MINUTE_IN_SECONDS ) ) {
            return;
        }

        $admission = ScanWorker::start_admission_session( $scan_id, 'scheduled', $type, $cadence, $due_at );
        if ( is_wp_error( $admission ) ) {
            if ( ScanWorker::is_retryable_admission_error( $admission ) ) {
                $data = $admission->get_error_data();
                $retry_after = is_array( $data ) ? (int) ( $data['retry_after'] ?? 60 ) : 60;
                self::schedule_admission_retry(
                    $pending,
                    max( 30, min( 15 * MINUTE_IN_SECONDS, $retry_after ) ),
                    true
                );
                return;
            }
            sitefort_log( 'SiteFort: Scheduled scan admission failed: ' . $admission->get_error_message() );
            self::clear_scheduled_admission_retry();
            return;
        }

        $queue = ScanQueue::create( $type, 'scheduled', $scan_id );
        if ( ! is_array( $queue ) || empty( $queue['id'] ) ) {
            ScanWorker::finish_admission_session( $scan_id );
            sitefort_log( 'SiteFort: Scheduled scan aborted. Queue creation failed.' );
            self::clear_scheduled_admission_retry();
            return;
        }

        self::clear_scheduled_admission_retry();
        ScanQueue::pin_feed_versions( $scan_id, $admission );
        ScanWorker::dispatch_next( $scan_id, true );
    }

    private static function schedule_admission_retry( array $pending, int $retry_after, bool $replace_pending = false ): bool {
        if ( ! class_exists( ScannerScheduleManager::class ) ) {
            require_once __DIR__ . '/ScannerScheduleManager.php';
        }
        $args = [
            (string) $pending['scan_id'],
            (string) $pending['type'],
            (string) $pending['cadence'],
            (int) $pending['due_at'],
        ];
        if ( $replace_pending ) {
            $scheduled = ScannerScheduleManager::replace_pending_single(
                self::SCHEDULED_ADMISSION_RETRY_HOOK,
                $args,
                time() + $retry_after,
                self::GROUP
            );
        } else {
            $scheduled = ScannerScheduleManager::ensure_single(
                self::SCHEDULED_ADMISSION_RETRY_HOOK,
                $args,
                time() + $retry_after,
                self::GROUP
            );
        }
        if ( ! $scheduled ) {
            sitefort_log( 'SiteFort: Unable to schedule a deferred scan admission retry.' );
            return false;
        }

        return true;
    }

    public static function check_and_resume( $scheduled_scan_id = '' ): void {
        $scheduled_scan_id = sanitize_text_field( (string) $scheduled_scan_id );
        $queue = ScanQueue::get();
        if ( ! is_array( $queue ) || ! in_array( (string) ( $queue['status'] ?? '' ), [ 'pending', 'running' ], true ) ) {
            self::defer_unschedule( $scheduled_scan_id );
            return;
        }

        $active_scan_id = (string) ( $queue['id'] ?? '' );
        if ( '' === $active_scan_id ) {
            self::defer_unschedule( $scheduled_scan_id );
            return;
        }

        if ( '' !== $scheduled_scan_id && ! hash_equals( $active_scan_id, $scheduled_scan_id ) ) {
            self::defer_unschedule( $scheduled_scan_id );
            return;
        }

        if ( ScanQueue::fail_if_overdue( $queue ) ) {
            self::defer_unschedule( $active_scan_id );
            return;
        }

        // Legacy no-argument tickers are replaced before they are removed.
        if ( '' === $scheduled_scan_id && self::ensure_active_scan_ticker( $active_scan_id ) ) {
            self::clear_legacy_ticker();
        }

        if ( ! class_exists( WorkerLiveness::class ) ) {
            require_once __DIR__ . '/WorkerLiveness.php';
        }
        WorkerLiveness::mark_background_alive( $active_scan_id );
        ScanWorker::heartbeat_admission_session( $active_scan_id );

        if ( ! class_exists( TaskScheduler::class ) ) {
            require_once __DIR__ . '/TaskScheduler.php';
        }

        try {
            TaskScheduler::ensure_progress( $active_scan_id );
        } catch ( \Throwable $e ) {
            sitefort_log( 'SiteFort scanner recovery failed: ' . sanitize_text_field( $e->getMessage() ) );
        }

        $current = ScanQueue::get_job( $active_scan_id );
        if ( ! is_array( $current ) || ! in_array( (string) ( $current['status'] ?? '' ), [ 'pending', 'running' ], true ) ) {
            self::defer_unschedule( $active_scan_id );
        }
    }

    /**
     * Clear again after recurring runners have had a chance to create successors.
     */
    private static function defer_unschedule( string $scan_id ): void {
        self::unschedule( $scan_id );

        add_action(
            'shutdown',
            static function() use ( $scan_id ): void {
                self::unschedule( $scan_id );
            },
            PHP_INT_MAX
        );
    }

    public static function cleanup( string $reason = 'Plugin deactivated', string $error_code = 'plugin_deactivated' ): void {
        $queue = ScanQueue::get();
        $scan_id = is_array( $queue ) ? (string) ( $queue['id'] ?? '' ) : '';
        self::unschedule( $scan_id );
        self::clear_legacy_ticker();
        self::clear_scheduled_work();

        if ( $queue ) {
            $failed = ScanQueue::fail(
                $reason,
                [
                    'error_code' => $error_code,
                    'stage'      => 'plugin_lifecycle',
                    'retryable'  => false,
                    'status_code'=> 409,
                ],
                (string) $queue['id']
            );
            if ( $failed ) {
                ScanQueue::cleanup_task_queue( (string) $queue['id'] );
            }
        }
    }

    private static function clear_scheduled_scan(): void {
        InstallationScope::wp_clear_scheduled_hook( self::SCHEDULED_SCAN_HOOK );
    }

    private static function clear_scheduled_work(): void {
        self::clear_scheduled_scan();
        self::clear_scheduled_admission_retry();
    }

    private static function clear_scheduled_admission_retry(): void {
        InstallationScope::delete_transient( self::SCHEDULED_PENDING_TRANSIENT );
        if ( ! class_exists( ScannerScheduleManager::class ) ) {
            require_once __DIR__ . '/ScannerScheduleManager.php';
        }
        ScannerScheduleManager::clear_all_variants( self::SCHEDULED_ADMISSION_RETRY_HOOK );
    }

    /**
     * @return array<string,mixed>|null
     */
    private static function get_scanner_settings(): ?array {
        if ( ! class_exists( 'SiteFort\\Modules\\Scanner\\Service\\ScannerSettings' ) ) {
            require_once dirname( __DIR__ ) . '/Service/ScannerSettings.php';
        }

        if ( ! class_exists( 'SiteFort\\Modules\\Scanner\\Service\\ScannerSettings' ) ) {
            return null;
        }

        return \SiteFort\Modules\Scanner\Service\ScannerSettings::get_all();
    }

    private static function allows_scheduled_scans(): bool {
        if ( ! class_exists( '\SiteFort\Modules\Cloud\Service\Entitlements' ) ) {
            require_once dirname( dirname( __DIR__ ) ) . '/Cloud/Service/Entitlements.php';
        }

        return class_exists( '\SiteFort\Modules\Cloud\Service\Entitlements' )
            && \SiteFort\Modules\Cloud\Service\Entitlements::allowsScheduledScans();
    }

    private static function normalize_schedule_name( $schedule ): string {
        $schedule = sanitize_key( (string) $schedule );
        return '' === $schedule ? 'none' : $schedule;
    }

    private static function is_supported_schedule( string $schedule ): bool {
        return isset( self::SUPPORTED_SCHEDULES[ $schedule ] );
    }

    private static function schedule_interval_seconds( string $schedule ): int {
        $intervals = [
            'every_6_hours'  => 6 * HOUR_IN_SECONDS,
            'every_12_hours' => 12 * HOUR_IN_SECONDS,
            'daily'          => DAY_IN_SECONDS,
            'weekly'         => WEEK_IN_SECONDS,
        ];
        return (int) ( $intervals[ $schedule ] ?? DAY_IN_SECONDS );
    }

    private static function next_run_timestamp( string $schedule ): int {
        $interval = self::schedule_interval_seconds( $schedule );
        $now      = time();
        $identity = strtolower( untrailingslashit( (string) home_url( '/' ) ) ) . '|' . $schedule;
        $offset   = hexdec( substr( hash( 'sha256', $identity ), 0, 7 ) ) % $interval;
        $window   = intdiv( $now, $interval ) * $interval;
        $next_run = $window + $offset;

        return $next_run > $now ? $next_run : $next_run + $interval;
    }
}
