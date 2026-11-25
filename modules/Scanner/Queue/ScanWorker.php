<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Queue;

use SiteFort\Modules\Cloud\Services\CloudScanner;
use SiteFort\Modules\Cloud\License\LicenseManager;
use SiteFort\Modules\Cloud\SecureApi;
use SiteFort\Modules\Cloud\Service\CloudSettings;
use SiteFort\Includes\SiteFortKeyManager;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class ScanWorker {

	private const ADMISSION_TRANSIENT_PREFIX = 'sitefort_scan_admission_';
	private const ADMISSION_HEARTBEAT_INTERVAL = 5 * MINUTE_IN_SECONDS;
	private const ADMISSION_FINISH_RETRY_HOOK = 'sitefort_scan_admission_finish_retry';
	private const ADMISSION_FINISH_RETRY_GROUP = 'sitefort_scanner';
	private const ADMISSION_FINISH_MAX_ATTEMPTS = 5;
	private const ADMISSION_HEARTBEAT_RETRY_BASE = MINUTE_IN_SECONDS;
	private const ADMISSION_HEARTBEAT_RETRY_MAX = 5 * MINUTE_IN_SECONDS;
	private const LINK_RECHECK_TRANSIENT_PREFIX = 'sitefort_scan_link_recheck_';

	const AJAX_ACTION = 'sitefort_scan_worker';

	public static function register() {
		add_action( 'wp_ajax_' . self::AJAX_ACTION, [ __CLASS__, 'handle_ajax' ] );
		add_action( 'wp_ajax_nopriv_' . self::AJAX_ACTION, [ __CLASS__, 'handle_ajax' ] );
		add_action( 'sitefort_scan_worker_fallback', [ __CLASS__, 'run_fallback' ], 10, 1 );
		add_action( 'sitefort_scan_completed', [ __CLASS__, 'finish_admission_session' ], 5, 1 );
		add_action( 'sitefort_scan_failed', [ __CLASS__, 'finish_admission_session' ], 5, 1 );
		add_action( 'sitefort_scan_stopped', [ __CLASS__, 'finish_admission_session' ], 5, 1 );
		add_action( self::ADMISSION_FINISH_RETRY_HOOK, [ __CLASS__, 'retry_finish_admission_session' ], 10, 2 );
	}

	/**
	 * Request scan authorization and service readiness as one idempotent operation.
	 *
	 * @return array|\WP_Error
	 */
	public static function start_admission_session(
		string $scan_id,
		string $source,
		string $intensity,
		string $cadence = '',
		int $due_at = 0,
		$cloud = null
	) {
		if ( ! $cloud ) {
			if ( ! class_exists( CloudScanner::class ) ) {
				require_once dirname( dirname( __DIR__ ) ) . '/Cloud/Services/CloudScanner.php';
			}
			$cloud = new CloudScanner();
		}

		$response = $cloud->start_scan_session( $scan_id, $source, $intensity, $cadence, $due_at );
		if ( is_wp_error( $response ) ) {
			return self::normalize_admission_error( $response, $scan_id, $source );
		}

		if ( ! is_array( $response ) ) {
			return new \WP_Error( 'scan_admission_invalid', __( 'The cloud service returned an invalid response.', 'sitefort' ) );
		}

		$decision = sanitize_key( (string) ( $response['decision'] ?? '' ) );
		if ( 'admitted' !== $decision ) {
			$public_code = sanitize_key( (string) ( $response['code'] ?? $response['reason'] ?? 'scan_conflict' ) );
			return new \WP_Error(
				'scan_session_rejected',
				self::admission_error_message( $public_code, false )
			);
		}

		$preflight_payload = $response['preflight'] ?? null;
		if ( ! is_array( $preflight_payload ) ) {
			self::attempt_finish_admission_session( $scan_id, 1, $cloud );
			return new \WP_Error( 'scan_admission_invalid', __( 'The cloud service returned an invalid response.', 'sitefort' ) );
		}
		$preflight = self::evaluate_preflight( $cloud, $scan_id, true, $preflight_payload );
        \SiteFort\Modules\Scanner\Service\ScanCachePolicy::accept( $scan_id, $preflight_payload['cache_policy'] ?? null, (string) ( $response['_cache_nonce'] ?? '' ) );
		if ( is_wp_error( $preflight ) ) {
			self::attempt_finish_admission_session( $scan_id, 1, $cloud );
			return $preflight;
		}

		$preflight_key = 'sitefort_scan_preflight_' . $scan_id;
		$admission_key = self::admission_transient_key( $scan_id );
		InstallationScope::set_transient( $preflight_key, true, DAY_IN_SECONDS );
		InstallationScope::set_transient(
			$admission_key,
			[
				'scan_id'           => $scan_id,
				'last_heartbeat_at' => time(),
			],
			DAY_IN_SECONDS
		);
		if ( true !== InstallationScope::get_transient( $preflight_key ) || ! is_array( InstallationScope::get_transient( $admission_key ) ) ) {
			InstallationScope::delete_transient( $preflight_key );
			InstallationScope::delete_transient( $admission_key );
			self::attempt_finish_admission_session( $scan_id, 1, $cloud );

			return new \WP_Error(
				'scan_session_state_unavailable',
				__( 'Scan admission state could not be persisted locally.', 'sitefort' )
			);
		}

		return $response;
	}

	public static function heartbeat_admission_session( string $scan_id, bool $force = false ): bool {
		$key = self::admission_transient_key( $scan_id );
		$marker = InstallationScope::get_transient( $key );
		if ( ! is_array( $marker ) || ! empty( $marker['finish_attempt'] ) ) {
			return false;
		}
		if ( 'invalid' === ( $marker['heartbeat_state'] ?? '' ) ) {
			return false;
		}
		$next_attempt = (int) ( $marker['next_heartbeat_at'] ?? ( (int) ( $marker['last_heartbeat_at'] ?? 0 ) + self::ADMISSION_HEARTBEAT_INTERVAL ) );
		if ( ! $force && $next_attempt > time() ) {
			return empty( $marker['heartbeat_failures'] );
		}

		$marker['last_heartbeat_at'] = time();
		$marker['next_heartbeat_at'] = time() + self::ADMISSION_HEARTBEAT_INTERVAL;
		InstallationScope::set_transient( $key, $marker, DAY_IN_SECONDS );
		if ( ! class_exists( CloudScanner::class ) ) {
			require_once dirname( dirname( __DIR__ ) ) . '/Cloud/Services/CloudScanner.php';
		}
		$response = ( new CloudScanner() )->heartbeat_scan_session( $scan_id );
		// Ignore responses arriving after session closure.
		$marker = InstallationScope::get_transient( $key );
		if ( ! is_array( $marker ) || ! empty( $marker['finish_attempt'] ) ) {
			return false;
		}
		if ( 'invalid' === ( $marker['heartbeat_state'] ?? '' ) ) {
			return false;
		}
		if ( is_array( $response ) ) {
			\SiteFort\Modules\Scanner\Service\ScanCachePolicy::accept( $scan_id, $response['cache_policy'] ?? null, (string) ( $response['_cache_nonce'] ?? '' ) );
		}
		$refreshed = is_array( $response ) && 'refreshed' === ( $response['status'] ?? '' );

		$marker['heartbeat_failures'] = $refreshed ? 0 : min( 10, (int) ( $marker['heartbeat_failures'] ?? 0 ) + 1 );
		$marker['heartbeat_state'] = $refreshed ? 'healthy' : 'retrying';
		$delay = self::ADMISSION_HEARTBEAT_INTERVAL;
		if ( ! $refreshed ) {
			$data = is_wp_error( $response ) ? $response->get_error_data() : [];
			$retry_after = is_array( $data ) ? max( 0, (int) ( $data['retry_after'] ?? 0 ) ) : 0;
			$backoff = min( self::ADMISSION_HEARTBEAT_RETRY_MAX, self::ADMISSION_HEARTBEAT_RETRY_BASE * ( 2 ** min( 4, $marker['heartbeat_failures'] - 1 ) ) );
			$delay = max( $retry_after, $backoff ) + wp_rand( 0, 15 );
			if ( self::is_session_invalid( $response ) ) {
				$marker['heartbeat_state'] = 'invalid';
			}
		}
		$marker['next_heartbeat_at'] = time() + $delay;
		InstallationScope::set_transient( $key, $marker, DAY_IN_SECONDS );

		return $refreshed;
	}

	private static function is_session_invalid( $response ): bool {
		if ( ! is_wp_error( $response ) ) {
			return false;
		}
		$data = $response->get_error_data();
		return is_array( $data )
			&& 409 === (int) ( $data['status'] ?? 0 )
			&& 'session_invalid' === ( $data['response']['code'] ?? '' );
	}

	public static function finish_admission_session( $event ): bool {
		$scan_id = is_array( $event ) ? (string) ( $event['scan_id'] ?? '' ) : (string) $event;
		$scan_id = sanitize_text_field( $scan_id );
		if ( '' === $scan_id ) {
			return false;
		}

		return self::attempt_finish_admission_session( $scan_id, 1 );
	}

	public static function retry_finish_admission_session( $scan_id, $attempt = 1 ): bool {
		$scan_id = sanitize_text_field( (string) $scan_id );
		if ( '' === $scan_id ) {
			return false;
		}

		return self::attempt_finish_admission_session( $scan_id, max( 1, (int) $attempt ) );
	}

	/**
	 * Close the cloud-side session, retaining local state until closure succeeds.
	 *
	 * @param object|null $cloud Optional CloudScanner-compatible client for the admission path.
	 */
	private static function attempt_finish_admission_session( string $scan_id, int $attempt, $cloud = null ): bool {
		$key = self::admission_transient_key( $scan_id );

		if ( ! $cloud ) {
			if ( ! class_exists( CloudScanner::class ) ) {
				require_once dirname( dirname( __DIR__ ) ) . '/Cloud/Services/CloudScanner.php';
			}
			$cloud = new CloudScanner();
		}

		$response = $cloud->finish_scan_session( $scan_id );
		if ( ! is_wp_error( $response ) ) {
            \SiteFort\Modules\Scanner\Service\ScanCachePolicy::forget( $scan_id );
			InstallationScope::delete_transient( $key );
			return true;
		}

		// Preserve evidence of the admitted session even if its original marker expired.
		InstallationScope::set_transient(
			$key,
			[
				'scan_id'           => $scan_id,
				'last_heartbeat_at' => 0,
				'finish_attempt'     => $attempt,
			],
			DAY_IN_SECONDS
		);

		if ( $attempt >= self::ADMISSION_FINISH_MAX_ATTEMPTS ) {
			sitefort_log( 'SiteFort: Cloud scan session could not be closed after retrying.' );
			return false;
		}

		if ( ! class_exists( ScannerScheduleManager::class ) ) {
			require_once __DIR__ . '/ScannerScheduleManager.php';
		}

		$delay = min( 15 * MINUTE_IN_SECONDS, MINUTE_IN_SECONDS * ( 2 ** ( $attempt - 1 ) ) );
		$scheduled = ScannerScheduleManager::ensure_single(
			self::ADMISSION_FINISH_RETRY_HOOK,
			[ $scan_id, $attempt + 1 ],
			time() + $delay,
			self::ADMISSION_FINISH_RETRY_GROUP
		);
		if ( ! $scheduled ) {
			sitefort_log( 'SiteFort: Unable to schedule a cloud scan session cleanup retry.' );
		}

		return false;
	}

	private static function admission_transient_key( string $scan_id ): string {
		return self::ADMISSION_TRANSIENT_PREFIX . substr( hash( 'sha256', $scan_id ), 0, 24 );
	}

	private static function normalize_admission_error( \WP_Error $error, string $scan_id, string $source ): \WP_Error {
		$data = $error->get_error_data();
		$data = is_array( $data ) ? $data : [];
		$response = is_array( $data['response'] ?? null ) ? $data['response'] : [];
		$public_code = sanitize_key( (string) ( $response['code'] ?? $response['reason'] ?? '' ) );
		$status = (int) ( $data['status'] ?? 0 );
		if ( 429 === $status ) {
			$retry_after = max( 1, (int) ( $data['retry_after'] ?? 60 ) );
			// Edge and admission deferrals share one public response, so jitter both.
			$spread = 'scheduled' === $source ? 241 : 21;
			$retry_after += hexdec( substr( hash( 'sha256', $scan_id ), 0, 7 ) ) % $spread;
			return new \WP_Error(
				'scan_deferred',
				self::admission_error_message( 'scan_deferred', true ),
				[
					'retry_after' => min( HOUR_IN_SECONDS, $retry_after ),
				]
			);
		}
		if ( in_array( $status, [ 403, 409 ], true ) && '' !== $public_code ) {
			if ( 'authentication_failed' === $public_code && self::link_revoked() ) {
				return new \WP_Error(
					'not_connected',
					__( 'This site is no longer connected to SiteFort. Reconnect it in Settings.', 'sitefort' ),
					[ 'status' => $status ]
				);
			}
			return new \WP_Error(
				$public_code,
				self::admission_error_message( $public_code, false ),
				[ 'status' => $status ]
			);
		}
		if ( $status >= 500 && 'service_unavailable' === $public_code ) {
			return new \WP_Error(
				'service_unavailable',
				self::admission_error_message( 'service_unavailable', true ),
				[
					'status'      => $status,
					'retry_after' => max( 1, (int) ( $data['retry_after'] ?? 60 ) ),
				]
			);
		}
		return $error;
	}

	private static function link_revoked(): bool {
		$settings = CloudSettings::get_all();
		// Per-token key so a reconnected site is rechecked at once.
		$key = self::LINK_RECHECK_TRANSIENT_PREFIX . substr( hash( 'sha256', (string) ( $settings['site_token'] ?? '' ) ), 0, 16 );
		if ( ! InstallationScope::get_transient( $key ) ) {
			InstallationScope::set_transient( $key, 1, 5 * MINUTE_IN_SECONDS );
			( new LicenseManager( $settings ) )->check_status( SecureApi::SCANNER_WORKER_TIMEOUT_SECONDS, 1 );
			$settings = CloudSettings::get_all();
		}

		return empty( $settings['site_token'] ) || empty( $settings['site_secret'] );
	}

	public static function is_retryable_admission_error( \WP_Error $error ): bool {
		$code = (string) $error->get_error_code();
		if ( in_array( $code, [ 'scan_deferred', 'scan_session_state_unavailable', 'service_unavailable', 'api_server_error', 'http_exception', 'http_request_failed', 'rate_limited' ], true ) ) {
			return true;
		}

		$data = $error->get_error_data();
		return is_array( $data ) && (int) ( $data['status'] ?? 0 ) >= 500;
	}

	private static function admission_error_message( string $code, bool $deferred ): string {
		if ( in_array( $code, [ 'license_required', 'scheduled_scan_not_entitled' ], true ) ) {
			return __('Scheduled scans require an active Pro license.', 'sitefort');
		}
		if ( 'authentication_failed' === $code ) {
			return __('SiteFort couldn’t verify this site. Refresh your license in Settings. If the issue continues, contact support.', 'sitefort');
		}
		if ( $deferred ) {
			return __('SiteFort cannot start the scan while the cloud service is temporarily unavailable. Please try again in a few minutes.', 'sitefort');
		}
		return __('SiteFort could not start the scan. Review the scan log for details. If the issue continues, contact SiteFort support.', 'sitefort');
	}

	public static function handle_ajax() {
		if ( ! self::verify_loopback_request() ) {
			wp_send_json_error( [ 'message' => __( 'Unauthorized worker request', 'sitefort' ) ], 403 );
		}

		ignore_user_abort( true );

		$payload = self::get_loopback_payload();
		$scan_id = sanitize_text_field( (string) ( $payload['scan_id'] ?? '' ) );
		if ( ! class_exists( WorkerRuntime::class ) ) {
			require_once __DIR__ . '/WorkerRuntime.php';
		}
		WorkerRuntime::mark_worker_active( $scan_id );

		if ( ! class_exists( WorkerLiveness::class ) ) {
			require_once __DIR__ . '/WorkerLiveness.php';
		}
		WorkerLiveness::mark_background_alive( $scan_id );

		if ( function_exists( 'fastcgi_finish_request' ) || function_exists( 'litespeed_finish_request' ) ) {
			self::send_loopback_ack();
			self::run( $scan_id );
			return;
		}

		$result = self::run( $scan_id );
		wp_send_json_success( $result );
	}

	private static function verify_loopback_request(): bool {
		self::ensure_loopback_manager_loaded();
		$payload = self::get_loopback_payload();
		$scan_id   = $payload['scan_id'];
		$token     = $payload['token'];
		$timestamp = $payload['timestamp'];
		$signature = $payload['signature'];

		if ( $scan_id === '' || $token === '' || $timestamp <= 0 || $signature === '' ) {
			self::log_loopback_auth_failure( 'missing_payload', $payload['source'] );
			return false;
		}

		if ( abs( time() - $timestamp ) > 60 ) {
			self::log_loopback_auth_failure( 'timestamp_out_of_window', $payload['source'] );
			return false;
		}

		$secret = SiteFortKeyManager::get_scan_secret( $scan_id, self::AJAX_ACTION );
		if ( $secret === '' ) {
			self::log_loopback_auth_failure( 'secret_missing', $payload['source'] );
			return false;
		}
		$expected_sig = SiteFortKeyManager::build_signature( $scan_id, self::AJAX_ACTION, $token, $timestamp );

		if ( ! hash_equals( $expected_sig, $signature ) ) {
			self::log_loopback_auth_failure( 'signature_mismatch', $payload['source'] );
			return false;
		}

		// Reject replayed signatures within the auth window.
		if ( ! self::mark_loopback_signature_used( $signature ) ) {
			self::log_loopback_auth_failure( 'replay_detected', $payload['source'] );
			return false;
		}

		return true;
	}

	/**
	 * Resolve worker payload from headers or POST.
	 *
	 * @return array{scan_id:string,token:string,timestamp:int,signature:string,source:string}
	 */
	private static function get_loopback_payload(): array {
		$payload = [
			'scan_id'   => '',
			'token'     => '',
			'timestamp' => 0,
			'signature' => '',
			'source'    => '',
		];

			$header_scan_id = sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_SITEFORT_WORKER_SCAN'] ?? '' ) );
			$header_token = sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_SITEFORT_WORKER_TOKEN'] ?? '' ) );
			$header_ts = sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_SITEFORT_WORKER_TIMESTAMP'] ?? '' ) );
			$header_sig = sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_SITEFORT_WORKER_SIGNATURE'] ?? '' ) );

			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Worker callbacks are authenticated with signed headers/body tokens instead of admin nonces.
			$post_scan_id = sanitize_text_field( wp_unslash( $_POST['worker_scan_id'] ?? '' ) );
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Worker callbacks are authenticated with signed headers/body tokens instead of admin nonces.
			$post_token = sanitize_text_field( wp_unslash( $_POST['worker_token'] ?? '' ) );
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Worker callbacks are authenticated with signed headers/body tokens instead of admin nonces.
			$post_ts = sanitize_text_field( wp_unslash( $_POST['worker_ts'] ?? '' ) );
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Worker callbacks are authenticated with signed headers/body tokens instead of admin nonces.
			$post_sig = sanitize_text_field( wp_unslash( $_POST['worker_sig'] ?? '' ) );

		if ( $header_scan_id && $header_token && $header_ts && $header_sig ) {
			$payload['scan_id'] = $header_scan_id;
			$payload['token'] = $header_token;
			$payload['timestamp'] = intval( $header_ts );
			$payload['signature'] = $header_sig;
			$payload['source'] = 'header';

			if ( $post_scan_id || $post_token || $post_ts || $post_sig ) {
				$header_payload = $header_scan_id . '|' . $header_token . '|' . $header_ts . '|' . $header_sig;
				$post_payload = $post_scan_id . '|' . $post_token . '|' . $post_ts . '|' . $post_sig;
				if ( ! hash_equals( $header_payload, $post_payload ) ) {
					self::log_loopback_auth_failure( 'payload_mismatch', 'header+post' );
					return [
						'scan_id'   => '',
						'token'     => '',
						'timestamp' => 0,
						'signature' => '',
						'source'    => 'header+post',
					];
				}
			}

			return $payload;
		}

		if ( $post_scan_id && $post_token && $post_ts && $post_sig ) {
			$payload['scan_id'] = $post_scan_id;
			$payload['token'] = $post_token;
			$payload['timestamp'] = intval( $post_ts );
			$payload['signature'] = $post_sig;
			$payload['source'] = 'post';
		}

		return $payload;
	}

	/**
	 * Load loopback key manager without relying on autoloaders.
	 *
	 * @return void
	 */
	private static function ensure_loopback_manager_loaded(): void {
		if ( class_exists( SiteFortKeyManager::class ) ) {
			return;
		}

		$includes = dirname( __DIR__, 3 ) . '/includes/';

		$master_path = $includes . 'MasterKey.php';
		if ( file_exists( $master_path ) ) {
			require_once $master_path;
		}

		$path = $includes . 'SiteFortKeyManager.php';
		if ( file_exists( $path ) ) {
			require_once $path;
		}
	}

	/**
	 * Send a fast loopback ACK to avoid client aborts on async requests.
	 *
	 * @return void
	 */
	private static function send_loopback_ack(): void {
		if ( headers_sent() ) {
			return;
		}

		nocache_headers();
		header( 'Content-Type: application/json; charset=' . \get_option( 'blog_charset' ) );
		echo wp_json_encode( [
			'success' => true,
			'data'    => [ 'status' => 'accepted' ],
		] );

		self::finish_request();
	}

	/**
	 * Finish the HTTP response early across common PHP server APIs.
	 *
	 * @return void
	 */
	private static function finish_request(): void {
		if ( function_exists( 'litespeed_finish_request' ) ) {
			@litespeed_finish_request();
			return;
		}

		if ( function_exists( 'fastcgi_finish_request' ) ) {
			@fastcgi_finish_request();
			return;
		}

		if ( function_exists( 'session_write_close' ) ) {
			@session_write_close();
		}

		while ( ob_get_level() > 0 ) {
			@ob_end_flush();
		}
		@flush();
	}

	/**
	 * Prevent replay of authenticated loopback requests.
	 *
	 * @param string $signature Request signature.
	 * @return bool True if the signature is fresh.
	 */
	private static function mark_loopback_signature_used( string $signature ): bool {
		if ( $signature === '' ) {
			return false;
		}

		$key = 'sitefort_worker_sig_' . substr( hash( 'sha256', $signature ), 0, 32 );
		if ( InstallationScope::get_transient( $key ) ) {
			return false;
		}

		InstallationScope::set_transient( $key, 1, 120 );
		return true;
	}

	/**
	 * Throttle auth failure logging to avoid log storms.
	 *
	 * @param string $reason Failure reason.
	 * @param string $source Payload source (header|post|header+post).
	 * @return void
	 */
	private static function log_loopback_auth_failure( string $reason, string $source ): void {
		$throttle_key = 'sitefort_worker_auth_fail_log_' . $reason;
		if ( InstallationScope::get_transient( $throttle_key ) ) {
			return;
		}

		InstallationScope::set_transient( $throttle_key, 1, 60 );

		self::log( sprintf( 'Worker auth rejected (%s). Source=%s.', $reason, $source ?: 'none' ) );
	}
	/**
	 * Run one scanner worker tick.
	 *
	 * @return array Result of this worker tick.
	 */
	public static function run( ?string $scan_id = null ) {
		if ( ! InstallationScope::is_owner() ) {
			return InstallationScope::on_owner( [ self::class, 'run' ], $scan_id );
		}
		if ( ! class_exists( TaskRunner::class ) ) {
			require_once __DIR__ . '/TaskRunner.php';
		}
		if ( ! class_exists( TaskScheduler::class ) ) {
			require_once __DIR__ . '/TaskScheduler.php';
		}
		if ( ! class_exists( WorkerRuntime::class ) ) {
			require_once __DIR__ . '/WorkerRuntime.php';
		}

		$queue = $scan_id ? ScanQueue::get_job( $scan_id ) : ScanQueue::get();
		if ( ! is_array( $queue ) ) {
			return [
				'status'  => 'idle',
				'message' => 'No active scan',
			];
		}

		if ( ! in_array( (string) ( $queue['status'] ?? '' ), [ 'pending', 'running' ], true ) ) {
			return [
				'status'  => 'idle',
				'message' => 'No active scan',
			];
		}

		$scan_id = $scan_id ?: (string) ( $queue['id'] ?? '' );
		\SiteFort\Modules\Scanner\Service\ScanLogger::capture_memory_baseline( $scan_id );

		$runtime = WorkerRuntime::current( $scan_id );
		$result = [
			'status' => 'failed',
		];

		try {
			WorkerRuntime::mark_worker_active( $scan_id );
			$runner = new TaskRunner();
			$result = $runner->run_tick( $scan_id, $runtime );
		} finally {
			\SiteFort\Modules\Scanner\Service\ScanLogger::capture_memory_end( $scan_id );
			WorkerRuntime::clear_worker_active( $scan_id );
		}

		if ( ! empty( $result['available_work'] ) && '' !== $scan_id ) {
			TaskScheduler::dispatch_worker( $scan_id, true );
		} elseif ( ! empty( $result['pending_work'] ) && ! empty( $result['next_available_at'] ) && '' !== $scan_id ) {
			$delay = max( 1, (int) $result['next_available_at'] - time() );
			TaskScheduler::schedule_worker_wakeup( $scan_id, $delay );
		} elseif ( ! empty( $result['pending_work'] ) && '' !== $scan_id ) {
			TaskScheduler::schedule_worker_wakeup( $scan_id, 30 );
		}

		return $result;
	}

	/**
	 * Scheduled fallback runner.
	 *
	 * @param string $scheduled_scan_id Optional scan ID bound to the scheduled event.
	 * @return array<string,mixed>|void
	 */
	public static function run_fallback( $scheduled_scan_id = '' ) {
		// Only WP-Cron fires this hook; reaching here proves scheduled
		// execution works on this host.
		if ( ! class_exists( WorkerLiveness::class ) ) {
			require_once __DIR__ . '/WorkerLiveness.php';
		}
		WorkerLiveness::mark_background_alive( sanitize_text_field( (string) $scheduled_scan_id ) );

		if ( ! ScanQueue::is_active() ) {
			return;
		}

		$queue = ScanQueue::get();
		$active_scan_id = is_array( $queue ) ? (string) ( $queue['id'] ?? '' ) : '';
		$scheduled_scan_id = sanitize_text_field( (string) $scheduled_scan_id );

		// Ignore stale fallback events from older scans.
		if ( $scheduled_scan_id !== '' && $active_scan_id !== '' && ! hash_equals( $active_scan_id, $scheduled_scan_id ) ) {
			return;
		}

		return self::run( $active_scan_id );
	}

	/**
	 * Normalize raw preflight responses into the canonical worker contract.
	 *
	 * @param array|\WP_Error $preflight Raw preflight response.
	 * @return array|\WP_Error Normalized preflight response.
	 */
	public static function normalize_preflight_result( $preflight ) {
		if ( is_wp_error( $preflight ) ) {
			return $preflight;
		}

		$status = (string) ( $preflight['status'] ?? '' );
		if ( $status !== '' && $status !== 'ready' ) {
			$message = (string) ( $preflight['message'] ?? __('Cloud preflight failed.', 'sitefort') );
			// Pass through the actual status (e.g. license_invalid, maintenance) as the error code.
			$code = in_array( $status, [ 'license_invalid', 'service_inactive', 'unavailable', 'maintenance' ], true ) ? $status : 'preflight_failed';
			$data = [];
			if ( isset( $preflight['retry_after'] ) && $preflight['retry_after'] !== null ) {
				$data['retry_after'] = (int) $preflight['retry_after'];
			}
			return new \WP_Error( $code, $message, $data );
		}

		return $preflight;
	}

	/**
	 * Evaluate the full scan-start preflight contract.
	 *
	 * When $persist_side_effects is false, this validates the same gate without
	 * mutating scan-specific runtime state such as signature pinning or cache
	 * metadata persistence.
	 *
	 * @param CloudScanner|null $cloud Cloud scanner instance.
	 * @param string            $scan_id Scan UUID for scan-scoped persistence.
	 * @param bool              $persist_side_effects Whether to persist runtime side effects.
	 * @return array|WP_Error
	 */
	public static function evaluate_preflight( $cloud = null, string $scan_id = '', bool $persist_side_effects = true, $preflight_override = null ) {
		if ( ! $cloud ) {
			if ( ! class_exists( 'SiteFort\\Modules\\Cloud\\Services\\CloudScanner' ) ) {
				require_once dirname( dirname( __DIR__ ) ) . '/Cloud/Services/CloudScanner.php';
			}
			$cloud = new CloudScanner();
		}

		// Preflight runs once per scan: reuse the signature already pinned on the scan-queue
		// row. Re-running it per worker re-invalidates the hash cache mid-scan.
		if ( $persist_side_effects && $scan_id !== '' ) {
			$pinned_version = ScanQueue::get_pinned_signature_version( $scan_id );
			if ( is_string( $pinned_version ) && $pinned_version !== '' ) {
				self::log( 'Using pinned signature version: ' . $pinned_version );
				return [
					'signature_version'    => $pinned_version,
					'status'               => 'ready',
                    'hash_cache_epoch' => ( \SiteFort\Modules\Scanner\Service\ScanCachePolicy::get( $scan_id ) )['epoch'] ?? '',
					'credit_limit_reached' => (bool) InstallationScope::get_transient( 'sitefort_deep_analysis_credit_exhausted_' . $scan_id ),
				];
			}
		}

		$preflight = self::normalize_preflight_result(
			null !== $preflight_override ? $preflight_override : $cloud->preflight_check()
		);
		if ( is_wp_error( $preflight ) ) {
			return $preflight;
		}

		$signature_version = (string) ( $preflight['signature_version'] ?? '' );

		if ( ScanQueue::is_placeholder_signature_version( $signature_version ) ) {
			return new \WP_Error(
				'preflight_failed',
				__( 'Failed to retrieve malware signature version from Intel Engine', 'sitefort' )
			);
		}

		if ( $persist_side_effects && $scan_id !== '' ) {
			InstallationScope::set_transient( 'sitefort_scan_sig_version_' . $scan_id, $signature_version, HOUR_IN_SECONDS );

			global $wpdb;
			$table_name = InstallationScope::table_prefix() . 'sitefort_scan_queue';
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Persists the resolved signature version to the plugin-owned scan queue record.
			$wpdb->update(
				$table_name,
				[ 'malware_signature_version' => $signature_version ],
				[ 'job_id' => $scan_id ],
				[ '%s' ],
				[ '%s' ]
			);
		}

		// Parse license/credit block and persist for the credit widget.
		$license = $preflight['license'] ?? null;
		if ( is_array( $license ) ) {
			$credits_remaining    = isset( $license['credits_remaining'] ) ? (int) $license['credits_remaining'] : -1;
			$credits_total        = isset( $license['credits_total'] )     ? (int) $license['credits_total']     : -1;
			$credit_reset_at      = $license['credit_reset_at'] ?? null;
			$credit_limit_reached = (bool) ( $license['credit_limit_reached'] ?? false );
			$credit_block_reason  = isset( $license['credit_block_reason'] ) ? (string) $license['credit_block_reason'] : null;
			$license_plan         = (string) ( $license['type'] ?? 'free' );

			if ( $persist_side_effects ) {
				if ( ! class_exists( '\SiteFort\Modules\Cloud\Service\CloudSettings' ) ) {
					require_once dirname( dirname( __DIR__ ) ) . '/Cloud/Service/CloudSettings.php';
				}
				if ( class_exists( '\SiteFort\Modules\Cloud\Service\CloudSettings' ) ) {
					\SiteFort\Modules\Cloud\Service\CloudSettings::update_stored_fields( [
						'license_plan'              => $license_plan,
						'scan_credits_remaining'    => $credits_remaining,
						'scan_credits_total'        => $credits_total,
						'scan_credit_reset_at'      => $credit_reset_at,
						'scan_credit_limit_reached' => $credit_limit_reached,
						'scan_credit_block_reason'  => $credit_block_reason,
					] );
				}
			}
		}

		if ( $persist_side_effects ) {
			self::log( 'Preflight check passed. Signature version: ' . $signature_version );
		}

		return [
			'signature_version'    => $signature_version,
			'status'               => 'ready',
			'credit_limit_reached' => isset( $credit_limit_reached ) ? $credit_limit_reached : false,
		];
	}

	/**
	 * Dispatch the next worker.
	 *
	 * @return void
	 */
	public static function dispatch_next( ?string $scan_id = null, bool $force = false ) {
		if ( ! class_exists( TaskScheduler::class ) ) {
			require_once __DIR__ . '/TaskScheduler.php';
		}

		TaskScheduler::dispatch_worker( $scan_id, $force );
	}

	/**
	 * Log message to ScanLogger if available.
	 *
	 * @param string $message Log message.
	 * @return void
	 */
	private static function log( string $message ) {
		if ( class_exists( 'SiteFort\\Modules\\Scanner\\Service\\ScanLogger' ) ) {
			\SiteFort\Modules\Scanner\Service\ScanLogger::log( $message );
		}
	}

}
