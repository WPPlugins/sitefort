<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Queue\Handler;

use SiteFort\Modules\Scanner\Queue\ScanOrchestrator;
use SiteFort\Modules\Scanner\Queue\ScanQueue;
use SiteFort\Modules\Scanner\Queue\ScanWorker;
use SiteFort\Modules\Scanner\Queue\WorkerRuntime;
use SiteFort\Modules\Scanner\ScanController;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Executes one bounded file-worker slice.
 */
class ScanWorkerHandler {

	/**
	 * @param array<string,mixed> $task
	 * @param string              $scan_id
	 * @return TaskResult
	 */
	public function handle( array $task, string $scan_id ): TaskResult {
		$queue = ScanQueue::get_job( $scan_id );
		if ( ! is_array( $queue ) || ! in_array( (string) ( $queue['status'] ?? '' ), [ 'pending', 'running' ], true ) ) {
			return TaskResult::completed( [ 'status' => 'idle' ] );
		}

		if ( (int) ( $queue['processed'] ?? 0 ) === 0 && ! InstallationScope::get_transient( 'sitefort_scan_preflight_' . $scan_id ) ) {
			$source = in_array( (string) ( $queue['source'] ?? '' ), [ 'local', 'scheduled', 'cloud' ], true )
				? (string) $queue['source']
				: 'local';
			$type = 'deep' === (string) ( $queue['type'] ?? '' ) ? 'deep' : 'standard';
			$preflight = ScanWorker::start_admission_session( $scan_id, $source, $type );
			if ( is_wp_error( $preflight ) ) {
				if ( ScanWorker::is_retryable_admission_error( $preflight ) ) {
					$data = $preflight->get_error_data();
					$retry_after = is_array( $data ) ? (int) ( $data['retry_after'] ?? 0 ) : 0;

					return TaskResult::failed(
						'Scan admission is temporarily deferred.',
						[
							'status'      => 'deferred',
							'retry_after' => max( 0, min( HOUR_IN_SECONDS, $retry_after ) ),
						]
					);
				}

				$error_code = (string) $preflight->get_error_code();
				$message = (string) $preflight->get_error_message();
				ScanQueue::fail(
					__('Cloud service is temporarily unavailable. Please try again later.', 'sitefort'),
					[
						'error_code'        => sanitize_key( $error_code !== '' ? $error_code : 'preflight_failed' ),
						'stage'             => 'preflight',
						'retryable'         => false,
						'status_code'       => 503,
						'technical_message' => sanitize_text_field( $message ),
					],
					$scan_id
				);

				return TaskResult::completed(
					[
						'status'  => 'failed',
						'message' => $message,
					]
				);
			}

			ScanQueue::pin_feed_versions( $scan_id, $preflight );
		}

		$controller = $this->ensure_controller();
		if ( ! $controller instanceof ScanController ) {
			ScanQueue::fail(
				__('Scanner controller is unavailable in worker context. Please restart the scan.', 'sitefort'),
				[
					'error_code'        => 'controller_unavailable',
					'stage'             => 'controller_bootstrap',
					'retryable'         => true,
					'status_code'       => 500,
					'technical_message' => 'ScanController bootstrap failed for task queue worker',
				],
				$scan_id
			);

			return TaskResult::completed(
				[
					'status'  => 'failed',
					'message' => 'Controller unavailable',
				]
			);
		}

		try {
			if ( ! class_exists( WorkerRuntime::class ) ) {
				require_once dirname( __DIR__ ) . '/WorkerRuntime.php';
			}

			$runtime = WorkerRuntime::current( $scan_id );
			$orchestrator = new ScanOrchestrator( $scan_id );
			$execution_limit = $runtime->get_file_slice_limit_seconds();
			$orchestrator->set_execution_limit( $execution_limit );

			$stats = $orchestrator->run_task_queue_scan_worker_slice();
			$follow_ups = [];
			$upload_plan = $orchestrator->get_upload_task_plan();
			$next_file_worker_available_at = $orchestrator->get_next_file_worker_available_at();

			if ( $orchestrator->has_file_worker_work() ) {
				$follow_ups[] = [
					'task_type'    => 'scan_worker',
					'payload'      => [],
					'available_at' => $next_file_worker_available_at,
					'priority'     => 100,
				];
			}

			if ( ! empty( $upload_plan['has_candidates'] ) ) {
				$follow_ups[] = [
					'task_type'    => 'upload_batch',
					'payload'      => $upload_plan['payload'],
					'available_at' => $upload_plan['available_at'],
					'priority'     => $upload_plan['priority'],
					'dedupe_key'   => TaskResult::build_scan_upload_dedupe_key(),
				];
			}

			if ( $orchestrator->is_ready_for_finalize() ) {
				$follow_ups[] = [
					'task_type'    => 'finalize',
					'payload'      => [ 'scan_id' => $scan_id ],
					'available_at' => time(),
					'priority'     => 10,
					'dedupe_key'   => 'finalize',
				];
			}

			$queue_after = ScanQueue::get_job( $scan_id );

			return TaskResult::completed(
				[
					'status' => is_array( $queue_after ) ? (string) ( $queue_after['status'] ?? 'running' ) : 'running',
					'stats'  => $stats,
				],
				$follow_ups
			);
		} catch ( \Throwable $e ) {
			return TaskResult::failed(
				sanitize_text_field( $e->getMessage() ),
				[
					'status' => 'exception',
				]
			);
		}
	}

	/**
	 * Build a controller on demand for background task execution.
	 *
	 * @return ScanController|null
	 */
	private function ensure_controller(): ?ScanController {
		if ( ! class_exists( ScanController::class ) ) {
			require_once dirname( __DIR__, 2 ) . '/ScanController.php';
		}

		if ( ! class_exists( ScanController::class ) || ! method_exists( ScanController::class, 'build_default_controller' ) ) {
			return null;
		}

		try {
			return ScanController::build_default_controller();
		} catch ( \Throwable $e ) {
			return null;
		}
	}
}
