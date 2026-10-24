<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Queue\Handler;

use SiteFort\Modules\Scanner\Queue\ScanOrchestrator;
use SiteFort\Modules\Scanner\Queue\ScanQueue;
use SiteFort\Modules\Scanner\Repository\TaskQueueRepository;
use SiteFort\Modules\Scanner\ScanController;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Runs one non-file system check.
 */
class SystemCheckHandler {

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

		$payload = is_array( $task['payload'] ?? null ) ? $task['payload'] : [];
		$check_slug = sanitize_key( (string) ( $payload['check_slug'] ?? '' ) );
		if ( '' === $check_slug ) {
			return TaskResult::completed( [ 'status' => 'skipped' ] );
		}

		$controller = $this->ensure_controller();
		if ( ! $controller instanceof ScanController ) {
			ScanQueue::fail(
				__('Scanner controller is unavailable in system check context. Please restart the scan.', 'sitefort'),
				[
					'error_code'        => 'controller_unavailable',
					'stage'             => 'system_checks',
					'retryable'         => true,
					'status_code'       => 500,
					'technical_message' => 'ScanController bootstrap failed for system check task',
				],
				$scan_id
			);

			return TaskResult::completed( [ 'status' => 'failed' ] );
		}

		ScanQueue::set_component_status( $check_slug, 'active' );

		try {
			$last_guard_check  = 0.0;
			$last_guard_result = true;
			$task_repository   = new TaskQueueRepository();
			$execution_guard = static function ( bool $force = false ) use ( $scan_id, $task, $task_repository, &$last_guard_check, &$last_guard_result ): bool {
				$now = microtime( true );
				if ( ! $force && $now - $last_guard_check < 0.5 ) {
					return $last_guard_result;
				}
				$last_guard_check = $now;
				$current_queue = ScanQueue::get();
				$current_task = $task_repository->get_task( (int) $task['id'] );
				$last_guard_result = is_array( $current_queue ) && (string) ( $current_queue['id'] ?? '' ) === $scan_id
					&& is_array( $current_task ) && ( $current_task['status'] ?? '' ) === 'leased'
					&& (int) ( $current_task['attempts'] ?? 0 ) === (int) ( $task['attempts'] ?? 0 );
				return $last_guard_result;
			};
			$scan_result = $controller->run_scan( $check_slug, $scan_id, $execution_guard );
			if ( ! $execution_guard( true ) || ! empty( $scan_result['superseded'] ) ) {
				return TaskResult::completed( [ 'status' => 'superseded' ] );
			}
			$check_failed = is_array( $scan_result ) && ! empty( $scan_result['failed'] );
			$check_complete = ! is_array( $scan_result ) || ! array_key_exists( 'complete', $scan_result )
				? true
				: (bool) $scan_result['complete'];

			$follow_ups = [];

			if ( $check_failed ) {
				ScanQueue::set_component_status( $check_slug, 'failed' );
			} elseif ( $check_complete ) {
				ScanQueue::set_component_status( $check_slug, ! empty( $scan_result['limited'] ) ? 'limited' : 'complete' );
			} else {
				ScanQueue::set_component_status( $check_slug, 'active' );
				$follow_ups[] = [
					'task_type'    => 'system_check',
					'payload'      => [ 'check_slug' => $check_slug ],
					'available_at' => max( time() + 1, min( time() + 300, (int) ( $scan_result['retry_at'] ?? 0 ) ) ),
					'priority'     => ScanQueue::SYSTEM_CHECK_PRIORITY,
					'dedupe_key'   => 'syscheck:' . $check_slug,
				];
			}

			$orchestrator = new ScanOrchestrator( $scan_id );
			if ( $orchestrator->is_ready_for_finalize() ) {
				$follow_ups[] = [
					'task_type'    => 'finalize',
					'payload'      => [ 'scan_id' => $scan_id ],
					'available_at' => time(),
					'priority'     => 10,
					'dedupe_key'   => 'finalize',
				];
			}

			return TaskResult::completed(
				[
					'status'      => $check_failed ? 'failed' : ( $check_complete ? 'completed' : 'pending' ),
					'check_slug'  => $check_slug,
				],
				$follow_ups
			);
		} catch ( \Throwable $e ) {
			return TaskResult::failed( sanitize_text_field( $e->getMessage() ) );
		}
	}

	/**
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
