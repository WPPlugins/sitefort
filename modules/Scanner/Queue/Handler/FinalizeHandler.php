<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Queue\Handler;

use SiteFort\Modules\Scanner\Queue\ScanOrchestrator;
use SiteFort\Modules\Scanner\Queue\ScanQueue;
use SiteFort\Modules\Scanner\Repository\IssueRepository;
use SiteFort\Modules\Scanner\Repository\TaskQueueRepository;
use SiteFort\Modules\Scanner\Service\ScanCachePolicy;
use SiteFort\Modules\Scanner\Service\ScanLogger;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Final scan publication task.
 */
class FinalizeHandler {

	public function handle( array $task, string $scan_id ): TaskResult {
		$queue = ScanQueue::get_job( $scan_id );
		if ( ! is_array( $queue ) || ! in_array( (string) ( $queue['status'] ?? '' ), [ 'pending', 'running' ], true ) ) {
			return TaskResult::completed( [ 'status' => 'idle' ] );
		}

		$dead_tasks = ( new TaskQueueRepository() )->get_dead_tasks( $scan_id );
		$orchestrator = new ScanOrchestrator( $scan_id );
		if ( ! $orchestrator->is_ready_for_finalize() ) {
			return TaskResult::completed(
				[
					'status'  => 'deferred',
					'message' => 'Finalize gate not yet satisfied',
				]
			);
		}

		// Local hits are confirmed against the newest policy; requeued files hold finalize back.
		if ( ! ScanCachePolicy::revalidate_before_finalize( $scan_id ) ) {
			$db_error = ScanCachePolicy::last_error();
			return TaskResult::failed( 'Cached result revalidation failed' . ( '' !== $db_error ? ': ' . $db_error : '.' ) );
		}
		if ( ! $orchestrator->is_ready_for_finalize() ) {
			return TaskResult::completed(
				[
					'status'  => 'deferred',
					'message' => 'Rechecking cached results against current intelligence',
				]
			);
		}

		$this->stage_dead_task_issues( $scan_id, $dead_tasks );
		$orchestrator->log_deep_analysis_credit_summary_if_needed();
		ScanLogger::log_for_scan( $scan_id, 'Publishing final scan results...' );
		if ( false === ScanQueue::complete( $scan_id ) ) {
			return TaskResult::failed( 'Scan results could not be published.' );
		}

		return TaskResult::completed(
			[
				'status' => 'completed',
			]
		);
	}

	private function stage_dead_task_issues( string $scan_id, array $dead_tasks ): void {
		foreach ( $dead_tasks as $dead_task ) {
			$task_type = sanitize_key( (string) ( $dead_task['task_type'] ?? 'task' ) );
			$error_message = sanitize_text_field( (string) ( $dead_task['result']['error'] ?? 'Task failed repeatedly' ) );
			$hash = IssueRepository::generateHash( 'system_error', 'task:' . $task_type . ':' . (int) ( $dead_task['id'] ?? 0 ) );

			IssueRepository::stage(
				[
					'scan_id'  => $scan_id,
					'hash'     => $hash,
					'type'     => 'system_error',
					'status'   => 'failed',
					'severity' => 'low',
					'message'  => sprintf( /* translators: 1: background task type, 2: error message. */ __('Background task "%1$s" failed repeatedly: %2$s', 'sitefort'), $task_type, $error_message ),
					'file'     => '(scan)',
					'data'     => [
						'source'      => 'task_queue_finalize',
						'task_type'   => $task_type,
						'task_id'     => (int) ( $dead_task['id'] ?? 0 ),
						'attempts'    => (int) ( $dead_task['attempts'] ?? 0 ),
						'error_code'  => 'task_dead_letter',
					],
				]
			);
		}
	}
}
