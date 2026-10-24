<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Queue;

use SiteFort\Includes\DataDirectoryProtection;
use SiteFort\Modules\Scanner\FileIntegrity\FSMEngine;
use SiteFort\Modules\Scanner\Repository\IssueRepository;
use SiteFort\Modules\Scanner\Service\IssueType;
use SiteFort\Modules\Scanner\Service\MalwareFindingFormatter;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Applies Intel job outcomes to file states and stages findings.
 */
class CloudResultProcessor {

	/**
	 * Escape a plugin-owned table identifier for direct interpolation.
	 */
	private static function table_identifier( string $table ): string {
		if ( $table === '' || strlen( $table ) > 64 || ! preg_match( '/^[A-Za-z0-9_]+$/', $table ) ) {
			throw new \InvalidArgumentException( 'Invalid table identifier.' );
		}

		return '`' . str_replace( '`', '``', $table ) . '`';
	}

	/**
	 * Current scan ID.
	 *
	 * @var string
	 */
	private string $scan_id;

	/**
	 * FSM Engine.
	 *
	 * @var FSMEngine
	 */
	private FSMEngine $fsm;

	/**
	 * @param string    $scan_id Current scan UUID.
	 * @param FSMEngine $fsm     FSM engine instance shared with ScanOrchestrator.
	 */
	public function __construct( string $scan_id, FSMEngine $fsm ) {
		$this->scan_id = $scan_id;
		$this->fsm     = $fsm;
	}

	/**
	 * Process scan results from Intel Engine.
	 *
	 * Uses batch fetch with WHERE IN to eliminate N+1 queries.
	 *
	 * @param string $job_id  Job ID.
	 * @param array  $results Scan results.
	 */
	public function process_scan_results( string $job_id, array $results ): void {
		// Normalize IntelEngine result wrapper: {"issues":[...], "retry":[...]}
		$issues      = $results;
		$retry_items = [];
		if ( isset( $results['issues'] ) && is_array( $results['issues'] ) ) {
			$issues = $results['issues'];
			if ( isset( $results['retry'] ) && is_array( $results['retry'] ) ) {
				$retry_items = $results['retry'];
			}
		}
		$safe_items = [];
		if ( isset( $results['safe'] ) && is_array( $results['safe'] ) ) {
			$safe_items = $results['safe'];
		}

		global $wpdb;
		$table_name = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_file_states' );

		// Fetch ALL files associated with this job (including safe ones).
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$files = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT * FROM {$table_name} WHERE scan_id = %s AND cloud_job_id = %s",
				$this->scan_id,
				$job_id
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		if ( empty( $files ) ) {
			return;
		}

		// Build results map for O(1) lookups.
		$results_map = [];
		if ( is_array( $issues ) ) {
			foreach ( $issues as $result ) {
				$path = $result['file'] ?? $result['path'] ?? '';
				if ( ! empty( $path ) ) {
					$results_map[ $path ] = $result;
				}
			}
		}

		$retry_map = [];
		foreach ( $retry_items as $item ) {
			$path = $item['path'] ?? $item['file'] ?? '';
			if ( ! empty( $path ) ) {
				$retry_map[ $path ] = $item;
			}
		}

		$safe_map = [];
		$safe_counts = [];
		foreach ( $safe_items as $item ) {
			if ( ! is_array( $item ) ) { continue; }
			$path = $item['file'] ?? $item['path'] ?? '';
			if ( ! empty( $path ) ) {
				$safe_counts[ $path ] = ( $safe_counts[ $path ] ?? 0 ) + 1;
				if ( $safe_counts[ $path ] === 1 && ! isset( $results_map[ $path ] ) && ! isset( $retry_map[ $path ] ) ) {
					$safe_map[ $path ] = $item;
				} else {
					unset( $safe_map[ $path ] );
				}
			}
		}

		$cache_files = [];
		$cache_results = [];
		// Process ALL files in the job.
		foreach ( $files as $file ) {
			$file_path     = $file['file_path'];
			$result        = $results_map[ $file_path ] ?? null;
			$retry         = $retry_map[ $file_path ] ?? null;
			$cached_result = null;
			if ( ! empty( $file['scan_result'] ) ) {
				$decoded = json_decode( (string) $file['scan_result'], true );
				if ( is_array( $decoded ) ) {
					$cached_result = $decoded;
				}
			}

			if ( $retry ) {
				$retry_code    = sanitize_key( (string) ( $retry['code'] ?? '' ) );
                if ( in_array( $retry_code, [ 'signature_changed', 'incomplete_analysis' ], true ) ) {
                    $this->fsm->transition( (int) $file['id'], (string) $file['state'], 'error', [
                        'error_code' => $retry_code,
                        'error_message' => __( 'Cloud analysis is no longer current or complete. Run a fresh scan to validate this file.', 'sitefort' ),
                        'scan_result' => wp_json_encode( [ 'integrity' => 'unassessed' ] ),
                    ] );
                    continue;
                }
				$retry_error_code = $retry_code !== '' ? $retry_code : 'upload_retry';
				$is_hash_mismatch = ( $retry_error_code === 'hash_mismatch' );
				$is_missing_hash  = ( $retry_error_code === 'missing_hash' );
				$is_runtime_artifact = DataDirectoryProtection::is_runtime_artifact_path( $file_path );

				if ( $is_runtime_artifact ) {
					$transition = $this->fsm->transition(
						(int) $file['id'],
						(string) $file['state'],
						'scan_skipped',
						[
							'skip_reason'   => DataDirectoryProtection::SCAN_SKIP_REASON,
							'error_code'    => DataDirectoryProtection::SCAN_ERROR_CODE,
							'error_message' => DataDirectoryProtection::SCAN_SKIP_MESSAGE,
							'scan_result'   => wp_json_encode( $retry ),
							'cloud_job_id'  => null,
						]
					);
					if ( is_wp_error( $transition ) ) {
						sitefort_log( sprintf(
							'[SiteFort] Runtime artifact retry skip transition failed for %s from %s: %s',
							$file_path !== '' ? $file_path : '(unknown)',
							(string) $file['state'],
							$transition->get_error_message()
						) );
					} else {
						self::log_skipped_file(
							$file_path,
							DataDirectoryProtection::SCAN_SKIP_MESSAGE,
							[ 'error_code' => DataDirectoryProtection::SCAN_ERROR_CODE ],
							$this->scan_id
						);
					}
					continue;
				}

				$retry_exhausted_message = $is_hash_mismatch
					? __('Upload retry limit exceeded after hash mismatch', 'sitefort')
					: ( $is_missing_hash
						? __('Upload retry limit exceeded after missing cloud batch entry', 'sitefort')
						: __('Upload retry limit exceeded after cloud retry failures', 'sitefort') );
				$retry_issue_message = $is_hash_mismatch
					? __('Upload failed repeatedly due to hash mismatch', 'sitefort')
					: ( $is_missing_hash
						? __('Upload failed repeatedly due to missing cloud batch entry', 'sitefort')
						: __('Upload failed repeatedly during cloud retry', 'sitefort') );
				$rehash_message = $is_hash_mismatch
					? __('File hash changed during upload; re-queued for re-check', 'sitefort')
					: ( $is_missing_hash
						? __('File changed before missing batch recovery; re-queued for re-check', 'sitefort')
						: __('File changed before cloud retry; re-queued for re-check', 'sitefort') );
				$reupload_message = $is_hash_mismatch
					? __('Hash mismatch during cloud scan; re-queued for upload', 'sitefort')
					: ( $is_missing_hash
						? __('Cloud batch missed this file; re-queued for upload', 'sitefort')
						: __('Cloud retry requested file re-upload', 'sitefort') );

				$expected_hash = (string) ( $retry['expected_hash'] ?? $file['file_hash'] ?? '' );
				$abs_path      = ABSPATH . $file_path;
				$max_retries   = 3;
				$attempts      = (int) ( $file['upload_attempt'] ?? 0 );

				if ( $attempts >= $max_retries ) {
					$this->fsm->transition(
						(int) $file['id'],
						(string) $file['state'],
						'error',
						[
							'error_code'    => 'upload_retry_exhausted',
							'error_message' => $retry_exhausted_message,
							'scan_result'   => wp_json_encode( $retry ),
						]
					);
					if ( class_exists( '\SiteFort\Modules\Scanner\Repository\IssueRepository' ) ) {
						self::log_skipped_file( $file_path, $retry_issue_message, $retry, $this->scan_id );
					}
					continue;
				}

				if ( file_exists( $abs_path ) && is_readable( $abs_path ) ) {
					// For wp-config.php use the redacted content hash (same approach as
					// HashService) so the re-queued hash stays consistent with what
					// check-hash will register and upload_zip_batches will upload.
					if ( basename( $abs_path ) === 'wp-config.php' ) {
						$_raw          = @file_get_contents( $abs_path );
						$current_hash  = ( $_raw !== false )
							? hash( 'sha256', \SiteFort\Modules\Scanner\FileIntegrity\FileCollector::sanitize_wp_config_content( $_raw ) )
							: false;
						$current_size  = ( $_raw !== false )
							? strlen( \SiteFort\Modules\Scanner\FileIntegrity\FileCollector::sanitize_wp_config_content( $_raw ) )
							: 0;
					} else {
						$current_hash = hash_file( 'sha256', $abs_path );
						$current_size = filesize( $abs_path ) ?: 0;
					}
					if ( $current_hash && $current_hash !== $expected_hash ) {
						$this->fsm->transition(
							(int) $file['id'],
							(string) $file['state'],
							'hash_complete',
							[
								'file_hash'              => $current_hash,
								'file_size'              => $current_size,
								'hash_status'            => 'unknown',
								'scanned_with_signature' => null,
								'cloud_job_id'           => null,
								'error_code'             => $retry_error_code,
								'error_message'          => $rehash_message,
							]
						);
					} else {
						$this->fsm->transition(
							(int) $file['id'],
							(string) $file['state'],
							'pending_upload',
							[
								'cloud_job_id'  => null,
								'error_code'    => $retry_error_code,
								'error_message' => $reupload_message,
							]
						);
					}
				} else {
					$this->fsm->transition(
						(int) $file['id'],
						(string) $file['state'],
						'error',
						[
							'error_code'    => 'file_missing',
							'error_message' => __('File missing during retry after hash mismatch', 'sitefort'),
							'scan_result'   => wp_json_encode( $retry ),
						]
					);
					if ( class_exists( '\SiteFort\Modules\Scanner\Repository\IssueRepository' ) ) {
						self::log_skipped_file( $file_path, 'File missing during retry after hash mismatch', $retry, $this->scan_id );
					}
				}
				continue;
			}

			// Per-file cloud error: re-queue for recovery.
			if ( $result && ( $result['type'] ?? '' ) === 'error' ) {
				$msg = (string) ( $result['description'] ?? __('Cloud scan error', 'sitefort') );

				$transition = $this->fsm->transition(
					(int) $file['id'],
					(string) $file['state'],
					'pending_upload',
					[
						'cloud_job_id'  => null,
						'error_code'    => 'cloud_scan_error',
						'error_message' => $msg,
						'scan_result'   => wp_json_encode( $result ),
					]
				);
				if ( is_wp_error( $transition ) ) {
					$this->fsm->transition(
						(int) $file['id'],
						(string) $file['state'],
						'error',
						[
							'error_code'    => 'cloud_scan_error',
							'error_message' => $msg,
							'scan_result'   => wp_json_encode( $result ),
						]
					);
				}
				continue;
			}

			$is_malware = false;
			if ( $result ) {
				$is_malware = ! empty( $result['match'] ) || ( $result['type'] ?? '' ) === 'malware';
			}

			if ( $is_malware ) {
				$result = self::merge_scan_results( $cached_result, $result );

				$malware_message = (string) ( $result['description'] ?? '' );
				$transition      = $this->fsm->transition(
					(int) $file['id'],
					$file['state'],
					'flagged',
					[
						'scan_result'   => wp_json_encode( $result ),
						'error_message' => $malware_message,
					]
				);
				if ( is_wp_error( $transition ) ) {
					sitefort_log( '[SiteFort] Failed to flag file after scan results: ' . $transition->get_error_message() );
				}
				$this->create_scan_issue( $file, $result );
			} else {
                // Explicit outcome completeness is independent of cache signing.
                $safe_entry = $safe_map[ $file_path ] ?? null;
                $pinned = ScanQueue::get_pinned_signature_version( $this->scan_id );
                if ( ! is_array( $safe_entry ) || ( $safe_entry['file_hash'] ?? '' ) !== ( $file['file_hash'] ?? '' ) || in_array( $safe_entry['signature_version'] ?? '', [ '', 'unknown', '0.0.0' ], true ) ||
                    ( ( $safe_entry['status'] ?? '' ) !== 'verified' && $pinned && ( $safe_entry['signature_version'] ?? '' ) !== $pinned ) ) {
                    $this->fsm->transition( (int) $file['id'], (string) $file['state'], 'error', [
                        'error_code' => 'incomplete_analysis', 'error_message' => __( 'Cloud analysis did not return a complete result for this file. Run the scan again.', 'sitefort' ),
                        'scan_result' => wp_json_encode( [ 'integrity' => 'unassessed' ] ),
                    ] );
                    continue;
                }
                $collector = new \SiteFort\Modules\Scanner\FileIntegrity\FileCollector();
                if ( ! $collector->file_state_snapshot_matches_current( $file ) ) {
                    $this->fsm->transition( (int) $file['id'], (string) $file['state'], 'error', [
                        'error_code' => 'changed_during_scan', 'error_message' => __( 'The file or its package changed while cloud analysis was running. Run the scan again.', 'sitefort' ),
                        'scan_result' => wp_json_encode( [ 'integrity' => 'unassessed' ] ),
                    ] );
                    continue;
                }
                if ( ( $safe_entry['context_verdict']['status'] ?? '' ) === 'modified' ) {
                    ( new \SiteFort\Modules\Scanner\Cloud\CloudScanService( $this->scan_id ) )->handle_modified_file( $file, $safe_entry['context_verdict'] );
                }
                $result = self::merge_scan_results( $cached_result, [ 'status' => 'safe', 'integrity' => $safe_entry['integrity'] ?? 'unassessed', 'signature_version' => $safe_entry['signature_version'] ] );

				$transition = $this->fsm->transition(
					(int) $file['id'],
					$file['state'],
					'completed',
					[
						'scan_result' => $result ? wp_json_encode( $result ) : '{"status":"clean"}',
					]
				);
				if ( is_wp_error( $transition ) ) {
					sitefort_log( '[SiteFort] Failed to complete file after scan results: ' . $transition->get_error_message() );
				} elseif ( ( $safe_entry['context_verdict']['status'] ?? '' ) !== 'modified' ) {
					$cache_files[] = $file;
					$cache_results[ $file_path ] = $safe_entry;
				}
			}
		}

		$cache_policy = \SiteFort\Modules\Scanner\Service\ScanCachePolicy::get( $this->scan_id );
		$cache_repository = new \SiteFort\Modules\Scanner\Repository\VerdictCacheRepository();
		$stored = $cache_repository->store_bulk( $cache_files, $cache_results, $cache_policy );
		\SiteFort\Modules\Scanner\Service\ScanCachePolicy::record( $this->scan_id, $cache_repository->metrics(), 'store_' );
		\SiteFort\Modules\Scanner\Service\ScanCachePolicy::record( $this->scan_id, [ 'stored_receipts' => $stored ] );

		$issue_count = is_array( $issues ) ? count( $issues ) : 0;
		do_action( 'sitefort_scan_results_processed', $this->scan_id, $job_id, $issue_count );
	}

	/**
	 * Create a malware issue from a scan result.
	 *
	 * @param array $file   File state record.
	 * @param array $result Scan result from Intel Engine.
	 */
	public function create_scan_issue( array $file, array $result ): void {
		$issue_threat  = MalwareFindingFormatter::resolveThreatValue( $result );
		$issue_message = MalwareFindingFormatter::buildDescription( $result, (string) ( $file['file_path'] ?? '' ) );

		$issue_title = $issue_threat !== '' ? sprintf( /* translators: %1$s: malware threat display label. */ __('Malware Detected: %1$s', 'sitefort'), MalwareFindingFormatter::formatThreatLabel( $issue_threat ) ) : __('Malware Detected', 'sitefort');

		$data                     = $result;
		$data['threat_severity']  = $data['threat_severity']  ?? $result['severity']  ?? 'critical';
		$data['threat_type_raw']  = $data['threat_type_raw']  ?? ( $data['threat_type'] ?? '' );
		$data['threat_type']      = $issue_threat;
		$data['description']      = $issue_message;
		$data['threat_description'] = $issue_message;
		$data['summary']          = $issue_message;
		$data['detection_type']   = $data['detection_type']   ?? 'deep_scan';
		$data['file_hash']        = $file['file_hash']        ?? ( $data['file_hash'] ?? null );
		$data['repair_available'] = array_key_exists( 'repair_available', $data )
			? wp_validate_boolean( $data['repair_available'] )
			: false;

		if ( ! class_exists( 'SiteFort\\Modules\\Scanner\\FileIntegrity\\FileCollector' ) ) {
			require_once dirname( dirname( __FILE__ ) ) . '/FileIntegrity/FileCollector.php';
		}
		if ( class_exists( 'SiteFort\\Modules\\Scanner\\FileIntegrity\\FileCollector' ) ) {
			$file_info = ( new \SiteFort\Modules\Scanner\FileIntegrity\FileCollector() )->get_file_info_from_state( $file );
			if ( ! empty( $file_info['type'] ) && empty( $data['component_type'] ) ) {
				$data['component_type'] = (string) $file_info['type'];
			}
			if ( ! empty( $file_info['slug'] ) && empty( $data['slug'] ) ) {
				$data['slug'] = $file_info['slug'];
			}
			if ( ! empty( $file_info['version'] ) && empty( $data['version'] ) ) {
				$data['version'] = (string) $file_info['version'];
			}
			if ( ! empty( $file_info['locale'] ) && empty( $data['locale'] ) ) {
				$data['locale'] = (string) $file_info['locale'];
			}
			if ( ! isset( $data['last_modified'] ) && ! empty( $file_info['last_modified'] ) ) {
				$data['last_modified'] = (int) $file_info['last_modified'];
			}
		}
		if ( empty( $data['hash_status'] ) && ! empty( $file['hash_status'] ) ) {
			$data['hash_status'] = sanitize_key( (string) $file['hash_status'] );
		}

		$issue = [
			'scan_id'     => $this->scan_id,
			'file_path'   => $file['file_path'],
			'type'        => 'malware',
			'severity'    => 'critical',
			'title'       => $issue_title,
			'description' => $issue_message,
			'message'     => $issue_message,
			'data'        => $data,
			'status'      => 'open',
			'detected_at' => time(),
			'file_hash'   => $file['file_hash'],
		];

		if ( class_exists( 'SiteFort\\Modules\\Scanner\\Repository\\IssueRepository' ) ) {
			$issue['hash'] = IssueRepository::generateHash( 'malware', $file['file_path'] );
		} else {
			$issue['hash'] = hash( 'sha256', 'malware:' . $file['file_path'] );
		}

		if ( class_exists( 'SiteFort\\Modules\\Scanner\\Repository\\IssueRepository' ) ) {
			IssueRepository::stage( $issue );

			IssueRepository::deleteOccurrencesBySubjects(
				[ (string) $file['file_path'] ],
				[ 'modified', IssueType::INTEGRITY, IssueType::FAKE_IMAGE ],
				$this->scan_id
			);
		}
	}

	/**
	 * Merge scan results to preserve hash-check repair eligibility.
	 *
	 * @param array|null $cached_result   Hash check verdict payload.
	 * @param array|null $incoming_result Deep scan result payload.
	 * @return array
	 */
	public static function merge_scan_results( ?array $cached_result, ?array $incoming_result ): array {
		$merged = is_array( $incoming_result ) ? $incoming_result : [];
		if ( is_array( $cached_result ) ) {
			$has_cached_repair = array_key_exists( 'repair_available', $cached_result );
			$has_merged_repair = array_key_exists( 'repair_available', $merged );
			$cached_repair     = $has_cached_repair ? wp_validate_boolean( $cached_result['repair_available'] ) : null;

			if ( $has_cached_repair && true === $cached_repair ) {
				$merged['repair_available'] = true;
			} elseif ( $has_merged_repair ) {
				$merged['repair_available'] = wp_validate_boolean( $merged['repair_available'] );
			} elseif ( $has_cached_repair ) {
				$merged['repair_available'] = $cached_repair;
			}
			if ( ( ! array_key_exists( 'expected_hash', $merged ) || $merged['expected_hash'] === null )
				&& array_key_exists( 'expected_hash', $cached_result ) ) {
				$merged['expected_hash'] = $cached_result['expected_hash'];
			}
			if ( empty( $merged['hash_status'] ) ) {
				$hash_status = '';
				if ( ! empty( $cached_result['hash_status'] ) ) {
					$hash_status = (string) $cached_result['hash_status'];
				} elseif ( ! empty( $cached_result['status'] ) ) {
					$hash_status = (string) $cached_result['status'];
				}
				if ( $hash_status !== '' ) {
					$merged['hash_status'] = sanitize_key( $hash_status );
				}
			}
		}
		return $merged;
	}

	/**
	 * Mark all files belonging to a cloud job as error state.
	 *
	 * @param string $job_id        Intel Engine job ID.
	 * @param string $error_code    Machine-readable error code.
	 * @param string $error_message Human-readable error message.
	 */
	public function mark_job_files_as_error( string $job_id, string $error_code, string $error_message ): void {
		global $wpdb;
		$table_name = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_file_states' );

		// Fetch affected files before updating (for issue staging).
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$affected_files = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT file_path, file_hash FROM {$table_name}
				WHERE scan_id = %s
				AND cloud_job_id = %s
				AND state NOT IN ('completed', 'flagged', 'error')",
				$this->scan_id,
				$job_id
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query(
			$wpdb->prepare(
				"UPDATE {$table_name}
				SET state = 'error',
					error_code = %s,
					error_message = %s,
					updated_at = %d
				WHERE scan_id = %s
				AND cloud_job_id = %s
				AND state NOT IN ('completed', 'flagged', 'error')",
				$error_code,
				$error_message,
				time(),
				$this->scan_id,
				$job_id
			)
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		if ( ! empty( $affected_files ) && class_exists( 'SiteFort\\Modules\\Scanner\\Repository\\IssueRepository' ) ) {
			foreach ( $affected_files as $file ) {
				self::log_skipped_file(
					$file['file_path'] ?? '(unknown)',
					'Upload failed: ' . $error_message,
					[
						'error_code' => $error_code,
						'file_hash'  => $file['file_hash'] ?? null,
					],
					$this->scan_id
				);
			}
		}
	}

	public static function log_skipped_file( string $file_path, string $message, array $data = [], string $scan_id = '' ): void {
		if ( ! class_exists( '\SiteFort\Modules\Scanner\Service\ScanLogger' ) ) {
			require_once dirname( dirname( __FILE__ ) ) . '/Service/ScanLogger.php';
		}

		$scan_id = sanitize_text_field( $scan_id );
		$code = '';
		if ( ! empty( $data ) ) {
			$code = sanitize_key( (string) ( $data['error_code'] ?? $data['reason'] ?? 'file' ) );
		}
		if ( '' === $code ) {
			$code = 'file';
		}

		if ( DataDirectoryProtection::is_runtime_artifact_path( $file_path ) ) {
			$log_msg = '[Ignored] ' . $file_path . ' - ' . DataDirectoryProtection::SCAN_SKIP_MESSAGE;
			if ( '' !== $scan_id ) {
				\SiteFort\Modules\Scanner\Service\ScanLogger::log_throttled_for_scan( $scan_id, 'cloud_skip_' . $code, $log_msg, 30, 1, 'info' );
			} else {
				\SiteFort\Modules\Scanner\Service\ScanLogger::log( $log_msg, 1, 'info' );
			}
			return;
		}

		if ( $file_path && $file_path !== '(scan)' ) {
			$log_msg = '[Skipped] ' . $file_path . ' - ' . $message;
		} else {
			$log_msg = '[Skipped] ' . $message;
		}

		if ( ! empty( $data['error_code'] ) || ! empty( $data['reason'] ) ) {
			$log_msg .= ' (' . $code . ')';
		}

		if ( '' !== $scan_id ) {
			\SiteFort\Modules\Scanner\Service\ScanLogger::log_throttled_for_scan( $scan_id, 'cloud_skip_' . $code, $log_msg, 30, 2, 'warning' );
		} else {
			\SiteFort\Modules\Scanner\Service\ScanLogger::log( $log_msg, 2, 'warning' );
		}
	}
}
