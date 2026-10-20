<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\FileIntegrity;

use SiteFort\Modules\Scanner\Cloud\CloudScanService;
use SiteFort\Modules\Scanner\Repository\IssueRepository;
use SiteFort\Modules\Scanner\ScanTypes;
use SiteFort\Modules\Scanner\Service\IssueType;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Computes file hashes and applies local fast-path verdicts before cloud stages.
 */
class HashService {

	/** @var FSMEngine */
	private $fsm;

	/** @var FileCollector */
	private $file_collector;

	public function __construct() {
		$this->fsm             = new FSMEngine();
		$this->file_collector  = new FileCollector();
	}

	/**
	 * Process a batch of files in 'discovered' state: hash them and apply fast-path logic.
	 *
	 * Cloud hash checking is handled separately by ScanOrchestrator
	 * via CloudScanService.check_hash() and get_secure_link().
	 *
	 * @param string $scan_id    Scan UUID.
	 * @param int    $batch_size Number of files to process.
	 * @param string $scan_type  Scan type constant (standard|deep). Controls cache and binary-check behaviour.
	 * @return int Number of files hashed.
	 */
	public function process_hashing_batch( string $scan_id, int $batch_size = 50, string $scan_type = ScanTypes::STANDARD ): int {
		$files = $this->fsm->get_files_by_state( $scan_id, 'discovered', $batch_size );

		if ( empty( $files ) ) {
			return 0;
		}

		$config             = ScanTypes::get_config( $scan_type );
		$bypass_safe_cache  = ! empty( $config['bypass_safe_cache'] );
		$check_binary_files = ! empty( $config['binary_check_images'] );
		$max_size_bytes     = CloudScanService::MAX_HASH_CHECK_FILE_SIZE;

		// Capture stable hashes and component metadata.
		$hashes      = []; // id => hash
		$sizes       = []; // id => size
		$snapshots   = []; // id => component snapshot
		$file_map    = []; // id => file record
		$ok_ids      = []; // ids that hashed successfully

		foreach ( $files as $file ) {
			$id       = (int) $file['id'];
			$file_path = (string) ( $file['file_path'] ?? '' );
			$abs_path = ABSPATH . $file_path;
			$file_size = (int) ( $file['file_size'] ?? 0 );

			clearstatcache( true, $abs_path );
			if ( @is_file( $abs_path ) ) {
				$stat_size = @filesize( $abs_path );
				if ( $stat_size !== false ) {
					$file_size = (int) $stat_size;
				}
			}

			// Hash checks can cover larger files than deep-analysis uploads.
			if ( $file_size > $max_size_bytes ) {
				$file['file_size'] = $file_size;
				$this->skip_oversized_file( $scan_id, $file, 'discovered' );
				continue;
			}

			$snapshot = $this->file_collector->build_hash_snapshot( $file_path, $abs_path );
			$hash     = $snapshot['hash'] ?? false;

			$file_map[ $id ] = $file;

			if ( false === $hash ) {
				// Hash failures need their own state transition and log entry.
				$this->fsm->transition( $id, 'discovered', 'hashing' );
				$this->fsm->transition( $id, 'hashing', 'error', [
					'error_code'    => 'hash_failed',
					'error_message' => __('Failed to compute file hash', 'sitefort'),
				] );
				$this->log_skipped_file(
					$scan_id,
					$file['file_path'] ?? '(unknown)',
					'Scan skipped: file unreadable or hash failed',
					[ 'error_code' => 'hash_failed' ]
				);
				continue;
			}

			if ( empty( $snapshot['stable'] ) ) {
				$this->fsm->transition( $id, 'discovered', 'scan_skipped', [
					'skip_reason'   => 'changed_during_hash',
					'error_code'    => 'changed_during_hash',
					'error_message' => __('File changed while it was being hashed; rerun the scan after updates finish', 'sitefort'),
				] );
				$this->log_skipped_file(
					$scan_id,
					$file_path !== '' ? $file_path : '(unknown)',
					'Scan skipped: file changed while it was being hashed',
					[ 'error_code' => 'changed_during_hash' ]
				);
				continue;
			}

			$info = is_array( $snapshot['info'] ?? null ) ? $snapshot['info'] : [];
			$snapshots[ $id ] = [
				'component_slug'      => (string) ( $info['slug'] ?? '' ),
				'component_version'   => (string) ( $info['version'] ?? '' ),
				'component_locale'    => (string) ( $info['locale'] ?? '' ),
				'file_mtime_at_hash'  => (int) ( $snapshot['mtime'] ?? 0 ),
			];
			$file_map[ $id ] = array_merge( $file, $snapshots[ $id ] );

			$hashes[ $id ]       = $hash;
			$sizes[ $id ]        = (int) ( $snapshot['size'] ?? 0 );
			$ok_ids[]            = $id;
		}

		if ( empty( $ok_ids ) ) {
			return 0;
		}

		// Persist the batch hash snapshots.
		$this->fsm->bulk_transition_to_hash_complete( $hashes, $sizes, $ok_ids, $snapshots );

		// Inspect binary and image content during deep scans.
		$binary_safe_ids = [];
		$fake_image_ids  = [];
		if ( $check_binary_files ) {
			foreach ( $ok_ids as $id ) {
				$file      = $file_map[ $id ];
				$file_path = (string) ( $file['file_path'] ?? '' );
				$abs_path  = ABSPATH . $file_path;
				$ext       = strtolower( pathinfo( $file_path, PATHINFO_EXTENSION ) );
				if ( ScanTypes::is_binary_check_extension( $ext ) ) {
					$image_verdict = null;
					if ( ImageTypeVerifier::is_supported_extension( $ext ) ) {
						$image_verdict = ImageTypeVerifier::verify( $abs_path, $ext );
						if ( empty( $image_verdict['valid'] ) ) {
							if ( ImageTypeVerifier::is_security_finding( $image_verdict ) ) {
								$this->stage_fake_image_issue( $scan_id, $file, (string) ( $hashes[ $id ] ?? '' ), $image_verdict );
								$this->mark_fake_image_for_cloud_upload( $id, $image_verdict );
								$fake_image_ids[] = $id;
								continue;
							}
							// Keep ambiguous image containers in the cloud path.
							continue;
						}
					}

					$contains_executable_content = BinaryContentChecker::check( $abs_path );
					if ( ! $contains_executable_content ) {
						$binary_safe_ids[] = $id;
					} elseif ( is_array( $image_verdict ) && ! empty( $image_verdict['valid'] ) ) {
						$embedded_verdict = $this->build_embedded_payload_verdict( $image_verdict );
						$this->stage_fake_image_issue( $scan_id, $file, (string) ( $hashes[ $id ] ?? '' ), $embedded_verdict );
						$this->mark_fake_image_for_cloud_upload( $id, $embedded_verdict );
						$fake_image_ids[] = $id;
						continue;
					}
					// Suspicious: fall through to cloud pipeline.
				}
			}
		}

        // Resolve matching receipts under the current scan policy.
        $cache_files = [];
        $exclude = array_flip( array_merge( $binary_safe_ids, $fake_image_ids ) );
        foreach ( $ok_ids as $id ) {
            if ( ! isset( $exclude[ $id ] ) ) { $cache_files[] = array_merge( $file_map[ $id ], [ 'file_hash' => $hashes[ $id ], 'file_size' => $sizes[ $id ] ] ); }
        }
        $policy = \SiteFort\Modules\Scanner\Service\ScanCachePolicy::get( $scan_id );
        $repository = new \SiteFort\Modules\Scanner\Repository\VerdictCacheRepository();
        $cached = $policy && $policy['mode'] === 'enforce' ? $repository->get_bulk( $cache_files, $policy ) : [];
        foreach ( $repository->metrics() as $reason => $count ) {
            \SiteFort\Modules\Scanner\Service\ScanCachePolicy::record( $scan_id, $reason, $count );
        }
        $groups = [];
        foreach ( $cache_files as $file ) {
            $receipt = $cached[ $file['file_path'] ] ?? null;
            if ( ! $receipt || ( $receipt['verdict'] === 'safe' && $bypass_safe_cache ) ) { continue; }
            if ( ! $this->file_collector->file_state_snapshot_matches_current( $file ) ) { continue; }
            $groups[ $receipt['verdict'] . ':' . $receipt['integrity'] ][] = (int) $file['id'];
        }
        $local_hits = 0;
        foreach ( $groups as $group => $ids ) {
            [ $verdict, $integrity ] = explode( ':', $group, 2 );
            $local_hits += $this->fsm->bulk_transition_with_meta( $ids, 'hash_complete', $verdict, [
                'hash_status' => $verdict, 'scanned_with_signature' => $policy['signature_version'],
                'scan_result' => wp_json_encode( [ 'integrity' => $integrity, 'source' => 'signed_local_cache',
                    'cache_epoch' => $policy['epoch'], 'cache_signature' => $policy['signature_version'] ] ),
            ] );
        }
        \SiteFort\Modules\Scanner\Service\ScanCachePolicy::record( $scan_id, 'local_hits', $local_hits );
        \SiteFort\Modules\Scanner\Service\ScanCachePolicy::record( $scan_id, 'locally_hashed', count( $ok_ids ) );

		// Apply binary verdicts.
		if ( ! empty( $binary_safe_ids ) ) {
			$this->fsm->bulk_transition( $binary_safe_ids, 'hash_complete', 'safe' );
		}
		// Cloud hash check handled by ScanOrchestrator via CloudScanService.
		return count( $ok_ids );
	}

	/**
	 * @param array<string,mixed> $image_verdict
	 * @return array<string,mixed>
	 */
	private function build_embedded_payload_verdict( array $image_verdict ): array {
		$verdict = $image_verdict;
		$verdict['valid'] = false;
		$verdict['reason'] = 'embedded_code_payload';
		$verdict['detected_type'] = 'embedded_code';
		return $verdict;
	}

	private function stage_fake_image_issue( string $scan_id, array $file, string $file_hash, array $image_verdict ): void {
		$file_path = (string) ( $file['file_path'] ?? '' );
		if ( '' === $file_path ) {
			return;
		}

		$file_info = $this->file_collector->get_file_info_from_state( $file );
		$reason    = sanitize_key( (string) ( $image_verdict['reason'] ?? 'image_type_mismatch' ) );
		$expected  = sanitize_key( (string) ( $image_verdict['expected_extension'] ?? strtolower( pathinfo( $file_path, PATHINFO_EXTENSION ) ) ) );
		$detected  = sanitize_key( (string) ( $image_verdict['detected_type'] ?? '' ) );
		$mime      = sanitize_text_field( (string) ( $image_verdict['detected_mime'] ?? '' ) );

		$description = __( 'This file uses an image extension but contains content that is unexpected for an image. This can indicate a compromised upload or hidden payload. If the file is not expected, delete it and restore a clean copy from a trusted source.', 'sitefort' );

		$finding = [
			'scan_id'     => $scan_id,
			'file_path'   => $file_path,
			'type'        => IssueType::FAKE_IMAGE,
			'severity'    => 'high',
			'message'     => __( 'Suspicious Image File Detected', 'sitefort' ),
			'data'        => [
				'title'              => __( 'Suspicious Image File Detected', 'sitefort' ),
				'description'        => $description,
				'detection_type'     => 'image_type_mismatch',
				'validation_reason'  => $reason,
				'expected_extension' => $expected,
				'expected_mime'      => $image_verdict['expected_mime'] ?? [],
				'detected_type'      => $detected,
				'detected_mime'      => $mime,
				'parser_type'        => sanitize_key( (string) ( $image_verdict['parser_type'] ?? '' ) ),
				'bytes_checked'      => (int) ( $image_verdict['bytes_checked'] ?? 0 ),
				'file_size'          => (int) ( $image_verdict['file_size'] ?? 0 ),
				'file_hash'          => $file_hash,
				'component_type'     => $file_info['type'] ?? '',
				'slug'               => $file_info['slug'] ?? '',
				'version'            => $file_info['version'] ?? '',
				'locale'             => $file_info['locale'] ?? '',
				'last_modified'      => $file_info['last_modified'] ?? null,
			],
			'status'      => 'open',
			'detected_at' => time(),
			'file_hash'   => $file_hash,
			'hash'        => IssueRepository::generateHash( IssueType::FAKE_IMAGE, $file_path ),
		];

		IssueRepository::stage( $finding );
	}

	private function mark_fake_image_for_cloud_upload( int $file_id, array $image_verdict ): void {
		$payload = [
			'local_detection' => 'fake_image',
			'image_verdict'   => $image_verdict,
		];

		$result = $this->fsm->transition(
			$file_id,
			'hash_complete',
			'hash_complete',
			[
				'hash_status'   => IssueType::FAKE_IMAGE,
				'error_code'    => 'image_type_mismatch',
				'error_message' => __('Image extension/content validation failed; queued for cloud analysis', 'sitefort'),
				'scan_result'   => wp_json_encode( $payload ),
			]
		);

		if ( is_wp_error( $result ) ) {
			sitefort_log( '[SiteFort] Failed to mark fake image for cloud upload: ' . $result->get_error_message() );
		}
	}

	private function log_skipped_file( string $scan_id, string $file_path, string $message, array $data = [] ): void {
		if ( ! class_exists( 'SiteFort\\Modules\\Scanner\\Service\\ScanLogger' ) ) {
			require_once dirname( __DIR__ ) . '/Service/ScanLogger.php';
		}

		$log_msg = '[Skipped] ' . $file_path . ' - ' . $message;
		$code = $data['error_code'] ?? null;
		if ( $code ) {
			$log_msg .= ' (' . $code . ')';
		}

		$key = 'skip_' . sanitize_key( (string) ( $code ?: 'file' ) );
		\SiteFort\Modules\Scanner\Service\ScanLogger::log_throttled_for_scan( $scan_id, $key, $log_msg, 30, 2, 'warning' );
	}

	/**
	 * Record a file beyond the hash-check ceiling as a low-severity finding.
	 *
	 * @param string              $scan_id Scan UUID.
	 * @param array<string,mixed> $file File-state row.
	 * @param string              $from_state Current file state.
	 */
	public function skip_oversized_file( string $scan_id, array $file, string $from_state ): bool {
		$file_id     = (int) ( $file['id'] ?? 0 );
		$file_path   = (string) ( $file['file_path'] ?? '' );
		$file_size   = (int) ( $file['file_size'] ?? 0 );
		$max_size_mb = (int) ( CloudScanService::MAX_HASH_CHECK_FILE_SIZE / ( 1024 * 1024 ) );
		$message     = sprintf( /* translators: %d: file size limit in megabytes. */ __('Large file hash analysis skipped: file exceeds the %dMB limit', 'sitefort'), $max_size_mb );

		if ( $file_id <= 0 ) {
			return false;
		}

		$transition = $this->fsm->transition(
			$file_id,
			$from_state,
			'scan_skipped',
			[
				'skip_reason'   => 'file_too_large',
				'error_code'    => 'file_too_large',
				'error_message' => $message,
			]
		);
		if ( is_wp_error( $transition ) ) {
			sitefort_log( sprintf( '[SiteFort] Oversized hash-analysis skip failed for %s: %s', $file_path !== '' ? $file_path : '(unknown)', $transition->get_error_message() ) );
			return false;
		}

		$this->log_skipped_file(
			$scan_id,
			$file_path !== '' ? $file_path : '(unknown)',
			'Scan skipped: ' . $message,
			[ 'error_code' => 'file_too_large' ]
		);

		if ( $file_path === '' ) {
			return true;
		}

		$size_label  = function_exists( 'size_format' ) ? size_format( $file_size ) : $file_size . ' bytes';
		$limit_label = $max_size_mb . ' MB';

		IssueRepository::stage( [
			'scan_id'  => $scan_id,
			'hash'     => IssueRepository::generateHash( IssueType::SKIPPED, 'too_large:' . $file_path ),
			'type'     => IssueType::SKIPPED,
			'status'   => 'too_large',
			'severity' => 'low',
			'message'  => sprintf( /* translators: %s: formatted file size limit. */ __('Large file hash analysis skipped: file exceeds the %s limit.', 'sitefort'), $limit_label ),
			'file'     => $file_path,
			'data'     => [
				'reason'      => 'file_too_large',
				'file_size'   => $file_size,
				'size_label'  => $size_label,
				'limit_label' => $limit_label,
			],
		] );

		return true;
	}
}
