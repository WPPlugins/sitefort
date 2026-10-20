<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Cloud;

use SiteFort\Includes\DataDirectoryProtection;
use SiteFort\Includes\RemoteUrlValidator;
use SiteFort\Includes\WordPressCorePackage;
use SiteFort\Modules\Cloud\SecureApi;
use SiteFort\Modules\Cloud\Service\CloudSettings;
use SiteFort\Modules\Scanner\FileIntegrity\FSMEngine;
use SiteFort\Modules\Scanner\FileIntegrity\FileCollector;
use SiteFort\Modules\Scanner\Repository\CloudJobRepository;
use SiteFort\Modules\Scanner\Repository\IssueRepository;
use SiteFort\Modules\Scanner\Service\IssueType;
use SiteFort\Modules\Scanner\Repository\HashCacheRepository;
use SiteFort\Modules\Scanner\Service\MalwareFindingFormatter;
use SiteFort\Modules\Scanner\Service\ScanLogger;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Cloud Scan Service - Zip-Batch Architecture
 *
 * Handles hash checking, job creation, Zip batch uploads, and result polling.
 * SQS/S3 events trigger scan processing automatically after uploads.
 *
 * Flow:
 * 1. check_hash() - Verdict-only hash check (no job creation)
 * 2. get_secure_link() - Create upload job + batch URLs
 * 3. poll_results() - Retrieve results via polling (SQS triggers processing)
 *
 * Size Limits:
 * - Max hash-check file: 20MB (hash and manifest verdict only)
 * - Max uploaded file: 8MB (files larger are rejected by server)
 * - Batch grouping: 2MB (files >2MB get dedicated batch)
 *
 */
class CloudScanService {

	/**
	 * Size Limits (must match server-side values)
	 */
	const MAX_HASH_CHECK_FILE_SIZE = 20 * 1024 * 1024; // 20MB
	const MAX_UPLOAD_FILE_SIZE     = 8 * 1024 * 1024;  // 8MB
	const BATCH_SIZE_LIMIT         = 2 * 1024 * 1024;  // 2MB
	const MAX_FILES_PER_BATCH = 50;
	const MANIFEST_PENDING_MAX_RETRIES = 2;
	private const S3_UPLOAD_TIMEOUT_SECONDS = 120;
	private const S3_CONNECT_TIMEOUT_SECONDS = 10;
	private const EXECUTABLE_EXTENSIONS = [ 'php', 'js' ];

	/**
	 * Documentation files often receive WordPress.org metadata edits without a version bump.
	 */
	private const DOC_FILES_SKIP_INTEGRITY = [
		'readme.txt',
		'readme.md',
		'license.txt',
		'changelog.txt',
		'changes.txt',
		'history.txt',
	];

	/**
	 * FSM Engine.
	 *
	 * @var FSMEngine
	 */
	private $fsm;

	/**
	 * Secure API client.
	 *
	 * @var SecureApi
	 */
	private $api;

	/**
	 * Cloud job repository.
	 *
	 * @var CloudJobRepository
	 */
	private $job_repository;

	/**
	 * Signed hash cache repository.
	 *
	 * @var HashCacheRepository
	 */
	private $hash_cache_repo;

	/**
	 * File collector.
	 *
	 * @var FileCollector
	 */
	private $file_collector;

	/**
	 * WordPress core manifest slug+version pairs that Intel reported as not yet
	 * indexed in the most recent hash-check response for this scan worker.
	 *
	 * @var array<int,array{slug:string,version:string}>
	 */
	private $last_unindexed_wp_versions = [];

	/** @var array<string,string>|null */
	private static $plugin_name_map = null;

	/** @var array<string,string>|null */
	private static $theme_name_map = null;

	/**
	 * Current scan ID.
	 *
	 * @var string
	 */
	private $scan_id;

	/**
	 * @param string $scan_id Scan UUID.
	 */
	public function __construct( string $scan_id ) {
		$this->scan_id         = $scan_id;
		$this->fsm             = new FSMEngine();
		$this->job_repository  = new CloudJobRepository();
		$this->hash_cache_repo = new HashCacheRepository();
		$this->file_collector  = new FileCollector();

		$settings = CloudSettings::get_all();
		$license  = $settings['license_key'] ?? '';
		$token    = $settings['site_token'] ?? '';
		$secret   = $settings['site_secret'] ?? '';

		$this->api = new SecureApi( $license, $token, $secret );
	}

	/**
	 * Check file hashes (Verdict Only - Decoupled Architecture).
	 *
	 * Sends hashes to /check-hash endpoint. Does NOT create jobs or upload URLs.
	 * Client buffers files needing upload and calls get_secure_link() when buffer is full.
	 *
	 * @param array $files File records with hashes.
	 * @return array{hash_results: array, needs_upload: int, signature_version: string}|\WP_Error
	 */
	public function check_hash( array $files ) {
		try {
			if ( empty( $files ) ) {
				$this->last_unindexed_wp_versions = [];
				return [
					'hash_results'         => [],
					'needs_upload'         => 0,
					'skipped'              => 0,
					'signature_version'    => 'unknown',
					'credits_remaining'    => -1,
					'credits_total'        => -1,
					'credit_reset_at'      => null,
					'credit_limit_reached' => false,
				];
			}

			$payload_files = [];
			foreach ( $files as $file ) {
				try {
					$file_size = $file['file_size'] ?? 0;

					$file_info     = $this->file_collector->get_file_info_from_state( $file );
					$payload_entry = [
						'path'    => $file['file_path'],
						'hash'    => $file['file_hash'],
						'size'    => $file_size,
						'type'    => $file_info['type'] ?? 'other',
						'slug'    => $file_info['slug'] ?? '',
						'version' => $file_info['version'] ?? '',
					];
					if ( ! empty( $file_info['locale'] ) ) {
						$payload_entry['locale'] = (string) $file_info['locale'];
					}
					$manifest_pending_attempts = null;
					if ( ! empty( $file['scan_result'] ) ) {
						$previous_result = json_decode( (string) $file['scan_result'], true );
						if ( is_array( $previous_result ) && isset( $previous_result['manifest_pending_attempts'] ) ) {
							$manifest_pending_attempts = max( 0, (int) $previous_result['manifest_pending_attempts'] );
						}
					}
					$locally_pending_manifest = sanitize_key( (string) ( $file['hash_status'] ?? '' ) ) === 'manifest_pending'
						|| in_array(
							sanitize_key( (string) ( $file['error_code'] ?? '' ) ),
							[ 'repo_manifest_refresh_pending', 'repo_manifest_refresh_retry_limit' ],
							true
						);
					if ( null === $manifest_pending_attempts && $locally_pending_manifest ) {
						$manifest_pending_attempts = self::MANIFEST_PENDING_MAX_RETRIES;
					}
					if ( null !== $manifest_pending_attempts ) {
						$payload_entry['manifest_pending_attempts'] = min( self::MANIFEST_PENDING_MAX_RETRIES, $manifest_pending_attempts );
					}
					$payload_files[] = $payload_entry;
				} catch ( \RuntimeException $e ) {
					sitefort_log( sprintf( '[SiteFort] Error processing file %s: %s', $file['file_path'] ?? 'unknown', $e->getMessage() ) );
					continue;
				}
			}

			$response = $this->api->post(
				'services/intelligence/check-hash',
				[
					'files'          => $payload_files,
					'locale'         => ( WordPressCorePackage::read() )['locale'] ?? '',
					'client_scan_id' => $this->scan_id,
                    'cache_capabilities' => \SiteFort\Modules\Scanner\Security\VerdictReceipt::capabilities(),
				],
				SecureApi::SCANNER_WORKER_TIMEOUT_SECONDS,
				SecureApi::SCANNER_WORKER_MAX_ATTEMPTS
			);

			if ( is_wp_error( $response ) ) {
				sitefort_log( '[SiteFort] check_hash failed: ' . $response->get_error_message() );
				return $response;
			}

            \SiteFort\Modules\Scanner\Service\ScanCachePolicy::check_versions( $this->scan_id, $response );
			$hash_results            = $response['hash_results'] ?? [];
            $policy = \SiteFort\Modules\Scanner\Service\ScanCachePolicy::get( $this->scan_id );
            $repository = new \SiteFort\Modules\Scanner\Repository\VerdictCacheRepository();
            if ( $policy && $policy['mode'] === 'shadow' ) {
                $candidates = $repository->get_bulk( $files, $policy );
                $conflicts = 0;
                foreach ( $candidates as $path => $cached ) {
                    $live = $hash_results[ $path ] ?? [];
                    if ( ( $live['status'] ?? '' ) !== $cached['verdict'] ||
                        ( $live['integrity'] ?? 'unassessed' ) !== $cached['integrity'] || ! empty( $live['needs_upload'] ) ) {
                        ++$conflicts;
                    }
                }
                \SiteFort\Modules\Scanner\Service\ScanCachePolicy::record( $this->scan_id, 'shadow_compared', count( $candidates ) );
                \SiteFort\Modules\Scanner\Service\ScanCachePolicy::record( $this->scan_id, 'shadow_conflicts', $conflicts );
            }
            $stored = $repository->store_bulk( $files, $hash_results, $policy );
            \SiteFort\Modules\Scanner\Service\ScanCachePolicy::record( $this->scan_id, 'stored_receipts', $stored );
            \SiteFort\Modules\Scanner\Service\ScanCachePolicy::record( $this->scan_id, 'live_hash_checks', count( $files ) );

			$needs_upload            = $response['needs_upload'] ?? 0;
			$skipped                 = $response['skipped'] ?? 0;
			$signature_version       = $response['signature_version'] ?? 'unknown';
			$unindexed_wp_versions   = self::normalize_unindexed_wp_versions( (array) ( $response['unindexed_wp_versions'] ?? [] ) );
			$this->last_unindexed_wp_versions = $unindexed_wp_versions;

			// Cloud credit fields. credits_total/remaining -1 = unlimited (lifted ceiling).
			// credit_block_reason tells the UI which banner to show when the ceiling is hit:
			// 'abuse_ceiling' (paid plan safety limit, security tone) vs 'plan_exhausted' (free, upgrade).
			$credits_remaining    = isset( $response['credits_remaining'] ) ? (int) $response['credits_remaining'] : -1;
			$credits_total        = isset( $response['credits_total'] )     ? (int) $response['credits_total']     : -1;
			$credit_reset_at      = $response['credit_reset_at'] ?? null;
			$credit_limit_reached = (bool) ( $response['credit_limit_reached'] ?? false );
			$credit_block_reason  = isset( $response['credit_block_reason'] ) ? (string) $response['credit_block_reason'] : null;

			// Persist credit state for the admin UI (non-blocking, best effort).
			CloudSettings::update_stored_fields( [
				'scan_credits_remaining'    => $credits_remaining,
				'scan_credits_total'        => $credits_total,
				'scan_credit_reset_at'      => $credit_reset_at,
				'scan_credit_limit_reached' => $credit_limit_reached,
				'scan_credit_block_reason'  => $credit_block_reason,
			] );

			$this->update_scan_signature_version( $signature_version );

			return [
				'hash_results'           => $hash_results,
				'needs_upload'           => $needs_upload,
				'skipped'                => $skipped,
				'signature_version'      => $signature_version,
				'credits_remaining'      => $credits_remaining,
				'credits_total'          => $credits_total,
				'credit_reset_at'        => $credit_reset_at,
				'credit_limit_reached'   => $credit_limit_reached,
				'credit_block_reason'    => $credit_block_reason,
				'unindexed_wp_versions'  => $unindexed_wp_versions,
			];

		} catch ( \RuntimeException $e ) {
			sitefort_log( '[SiteFort] Exception in check_hash: ' . $e->getMessage() );
			return new \WP_Error( 'system_error', $e->getMessage() );
		}
	}

	/**
	 * Get secure upload link (Just-in-Time Job Creation).
	 *
	 * Called when upload buffer exceeds 2MB or scan completes.
	 * Creates CloudScanJob on server and returns presigned S3 URLs.
	 *
	 * @param array $files Files to upload (must have hash, size, path).
	 * @return array{job_id: string, batches: array, upload_deadline: string}|\WP_Error
	 */
	public function get_secure_link( array $files ) {
		try {
			if ( empty( $files ) ) {
				return new \WP_Error( 'no_files', __( 'No files provided for upload', 'sitefort' ) );
			}

			// Build payload (hash and size come from FSM, already using redacted
			// values for wp-config.php set during the hashing phase).
			$payload_files = [];
			foreach ( $files as $file ) {
				$file_size = (int) ( $file['file_size'] ?? $file['size'] ?? 0 );
				if ( $file_size > self::MAX_UPLOAD_FILE_SIZE ) {
					return new \WP_Error(
						'file_too_large',
						sprintf(
							/* translators: 1: file path, 2: upload size limit in megabytes. */ __('File %1$s exceeds the %2$dMB content upload limit.', 'sitefort'),
							(string) ( $file['file_path'] ?? $file['path'] ?? '(unknown)' ),
							(int) ( self::MAX_UPLOAD_FILE_SIZE / ( 1024 * 1024 ) )
						)
					);
				}
				$payload_files[] = [
					'path' => $file['file_path'] ?? $file['path'] ?? '',
					'hash' => $file['file_hash'] ?? $file['hash'] ?? '',
					'size' => $file_size,
				];
			}

			$response = $this->api->post(
				'services/intelligence/get-secure-link',
				[
					'files'          => $payload_files,
					'locale'         => ( WordPressCorePackage::read() )['locale'] ?? '',
					'client_scan_id' => $this->scan_id,
				],
				SecureApi::SCANNER_WORKER_TIMEOUT_SECONDS,
				SecureApi::SCANNER_WORKER_MAX_ATTEMPTS
			);

			if ( is_wp_error( $response ) ) {
				sitefort_log( '[SiteFort] get_secure_link failed: ' . $response->get_error_message() );
				return $response;
			}

			$job_id          = $response['job_id'] ?? null;
			$batches         = $response['batches'] ?? [];
			$upload_deadline = $response['upload_deadline'] ?? null;

			if ( ! $job_id ) {
				return new \WP_Error( 'no_job_id', __( 'Server did not return job_id', 'sitefort' ) );
			}

			// Upload batches immediately
			$uploaded_hashes = [];
			if ( ! empty( $batches ) ) {
				$uploaded_hashes = $this->upload_zip_batches( $batches, $payload_files );
                
				// Compare unique hash count (server batches are hash-based).
				$expected_hashes = [];
				foreach ( $files as $file ) {
					$hash = $file['file_hash'] ?? $file['hash'] ?? '';
					if ( ! empty( $hash ) ) {
						$expected_hashes[ $hash ] = true;
					}
				}
				$expected_count = count( $expected_hashes );
				$uploaded_unique = array_unique( $uploaded_hashes );
				$uploaded_hashes = $uploaded_unique;

				// If upload failed (0 hashes) OR Partial Upload, do not create job.
				// Partial uploads leave the server job waiting forever for missing batches.
				if ( empty( $uploaded_unique ) || count( $uploaded_unique ) !== $expected_count ) {
					sitefort_log( sprintf(
						'[SiteFort] Job Aborted: Partial Upload. Expected %d unique hashes, Uploaded %d',
						$expected_count,
						count( $uploaded_unique )
					) );
					return new \WP_Error( 'upload_failed', __( 'Failed to upload all files to S3. Job aborted.', 'sitefort' ) );
				}
			}

			// Store job in local database
			$this->job_repository->create(
				[
					'job_id'       => $job_id,
					'scan_id'      => $this->scan_id,
					'status'       => 'submitted',
					'submitted_at' => time(),
					'timeout_at'   => $upload_deadline ? strtotime( $upload_deadline ) : time() + 900,
				]
			);

			return [
				'job_id'          => $job_id,
				'batches'         => $batches,
				'upload_deadline' => $upload_deadline,
				'uploaded_hashes' => $uploaded_hashes,
			];

		} catch ( \RuntimeException $e ) {
			sitefort_log( '[SiteFort] Exception in get_secure_link: ' . $e->getMessage() );
			return new \WP_Error( 'system_error', $e->getMessage() );
		}
	}

	private function upload_zip_batches( array $batches, array $files ): array {
		try {
			if ( empty( $batches ) ) {
				sitefort_log( '[SiteFort] upload_zip_batches: No batches provided' );
				return [];
			}

			$hash_to_paths = [];
			foreach ( $files as $file ) {
				$hash = $file['hash'] ?? $file['file_hash'] ?? null;
				$path = $file['path'] ?? $file['file_path'] ?? null;
				if ( ! empty( $hash ) && ! empty( $path ) ) {
					if ( ! isset( $hash_to_paths[ $hash ] ) ) {
						$hash_to_paths[ $hash ] = [];
					}
					$hash_to_paths[ $hash ][] = $path;
				}
			}

			if ( ! class_exists( 'PclZip' ) ) {
				if ( defined( 'ABSPATH' ) ) {
					require_once ABSPATH . 'wp-admin/includes/class-pclzip.php';
				}
				if ( ! class_exists( 'PclZip' ) ) {
					sitefort_log( '[SiteFort] PclZip class not found. Upload failed.' );
					return [];
				}
			}

			$uploaded_hashes = [];
			$temp_dir = get_temp_dir();
			foreach ( $batches as $batch ) {
				$batch_url = (string) ( $batch['url'] ?? '' );
				$batch_source_hashes = [];
				foreach ( (array) ( $batch['hashes'] ?? [] ) as $hash_value ) {
					if ( ! is_scalar( $hash_value ) ) {
						continue;
					}
					$hash_value = (string) $hash_value;
					if ( '' !== $hash_value ) {
						$batch_source_hashes[] = $hash_value;
					}
				}

				if ( '' === $batch_url || empty( $batch_source_hashes ) ) {
					sitefort_log( '[SiteFort] Invalid cloud upload batch metadata.' );
					continue;
				}

				$zip_file = $temp_dir . 'sp_batch_' . uniqid() . '.zip';
				$batch_hashes = [];
				$temp_files = [];
				$cleanup = function () use ( $zip_file, &$temp_files ) {
					if ( file_exists( $zip_file ) ) {
						wp_delete_file( $zip_file );
					}
					foreach ( $temp_files as $tmp ) {
						if ( is_string( $tmp ) && file_exists( $tmp ) ) {
							wp_delete_file( $tmp );
						}
					}
				};
				register_shutdown_function( $cleanup );

				try {
					$archive = new \PclZip( $zip_file );
					$content_list = [];

					foreach ( $batch_source_hashes as $hash ) {
						$paths = $hash_to_paths[ $hash ] ?? [];
						if ( empty( $paths ) ) {
							continue;
						}

						$full_path = null;
						foreach ( $paths as $path ) {
							$candidate = $this->resolve_upload_source_path( (string) $path, (string) $hash );
							if ( null !== $candidate ) {
								$full_path = $candidate;
								break;
							}
						}

						if ( ! $full_path ) {
							sitefort_log( '[SiteFort] Upload skip - file not found for hash: ' . $hash );
							continue;
						}

						if ( basename( $full_path ) === 'wp-config.php' ) {
							$raw = @file_get_contents( $full_path );
							if ( $raw !== false ) {
								$sanitized = \SiteFort\Modules\Scanner\FileIntegrity\FileCollector::sanitize_wp_config_content( $raw );
								$tmp = @tempnam( get_temp_dir(), 'sp_wpcfg_' );
								if ( $tmp && @file_put_contents( $tmp, $sanitized ) !== false ) {
									$content_list[] = [
										PCLZIP_ATT_FILE_NAME          => $tmp,
										PCLZIP_ATT_FILE_NEW_FULL_NAME => $hash,
									];
									$temp_files[]   = $tmp;
									$batch_hashes[] = $hash;
								}
							}
						} else {
							$content_list[] = [
								PCLZIP_ATT_FILE_NAME          => $full_path,
								PCLZIP_ATT_FILE_NEW_FULL_NAME => $hash,
							];
							$batch_hashes[] = $hash;
						}
					}

					if ( empty( $content_list ) ) {
						continue;
					}

					$v_list = $archive->create( $content_list, PCLZIP_OPT_NO_COMPRESSION );

					if ( $v_list == 0 ) {
						sitefort_log( '[SiteFort] PclZip Error: ' . $archive->errorInfo(true) );
						continue;
					}

					$result = $this->upload_to_s3( $batch_url, $zip_file );

					if ( true === $result ) {
						$uploaded_hashes = array_merge( $uploaded_hashes, $batch_hashes );
					} else {
						sitefort_log( '[SiteFort] Batch upload failed: ' . ( is_wp_error( $result ) ? $result->get_error_message() : 'Unknown error' ) );
					}

				} catch ( \Throwable $e ) {
					sitefort_log( '[SiteFort] Zip Batch Error: ' . $e->getMessage() );
				} finally {
					$cleanup();
				}
			}

			return $uploaded_hashes;
		} catch ( \Throwable $e ) {
			sitefort_log( '[SiteFort] Critical Error in upload_zip_batches: ' . $e->getMessage() );
			return [];
		}
	}

	/**
	 * Resolve a stored relative scan path immediately before cloud upload.
	 *
	 * The orchestrator already re-checks files before upload, but the archive
	 * builder is the final file-read sink and must fail closed on stale queue
	 * state, path traversal, symlinks, and same-size content swaps.
	 */
	private function resolve_upload_source_path( string $relative_path, string $expected_hash ): ?string {
		$expected_hash = strtolower( trim( $expected_hash ) );
		if ( ! preg_match( '/^[a-f0-9]{64}$/', $expected_hash ) ) {
			return null;
		}

		if ( ! defined( 'ABSPATH' ) ) {
			return null;
		}

		$base = realpath( ABSPATH );
		if ( false === $base ) {
			return null;
		}

		$relative_path = str_replace( '\\', '/', trim( $relative_path ) );
		$relative_path = ltrim( $relative_path, '/' );
		if ( '' === $relative_path || strpos( $relative_path, "\0" ) !== false ) {
			return null;
		}

		$candidate = rtrim( $base, DIRECTORY_SEPARATOR ) . DIRECTORY_SEPARATOR . str_replace( '/', DIRECTORY_SEPARATOR, $relative_path );
		if ( ! is_file( $candidate ) || ! is_readable( $candidate ) || $this->path_contains_symlink( $base, $candidate ) ) {
			return null;
		}

		$real_path = realpath( $candidate );
		if ( false === $real_path ) {
			return null;
		}

		$base_norm = rtrim( str_replace( '\\', '/', $base ), '/' ) . '/';
		$real_norm = str_replace( '\\', '/', $real_path );
		if ( strpos( $real_norm, $base_norm ) !== 0 ) {
			return null;
		}

		if ( basename( $real_path ) === 'wp-config.php' ) {
			$raw = @file_get_contents( $real_path );
			if ( false === $raw ) {
				return null;
			}
			$current_hash = hash( 'sha256', FileCollector::sanitize_wp_config_content( $raw ) );
		} else {
			$current_hash = hash_file( 'sha256', $real_path );
		}

		if ( ! is_string( $current_hash ) || ! hash_equals( $expected_hash, strtolower( $current_hash ) ) ) {
			return null;
		}

		return $real_path;
	}

	private function path_contains_symlink( string $base, string $candidate ): bool {
		$base = rtrim( $base, DIRECTORY_SEPARATOR );
		$relative = substr( $candidate, strlen( $base ) );
		if ( false === $relative ) {
			return true;
		}

		$current = $base;
		foreach ( explode( DIRECTORY_SEPARATOR, trim( $relative, DIRECTORY_SEPARATOR ) ) as $part ) {
			if ( '' === $part ) {
				continue;
			}
			$current .= DIRECTORY_SEPARATOR . $part;
			if ( is_link( $current ) ) {
				return true;
			}
		}

		return false;
	}

	public function upload_to_s3( string $url, string $path ) {
		$parsed_host = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
		if ( ! RemoteUrlValidator::is_trusted_https_url( $url, [], RemoteUrlValidator::STORAGE_HOST_SUFFIXES ) ) {
			return new \WP_Error( 'invalid_upload_host', sprintf( /* translators: %1$s: untrusted upload hostname. */ __('Presigned URL points to an untrusted host: %1$s', 'sitefort'), $parsed_host) );
		}

		if ( ! is_file( $path ) || ! is_readable( $path ) ) {
			return new \WP_Error( 'file_not_found', __( 'Upload file not found', 'sitefort' ) );
		}
		
		$file_size = @filesize( $path );
		if ( $file_size === false || $file_size === 0 ) {
			return new \WP_Error( 'empty_file', __( 'Upload file is empty or unreadable', 'sitefort' ) );
		}
		$file_size = (int) $file_size;

		$streamed = $this->upload_to_s3_streamed( $url, $path, $file_size );
		if ( true === $streamed ) {
			return true;
		}

		if (
			! is_wp_error( $streamed ) ||
			! in_array( $streamed->get_error_code(), [ 's3_stream_unavailable', 's3_stream_open_failed', 's3_stream_config_failed' ], true )
		) {
			return $streamed;
		}

		sitefort_log( '[SiteFort] S3 streaming upload unavailable; using buffered fallback: ' . $streamed->get_error_message() );
		$error_data = $streamed->get_error_data();
		$force_non_curl = is_array( $error_data ) && ! empty( $error_data['force_non_curl_fallback'] );

		return $force_non_curl
			? $this->upload_to_s3_buffered_non_curl( $url, $path, $file_size )
			: $this->upload_to_s3_buffered( $url, $path, $file_size );
	}

	// phpcs:disable WordPress.WP.AlternativeFunctions -- Streamed S3 PUT needs a file handle; WP HTTP buffers request bodies.
	private function upload_to_s3_streamed( string $url, string $path, int $file_size ) {
		if ( ! function_exists( 'curl_init' ) ) {
			return new \WP_Error( 's3_stream_unavailable', __( 'cURL is not available for streamed upload.', 'sitefort' ) );
		}

		$file = @fopen( $path, 'rb' );
		if ( false === $file ) {
			return new \WP_Error( 's3_stream_open_failed', __( 'Unable to open upload file for streaming.', 'sitefort' ) );
		}

		$curl = curl_init( $url );
		if ( false === $curl ) {
			fclose( $file );
			return new \WP_Error( 's3_stream_unavailable', __( 'Unable to initialize cURL for streamed upload.', 'sitefort' ) );
		}

		$response_headers = [];
		try {
			$options = [
				CURLOPT_UPLOAD           => true,
				CURLOPT_CUSTOMREQUEST    => 'PUT',
				CURLOPT_INFILE           => $file,
				CURLOPT_INFILESIZE       => $file_size,
				CURLOPT_RETURNTRANSFER   => true,
				CURLOPT_HEADER           => false,
				CURLOPT_FOLLOWLOCATION   => false,
				CURLOPT_MAXREDIRS        => 0,
				CURLOPT_CONNECTTIMEOUT   => self::S3_CONNECT_TIMEOUT_SECONDS,
				CURLOPT_TIMEOUT          => self::S3_UPLOAD_TIMEOUT_SECONDS,
				CURLOPT_SSL_VERIFYPEER   => true,
				CURLOPT_SSL_VERIFYHOST   => 2,
				CURLOPT_HTTPHEADER       => [
					'Content-Type: application/zip',
					'Content-Length: ' . $file_size,
					'Expect:',
				],
				CURLOPT_HEADERFUNCTION   => static function ( $ch, string $line ) use ( &$response_headers ): int {
					$trimmed = trim( $line );
					if ( '' === $trimmed ) {
						return strlen( $line );
					}
					if ( 0 === stripos( $trimmed, 'HTTP/' ) ) {
						$response_headers = [];
						return strlen( $line );
					}
					$parts = explode( ':', $trimmed, 2 );
					if ( 2 === count( $parts ) ) {
						$response_headers[ strtolower( trim( $parts[0] ) ) ] = trim( $parts[1] );
					}
					return strlen( $line );
				},
			];

			if ( defined( 'CURLOPT_PROTOCOLS_STR' ) ) {
				$options[ constant( 'CURLOPT_PROTOCOLS_STR' ) ] = 'https';
			} elseif ( defined( 'CURLOPT_PROTOCOLS' ) && defined( 'CURLPROTO_HTTPS' ) ) {
				$options[ CURLOPT_PROTOCOLS ] = CURLPROTO_HTTPS;
			}

			if ( defined( 'CURLOPT_REDIR_PROTOCOLS_STR' ) ) {
				$options[ constant( 'CURLOPT_REDIR_PROTOCOLS_STR' ) ] = 'https';
			} elseif ( defined( 'CURLOPT_REDIR_PROTOCOLS' ) && defined( 'CURLPROTO_HTTPS' ) ) {
				$options[ CURLOPT_REDIR_PROTOCOLS ] = CURLPROTO_HTTPS;
			}

			if ( defined( 'ABSPATH' ) && defined( 'WPINC' ) ) {
				$ca_bundle = ABSPATH . WPINC . '/certificates/ca-bundle.crt';
				if ( is_readable( $ca_bundle ) ) {
					$options[ CURLOPT_CAINFO ] = $ca_bundle;
				}
			}

			if ( ! curl_setopt_array( $curl, $options ) ) {
				return new \WP_Error( 's3_stream_config_failed', __( 'Unable to configure cURL streamed upload.', 'sitefort' ) );
			}

			$response_body = curl_exec( $curl );
			if ( false === $response_body ) {
				$errno = curl_errno( $curl );
				$error_code = $this->is_local_curl_transport_failure( $errno, $curl )
					? 's3_stream_config_failed'
					: 's3_stream_upload_failed';

				return new \WP_Error(
					$error_code,
					curl_error( $curl ),
					[
						'errno'                   => $errno,
						'force_non_curl_fallback' => 's3_stream_config_failed' === $error_code,
					]
				);
			}

			$code = (int) curl_getinfo( $curl, CURLINFO_RESPONSE_CODE );
			if ( 200 !== $code ) {
				$this->log_s3_failure( 'streaming', $code, (string) $response_body, $response_headers );

				return new \WP_Error(
					's3_error',
					"S3 upload failed with code $code",
					[
						'status'     => $code,
						'request_id' => $response_headers['x-amz-request-id'] ?? null,
						'host_id'    => $response_headers['x-amz-id-2'] ?? null,
					]
				);
			}

			return true;
		} finally {
			curl_close( $curl );
			fclose( $file );
		}
	}

	private function is_local_curl_transport_failure( int $errno, $curl ): bool {
		if ( $errno <= 0 ) {
			return false;
		}

		$local_failure_codes = [];
		foreach ( [ 'CURLE_UNSUPPORTED_PROTOCOL', 'CURLE_FAILED_INIT', 'CURLE_NOT_BUILT_IN' ] as $constant ) {
			if ( defined( $constant ) ) {
				$local_failure_codes[] = (int) constant( $constant );
			}
		}

		if ( ! in_array( $errno, $local_failure_codes, true ) ) {
			return false;
		}

		return 0.0 === $this->get_curl_uploaded_bytes( $curl );
	}

	private function get_curl_uploaded_bytes( $curl ): float {
		if ( defined( 'CURLINFO_SIZE_UPLOAD_T' ) ) {
			return (float) curl_getinfo( $curl, constant( 'CURLINFO_SIZE_UPLOAD_T' ) );
		}

		if ( defined( 'CURLINFO_SIZE_UPLOAD' ) ) {
			return (float) curl_getinfo( $curl, constant( 'CURLINFO_SIZE_UPLOAD' ) );
		}

		return 0.0;
	}
	// phpcs:enable WordPress.WP.AlternativeFunctions

	private function upload_to_s3_buffered( string $url, string $path, int $file_size ) {
		$body = @file_get_contents( $path );
		if ( $body === false ) {
			return new \WP_Error( 'file_read_error', __( 'Failed to read upload file', 'sitefort' ) );
		}

		$args = [
			'method'             => 'PUT',
			'body'               => $body,
			'timeout'            => self::S3_UPLOAD_TIMEOUT_SECONDS,
			'sslverify'          => true,
			'redirection'        => 0,
			'reject_unsafe_urls' => true,
			'headers'            => [
				'Content-Type'   => 'application/zip',
				'Content-Length' => $file_size,
			],
		];
		
		$response = wp_remote_request( $url, $args );

		if ( is_wp_error( $response ) ) {
			sitefort_log( '[SiteFort] S3 buffered upload error: ' . $response->get_error_message() );
			return $response;
		}

		$code = wp_remote_retrieve_response_code( $response );
		if ( $code !== 200 ) {
			$body = (string) wp_remote_retrieve_body( $response );
			$headers_obj = wp_remote_retrieve_headers( $response );
			$headers = $this->normalize_http_headers( $headers_obj );

			$this->log_s3_failure( 'buffered', $code, $body, $headers );

			return new \WP_Error(
				's3_error',
				"S3 upload failed with code $code",
				[
					'status'     => $code,
					'request_id' => $headers['x-amz-request-id'] ?? null,
					'host_id'    => $headers['x-amz-id-2'] ?? null,
				]
			);
		}

		return true;
	}

	private function upload_to_s3_buffered_non_curl( string $url, string $path, int $file_size ) {
		if ( ! $this->ensure_requests_fsockopen_available() ) {
			return $this->upload_to_s3_buffered( $url, $path, $file_size );
		}

		$body = @file_get_contents( $path );
		if ( $body === false ) {
			return new \WP_Error( 'file_read_error', __( 'Failed to read upload file', 'sitefort' ) );
		}

		$verify = true;
		if ( defined( 'ABSPATH' ) && defined( 'WPINC' ) ) {
			$ca_bundle = ABSPATH . WPINC . '/certificates/ca-bundle.crt';
			if ( is_readable( $ca_bundle ) ) {
				$verify = $ca_bundle;
			}
		}

		$options = [
			'timeout'          => self::S3_UPLOAD_TIMEOUT_SECONDS,
			'connect_timeout'  => self::S3_CONNECT_TIMEOUT_SECONDS,
			'follow_redirects' => false,
			'verify'           => $verify,
			'data_format'      => 'body',
			'transport'        => \WpOrg\Requests\Transport\Fsockopen::class,
		];

		if ( function_exists( 'get_bloginfo' ) ) {
			$options['useragent'] = 'WordPress/' . get_bloginfo( 'version' ) . '; ' . get_bloginfo( 'url' );
		}

		if ( class_exists( '\WP_HTTP_Proxy' ) && class_exists( '\WpOrg\Requests\Proxy\Http' ) ) {
			$proxy = new \WP_HTTP_Proxy();
			if ( $proxy->is_enabled() && $proxy->send_through_proxy( $url ) ) {
				$options['proxy'] = new \WpOrg\Requests\Proxy\Http( $proxy->host() . ':' . $proxy->port() );
				if ( $proxy->use_authentication() ) {
					$options['proxy']->use_authentication = true;
					$options['proxy']->user               = $proxy->username();
					$options['proxy']->pass               = $proxy->password();
				}
			}
		}

		try {
			$response = \WpOrg\Requests\Requests::request(
				$url,
				[
					'Content-Type'   => 'application/zip',
					'Content-Length' => (string) $file_size,
				],
				$body,
				\WpOrg\Requests\Requests::PUT,
				$options
			);
		} catch ( \Throwable $e ) {
			sitefort_log( '[SiteFort] S3 non-cURL buffered upload error: ' . $e->getMessage() );
			return new \WP_Error( 's3_non_curl_upload_failed', $e->getMessage() );
		}

		$code = (int) ( $response->status_code ?? 0 );
		if ( 200 !== $code ) {
			$headers = $this->normalize_http_headers( $response->headers ?? [] );
			$this->log_s3_failure( 'buffered-non-curl', $code, (string) ( $response->body ?? '' ), $headers );

			return new \WP_Error(
				's3_error',
				"S3 upload failed with code $code",
				[
					'status'     => $code,
					'request_id' => $headers['x-amz-request-id'] ?? null,
					'host_id'    => $headers['x-amz-id-2'] ?? null,
				]
			);
		}

		return true;
	}

	private function ensure_requests_fsockopen_available(): bool {
		if (
			class_exists( '\WpOrg\Requests\Requests' ) &&
			class_exists( '\WpOrg\Requests\Transport\Fsockopen' ) &&
			method_exists( '\WpOrg\Requests\Transport\Fsockopen', 'test' )
		) {
			return \WpOrg\Requests\Transport\Fsockopen::test( [ 'ssl' => true ] );
		}

		if ( defined( 'ABSPATH' ) && defined( 'WPINC' ) ) {
			$autoload = ABSPATH . WPINC . '/Requests/src/Autoload.php';
			if ( is_readable( $autoload ) ) {
				require_once $autoload;
				if ( class_exists( '\WpOrg\Requests\Autoload' ) ) {
					\WpOrg\Requests\Autoload::register();
				}
			}
		}

		return (
			class_exists( '\WpOrg\Requests\Requests' ) &&
			class_exists( '\WpOrg\Requests\Transport\Fsockopen' ) &&
			method_exists( '\WpOrg\Requests\Transport\Fsockopen', 'test' ) &&
			\WpOrg\Requests\Transport\Fsockopen::test( [ 'ssl' => true ] )
		);
	}

	private function normalize_http_headers( $headers_obj ): array {
		if ( $headers_obj instanceof \WP_Http_Headers ) {
			return array_change_key_case( $headers_obj->getAll(), CASE_LOWER );
		}

		if ( is_object( $headers_obj ) && method_exists( $headers_obj, 'getAll' ) ) {
			return array_change_key_case( (array) $headers_obj->getAll(), CASE_LOWER );
		}

		return is_array( $headers_obj ) ? array_change_key_case( $headers_obj, CASE_LOWER ) : [];
	}

	private function log_s3_failure( string $context, int $code, string $body = '', array $headers = [] ): void {
		$headers = array_change_key_case( $headers, CASE_LOWER );
		$req_id  = $headers['x-amz-request-id'] ?? '';
		$host_id = $headers['x-amz-id-2'] ?? '';
		$region  = $headers['x-amz-bucket-region'] ?? '';

		$body = trim( (string) $body );
		if ( strlen( $body ) > 600 ) {
			$body = substr( $body, 0, 600 ) . '...';
		}

		sitefort_log( sprintf(
			'[SiteFort] S3 %s upload failed HTTP %d (request_id=%s host_id=%s region=%s) body=%s',
			$context,
			$code,
			$req_id ?: 'n/a',
			$host_id ?: 'n/a',
			$region ?: 'n/a',
			$body !== '' ? $body : 'n/a'
		) );

		// Also surface in scan activity log for UI visibility.
		if ( ! class_exists( '\SiteFort\Modules\Scanner\Service\ScanLogger' ) ) {
			require_once dirname( __DIR__ ) . '/Service/ScanLogger.php';
		}
		if ( class_exists( '\SiteFort\Modules\Scanner\Service\ScanLogger' ) ) {
			$reason = '';
			$message = '';
			if ( $body !== '' ) {
				if ( preg_match( '/<Code>([^<]+)<\/Code>/', $body, $m ) ) {
					$reason = $m[1];
				}
				if ( preg_match( '/<Message>([^<]+)<\/Message>/', $body, $m ) ) {
					$message = $m[1];
				}
				if ( empty( $req_id ) && preg_match( '/<RequestId>([^<]+)<\/RequestId>/', $body, $m ) ) {
					$req_id = $m[1];
				}
			}
			$msg = sprintf(
				'S3 upload failed (HTTP %d%s%s) request_id=%s',
				$code,
				$reason ? ' ' . $reason : '',
				$message ? ' - ' . $message : '',
				$req_id ?: 'n/a'
			);
			\SiteFort\Modules\Scanner\Service\ScanLogger::log( $msg, 3, 'error' );
		}
	}

	// Processing is triggered automatically via S3 → SQS → Lambda
	// No confirmation endpoint needed - cloud detects uploads from S3 events

	/**
	 * Poll Intel jobs for results in bulk.
	 *
	 * Retrieves scan results from Intel Engine via vectorized polling.
	 *
	 * @param array $job_ids List of Cloud job IDs.
	 * @return array|\WP_Error Map of [job_id => result|processing_status] or error.
	 */
	public function poll_batch_results( array $job_ids ) {
		if ( empty( $job_ids ) ) {
			return [];
		}

		$response = $this->api->post(
			'jobs/results',
			[
				'job_ids' => $job_ids,
                'cache_capabilities' => \SiteFort\Modules\Scanner\Security\VerdictReceipt::capabilities(),
			],
			SecureApi::SCANNER_WORKER_TIMEOUT_SECONDS,
			SecureApi::SCANNER_WORKER_MAX_ATTEMPTS
		);

		if ( is_wp_error( $response ) ) {
			if ( class_exists( '\SiteFort\Modules\Scanner\Service\ScanLogger' ) ) {
				$error_data = $response->get_error_data( 'api_error' );
				if ( empty( $error_data ) ) {
					$error_data = $response->get_error_data();
				}
				$status_code = is_array( $error_data ) ? (int) ( $error_data['status'] ?? 0 ) : 0;
				$is_rate_limited = $response->get_error_code() === 'rate_limited'
					|| 429 === $status_code
					|| false !== strpos( $response->get_error_message(), '429' );
				\SiteFort\Modules\Scanner\Service\ScanLogger::log(
					( $is_rate_limited ? 'Cloud result polling deferred: ' : 'Batch Polling Error: ' ) . $response->get_error_message(),
					$is_rate_limited ? 1 : 2,
					$is_rate_limited ? 'info' : 'warning'
				);
			}
			return $response;
		}

        \SiteFort\Modules\Scanner\Service\ScanCachePolicy::check_versions( $this->scan_id, $response );
		$raw_results = $response['results'] ?? [];
		$mapped_results = [];

		foreach ( $raw_results as $job_data ) {
			$job_id = $job_data['job_id'] ?? '';
			if ( ! $job_id ) continue;

			$status = $job_data['status'] ?? 'pending';

			if ( 'completed' === $status ) {
				$mapped_results[ $job_id ] = [
					'status'  => 'completed',
					'results' => $job_data['results'] ?? []
				];
			} elseif ( 'failed' === $status ) {
				$mapped_results[ $job_id ] = [
					'status' => 'failed',
					'error'  => $job_data['error'] ?? __('Unknown error', 'sitefort')
				];
			} else {
				$mapped_results[ $job_id ] = [
					'status' => $status
				];
			}
		}

		return $mapped_results;
	}

	/**
	 * Handle verified file (repository-verified, signature-immune).
	 *
	 * @param array $file   File record.
	 * @param array $result Hash check result.
	 */
	public function handle_verified_file( array $file, array $result ): void {
		if ( ! $this->cache_clean_verdict( $file, $result, 'verified', '' ) ) {
			if ( $this->transition_upload_required_file( $file ) ) {
				sitefort_log( '[SiteFort] Invalid signed proof for verified hash verdict. Falling back to upload: ' . ( $file['file_path'] ?? '' ) );
			}
			return;
		}

		$file_path = (string) ( $file['file_path'] ?? '' );
		$this->fsm->transition(
			(int) $file['id'],
			'cloud_hash_check',
			'verified',
			[
				'error_code'    => null,
				'error_message' => null,
				'scan_result'   => wp_json_encode( [ 'integrity' => $result['integrity'] ?? 'unassessed' ] ),
			]
		);
        if ( ( $result['integrity'] ?? '' ) === 'matched' ) { $this->clear_integrity_findings_for_file( $file_path ); }

		do_action( 'sitefort_verified_file_cached', $file['file_path'], $file['id'] );
	}

	/**
	 * Handle safe file (signature-based validation only).
	 *
	 * @param array  $file              File record.
	 * @param array  $result            Hash check result.
	 * @param string $current_signature Current signature version.
	 */
	public function handle_safe_file( array $file, array $result, string $current_signature ): void {
		if ( ! $this->cache_clean_verdict( $file, $result, 'safe', $current_signature ) ) {
			if ( $this->transition_upload_required_file( $file ) ) {
				sitefort_log( '[SiteFort] Invalid signed proof for safe hash verdict. Falling back to upload: ' . ( $file['file_path'] ?? '' ) );
			}
			return;
		}

		$file_path = (string) ( $file['file_path'] ?? '' );
		$this->fsm->transition(
			(int) $file['id'],
			'cloud_hash_check',
			'safe',
			[
				'error_code'    => null,
				'error_message' => null,
				'scan_result'   => wp_json_encode( [ 'integrity' => $result['integrity'] ?? 'unassessed' ] ),
			]
		);
        if ( ( $result['integrity'] ?? '' ) === 'matched' ) { $this->clear_integrity_findings_for_file( $file_path ); }
	}

	/**
	 * Queue a file for upload, or mark SiteFort runtime data skipped.
	 *
	 * @param array<string,mixed> $file File record.
	 * @return bool True when the file was queued for upload.
	 */
	private function transition_upload_required_file( array $file ): bool {
		$file_id = (int) ( $file['id'] ?? 0 );
		if ( $file_id <= 0 ) {
			return false;
		}

		$file_path = (string) ( $file['file_path'] ?? '' );
		if ( DataDirectoryProtection::is_runtime_artifact_path( $file_path ) ) {
			$transition = $this->fsm->transition(
				$file_id,
				'cloud_hash_check',
				'scan_skipped',
				[
					'skip_reason'   => DataDirectoryProtection::SCAN_SKIP_REASON,
					'error_code'    => DataDirectoryProtection::SCAN_ERROR_CODE,
					'error_message' => DataDirectoryProtection::SCAN_SKIP_MESSAGE,
					'cloud_job_id'  => null,
				]
			);
			if ( is_wp_error( $transition ) ) {
				sitefort_log( sprintf(
					'[SiteFort] Runtime artifact skip transition failed for %s during hash proof fallback: %s',
					$file_path !== '' ? $file_path : '(unknown)',
					$transition->get_error_message()
				) );
			} else {
				$this->log_runtime_artifact_skipped( $file_path );
			}
			return false;
		}

		$transition = $this->fsm->transition( $file_id, 'cloud_hash_check', 'pending_upload' );
		if ( is_wp_error( $transition ) ) {
			sitefort_log( sprintf(
				'[SiteFort] Upload-required transition failed for %s during hash proof fallback: %s',
				$file_path !== '' ? $file_path : '(unknown)',
				$transition->get_error_message()
			) );
			return false;
		}

		return true;
	}

	private function log_runtime_artifact_skipped( string $file_path ): void {
		if ( ! class_exists( ScanLogger::class ) ) {
			require_once dirname( __DIR__ ) . '/Service/ScanLogger.php';
		}

		if ( ! class_exists( ScanLogger::class ) ) {
			return;
		}

		ScanLogger::log_throttled_for_scan(
			$this->scan_id,
			'cloud_skip_' . DataDirectoryProtection::SCAN_ERROR_CODE,
			'[Ignored] ' . $file_path . ' - ' . DataDirectoryProtection::SCAN_SKIP_MESSAGE,
			30,
			1,
			'info'
		);
	}

	/**
	 * Handle malicious file (blacklist hit).
	 *
	 * @param array $file   File record.
	 * @param array $result Hash check result.
	 */
	public function handle_malicious_file( array $file, array $result ): void {
		$data = [
			'hash_status'   => 'malicious',
			'error_message' => __('Blacklist hit: malicious hash', 'sitefort'),
		];

		$this->fsm->transition( (int) $file['id'], 'cloud_hash_check', 'malicious_detected', $data );

		// Create malware finding
		$this->create_malware_finding( $file, $result );

		$this->fsm->transition( (int) $file['id'], 'malicious_detected', 'flagged' );
	}

	/**
	 * Create a malware finding from cloud blacklist hit.
	 *
	 * @param array $file   File record.
	 * @param array $result Hash check result.
	 */
	private function create_malware_finding( array $file, array $result ): void {
		$file_info = $this->file_collector->get_file_info_from_state( $file );
		$repair_flag = array_key_exists( 'repair_available', $result )
			? wp_validate_boolean( $result['repair_available'] )
			: false;
		$threat_type = MalwareFindingFormatter::resolveThreatValue( $result );
		$description = MalwareFindingFormatter::buildDescription( $result, (string) ( $file['file_path'] ?? '' ) );

		$finding = [
			'scan_id'      => $this->scan_id,
			'file_path'    => $file['file_path'],
			'type'         => 'malware',
			'severity'     => 'critical',

			'title'        => sprintf( /* translators: %s: malware threat type. */ __( 'Malware Detected: %s', 'sitefort' ), MalwareFindingFormatter::formatThreatLabel( $threat_type ) ),
			'message'      => $description,
			'description'  => $description,
			'data'         => [
				'threat_type'      => $threat_type,
				'description'      => $description,
				'threat_description' => $description,
				'summary'          => $description,
				'match'            => isset( $result['match'] ) && is_string( $result['match'] ) ? $result['match'] : '',
				'match_snippet'    => isset( $result['match'] ) && is_string( $result['match'] ) ? $result['match'] : '',
				'threat_severity'  => $result['threat_severity'] ?? 'critical',
				'file_hash'        => $file['file_hash'],
				'expected_hash'    => $result['expected_hash'] ?? null,
				'signature_id'     => isset( $result['signature_id'] ) && is_string( $result['signature_id'] ) ? $result['signature_id'] : '',
				'detection_type'   => 'cloud_blacklist',
				'hash_status'      => sanitize_key( (string) ( $result['status'] ?? 'malicious' ) ),
				'threat_type_raw'  => (string) ( $result['threat_type'] ?? '' ),
				'repair_available' => $repair_flag,
				'component_type'   => $file_info['type'] ?? '',
				'slug'             => $file_info['slug'] ?? '',
				'version'          => $file_info['version'] ?? '',
				'locale'           => $file_info['locale'] ?? '',
				'last_modified'    => $file_info['last_modified'] ?? null,
			],
			'status'       => 'open',
			'detected_at'  => time(),
			'file_hash'    => $file['file_hash'],
			'is_reputable' => false,
			'hash'         => IssueRepository::generateHash( 'malware', $file['file_path'] ),
		];

		IssueRepository::stage( $finding );
		$this->clear_integrity_findings_for_file( (string) ( $file['file_path'] ?? '' ) );
		$this->clear_fake_image_findings_for_file( (string) ( $file['file_path'] ?? '' ) );
	}

	/**
	 * Handle modified file (Integrity Mismatch).
	 *
	 * @param array $file   File record.
	 * @param array $result Hash check result.
	 */
	public function handle_modified_file( array $file, array $result ): void {
		$this->create_integrity_finding( $file, $result );
		// No state transition here - allowing fall-through to upload
	}

	/**
	 * Handle unknown hash verdicts.
	 *
	 * Current Intel hash verdicts no longer guarantee the historical "orphaned"
	 * flag for WordPress core extras. For files in protected core directories we
	 * therefore stage the finding whenever the file hashes as unknown, unless the
	 * current WordPress version was explicitly reported as not yet indexed. Plugin
	 * orphaned-file findings retain the legacy explicit gate until Intel exposes a
	 * similarly reliable indexed/manifest-miss signal for plugins.
	 *
	 * Rules: WP core = any file type; plugins = PHP and JS only; themes = never.
	 *
	 * @param array $file   File record.
	 * @param array $result Hash check result.
	 */
	public function handle_unknown_file( array $file, array $result ): void {
		$file_path = (string) ( $file['file_path'] ?? '' );
		if ( $file_path === '' ) {
			return;
		}

		if ( ! $this->file_collector->file_state_snapshot_matches_current( $file ) ) {
			return;
		}

		$file_info = $this->file_collector->get_file_info_from_state( $file );
		if ( $this->is_core_system_directory_file( $file_path ) ) {
			if ( empty( $file_info['version'] ) || empty( $file_info['locale'] ) ) {
				// No integrity finding without a known package baseline.
				return;
			}
			if ( $this->is_core_version_unindexed( $file_info ) ) {
				// An unavailable baseline cannot resolve an earlier integrity finding.
				return;
			}
			$this->create_unknown_core_file_finding( $file, $result );
			return;
		}

		if ( empty( $result['orphaned'] ) ) {
			return;
		}

		if ( ( $file_info['type'] ?? '' ) === 'plugin' ) {
			$this->create_unknown_plugin_file_finding( $file, $file_info );
		}
	}

	/**
	 * Create an integrity finding (Core Modified).
	 *
	 * @param array $file   File record.
	 * @param array $result Hash check result.
	 */
	private function create_integrity_finding( array $file, array $result ): void {
		$file_path = (string) ( $file['file_path'] ?? '' );
		if ( $file_path === '' ) {
			return;
		}

		if ( ! $this->file_collector->file_state_snapshot_matches_current( $file ) ) {
			return;
		}

		if ( $this->is_doc_file( $file_path ) ) {
			return;
		}

		// Theme stylesheets whose only change is within the file header metadata block
		// (e.g. "Tested up to:" compatibility bumps) are suppressed. The file is still
		// uploaded and scanned for malware; we just do not raise an integrity alert.
		if ( $this->is_theme_stylesheet_metadata_change( $file_path ) ) {
			return;
		}

		$file_info = $this->file_collector->get_file_info_from_state( $file );
		$repair_flag = array_key_exists( 'repair_available', $result )
			? wp_validate_boolean( $result['repair_available'] )
			: false;
		$file_type = strtolower( (string) ( $file_info['type'] ?? 'other' ) );
		$severity = $this->resolve_integrity_severity( $file_path, $file_type );
		$policy_reason = $this->resolve_integrity_policy_reason( $file_path, $file_type );
		$component_label = $this->resolve_integrity_component_label( $file_type );
		$asset_slug = (string) ( $file_info['slug'] ?? '' );
		$asset_version = (string) ( $file_info['version'] ?? '' );
		$asset_name = $this->resolve_integrity_asset_name( $file_type, $asset_slug );
		$description = $this->build_integrity_mismatch_description( $file_type, $component_label, $asset_name, $asset_version );

		$finding = [
			'scan_id'     => $this->scan_id,
			'file_path'   => $file_path,
			'type'        => IssueType::INTEGRITY,
			'severity'    => $severity,
			'message'     => sprintf( /* translators: 1: component type, 2: finding description. */ __('%1$s File Modified: %2$s', 'sitefort'), $component_label, $description ),
			'data'        => [
				'title'            => sprintf( /* translators: %s: component type, such as Plugin, Theme or Core. */ __('Modified %s File Detected', 'sitefort'), $component_label ),
				'description'      => $description,
				'repair_available' => $repair_flag,
				'expected_hash'    => $result['expected_hash'] ?? null,
				'file_hash'        => $file['file_hash'],
				'detection_type'   => 'checksum_mismatch',
				'policy_reason'    => $policy_reason,
				'component_type'   => $file_type,
				'component_name'   => $asset_name,
				'asset_name'       => $asset_name,
				'slug'             => $asset_slug,
				'version'          => $asset_version,
				'locale'           => $file_info['locale'] ?? '',
				'last_modified'    => $file_info['last_modified'] ?? null,
			],
			'status'      => 'open',
			'detected_at' => time(),
			'file_hash'   => $file['file_hash'],
			'hash'        => IssueRepository::generateHash( IssueType::INTEGRITY, $file_path ),
		];

		IssueRepository::stage( $finding );
	}

	/**
	 * Resolve the installed asset display name for plugin/theme/core integrity findings.
	 *
	 * @param string $file_type
	 * @param string $asset_slug
	 * @return string
	 */
	private function resolve_integrity_asset_name( string $file_type, string $asset_slug ): string {
		$asset_slug = sanitize_key( $asset_slug );
		if ( $file_type === 'core' ) {
			return 'WordPress Core';
		}

		if ( $file_type === 'plugin' && $asset_slug !== '' ) {
			if ( self::$plugin_name_map === null ) {
				self::$plugin_name_map = [];
				if ( ! function_exists( 'get_plugins' ) ) {
					require_once ABSPATH . 'wp-admin/includes/plugin.php';
				}
				if ( function_exists( 'get_plugins' ) ) {
					foreach ( get_plugins() as $plugin_file => $plugin_data ) {
						$slug = dirname( (string) $plugin_file );
						if ( $slug === '.' || $slug === '' ) {
							$slug = basename( (string) $plugin_file, '.php' );
						}
						if ( ! isset( self::$plugin_name_map[ $slug ] ) && ! empty( $plugin_data['Name'] ) ) {
							self::$plugin_name_map[ $slug ] = (string) $plugin_data['Name'];
						}
					}
				}
			}
			if ( isset( self::$plugin_name_map[ $asset_slug ] ) ) {
				return self::$plugin_name_map[ $asset_slug ];
			}
		}

		if ( $file_type === 'theme' && $asset_slug !== '' ) {
			if ( self::$theme_name_map === null ) {
				self::$theme_name_map = [];
				if ( function_exists( 'wp_get_themes' ) ) {
					foreach ( wp_get_themes() as $theme_slug => $theme_obj ) {
						if ( $theme_obj instanceof \WP_Theme ) {
							$theme_name = trim( (string) $theme_obj->get( 'Name' ) );
							if ( $theme_name !== '' ) {
								self::$theme_name_map[ (string) $theme_slug ] = $theme_name;
							}
						}
					}
				}
			}
			if ( isset( self::$theme_name_map[ $asset_slug ] ) ) {
				return self::$theme_name_map[ $asset_slug ];
			}
		}

		return '';
	}

	/**
	 * Build user-facing summary copy for integrity mismatch findings.
	 *
	 * @param string $file_type
	 * @param string $component_label
	 * @param string $asset_name
	 * @param string $asset_version
	 * @return string
	 */
	private function build_integrity_mismatch_description( string $file_type, string $component_label, string $asset_name, string $asset_version ): string {
		$version_clause = $asset_version !== ''
			? sprintf( /* translators: %s: installed component version. */ __(' for the installed version (%s)', 'sitefort'), $asset_version )
			: '';

		if ( $file_type === 'plugin' ) {
			$subject = $asset_name !== '' ? sprintf( /* translators: %s: plugin name. */ __('the official %s plugin files', 'sitefort'), $asset_name ) : __('the official plugin files', 'sitefort');
			return sprintf(
				/* translators: 1: reference file description, 2: optional installed-version clause, including its leading space. */ __('This file differs from %1$s%2$s. This can result from an approved customization, an incomplete update, or unauthorized tampering. Validate the recent change history and compare the file with a verified clean copy before marking it safe.', 'sitefort'),
				$subject,
				$version_clause
			);
		}

		if ( $file_type === 'theme' ) {
			$subject = $asset_name !== '' ? sprintf( /* translators: %s: theme name. */ __('the official %s theme files', 'sitefort'), $asset_name ) : __('the official theme files', 'sitefort');
			return sprintf(
				/* translators: 1: reference file description, 2: optional installed-version clause, including its leading space. */ __('This file differs from %1$s%2$s. This can result from an approved customization, an incomplete update, or unauthorized tampering. Validate the recent change history and compare the file with a verified clean copy before marking it safe.', 'sitefort'),
				$subject,
				$version_clause
			);
		}

		if ( $file_type === 'core' ) {
			return sprintf(
				/* translators: %s: optional installed-version clause, including its leading space. */ __('This file differs from the official WordPress core files%s. Core file changes should be treated as high risk because they can affect platform integrity, update reliability, and incident response. Validate the recent change history and compare the file with a verified clean copy before marking it safe.', 'sitefort'),
				$version_clause
			);
		}

		return sprintf(
			/* translators: %s: component type, such as Plugin, Theme or Core. */ __('This %s file differs from the trusted reference expected for this installation. Review the file history or compare it with a clean copy before marking it safe.', 'sitefort'),
			strtolower( $component_label )
		);
	}

	/**
	 * Create finding for unknown files in core system directories.
	 *
	 * @param array $file   File record.
	 * @param array $result Hash check result.
	 */
	private function create_unknown_core_file_finding( array $file, array $result ): void {
		$file_path = (string) ( $file['file_path'] ?? '' );
		if ( $file_path === '' ) {
			return;
		}

		if ( $this->is_error_log_file( $file_path ) ) {
			return;
		}

		$class = $this->classify_unknown_core_verdict( $result );
		if ( $class['action'] === 'suppress' ) {
			return;
		}

		$file_info = $this->file_collector->get_file_info_from_state( $file );
		$detection_type = $class['action'] === 'legacy' ? 'core_legacy_file' : 'core_unknown_file';
		$policy_reason = $class['action'] === 'legacy' ? 'legacy_core_system_file' : 'unknown_core_system_file';
		$core_version = trim( (string) ( $file_info['version'] ?? '' ) );
		$core_locale = trim( (string) ( $file_info['locale'] ?? '' ) );
		if ( $core_version === '' || $core_locale === '' ) {
			return;
		}
		$title = $class['action'] === 'legacy'
			? __('File from an Older WordPress Version', 'sitefort')
			: __('Unexpected File in WordPress Core', 'sitefort');
		if ( $class['action'] === 'legacy' ) {
			$description = __( 'This file belongs to an older WordPress release and remains in a WordPress system directory. Remove it only after confirming that the installed version no longer uses it.', 'sitefort' );
		} elseif ( $core_version !== '' ) {
			$description = sprintf(
				/* translators: %s: WordPress version. */ __('This file is in a WordPress system directory but is not included in the official files for WordPress %s. It may be left over from an incomplete update or added by another process. Compare it with a clean copy of WordPress before removing it or marking it as fixed.', 'sitefort'),
				$core_version
			);
		} else {
			$description = __( 'This file is in a WordPress system directory but is not included in the official WordPress files. It may be left over from an incomplete update or added by another process. Compare it with a clean copy of WordPress before removing it or marking it as fixed.', 'sitefort' );
		}
		$severity = $class['action'] === 'legacy' ? 'low' : 'high';

		$finding = [
			'scan_id'     => $this->scan_id,
			'file_path'   => $file_path,
			'type'        => IssueType::INTEGRITY,
			'severity'    => $severity,
			'message'     => $title . ': ' . $description,
			'data'        => [
				'title'            => $title,
				'description'      => $description,
				'repair_available' => false,
				'expected_hash'    => $result['expected_hash'] ?? null,
				'file_hash'        => $file['file_hash'],
				'detection_type'   => $detection_type,
				'policy_reason'    => $policy_reason,
				'legacy_versions'  => $class['legacy_versions'],
				'core_origin'      => $class['origin'],
				'slug'             => 'wordpress',
				'component_type'   => 'core',
				'component_name'   => 'WordPress Core',
				'asset_name'       => 'WordPress Core',
				'version'          => $core_version,
				'locale'           => $core_locale,
				'last_modified'    => $file_info['last_modified'] ?? null,
			],
			'status'      => 'open',
			'detected_at' => time(),
			'file_hash'   => $file['file_hash'],
			'hash'        => IssueRepository::generateHash( IssueType::INTEGRITY, $file_path ),
		];

		IssueRepository::stage( $finding );
	}

	/**
	 * Create an orphaned-file finding for a plugin (PHP or JS file not in the indexed manifest).
	 *
	 * @param array $file      File record.
	 * @param array $file_info File info from collector.
	 */
	private function create_unknown_plugin_file_finding( array $file, array $file_info ): void {
		$file_path = (string) ( $file['file_path'] ?? '' );
		if ( $file_path === '' ) {
			return;
		}

		$slug        = (string) ( $file_info['slug'] ?? '' );
		$plugin_name = $slug !== '' ? $slug : basename( dirname( $file_path ) );

		$title       = sprintf( /* translators: %s: plugin name. */ __( 'Unknown File in Plugin: %s', 'sitefort' ), $plugin_name );

		$description = sprintf( /* translators: %s: plugin name. */ __( 'A file not present in the official plugin release was found inside %s. This may indicate an injected or leftover file.', 'sitefort' ), $plugin_name );

		$finding = [
			'scan_id'     => $this->scan_id,
			'file_path'   => $file_path,
			'type'        => IssueType::INTEGRITY,
			'severity'    => 'high',
			'message'     => $title . ': ' . $description,
			'data'        => [
				'title'          => $title,
				'description'    => $description,
				'repair_available' => false,
				'file_hash'      => $file['file_hash'],
				'detection_type' => 'plugin_orphaned_file',
				'policy_reason'  => 'unknown_plugin_file',
				'slug'           => $slug,
				'component_type' => strtolower( (string) ( $file_info['type'] ?? 'plugin' ) ),
				'version'        => $file_info['version'] ?? '',
				'locale'         => $file_info['locale'] ?? '',
				'last_modified'  => $file_info['last_modified'] ?? null,
			],
			'status'      => 'open',
			'detected_at' => time(),
			'file_hash'   => $file['file_hash'],
			'hash'        => IssueRepository::generateHash( IssueType::INTEGRITY, $file_path ),
		];

		IssueRepository::stage( $finding );
	}

	/**
	 * Classify unknown core verdict into unknown/legacy/current buckets.
	 *
	 * Current Intel schema returns only {status, needs_upload}. This parser is
	 * forward-compatible for lineage fields when Intel starts returning them.
	 *
	 * @param array $result Hash check verdict.
	 * @return array{action:string,origin:string,legacy_versions:array}
	 */
	private function classify_unknown_core_verdict( array $result ): array {
		$origin = strtolower( (string) ( $result['core_origin'] ?? $result['origin'] ?? '' ) );
		$legacy_versions = [];

		$candidates = [
			$result['legacy_versions'] ?? null,
			$result['legacy_path_versions'] ?? null,
			$result['matched_versions'] ?? null,
			$result['known_versions'] ?? null,
		];

		foreach ( $candidates as $candidate ) {
			if ( is_array( $candidate ) ) {
				foreach ( $candidate as $version ) {
					if ( is_scalar( $version ) ) {
						$legacy_versions[] = (string) $version;
					}
				}
			}
		}

		$legacy_versions = array_values( array_unique( array_filter( $legacy_versions, static function ( $value ) {
			return $value !== '';
		} ) ) );

		if ( $origin === 'current' || $origin === 'current_core' ) {
			return [
				'action'          => 'suppress',
				'origin'          => 'current',
				'legacy_versions' => [],
			];
		}

		if ( $origin === 'legacy' || $origin === 'legacy_core' || $origin === 'legacy_path_modified' || ! empty( $legacy_versions ) ) {
			return [
				'action'          => 'legacy',
				'origin'          => $origin !== '' ? $origin : 'legacy',
				'legacy_versions' => $legacy_versions,
			];
		}

		return [
			'action'          => 'unknown',
			'origin'          => $origin !== '' ? $origin : 'unknown',
			'legacy_versions' => [],
		];
	}

	/**
	 * Resolve severity for integrity mismatch findings by file type + location.
	 *
	 * @param string $file_path Relative file path.
	 * @param string $file_type File type from collector.
	 * @return string
	 */
	private function resolve_integrity_severity( string $file_path, string $file_type ): string {
		$is_executable = $this->is_executable_file( $file_path );

		if ( $file_type === 'core' ) {
			return $is_executable ? 'critical' : 'high';
		}

		if ( $file_type === 'plugin' || $file_type === 'theme' ) {
			return $is_executable ? 'high' : 'medium';
		}

		if ( $this->is_core_system_directory_file( $file_path ) ) {
			return 'high';
		}

		return 'medium';
	}

	/**
	 * Resolve policy reason used for stable classification auditing.
	 *
	 * @param string $file_path Relative file path.
	 * @param string $file_type File type from collector.
	 * @return string
	 */
	private function resolve_integrity_policy_reason( string $file_path, string $file_type ): string {
		$is_executable = $this->is_executable_file( $file_path );

		if ( $file_type === 'core' ) {
			return $is_executable ? 'core_executable_modified' : 'core_non_executable_modified';
		}

		if ( $file_type === 'plugin' || $file_type === 'theme' ) {
			return $is_executable ? 'asset_executable_modified' : 'asset_non_executable_modified';
		}

		if ( $this->is_core_system_directory_file( $file_path ) ) {
			return 'core_system_directory_modified';
		}

		return 'non_core_modified';
	}

	/**
	 * Resolve component label for finding title/message copy.
	 *
	 * @param string $file_type File type from collector.
	 * @return string
	 */
	private function resolve_integrity_component_label( string $file_type ): string {
		if ( $file_type === 'plugin' ) {
			return __('Plugin', 'sitefort');
		}
		if ( $file_type === 'theme' ) {
			return __('Theme', 'sitefort');
		}
		if ( $file_type === 'core' ) {
			return __('Core', 'sitefort');
		}
		return __('File', 'sitefort');
	}

	/**
	 * Check if a file is a documentation/metadata-only file that should be excluded
	 * from integrity findings entirely.
	 *
	 * @param string $file_path Relative file path.
	 * @return bool
	 */
	private function is_doc_file( string $file_path ): bool {
		$basename = strtolower( basename( $file_path ) );
		return in_array( $basename, self::DOC_FILES_SKIP_INTEGRITY, true );
	}

	/**
	 * Check if a theme stylesheet modification is metadata-only and safe to suppress.
	 *
	 * Returns true when ALL of the following hold:
	 *   1. The path is the root style.css of a theme (wp-content/themes/{slug}/style.css).
	 *   2. The file content contains a WordPress theme file header comment block.
	 *   3. The file contains no PHP or inline script content (no executable risk).
	 *
	 * Theme style.css files are routinely updated on WordPress.org to bump compatibility
	 * declarations ("Tested up to:", "Requires PHP:", tag changes) without a version
	 * increment. These are pure metadata edits with no security relevance.
	 *
	 * We cannot diff against the reference file without fetching it remotely, so we use
	 * a content-inspection heuristic: if the file is a pure CSS file with a recognisable
	 * WP theme header, treat any mismatch as a metadata-only change.
	 *
	 * @param string $file_path Relative file path.
	 * @return bool
	 */
	private function is_theme_stylesheet_metadata_change( string $file_path ): bool {
		// Must be the root style.css of a theme directory, not a nested CSS file.
		$normalized = ltrim( str_replace( '\\', '/', $file_path ), '/' );
		if ( ! preg_match( '#^wp-content/themes/[^/]+/style\.css$#i', $normalized ) ) {
			return false;
		}

		$abs_path = rtrim( ABSPATH, '/\\' ) . '/' . $normalized;
		if ( ! is_readable( $abs_path ) ) {
			return false;
		}

		// Read only the first 8 KB - enough to cover the theme header and detect PHP.
		$content = file_get_contents( $abs_path, false, null, 0, 8192 );
		if ( $content === false || $content === '' ) {
			return false;
		}

		// Reject immediately if any executable content is present.
		if (
			stripos( $content, '<?php' ) !== false ||
			stripos( $content, '<?=' ) !== false ||
			stripos( $content, '<script' ) !== false ||
			stripos( $content, 'javascript:' ) !== false
		) {
			return false;
		}

		// Require a WordPress theme file header comment (must start with "/*" and
		// contain "Theme Name:" - the only mandatory WP theme header field).
		if (
			strpos( $content, '/*' ) === false ||
			stripos( $content, 'Theme Name:' ) === false
		) {
			return false;
		}

		return true;
	}

	/**
	 * Check if file extension is executable in this policy.
	 *
	 * @param string $file_path Relative file path.
	 * @return bool
	 */
	private function is_executable_file( string $file_path ): bool {
		$extension = strtolower( (string) pathinfo( $file_path, PATHINFO_EXTENSION ) );
		return in_array( $extension, self::EXECUTABLE_EXTENSIONS, true );
	}

	/**
	 * Check if file belongs to protected WordPress core system directories.
	 *
	 * @param string $file_path Relative file path.
	 * @return bool
	 */
	private function is_core_system_directory_file( string $file_path ): bool {
		$normalized = strtolower( ltrim( wp_normalize_path( $file_path ), '/' ) );
		return strpos( $normalized, 'wp-admin/' ) === 0 || strpos( $normalized, 'wp-includes/' ) === 0;
	}

	private function is_error_log_file( string $file_path ): bool {
		return strtolower( basename( wp_normalize_path( $file_path ) ) ) === 'error_log';
	}

	/**
	 * Normalize the Intel unindexed-core response into slug+version pairs.
	 *
	 * Accepts both the current structured response shape ([[slug, version], ...])
	 * and the legacy string-only form (["6.9.1", ...]) for compatibility.
	 *
	 * @param array $entries
	 * @return array<int,array{slug:string,version:string}>
	 */
	public static function normalize_unindexed_wp_versions( array $entries ): array {
		$normalized = [];

		foreach ( $entries as $entry ) {
			$normalized_entry = self::normalize_unindexed_wp_version_entry( $entry );
			if ( null === $normalized_entry ) {
				continue;
			}
			$key = $normalized_entry['slug'] . '@' . $normalized_entry['version'];
			$normalized[ $key ] = $normalized_entry;
		}

		return array_values( $normalized );
	}

	/**
	 * Normalize a single Intel unindexed-core response entry.
	 *
	 * @param mixed $entry
	 * @return array{slug:string,version:string}|null
	 */
	private static function normalize_unindexed_wp_version_entry( $entry ): ?array {
		$slug    = '';
		$version = '';

		if ( is_array( $entry ) ) {
			if ( array_key_exists( 'slug', $entry ) || array_key_exists( 'version', $entry ) ) {
				$slug    = trim( (string) ( $entry['slug'] ?? '' ) );
				$version = trim( (string) ( $entry['version'] ?? '' ) );
			} else {
				$slug    = trim( (string) ( $entry[0] ?? '' ) );
				$version = trim( (string) ( $entry[1] ?? '' ) );
			}
		} elseif ( is_scalar( $entry ) ) {
			$version = trim( (string) $entry );
		}

		if ( '' === $version ) {
			return null;
		}

		if ( '' === $slug ) {
			$slug = 'wordpress';
		}

		return [
			'slug'    => $slug,
			'version' => $version,
		];
	}

	/**
	 * Normalize a WordPress locale value.
	 *
	 * @param string $locale
	 * @return string
	 */
	private static function normalize_wp_locale( string $locale = '' ): string {
		$normalized = trim( $locale );
		return '' !== $normalized ? $normalized : 'en_US';
	}

	/**
	 * Determine whether a slug refers to WordPress core.
	 *
	 * @param string $slug
	 * @return bool
	 */
	private static function is_core_slug( string $slug ): bool {
		$normalized = trim( $slug );
		return 'wordpress' === $normalized || 0 === strpos( $normalized, 'wordpress-' );
	}

	/**
	 * Build the locale-specific manifest slug for a core file.
	 *
	 * @param string $slug
	 * @param string $locale
	 * @return string
	 */
	private static function resolve_core_manifest_slug( string $slug = '', string $locale = '' ): string {
		$normalized_slug = trim( $slug );
		if ( self::is_core_slug( $normalized_slug ) && 'wordpress' !== $normalized_slug ) {
			return $normalized_slug;
		}

		$normalized_locale = self::normalize_wp_locale( $locale );
		return 'en_US' === $normalized_locale ? 'wordpress' : 'wordpress-' . $normalized_locale;
	}

	/**
	 * Whether the current WordPress core version was reported as not yet indexed
	 * in the latest hash-check response.
	 *
	 * @param array $file_info
	 * @return bool
	 */
	private function is_core_version_unindexed( array $file_info ): bool {
		$version = trim( (string) ( $file_info['version'] ?? '' ) );
		if ( '' === $version || empty( $this->last_unindexed_wp_versions ) ) {
			return false;
		}

		$core_slug = self::resolve_core_manifest_slug(
			(string) ( $file_info['slug'] ?? 'wordpress' ),
			(string) ( $file_info['locale'] ?? '' )
		);

		foreach ( $this->last_unindexed_wp_versions as $candidate ) {
			$candidate_slug    = trim( (string) ( $candidate['slug'] ?? '' ) );
			$candidate_version = trim( (string) ( $candidate['version'] ?? '' ) );

			if ( $candidate_version !== $version ) {
				continue;
			}

			if ( '' === $candidate_slug || 'wordpress' === $candidate_slug || $candidate_slug === $core_slug ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Clear legacy/current integrity findings for a path.
	 *
	 * @param string $file_path Relative file path.
	 * @return void
	 */
	private function clear_integrity_findings_for_file( string $file_path ): void {
		if ( $file_path === '' ) {
			return;
		}

		IssueRepository::deleteOccurrencesBySubjects(
			[ $file_path ],
			[ 'modified', IssueType::INTEGRITY ],
			$this->scan_id
		);
	}

	/**
	 * Bulk variant of clear_integrity_findings_for_file().
	 *
	 * @param array<int,string> $file_paths Relative file paths.
	 * @return void
	 */
	public function clear_integrity_findings_for_files( array $file_paths ): void {
		IssueRepository::deleteOccurrencesBySubjects(
			$file_paths,
			[ 'modified', IssueType::INTEGRITY ],
			$this->scan_id
		);
	}

	/**
	 * Validate the signed proof and cache files without complete manifest context.
	 *
	 * @param array  $file              File record.
	 * @param array  $verdict           Hash check verdict.
	 * @param string $status            'verified' or 'safe'.
	 * @param string $current_signature Pinned signature version for safe verdicts.
	 * @return bool
	 */
    public function cache_clean_verdict( array $file, array $verdict, string $status, string $current_signature ): bool {
        return in_array( $status, [ 'verified', 'safe' ], true ) && ( $verdict['status'] ?? '' ) === $status
            && preg_match( '/\A[a-f0-9]{64}\z/', (string) ( $file['file_hash'] ?? '' ) ) === 1;
    }

	/**
	 * Clear fake-image findings when a stronger malware finding supersedes them.
	 *
	 * @param string $file_path Relative file path.
	 * @return void
	 */
	private function clear_fake_image_findings_for_file( string $file_path ): void {
		if ( $file_path === '' ) {
			return;
		}

		IssueRepository::deleteOccurrencesBySubjects( [ $file_path ], [ IssueType::FAKE_IMAGE ], $this->scan_id );
	}

	/**
	 * Update scan signature version in scan queue.
	 *
	 * @param string $signature_version Signature version.
	 */
	private function update_scan_signature_version( string $signature_version ): void {
		global $wpdb;
		$table_name       = $wpdb->prefix . 'sitefort_scan_queue';
		$table_identifier = $this->table_identifier( $table_name );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Uses a validated plugin-owned table identifier and a prepared job_id value.
		$current = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT malware_signature_version FROM {$table_identifier} WHERE job_id = %s",
				$this->scan_id
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter

		// Do not override pinned signature during an active scan
		if ( ! empty( $current ) ) {
			return;
		}

		if ( class_exists( '\SiteFort\Modules\Scanner\Service\ScannerSettings' ) ) {
			$settings = \SiteFort\Modules\Scanner\Service\ScannerSettings::get_all();
			$prev_sig = (string) ( $settings['malware_sig_version'] ?? '' );
			if ( ! empty( $prev_sig ) && $prev_sig !== '0.0.0' && $prev_sig !== $signature_version ) {
				$deleted = $this->hash_cache_repo->invalidate_safe();
				if ( class_exists( '\SiteFort\Modules\Scanner\Service\ScanLogger' ) ) {
					\SiteFort\Modules\Scanner\Service\ScanLogger::log(
						sprintf( 'Signature updated (%s -> %s). Invalidated %d SAFE cache entries.', $prev_sig, $signature_version, $deleted )
					);
				}
			}
			\SiteFort\Modules\Scanner\Service\ScannerSettings::set_internal_setting( 'malware_sig_version', $signature_version );
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Updates one row in the plugin-owned scan queue table.
		$wpdb->update(
			$table_name,
			[ 'malware_signature_version' => $signature_version ],
			[ 'job_id' => $this->scan_id ],
			[ '%s' ],
			[ '%s' ]
		);
	}

	/**
	 * Quote a SQL table identifier after validating its shape.
	 */
	private function table_identifier( string $table ): string {
		if ( $table === '' || strlen( $table ) > 64 || ! preg_match( '/^[A-Za-z0-9_]+$/', $table ) ) {
			throw new \InvalidArgumentException( 'Invalid table identifier.' );
		}

		return '`' . $table . '`';
	}

}
