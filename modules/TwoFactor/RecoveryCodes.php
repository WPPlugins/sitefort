<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Stored as one-way hashes so codes keep working when the master encryption key is unavailable. */
final class RecoveryCodes {

	public const TABLE_NAME = 'sitefort_two_factor_recovery_codes';

	private const DEFAULT_COUNT = 8;

	// Fixed cost keeps recovery-code generation predictable across PHP versions.
	private const HASH_COST = 10;

	public static function generate( int $count = self::DEFAULT_COUNT ): array {
		$codes = [];

		for ( $i = 0; $i < $count; $i++ ) {
			$raw_hex = bin2hex( random_bytes( 8 ) );
			$codes[] = self::format_code( $raw_hex );
		}

		return $codes;
	}

	/** @return bool|\WP_Error */
	public static function verify_and_consume( int $user_id, string $input_code ) {
		return EnrollmentStore::with_lock( $user_id, static function () use ( $user_id, $input_code ) {
			$normalized_input = self::normalize_code( $input_code );
			if ( $normalized_input === '' ) {
				return false;
			}

			$hashed_codes = self::load_hashed_codes( $user_id );
			if ( is_wp_error( $hashed_codes ) ) {
				return $hashed_codes;
			}
			if ( empty( $hashed_codes ) ) {
				return false;
			}

			return self::consume_hashed_code( $user_id, $normalized_input, $hashed_codes );
		} );
	}

	public static function get_remaining_count( int $user_id ): int {
		return self::count_hashed_codes( $user_id );
	}

	public static function save_codes( int $user_id, array $codes ): bool {
		return self::persist_hashed_codes( $user_id, $codes );
	}

	/**
	 * @param array<string,mixed> $row
	 * @param array<int,string|null> $row_format
	 */
	public static function clear_codes( int $user_id, array $row = [], array $row_format = [] ): bool {
		return self::persist_hashed_codes( $user_id, [], $row, $row_format );
	}

	/**
	 * Commits nothing unless the 2FA row update changes exactly one row.
	 *
	 * @param array<string,mixed> $row
	 * @param array<int,string|null> $row_format
	 */
	public static function replace_codes_with_row( int $user_id, array $codes, array $row, array $row_format ): bool {
		return self::persist_hashed_codes( $user_id, $codes, $row, $row_format, true );
	}

	/** Both credential tables must support rollback. */
	public static function transactional_storage_ready(): bool {
		$prefix = InstallationScope::table_prefix();
		return SchemaInspector::table_uses_innodb( $prefix . 'sitefort_two_factor' )
			&& SchemaInspector::table_uses_innodb( $prefix . self::TABLE_NAME );
	}

	public static function delete_all(): void {
		global $wpdb;

		$table_name = InstallationScope::table_prefix() . self::TABLE_NAME;
		if ( ! SchemaInspector::table_exists( $table_name ) ) {
			return;
		}

		$ids = self::list_ids( $table_name );
		if ( empty( $ids ) ) {
			return;
		}

		foreach ( $ids as $id ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Deletes a single plugin-owned recovery-code row by primary key during a destructive global reset.
			$wpdb->delete(
				$table_name,
				[ 'id' => $id ],
				[ '%d' ]
			);
		}
	}

	public static function is_schema_current(): bool {
		$codes_table = InstallationScope::table_prefix() . self::TABLE_NAME;

		return SchemaInspector::has_columns(
			$codes_table,
			[
				'id',
				'user_id',
				'code_hash',
				'batch_id',
				'created_at',
				'used_at',
			]
		) && SchemaInspector::has_indexes( $codes_table, [ 'idx_user_active', 'idx_batch_id' ] );
	}

	public static function has_codes_for_enabled_users(): bool {
		global $wpdb;

		$two_factor_table_name = InstallationScope::table_prefix() . 'sitefort_two_factor';
		$codes_table_name      = InstallationScope::table_prefix() . self::TABLE_NAME;

		if ( ! SchemaInspector::table_exists( $two_factor_table_name ) ) {
			return false;
		}

		$two_factor_table = SchemaInspector::table_identifier( $two_factor_table_name );

		if ( SchemaInspector::table_exists( $codes_table_name ) ) {
			$codes_table = SchemaInspector::table_identifier( $codes_table_name );

			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			$active = $wpdb->get_var(
				"SELECT COUNT(*)
				 FROM {$codes_table} codes
				 INNER JOIN {$two_factor_table} tf ON tf.user_id = codes.user_id
				 WHERE tf.is_enabled = 1
				   AND tf.confirmed_at IS NOT NULL
				   AND codes.used_at IS NULL"
			);
			// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

			if ( (int) $active > 0 ) {
				return true;
			}
		}

		return false;
	}

	/** @return array<int,array{id:int,code_hash:string}>|\WP_Error */
	private static function load_hashed_codes( int $user_id ) {
		global $wpdb;

		$table_name = InstallationScope::table_prefix() . self::TABLE_NAME;
		if ( ! SchemaInspector::table_exists( $table_name ) ) {
			return new \WP_Error( 'sitefort_2fa_storage_unavailable', __( 'Verification is temporarily unavailable. Try again shortly.', 'sitefort' ), [ 'status' => 503 ] );
		}

		$table = SchemaInspector::table_identifier( $table_name );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT id, code_hash
				 FROM {$table}
				 WHERE user_id = %d AND used_at IS NULL
				 ORDER BY id ASC",
				$user_id
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		return is_array( $rows ) ? $rows : new \WP_Error( 'sitefort_2fa_storage_unavailable', __( 'Verification is temporarily unavailable. Try again shortly.', 'sitefort' ), [ 'status' => 503 ] );
	}

	private static function count_hashed_codes( int $user_id ): int {
		global $wpdb;

		$table_name = InstallationScope::table_prefix() . self::TABLE_NAME;
		if ( ! SchemaInspector::table_exists( $table_name ) ) {
			return 0;
		}

		$table = SchemaInspector::table_identifier( $table_name );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$count = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM {$table} WHERE user_id = %d AND used_at IS NULL",
				$user_id
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		return max( 0, (int) $count );
	}

	private static function consume_hashed_code( int $user_id, string $normalized_input, array $hashed_codes ) {
		global $wpdb;

		$table = SchemaInspector::table_identifier( InstallationScope::table_prefix() . self::TABLE_NAME );

		foreach ( $hashed_codes as $row ) {
			$id        = (int) ( $row['id'] ?? 0 );
			$code_hash = (string) ( $row['code_hash'] ?? '' );
			if ( $id <= 0 || $code_hash === '' ) {
				continue;
			}

			if ( password_verify( $normalized_input, $code_hash ) ) {
				$now = time();
				// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
				$result = $wpdb->query(
					$wpdb->prepare(
						"UPDATE {$table}
						 SET used_at = %d
						 WHERE id = %d AND user_id = %d AND used_at IS NULL",
						$now,
						$id,
						$user_id
					)
				);
				// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

				return 1 === (int) $result ? true : new \WP_Error( 'sitefort_2fa_storage_unavailable', __( 'Verification is temporarily unavailable. Try again shortly.', 'sitefort' ), [ 'status' => 503 ] );
			}
		}

		return false;
	}

	private static function persist_hashed_codes( int $user_id, array $codes, array $row = [], array $row_format = [], bool $require_row = false ): bool {
		global $wpdb;

		$storage_ready = $require_row ? EnrollmentStore::import_storage_ready() : self::transactional_storage_ready();
		if ( ! $storage_ready ) {
			sitefort_log( 'SiteFort RecoveryCodes: transactional storage is unavailable; no credentials were written.' );
			return false;
		}

		$prefix           = InstallationScope::table_prefix();
		$two_factor_table = SchemaInspector::table_identifier( $prefix . 'sitefort_two_factor' );
		$codes_table      = SchemaInspector::table_identifier( $prefix . self::TABLE_NAME );
		$normalized_codes = [];

		foreach ( $codes as $code ) {
			$normalized = self::normalize_code( (string) $code );
			if ( $normalized !== '' ) {
				$normalized_codes[] = $normalized;
			}
		}

		$normalized_codes = array_values( array_unique( $normalized_codes ) );
		$now              = time();
		$batch_id         = wp_generate_uuid4();
		$max_attempts     = 3;

		return true === EnrollmentStore::with_lock( $user_id, static function () use ( $wpdb, $user_id, $two_factor_table, $codes_table, $normalized_codes, $now, $batch_id, $max_attempts, $row, $row_format, $require_row ): bool {
			for ( $attempt = 1; $attempt <= $max_attempts; $attempt++ ) {
				try {
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
					if ( false === $wpdb->query( 'START TRANSACTION' ) ) {
						throw new \RuntimeException( 'Failed to start recovery code transaction.' );
					}
					if ( $require_row && ! LoginSessionStore::delete_for_user( $user_id ) ) {
						throw new \RuntimeException( 'Failed to invalidate pending login challenges.' );
					}

					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Deletes prior recovery codes for this user through wpdb's structured delete helper.
					$deleted = $wpdb->delete(
						trim( $codes_table, '`' ),
						[ 'user_id' => $user_id ],
						[ '%d' ]
					);
					if ( false === $deleted ) {
						throw new \RuntimeException( 'Failed to remove previous recovery codes.' );
					}

					foreach ( $normalized_codes as $normalized ) {
						$hash = password_hash( $normalized, PASSWORD_BCRYPT, [ 'cost' => self::HASH_COST ] );
						if ( ! is_string( $hash ) || $hash === '' ) {
							throw new \RuntimeException( 'Failed to hash recovery code.' );
						}

						// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
						$inserted = $wpdb->insert(
							trim( $codes_table, '`' ),
							[
								'user_id'    => $user_id,
								'code_hash'  => $hash,
								'batch_id'   => $batch_id,
								'created_at' => $now,
								'used_at'    => null,
							],
							[ '%d', '%s', '%s', '%d', null ]
						);

						if ( false === $inserted ) {
							$error = is_string( $wpdb->last_error ) ? trim( $wpdb->last_error ) : '';
							throw new \RuntimeException( $error !== '' ? $error : 'Failed to store recovery code hashes.' );
						}
					}

					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
					$updated = $wpdb->update(
						trim( $two_factor_table, '`' ),
						array_merge( $row, [ 'updated_at' => $now ] ),
						$require_row ? [ 'user_id' => $user_id, 'is_enabled' => 0 ] : [ 'user_id' => $user_id ],
						array_merge( $row_format, [ '%d' ] ),
						$require_row ? [ '%d', '%d' ] : [ '%d' ]
					);

					if ( false === $updated ) {
						$error = is_string( $wpdb->last_error ) ? trim( $wpdb->last_error ) : '';
						throw new \RuntimeException( $error !== '' ? $error : 'Failed to update recovery code metadata.' );
					}
					if ( $require_row && 1 !== (int) $updated ) {
						throw new \RuntimeException( 'Two-factor row changed before recovery codes were saved.' );
					}

					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
					if ( false === $wpdb->query( 'COMMIT' ) ) {
						throw new \RuntimeException( 'Failed to commit recovery codes.' );
					}
					return true;
				} catch ( \Throwable $throwable ) {
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
					$wpdb->query( 'ROLLBACK' );

					if ( $attempt < $max_attempts && self::is_retryable_write_error( $throwable->getMessage() ) ) {
						continue;
					}

					sitefort_log( 'SiteFort RecoveryCodes: ' . $throwable->getMessage() );
					return false;
				}
			}

			return false;
		} );
	}

	private static function normalize_code( string $code ): string {
		return strtolower( (string) preg_replace( '/[\s-]+/', '', $code ) );
	}

	private static function format_code( string $hex ): string {
		$hex = strtolower( $hex );
		return implode( '-', str_split( $hex, 4 ) );
	}

	/** @return array<int,int> */
	private static function list_ids( string $table_name ): array {
		global $wpdb;

		$table_identifier = SchemaInspector::table_identifier( $table_name );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Reads primary keys from a validated plugin-owned table before structured deletion.
		$ids = $wpdb->get_col( "SELECT id FROM {$table_identifier} ORDER BY id ASC" );
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		if ( ! is_array( $ids ) ) {
			return [];
		}

		return array_values(
			array_filter(
				array_map( 'intval', $ids ),
				static fn( int $id ): bool => $id > 0
			)
		);
	}

	private static function is_retryable_write_error( string $message ): bool {
		$message = strtolower( $message );

		return str_contains( $message, 'deadlock found when trying to get lock' )
			|| str_contains( $message, 'lock wait timeout exceeded' );
	}

}
