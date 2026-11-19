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

	public const COLUMN = 'recovery_hashes';
	public const LEGACY_TABLE = 'sitefort_two_factor_recovery_codes';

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

			$stored = self::stored( $user_id );
			if ( is_wp_error( $stored ) ) {
				return $stored;
			}
			$hashes = self::decode( $stored );
			foreach ( $hashes as $index => $hash ) {
				if ( ! password_verify( $normalized_input, $hash ) ) {
					continue;
				}
				unset( $hashes[ $index ] );
				return self::write_hashes( $user_id, $stored, array_values( $hashes ) )
					? true
					: self::unavailable();
			}

			return false;
		} );
	}

	public static function get_remaining_count( int $user_id ): int {
		$stored = self::stored( $user_id );
		return is_wp_error( $stored ) ? 0 : count( self::decode( $stored ) );
	}

	/**
	 * @param int[] $user_ids
	 * @return array<int,int> Unused codes per user that has any.
	 */
	public static function remaining_counts( array $user_ids ): array {
		global $wpdb;

		$user_ids = array_values( array_filter( array_map( 'intval', $user_ids ), static fn( int $id ): bool => $id > 0 ) );
		if ( $user_ids === [] || ! self::is_schema_current() ) {
			return [];
		}

		$table        = SchemaInspector::table_identifier( self::two_factor_table() );
		$placeholders = implode( ',', array_fill( 0, count( $user_ids ), '%d' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT user_id, recovery_hashes FROM {$table} WHERE user_id IN ({$placeholders}) AND recovery_hashes IS NOT NULL", $user_ids ) );

		$counts = [];
		foreach ( (array) $rows as $row ) {
			$count = count( self::decode( $row->recovery_hashes ) );
			if ( $count > 0 ) {
				$counts[ (int) $row->user_id ] = $count;
			}
		}

		return $counts;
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

	/** The 2FA table must support rollback. */
	public static function transactional_storage_ready(): bool {
		return SchemaInspector::table_uses_innodb( self::two_factor_table() );
	}

	public static function delete_all(): void {
		global $wpdb;

		if ( ! self::is_schema_current() ) {
			return;
		}
		$table = SchemaInspector::table_identifier( self::two_factor_table() );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Destructive global reset of a plugin-owned column.
		$wpdb->query( "UPDATE {$table} SET recovery_hashes = NULL WHERE recovery_hashes IS NOT NULL" );
	}

	/** False while TwoFactorSchemaV11 moves codes out of the per-code table. */
	public static function is_schema_current(): bool {
		return null !== SchemaInspector::get_column( self::two_factor_table(), self::COLUMN )
			&& ! SchemaInspector::table_exists( InstallationScope::table_prefix() . self::LEGACY_TABLE );
	}

	public static function has_codes_for_enabled_users(): bool {
		global $wpdb;

		if ( ! self::is_schema_current() ) {
			return false;
		}
		$table = SchemaInspector::table_identifier( self::two_factor_table() );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$rows = $wpdb->get_col( "SELECT recovery_hashes FROM {$table} WHERE is_enabled = 1 AND confirmed_at IS NOT NULL AND recovery_hashes IS NOT NULL" );
		foreach ( (array) $rows as $stored ) {
			if ( self::decode( $stored ) !== [] ) {
				return true;
			}
		}

		return false;
	}

	/** @return string|null|\WP_Error Null when the user has no row. */
	private static function stored( int $user_id ) {
		global $wpdb;

		if ( ! self::is_schema_current() ) {
			return self::unavailable();
		}
		$table = SchemaInspector::table_identifier( self::two_factor_table() );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT recovery_hashes FROM {$table} WHERE user_id = %d", $user_id ), ARRAY_A );
		if ( $wpdb->last_error !== '' ) {
			return self::unavailable();
		}

		return is_array( $row ) && is_string( $row['recovery_hashes'] ?? null ) ? $row['recovery_hashes'] : null;
	}

	/** @return string[] */
	private static function decode( $stored ): array {
		$hashes = is_string( $stored ) && $stored !== '' ? json_decode( $stored, true ) : [];
		return is_array( $hashes ) ? array_values( array_filter( $hashes, static fn( $hash ): bool => is_string( $hash ) && $hash !== '' ) ) : [];
	}

	private static function encode( array $hashes ): ?string {
		return $hashes === [] ? null : (string) wp_json_encode( array_values( $hashes ) );
	}

	/** Compare-and-set, so one code is never used twice. */
	private static function write_hashes( int $user_id, ?string $read, array $hashes ): bool {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$updated = $wpdb->update(
			self::two_factor_table(),
			[ self::COLUMN => self::encode( $hashes ), 'updated_at' => time() ],
			[ 'user_id' => $user_id, self::COLUMN => (string) $read ],
			[ '%s', '%d' ],
			[ '%d', '%s' ]
		);

		return 1 === (int) $updated;
	}

	private static function unavailable(): \WP_Error {
		return new \WP_Error( 'sitefort_2fa_storage_unavailable', __( 'Verification is temporarily unavailable. Try again shortly.', 'sitefort' ), [ 'status' => 503 ] );
	}

	private static function persist_hashed_codes( int $user_id, array $codes, array $row = [], array $row_format = [], bool $require_row = false ): bool {
		global $wpdb;

		$storage_ready = $require_row ? EnrollmentStore::import_storage_ready() : self::transactional_storage_ready();
		if ( ! $storage_ready || ! self::is_schema_current() ) {
			sitefort_log( 'SiteFort RecoveryCodes: transactional storage is unavailable; no credentials were written.' );
			return false;
		}

		$two_factor_table = self::two_factor_table();
		$normalized_codes = [];
		foreach ( $codes as $code ) {
			$normalized = self::normalize_code( (string) $code );
			if ( $normalized !== '' ) {
				$normalized_codes[] = $normalized;
			}
		}

		$hashes = [];
		foreach ( array_values( array_unique( $normalized_codes ) ) as $normalized ) {
			$hash = password_hash( $normalized, PASSWORD_BCRYPT, [ 'cost' => self::HASH_COST ] );
			if ( ! is_string( $hash ) || $hash === '' ) {
				sitefort_log( 'SiteFort RecoveryCodes: Failed to hash recovery code.' );
				return false;
			}
			$hashes[] = $hash;
		}
		$data         = array_merge( $row, [ self::COLUMN => self::encode( $hashes ), 'updated_at' => time() ] );
		$data_format  = array_merge( $row_format, [ null === $data[ self::COLUMN ] ? null : '%s', '%d' ] );
		$max_attempts = 3;

		return true === EnrollmentStore::with_lock( $user_id, static function () use ( $wpdb, $user_id, $two_factor_table, $data, $data_format, $max_attempts, $require_row ): bool {
			for ( $attempt = 1; $attempt <= $max_attempts; $attempt++ ) {
				try {
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
					if ( false === $wpdb->query( 'START TRANSACTION' ) ) {
						throw new \RuntimeException( 'Failed to start recovery code transaction.' );
					}
					if ( $require_row && ! LoginSessionStore::delete_for_user( $user_id ) ) {
						throw new \RuntimeException( 'Failed to invalidate pending login challenges.' );
					}

					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
					$updated = $wpdb->update(
						$two_factor_table,
						$data,
						$require_row ? [ 'user_id' => $user_id, 'is_enabled' => 0 ] : [ 'user_id' => $user_id ],
						$data_format,
						$require_row ? [ '%d', '%d' ] : [ '%d' ]
					);

					if ( false === $updated ) {
						$error = is_string( $wpdb->last_error ) ? trim( $wpdb->last_error ) : '';
						throw new \RuntimeException( $error !== '' ? $error : 'Failed to store recovery code hashes.' );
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

	private static function two_factor_table(): string {
		return InstallationScope::table_prefix() . 'sitefort_two_factor';
	}

	private static function normalize_code( string $code ): string {
		return strtolower( (string) preg_replace( '/[\s-]+/', '', $code ) );
	}

	private static function format_code( string $hex ): string {
		$hex = strtolower( $hex );
		return implode( '-', str_split( $hex, 4 ) );
	}

	private static function is_retryable_write_error( string $message ): bool {
		$message = strtolower( $message );

		return str_contains( $message, 'deadlock found when trying to get lock' )
			|| str_contains( $message, 'lock wait timeout exceeded' );
	}

}
