<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Repository;

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Dynamic table identifiers are validated and quoted by SchemaInspector; WordPress 6.0 does not support the %i placeholder.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
final class IgnoredIssueRepository {

	public static function is_ignored( string $hash, string $legacy_hash = '' ): bool {
		$hash = self::valid_hash( $hash );
		if ( '' === $hash ) {
			return false;
		}

		global $wpdb;
		$table       = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_ignored_issues' );
		$legacy_hash = self::valid_hash( $legacy_hash );
		if ( '' === $legacy_hash || $legacy_hash === $hash ) {
			return null !== $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Plugin-owned table identifier is validated and quoted by SchemaInspector.
				$wpdb->prepare( "SELECT 1 FROM {$table} WHERE issue_hash = %s LIMIT 1", $hash )
			);
		}

		return null !== $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Plugin-owned table identifier is validated and quoted by SchemaInspector.
			$wpdb->prepare(
				"SELECT 1 FROM {$table}
				 WHERE issue_hash = %s OR (issue_hash = %s AND identity_version = 1)
				 LIMIT 1",
				$hash,
				$legacy_hash
			)
		);
	}

	public static function ignore( string $hash ): bool {
		$row = self::find_issue( $hash );
		if ( null === $row ) {
			return false;
		}

		$aliases = self::valid_aliases( [ (string) $row['issue_hash'] ] );
		return self::transactional_change( $row, $aliases, true );
	}

	public static function unignore( string $hash ): bool {
		$row = self::find_issue( $hash );
		$aliases = null === $row
			? self::valid_aliases( [ $hash ] )
			: self::valid_aliases( [ (string) $row['issue_hash'], (string) ( $row['legacy_issue_hash'] ?? '' ) ] );

		if ( empty( $aliases ) ) {
			return false;
		}

		return self::transactional_change( $row, $aliases, false );
	}

	public static function add_migrated_alias( string $hash, int $identity_version, int $ignored_at ): bool {
		$hash = self::valid_hash( $hash );
		if ( '' === $hash ) {
			return false;
		}

		global $wpdb;
		$table = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_ignored_issues' );
		return false !== $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Plugin-owned table identifier is validated and quoted by SchemaInspector.
			$wpdb->prepare(
				"INSERT INTO {$table} (issue_hash, identity_version, ignored_by, ignored_at)
				 VALUES (%s, %d, 0, %d)
				 ON DUPLICATE KEY UPDATE identity_version = GREATEST(identity_version, VALUES(identity_version))",
				$hash,
				max( 1, $identity_version ),
				max( 1, $ignored_at )
			)
		);
	}

	public static function promote_legacy_aliases_for_scan( string $scan_id ): bool {
		if ( '' === $scan_id ) {
			return false;
		}

		global $wpdb;
		$ignored   = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_ignored_issues' );
		$instances = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_issue_instances' );
		try {
			$locked_rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Plugin-owned table identifiers are validated and quoted by SchemaInspector.
				$wpdb->prepare(
					"SELECT legacy.id FROM {$ignored} legacy
					 INNER JOIN {$instances} staged
						ON staged.legacy_issue_hash = legacy.issue_hash
						AND staged.scan_run_id = %s
						AND staged.identity_version = 2
					 WHERE legacy.identity_version = 1 FOR UPDATE",
					$scan_id
				),
				ARRAY_A
			);
			if ( ! is_array( $locked_rows ) ) {
				throw new \RuntimeException( 'Unable to lock legacy suppression aliases.' );
			}

			$inserted = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Plugin-owned table identifiers are validated and quoted by SchemaInspector.
				$wpdb->prepare(
					"INSERT INTO {$ignored} (issue_hash, identity_version, ignored_by, ignored_at)
					 SELECT staged.issue_hash, 2, legacy.ignored_by, legacy.ignored_at
					 FROM {$instances} staged
					 INNER JOIN {$ignored} legacy
						ON legacy.issue_hash = staged.legacy_issue_hash
						AND legacy.identity_version = 1
					 LEFT JOIN {$instances} earlier
						ON earlier.scan_run_id = staged.scan_run_id
						AND earlier.legacy_issue_hash = staged.legacy_issue_hash
						AND earlier.identity_version = 2
						AND (earlier.created_at < staged.created_at OR (earlier.created_at = staged.created_at AND earlier.id < staged.id))
					 WHERE staged.scan_run_id = %s
						AND staged.identity_version = 2
						AND earlier.id IS NULL
					 ON DUPLICATE KEY UPDATE identity_version = 2",
					$scan_id
				)
			);
			if ( false === $inserted ) {
				throw new \RuntimeException( 'Unable to promote legacy suppression aliases.' );
			}

			$consumed = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Plugin-owned table identifiers are validated and quoted by SchemaInspector.
				$wpdb->prepare(
					"UPDATE {$ignored} legacy
					 INNER JOIN {$instances} staged
						ON staged.legacy_issue_hash = legacy.issue_hash
						AND staged.scan_run_id = %s
						AND staged.identity_version = 2
					 SET legacy.identity_version = 2
					 WHERE legacy.identity_version = 1",
					$scan_id
				)
			);
			if ( false === $consumed ) {
				throw new \RuntimeException( 'Unable to consume legacy suppression aliases.' );
			}
			return true;
		} catch ( \Throwable $throwable ) {
			sitefort_log( '[SiteFort] Legacy suppression migration failed: ' . sanitize_text_field( $throwable->getMessage() ) );
			return false;
		}
	}

	public static function mark_legacy_consumed( string $hash ): bool {
		$hash = self::valid_hash( $hash );
		if ( '' === $hash ) {
			return false;
		}
		global $wpdb;
		$table = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_ignored_issues' );
		return false !== $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Plugin-owned table identifier is validated and quoted by SchemaInspector.
			$wpdb->prepare(
				"UPDATE {$table} SET identity_version = 2 WHERE issue_hash = %s AND identity_version = 1",
				$hash
			)
		);
	}

	public static function reconcile_flags(): bool {
		global $wpdb;
		$issues  = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_issues' );
		$ignored = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_ignored_issues' );
		return false !== $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Static query against plugin-owned identifiers validated and quoted by SchemaInspector.
			"UPDATE {$issues} current_issue
			 SET is_ignored = CASE WHEN EXISTS (
				SELECT 1 FROM {$ignored} marker
				WHERE marker.issue_hash = current_issue.issue_hash
			 ) THEN 1 ELSE 0 END"
		);
	}

	private static function transactional_change( ?array $row, array $aliases, bool $ignore ): bool {
		global $wpdb;
		$issues  = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_issues' );
		$ignored = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_ignored_issues' );

		if ( false === $wpdb->query( 'START TRANSACTION' ) ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			return false;
		}

		try {
			if ( $ignore ) {
				$current_hash = (string) ( $row['issue_hash'] ?? '' );
				foreach ( $aliases as $alias ) {
					$version = $alias === $current_hash ? max( 1, (int) ( $row['identity_version'] ?? 1 ) ) : 1;
					$inserted = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Plugin-owned table identifier is validated and quoted by SchemaInspector.
						$wpdb->prepare(
							"INSERT INTO {$ignored} (issue_hash, identity_version, ignored_by, ignored_at)
							 VALUES (%s, %d, %d, %d)
							 ON DUPLICATE KEY UPDATE identity_version = VALUES(identity_version), ignored_by = VALUES(ignored_by)",
							$alias,
							$version,
							function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0,
							time()
						)
					);
					if ( false === $inserted ) {
						throw new \RuntimeException( 'Unable to persist suppression marker.' );
					}
				}
			} else {
				$placeholders = implode( ',', array_fill( 0, count( $aliases ), '%s' ) );
				$deleted      = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Plugin-owned table identifier is validated and placeholders are generated locally.
					// phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Placeholders are generated locally for the validated alias list.
					$wpdb->prepare( "DELETE FROM {$ignored} WHERE issue_hash IN ({$placeholders})", ...$aliases )
				);
				if ( false === $deleted ) {
					throw new \RuntimeException( 'Unable to remove suppression marker.' );
				}
			}

			$placeholders = implode( ',', array_fill( 0, count( $aliases ), '%s' ) );
			$params       = array_merge( [ time() ], $aliases, $aliases );
			$updated      = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Plugin-owned table identifiers are validated and placeholders are generated locally.
				$wpdb->prepare(
					"UPDATE {$issues} current_issue
					 SET is_ignored = CASE WHEN EXISTS (
						SELECT 1 FROM {$ignored} marker WHERE marker.issue_hash = current_issue.issue_hash
					 ) THEN 1 ELSE 0 END,
					 updated_at = %d
					 WHERE issue_hash IN ({$placeholders}) OR legacy_issue_hash IN ({$placeholders})",
					...$params
				)
			);
			if ( false === $updated ) {
				throw new \RuntimeException( 'Unable to update suppression projection.' );
			}

			if ( false === $wpdb->query( 'COMMIT' ) ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
				throw new \RuntimeException( 'Unable to commit suppression change.' );
			}
			return true;
		} catch ( \Throwable $throwable ) {
			$wpdb->query( 'ROLLBACK' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			sitefort_log( '[SiteFort] Suppression persistence failed: ' . sanitize_text_field( $throwable->getMessage() ) );
			return false;
		}
	}

	private static function find_issue( string $hash ): ?array {
		$hash = self::valid_hash( $hash );
		if ( '' === $hash ) {
			return null;
		}

		global $wpdb;
		$table = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_issues' );
		$row   = $wpdb->get_row( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Plugin-owned table identifier is validated and quoted by SchemaInspector.
			$wpdb->prepare(
				"SELECT issue_hash, legacy_issue_hash, identity_version FROM {$table}
				 WHERE issue_hash = %s OR legacy_issue_hash = %s LIMIT 1",
				$hash,
				$hash
			),
			ARRAY_A
		);
		return is_array( $row ) ? $row : null;
	}

	private static function valid_aliases( array $hashes ): array {
		$aliases = [];
		foreach ( $hashes as $hash ) {
			$hash = self::valid_hash( (string) $hash );
			if ( '' !== $hash && ! in_array( $hash, $aliases, true ) ) {
				$aliases[] = $hash;
			}
		}
		return $aliases;
	}

	private static function valid_hash( string $hash ): string {
		$hash = strtolower( trim( $hash ) );
		return 1 === preg_match( '/^[a-f0-9]{64}$/', $hash ) ? $hash : '';
	}
}
// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
