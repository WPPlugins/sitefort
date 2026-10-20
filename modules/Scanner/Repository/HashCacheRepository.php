<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Repository;

use SiteFort\Core\Database\SchemaInspector;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Cleanup for the retired v1 table. Scan decisions use VerdictCacheRepository.
 * The installer owns the old schema; maintenance never recreates it.
 */
class HashCacheRepository {
	private const TTL_DAYS = 30;
	private $wpdb;
	private string $table_name;

	public function __construct() {
		global $wpdb;
		$this->wpdb = $wpdb;
		$this->table_name = $wpdb->prefix . 'sitefort_hash_cache';
	}

	public function invalidate_safe(): int {
		return $this->query( "DELETE FROM {$this->table_identifier()} WHERE verdict = %s", 'safe' );
	}

	public function invalidate_all(): int {
		return $this->query( "DELETE FROM {$this->table_identifier()}" );
	}

	public function cleanup_expired( ?int $now = null ): int {
		return $this->query(
			"DELETE FROM {$this->table_identifier()} WHERE last_seen_at < %d",
			( $now ?? time() ) - self::TTL_DAYS * DAY_IN_SECONDS
		);
	}

	private function table_identifier(): string {
		return SchemaInspector::table_identifier( $this->table_name );
	}

	private function query( string $sql, ...$params ): int {
		if ( ! SchemaInspector::table_exists( $this->table_name ) ) { return 0; }
		if ( $params ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Bound cleanup query.
			$sql = $this->wpdb->prepare( $sql, ...$params );
		}
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Private callers use SchemaInspector-validated identifiers and literal SQL; values are prepared above.
		return (int) $this->wpdb->query( $sql );
	}
}
