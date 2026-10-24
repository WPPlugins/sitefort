<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Repository;

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Per-scan working index for external destination checks.
 *
 * Record type 'd' is one destination (column domain_hash holds the destination
 * identity hash, domain its host); type 'r' links a post or option to it. Only
 * expression hashes are stored for a destination, never its path or query.
 */
final class ReputationRepository {

	public const MAX_DESTINATIONS = 100000;
	public const MAX_ENTITY_RELATIONS = 500000;
	public const LOOKUP_PAGE = 1000;
	public const LOOKUP_PAGE_HASHES = 5000;
	public const REPORT_PAGE_ENTITIES = 100;
	public const CLEANUP_BATCH_ROWS = 10000;
	private const MAX_CLEANUP_BATCHES = 64;
	private const MAX_DESTINATIONS_PER_ENTITY = 100;
	private const STATE_OPTION_PREFIXES = [ 'sitefort_domain_scan_', 'sitefort_reputation_index_state_', 'sitefort_content_scan_' ];
	// Candidates are stored as "<scope code><64 hex>" runs.
	private const SCOPE_CODES = [ 'exact_host' => 'h', 'host_subtree' => 's', 'exact_url' => 'u', 'exact_path' => 'p', 'path_prefix' => 'x' ];
	private const MATCH_FIELDS = [ 'id', 'host', 'url', 'match_scope', 'category', 'severity', 'verification', 'details_unknown' ];

	private $wpdb;
	private $table;
	private $scan_key;
	private $pending = [];
	private $new_destination_capacity = null;
	private $new_relation_capacity = null;
	private $capacity_exhausted = false;

	public function __construct( string $scan_id ) {
		if ( $scan_id === '' ) {
			throw new \InvalidArgumentException( 'A scan identifier is required for reputation storage.' );
		}
		global $wpdb;
		$this->wpdb     = $wpdb;
		$this->table    = InstallationScope::table_prefix() . 'sitefort_reputation';
		$this->scan_key = hash( 'sha256', $scan_id );
	}

	public static function is_schema_current(): bool {
		$table = InstallationScope::table_prefix() . 'sitefort_reputation';

		return SchemaInspector::table_exists( $table )
			&& SchemaInspector::has_columns(
				$table,
				[ 'id', 'scan_id', 'record_type', 'entity_key', 'domain', 'domain_hash', 'severity', 'candidates', 'finding' ]
			)
			&& SchemaInspector::has_indexes(
				$table,
				[ 'record_unique', 'domain_page', 'listed_domains', 'scan_cleanup' ]
			)
			&& SchemaInspector::table_engine_ready( $table );
	}

	public static function ensure_schema(): bool {
		\SiteFort\Core\Installer::ensure_reputation_table_schema();
		return self::is_schema_current();
	}

	public static function cleanup_scan( string $scan_id ): bool {
		if ( ! self::is_schema_current() ) {
			return true;
		}

		$repository = new self( $scan_id );
		for ( $batch = 0; $batch < self::MAX_CLEANUP_BATCHES; $batch++ ) {
			if ( $repository->cleanup_batch() ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Remove working rows and per-scan state left by scans that no longer exist.
	 *
	 * Rows are keyed by SHA-256 of the scan ID, so they are matched against hashed queue IDs.
	 *
	 * @param string[] $live_scan_ids Every scan ID still present in the scan queue.
	 * @return bool True when no orphaned working rows remain.
	 */
	public static function sweep_orphans( array $live_scan_ids ): bool {
		global $wpdb;
		$live = array_fill_keys( array_map( static function ( $scan_id ): string {
			return hash( 'sha256', (string) $scan_id );
		}, $live_scan_ids ), true );

		$options = SchemaInspector::table_identifier( InstallationScope::options_table() );
		foreach ( self::STATE_OPTION_PREFIXES as $prefix ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Validated core table; the prefix is bound.
			$names = $wpdb->get_col( $wpdb->prepare( "SELECT option_name FROM {$options} WHERE option_name LIKE %s LIMIT 500", $wpdb->esc_like( $prefix ) . '%' ) );
			if ( $wpdb->last_error !== '' ) {
				throw new \RuntimeException( 'Unable to read reputation scan state options.' );
			}
			foreach ( $names as $name ) {
				if ( ! isset( $live[ substr( (string) $name, strlen( $prefix ) ) ] ) ) {
					InstallationScope::delete_option( (string) $name );
				}
			}
		}

		if ( ! self::is_schema_current() ) {
			return true;
		}
		$table = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_reputation' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Validated plugin table; scan_cleanup index serves the DISTINCT.
		$keys = $wpdb->get_col( "SELECT DISTINCT LOWER(HEX(scan_id)) FROM {$table} LIMIT 100" );
		if ( $wpdb->last_error !== '' ) {
			throw new \RuntimeException( 'Unable to read reputation working sets.' );
		}
		$deadline = microtime( true ) + 5.0;
		foreach ( $keys as $key ) {
			if ( isset( $live[ $key ] ) ) {
				continue;
			}
			do {
				if ( microtime( true ) >= $deadline ) {
					return false;
				}
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Validated plugin table; the key is bound.
				$deleted = $wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE scan_id = UNHEX(%s) ORDER BY id LIMIT %d", $key, self::CLEANUP_BATCH_ROWS ) );
				if ( false === $deleted ) {
					throw new \RuntimeException( 'Unable to remove an orphaned reputation working set.' );
				}
			} while ( $deleted >= self::CLEANUP_BATCH_ROWS );
		}
		return count( $keys ) < 100;
	}

	/**
	 * Queue destinations referenced by a post or option.
	 *
	 * @param array<string,array<string,string>> $destinations Identity => expression hash => scope.
	 */
	public function observe( string $source_type, string $source_id, array $destinations ): void {
		$entity = $this->entity_key( $this->source_type( $source_type ), $this->unsigned_id( $source_id ) );
		foreach ( $destinations as $identity => $candidates ) {
			$hash = hash( 'sha256', (string) $identity );
			$this->pending[ $entity . '|' . $hash ] = [
				'entity_key'  => $entity,
				'domain'      => trim( (string) wp_parse_url( (string) $identity, PHP_URL_HOST ), '[]' ),
				'domain_hash' => $hash,
				'candidates'  => self::encode_candidates( $candidates ),
			];
			if ( count( $this->pending ) >= 200 ) {
				$this->flush();
			}
		}
	}

	public function flush(): void {
		if ( empty( $this->pending ) ) {
			return;
		}
		$pending = array_values( $this->pending );
		$this->pending = [];
		foreach ( array_chunk( $pending, 100 ) as $chunk ) {
			$chunk = $this->limit_entity_relations( $chunk );
			if ( empty( $chunk ) ) {
				continue;
			}
			$this->transaction( function () use ( $chunk ): void {
				$this->store_destinations( $chunk );
				$this->store_entity_relations( $chunk );
			} );
		}
	}

	public function capacity_exhausted(): bool {
		return $this->capacity_exhausted;
	}

	private static function encode_candidates( array $candidates ): string {
		$encoded = '';
		foreach ( $candidates as $hash => $scope ) {
			if ( ! isset( self::SCOPE_CODES[ $scope ] ) || ! preg_match( '/^[0-9a-f]{64}$/D', (string) $hash ) ) {
				throw new \InvalidArgumentException( 'Invalid destination expression.' );
			}
			$encoded .= self::SCOPE_CODES[ $scope ] . $hash;
		}
		return $encoded;
	}

	/** @return array<string,string> */
	private static function decode_candidates( string $encoded ): array {
		$scopes = array_flip( self::SCOPE_CODES );
		$candidates = [];
		foreach ( str_split( $encoded, 65 ) as $item ) {
			if ( ! isset( $scopes[ $item[0] ] ) || ! preg_match( '/^[0-9a-f]{64}$/D', substr( $item, 1 ) ) ) {
				throw new \RuntimeException( 'Invalid stored destination expressions.' );
			}
			$candidates[ substr( $item, 1 ) ] = $scopes[ $item[0] ];
		}
		return $candidates;
	}

	private function limit_entity_relations( array $records ): array {
		if ( null === $this->new_destination_capacity ) {
			$this->new_destination_capacity = max( 0, self::MAX_DESTINATIONS - $this->count_records( 'd' ) );
			$this->new_relation_capacity = max( 0, self::MAX_ENTITY_RELATIONS - $this->count_records( 'r' ) );
		}

		$existing_destinations = $this->existing_destination_hashes( $records );
		$existing_relations = $this->existing_entity_relations( $records );

		$accepted = [];
		foreach ( $records as $record ) {
			$hash = $record['domain_hash'];
			$relation_key = $record['entity_key'] . '|' . $hash;
			$is_new_destination = empty( $existing_destinations[ $hash ] );
			$is_new_relation = empty( $existing_relations[ $relation_key ] );
			if ( ( $is_new_relation && $this->new_relation_capacity <= 0 ) || ( $is_new_destination && $this->new_destination_capacity <= 0 ) ) {
				$this->capacity_exhausted = true;
				continue;
			}
			if ( $is_new_destination ) {
				$this->new_destination_capacity--;
				$existing_destinations[ $hash ] = true;
			}
			if ( $is_new_relation ) {
				$this->new_relation_capacity--;
				$existing_relations[ $relation_key ] = true;
			}
			$accepted[] = $record;
		}

		return $accepted;
	}

	private function count_records( string $record_type ): int {
		$wpdb = $this->wpdb;
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table_identifier() validates and quotes the plugin table.
		$count = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM {$this->table_identifier()} WHERE scan_id = UNHEX(%s) AND record_type = %s",
				$this->scan_key,
				$record_type
			)
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$this->assert_read( 'count reputation records' );
		return (int) $count;
	}

	private function existing_destination_hashes( array $records ): array {
		$wpdb = $this->wpdb;
		$hashes = array_values( array_unique( array_column( $records, 'domain_hash' ) ) );
		$slots = implode( ',', array_fill( 0, count( $hashes ), 'UNHEX(%s)' ) );
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- The table is validated and the IN list contains generated UNHEX(%s) placeholders.
		$rows = $wpdb->get_col(
			$wpdb->prepare(
				"SELECT HEX(domain_hash) FROM {$this->table_identifier()}
				WHERE scan_id = UNHEX(%s) AND record_type = 'd' AND domain_hash IN ({$slots})",
				...array_merge( [ $this->scan_key ], $hashes )
			)
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber
		$this->assert_read( 'read existing reputation destinations' );
		$existing = [];
		foreach ( is_array( $rows ) ? $rows : [] as $hash ) {
			$existing[ strtolower( (string) $hash ) ] = true;
		}
		return $existing;
	}

	private function existing_entity_relations( array $records ): array {
		$wpdb = $this->wpdb;
		$conditions = [];
		$args = [ $this->scan_key ];
		foreach ( $records as $record ) {
			$conditions[] = '(entity_key = %s AND domain_hash = UNHEX(%s))';
			array_push( $args, $record['entity_key'], $record['domain_hash'] );
		}
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Conditions are fixed predicates; entity keys and hashes are bound.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT entity_key, HEX(domain_hash) AS domain_hash
				FROM {$this->table_identifier()}
				WHERE scan_id = UNHEX(%s) AND record_type = 'r' AND (" . implode( ' OR ', $conditions ) . ')',
				...$args
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$this->assert_read( 'read existing reputation entity relations' );
		$existing = [];
		foreach ( is_array( $rows ) ? $rows : [] as $row ) {
			$existing[ (string) $row['entity_key'] . '|' . strtolower( (string) $row['domain_hash'] ) ] = true;
		}
		return $existing;
	}

	private function store_destinations( array $records ): void {
		$wpdb = $this->wpdb;
		$values = [];
		$args = [];
		foreach ( $records as $record ) {
			$values[] = "(UNHEX(%s),'d','',%s,UNHEX(%s),%s)";
			array_push( $args, $this->scan_key, $record['domain'], $record['domain_hash'], $record['candidates'] );
		}
		// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- The INSERT contains fixed fragments and bound values.
		$sql = "INSERT INTO {$this->table_identifier()} (scan_id, record_type, entity_key, domain, domain_hash, candidates) VALUES "
			. implode( ',', $values ) . " ON DUPLICATE KEY UPDATE domain = VALUES(domain), candidates = IF(VALUES(candidates) = '', candidates, VALUES(candidates))";
		$this->query( $wpdb->prepare( $sql, ...$args ), 'store reputation destinations' );
		// phpcs:enable WordPress.DB.PreparedSQL.NotPrepared
	}

	private function store_entity_relations( array $records ): void {
		$wpdb = $this->wpdb;
		$values = [];
		$args = [];
		foreach ( $records as $record ) {
			$values[] = "(UNHEX(%s),'r',%s,'',UNHEX(%s))";
			array_push( $args, $this->scan_key, $record['entity_key'], $record['domain_hash'] );
		}
		// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- The INSERT contains fixed fragments and bound values.
		$sql = "INSERT INTO {$this->table_identifier()} (scan_id, record_type, entity_key, domain, domain_hash) VALUES "
			. implode( ',', $values ) . ' ON DUPLICATE KEY UPDATE entity_key = VALUES(entity_key)';
		$this->query( $wpdb->prepare( $sql, ...$args ), 'store reputation entity relations' );
		// phpcs:enable WordPress.DB.PreparedSQL.NotPrepared
	}

	/**
	 * Next lookup page in identity-hash order, bounded by group and expression counts.
	 *
	 * @return array{destinations:array<int,array{id:string,hashes:array<string,string>}>,next_cursor:string,done:bool}
	 */
	public function get_destination_page( string $after = '' ): array {
		$wpdb = $this->wpdb;
		$this->flush();
		$after = strtolower( $after );
		if ( $after !== '' && ! preg_match( '/^[0-9a-f]{64}$/D', $after ) ) {
			throw new \InvalidArgumentException( 'Invalid reputation page cursor.' );
		}
		$where = "scan_id = UNHEX(%s) AND record_type = 'd'";
		$args = [ $this->scan_key ];
		if ( $after !== '' ) {
			$where .= ' AND domain_hash > UNHEX(%s)';
			$args[] = $after;
		}
		$args[] = self::LOOKUP_PAGE;
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- The optional predicate is fixed SQL with bound values.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT candidates, LOWER(HEX(domain_hash)) AS page_cursor FROM {$this->table_identifier()}
				 WHERE {$where} ORDER BY domain_hash ASC LIMIT %d",
				...$args
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$this->assert_read( 'select reputation destination page' );
		$rows = is_array( $rows ) ? $rows : [];
		$destinations = [];
		$expressions = 0;
		foreach ( $rows as $row ) {
			// Preserved earlier findings carry no expressions; they are not looked up again.
			if ( (string) $row['candidates'] === '' ) {
				continue;
			}
			$hashes = self::decode_candidates( (string) $row['candidates'] );
			if ( $expressions + count( $hashes ) > self::LOOKUP_PAGE_HASHES ) {
				return [ 'destinations' => $destinations, 'next_cursor' => $after, 'done' => false ];
			}
			$expressions += count( $hashes );
			$destinations[] = [ 'id' => (string) $row['page_cursor'], 'hashes' => $hashes ];
			$after = (string) $row['page_cursor'];
		}
		return [ 'destinations' => $destinations, 'next_cursor' => $after, 'done' => count( $rows ) < self::LOOKUP_PAGE ];
	}

	public function reset_results(): void {
		$wpdb = $this->wpdb;
		$this->flush();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table_identifier() validates and quotes the plugin table.
		$this->query(
			$wpdb->prepare(
				"UPDATE {$this->table_identifier()} SET severity = '', finding = NULL WHERE scan_id = UNHEX(%s) AND record_type = 'd'",
				$this->scan_key
			),
			'reset reputation results'
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	/**
	 * Persist listed and allowed verdicts. A destination without a stored verdict is clean once its page is checked.
	 *
	 * @param array<int,array<string,mixed>> $results Validated confirmation rows.
	 */
	public function store_results( array $results ): void {
		$this->flush();
		$this->transaction( function () use ( $results ): void {
			foreach ( $results as $row ) {
				$severity = $row['verdict'] === 'listed' ? (string) $row['severity'] : '';
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table_identifier() validates and quotes the plugin table.
				$this->query( $this->wpdb->prepare( "UPDATE {$this->table_identifier()} SET severity=%s, finding=%s WHERE scan_id=UNHEX(%s) AND record_type='d' AND domain_hash=UNHEX(%s)", $severity, wp_json_encode( $row ), $this->scan_key, $row['id'] ), 'store destination result' );
			}
		} );
	}

	/**
	 * Carry forward earlier external matches that this scan could not re-verify.
	 *
	 * @param array{inventory_complete:bool,coverage_complete:bool,lookup_complete:bool,checked_through:string} $evidence
	 * @return array{cursor:int,match_cursor:int,done:bool,retained:bool,unverified:bool}
	 */
	public function reconcile_previous_page( int $after, int $match_offset, array $evidence ): array {
		$wpdb = $this->wpdb;
		$issues = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_issues' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Validated plugin table; values are bound.
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT id, data FROM {$issues} WHERE id > %d AND type = 'blocklist' AND resolved_at = 0 AND data LIKE %s ORDER BY id LIMIT 100", $after, '%"subtype":"database_external_domain"%' ), ARRAY_A );
		$this->assert_read( 'read previous external findings' );
		$rows = is_array( $rows ) ? $rows : [];
		$verified = $evidence['inventory_complete'] && $evidence['coverage_complete'] && $evidence['lookup_complete'];
		$retained = true;
		$unverified = false;
		$processed = 0;
		$deadline = microtime( true ) + 2.0;
		foreach ( $rows as $row ) {
			$data = json_decode( (string) $row['data'], true );
			$entity = is_array( $data ) ? ( $data['entity_key'] ?? '' ) : '';
			if ( ! is_string( $entity ) || ! self::parse_entity( $entity ) ) {
				$retained = false;
				$after = (int) $row['id'];
				$match_offset = 0;
				continue;
			}
			$matches = array_values( array_filter( (array) ( $data['matches'] ?? [] ), 'is_array' ) );
			$has_marker = (bool) array_filter( $matches, static function ( array $match ): bool {
				return ! empty( $match['details_unknown'] );
			} );
			if ( ! empty( $data['matches_truncated'] ) && ! $verified && ! $has_marker ) {
				// Matches beyond the stored detail limit cannot be checked individually.
				$matches[] = [ 'host' => $matches[0]['host'] ?? '', 'severity' => $matches[0]['severity'] ?? 'high', 'details_unknown' => true ];
			}
			if ( ! $matches && ! $verified ) {
				$retained = false;
			}
			foreach ( $matches as $index => $old ) {
				if ( $index < $match_offset ) {
					continue;
				}
				if ( $processed > 0 && ( $processed >= 100 || microtime( true ) >= $deadline ) ) {
					return [ 'cursor' => $after, 'match_cursor' => $index, 'done' => false, 'retained' => $retained, 'unverified' => $unverified ];
				}
				$processed++;
				[ $outcome, $host ] = $this->previous_match( $entity, $old, $evidence, $verified );
				if ( $outcome === 'resolved' ) {
					continue;
				}
				if ( $outcome === 'preserve' && $this->preserve_match( $entity, $old, $host ) ) {
					$unverified = true;
					continue;
				}
				$retained = false;
			}
			$after = (int) $row['id'];
			$match_offset = 0;
		}
		return [ 'cursor' => $after, 'match_cursor' => 0, 'done' => count( $rows ) < 100, 'retained' => $retained, 'unverified' => $unverified ];
	}

	/** @return array{0:string,1:string} Outcome (resolved, preserve or unknown) and the current host. */
	private function previous_match( string $entity, array $old, array $evidence, bool $verified ): array {
		$host = is_string( $old['host'] ?? null ) ? $old['host'] : '';
		if ( ! empty( $old['details_unknown'] ) ) {
			return [ $verified ? 'resolved' : 'preserve', $host ];
		}
		$id = $old['id'] ?? '';
		if ( ! is_string( $id ) || ! preg_match( '/^[0-9a-f]{64}$/D', $id ) ) {
			// No destination identity to check; only a fully verified scan can clear it.
			return [ $verified ? 'resolved' : 'unknown', $host ];
		}
		$wpdb = $this->wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table_identifier() validates and quotes the plugin table; values are bound.
		$current = $wpdb->get_row( $wpdb->prepare( "SELECT d.domain, d.finding FROM {$this->table_identifier()} r INNER JOIN {$this->table_identifier()} d ON d.scan_id=r.scan_id AND d.domain_hash=r.domain_hash AND d.record_type='d' WHERE r.scan_id=UNHEX(%s) AND r.record_type='r' AND r.entity_key=%s AND r.domain_hash=UNHEX(%s) LIMIT 1", $this->scan_key, $entity, $id ), ARRAY_A );
		$this->assert_read( 'check a previous local reference' );
		if ( ! is_array( $current ) ) {
			return [ $evidence['inventory_complete'] ? 'resolved' : 'preserve', $host ];
		}
		$host = (string) $current['domain'];
		$finding = json_decode( (string) $current['finding'], true );
		if ( in_array( is_array( $finding ) ? ( $finding['verdict'] ?? '' ) : '', [ 'listed', 'allowed' ], true ) ) {
			return [ 'resolved', $host ];
		}
		$checked = $evidence['lookup_complete'] || ( $evidence['checked_through'] !== '' && strcmp( $id, $evidence['checked_through'] ) <= 0 );
		return [ $checked && $evidence['coverage_complete'] ? 'resolved' : 'preserve', $host ];
	}

	private function preserve_match( string $entity, array $old, string $host ): bool {
		if ( $host === '' ) {
			return false;
		}
		$id = empty( $old['details_unknown'] ) ? (string) $old['id'] : hash( 'sha256', 'unverified_details|' . $entity );
		$match = array_merge( array_intersect_key( $old, array_flip( self::MATCH_FIELDS ) ), [
			'id'           => $id,
			'host'         => $host,
			'verdict'      => 'listed',
			'verification' => 'unverified',
			'severity'     => in_array( $old['severity'] ?? '', [ 'low', 'medium', 'high', 'critical' ], true ) ? $old['severity'] : 'high',
		] );
		$this->pending[ $entity . '|' . $id ] = [ 'entity_key' => $entity, 'domain' => $host, 'domain_hash' => $id, 'candidates' => '' ];
		$this->flush();
		if ( $this->capacity_exhausted ) {
			return false;
		}
		$wpdb = $this->wpdb;
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table_identifier() validates and quotes the plugin table.
		$this->query( $wpdb->prepare( "UPDATE {$this->table_identifier()} SET severity=%s, finding=%s WHERE scan_id=UNHEX(%s) AND record_type='d' AND domain_hash=UNHEX(%s) AND severity=''", $match['severity'], wp_json_encode( $match ), $this->scan_key, $id ), 'preserve an unverified external reference' );
		return true;
	}

	public function get_listed_entity_page( string $after = '', int $limit = self::REPORT_PAGE_ENTITIES ): array {
		$wpdb = $this->wpdb;
		$this->flush();
		$limit = max( 1, min( self::REPORT_PAGE_ENTITIES, $limit ) );
		$after = strtolower( trim( $after ) );
		if ( $after !== '' && ! self::parse_entity( $after ) ) {
			throw new \InvalidArgumentException( 'Invalid reputation report cursor.' );
		}
		$cursor_sql = '';
		$args = [ $this->scan_key ];
		if ( $after !== '' ) {
			$cursor_sql = ' AND entity.entity_key > %s';
			$args[] = $after;
		}
		$args[] = $limit;
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber,PluginCheck.Security.DirectDB.UnescapedDBParameter -- The optional cursor predicate is fixed SQL with a bound value.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT entity.entity_key AS page_cursor
				FROM {$this->table_identifier()} AS entity
				INNER JOIN {$this->table_identifier()} AS domain
					ON domain.scan_id = entity.scan_id AND domain.domain_hash = entity.domain_hash
					AND domain.record_type = 'd'
				WHERE entity.scan_id = UNHEX(%s) AND entity.record_type = 'r'
					AND domain.severity <> '' {$cursor_sql}
				GROUP BY entity.entity_key ORDER BY entity.entity_key ASC LIMIT %d",
				...$args
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$this->assert_read( 'read listed reputation entities' );
		$rows = is_array( $rows ) ? $rows : [];
		$entity_keys = array_values( array_map( static fn( array $row ): string => strtolower( (string) $row['page_cursor'] ), $rows ) );
		$stats_by_entity = $this->get_entity_stats( $entity_keys );
		$destinations_by_entity = $this->get_entity_destinations( $entity_keys );
		$option_names = $this->get_option_names( $entity_keys );
		$severity_map = [ 1 => 'low', 2 => 'medium', 3 => 'high', 4 => 'critical' ];
		$items = [];
		foreach ( $entity_keys as $cursor ) {
			$stats = $stats_by_entity[ $cursor ] ?? [];
			$listed = $destinations_by_entity[ $cursor ] ?? [];
			$identity = self::parse_entity( $cursor );
			if ( ! $identity ) {
				throw new \RuntimeException( 'Invalid reputation entity identity.' );
			}
			$is_post = $identity['type'] === 'post';
			$option_id = $is_post ? 0 : $identity['id'];
			$items[] = [
				'entity_key'        => $cursor,
				'blog_id'           => $identity['blog_id'],
				'entity_type'       => $is_post ? 'post' : 'option',
				'post_id'           => $is_post ? $identity['id'] : 0,
				'option_id'         => $option_id,
				'option_name'       => $is_post ? '' : ( $option_names[ $cursor ] ?? sprintf( /* translators: %d: database option ID. */ __('Option #%d', 'sitefort'), $option_id ) ),
				'severity'          => $severity_map[ (int) ( $stats['severity_rank'] ?? 0 ) ] ?? 'high',
				'domains'           => array_values( array_unique( array_column( $listed, 'domain' ) ) ),
				'matches'           => array_column( $listed, 'finding' ),
				'domain_count'      => (int) ( $stats['domain_count'] ?? 0 ),
				'matches_truncated' => (int) ( $stats['domain_count'] ?? 0 ) > count( $listed ) || (bool) array_filter( $listed, static fn( array $match ): bool => ! empty( $match['finding']['details_unknown'] ) ),
			];
		}
		$next = empty( $rows ) ? $after : $entity_keys[ count( $entity_keys ) - 1 ];
		return [ 'items' => $items, 'next_cursor' => $next, 'done' => count( $rows ) < $limit ];
	}

	private function get_option_names( array $entity_keys ): array {
		$wpdb = $this->wpdb;
		$groups = [];
		foreach ( $entity_keys as $entity_key ) {
			$identity = self::parse_entity( $entity_key );
			if ( $identity && $identity['type'] === 'option' ) {
				$groups[ $identity['blog_id'] ][ $identity['id'] ] = $entity_key;
			}
		}
		$names = [];
		foreach ( $groups as $blog_id => $entities ) {
		if ( is_multisite() && ! get_site( (int) $blog_id ) ) {
			continue;
		}
		$ids = array_keys( $entities );
		$table = SchemaInspector::table_identifier( is_multisite() ? $wpdb->get_blog_prefix( (int) $blog_id ) . 'options' : $wpdb->options );
		$slots = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,PluginCheck.Security.DirectDB.UnescapedDBParameter -- The table is validated and the IN list contains generated %d placeholders.
		$rows = $wpdb->get_results(
			$wpdb->prepare( "SELECT option_id, option_name FROM {$table} WHERE option_id IN ({$slots})", ...$ids ),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$this->assert_read( 'read reputation option names' );
		foreach ( is_array( $rows ) ? $rows : [] as $row ) {
			$names[ $entities[ (int) $row['option_id'] ] ] = (string) $row['option_name'];
		}
		}
		return $names;
	}

	private function get_entity_stats( array $entity_keys ): array {
		$wpdb = $this->wpdb;
		if ( empty( $entity_keys ) ) {
			return [];
		}
		$slots = implode( ',', array_fill( 0, count( $entity_keys ), '%s' ) );
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- The tables are validated and the IN list contains generated %s placeholders.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT entity.entity_key, COUNT(*) AS domain_count,
				 MAX(CASE domain.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) AS severity_rank
				 FROM {$this->table_identifier()} AS entity
				 INNER JOIN {$this->table_identifier()} AS domain
				 	ON domain.scan_id = entity.scan_id AND domain.domain_hash = entity.domain_hash
				 	AND domain.record_type = 'd'
				 WHERE entity.scan_id = UNHEX(%s) AND entity.record_type = 'r' AND domain.severity <> ''
				 	AND entity.entity_key IN ({$slots}) GROUP BY entity.entity_key",
				...array_merge( [ $this->scan_key ], $entity_keys )
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$this->assert_read( 'read reputation entity summaries' );
		$grouped = [];
		foreach ( is_array( $rows ) ? $rows : [] as $row ) {
			$grouped[ (string) $row['entity_key'] ] = $row;
		}
		return $grouped;
	}

	private function get_entity_destinations( array $entity_keys ): array {
		$wpdb = $this->wpdb;
		if ( empty( $entity_keys ) ) {
			return [];
		}
		$queries = [];
		$args = [];
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,PluginCheck.Security.DirectDB.UnescapedDBParameter -- UNION members use validated tables, fixed SQL, and bound values.
		foreach ( $entity_keys as $entity_key ) {
			$queries[] = "(SELECT entity.entity_key, domain.domain, domain.finding
				FROM {$this->table_identifier()} AS entity
				INNER JOIN {$this->table_identifier()} AS domain
					ON domain.scan_id = entity.scan_id AND domain.domain_hash = entity.domain_hash
					AND domain.record_type = 'd'
				WHERE entity.scan_id = UNHEX(%s) AND entity.record_type = 'r'
					AND domain.severity <> '' AND entity.entity_key = %s
				ORDER BY domain.domain_hash LIMIT " . self::MAX_DESTINATIONS_PER_ENTITY . ')';
			array_push( $args, $this->scan_key, $entity_key );
		}
		$rows = $wpdb->get_results( $wpdb->prepare( implode( ' UNION ALL ', $queries ), ...$args ), ARRAY_A );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$this->assert_read( 'read reputation entity destinations' );
		$grouped = [];
		foreach ( is_array( $rows ) ? $rows : [] as $row ) {
			$finding = json_decode( (string) $row['finding'], true );
			if ( is_array( $finding ) ) {
				$finding = array_intersect_key( $finding, array_flip( self::MATCH_FIELDS ) );
				$finding['host'] = (string) $row['domain'];
			}
			$grouped[ (string) $row['entity_key'] ][] = [ 'domain' => (string) $row['domain'], 'finding' => $finding ];
		}
		return $grouped;
	}

	public function cleanup_batch( int $limit = self::CLEANUP_BATCH_ROWS ): bool {
		$wpdb = $this->wpdb;
		$this->pending = [];
		$limit = max( 100, min( self::CLEANUP_BATCH_ROWS, $limit ) );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table_identifier() validates and quotes the plugin table.
		$deleted = $this->query(
			$wpdb->prepare(
				"DELETE FROM {$this->table_identifier()} WHERE scan_id = UNHEX(%s) ORDER BY id LIMIT %d",
				$this->scan_key,
				$limit
			),
			'clean reputation working set'
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return $deleted < $limit;
	}

	private function transaction( callable $callback ): void {
		$this->query( 'START TRANSACTION', 'start reputation transaction' );
		try {
			$callback();
			$this->query( 'COMMIT', 'commit reputation transaction' );
		} catch ( \Throwable $e ) {
			$this->wpdb->query( 'ROLLBACK' );
			throw $e;
		}
	}

	private function query( string $sql, string $operation ): int {
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Private callers pass prepared SQL or fixed transaction statements.
		$result = $this->wpdb->query( $sql );
		if ( false === $result ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Internal operation labels are fixed; UI output is escaped by callers.
			throw new \RuntimeException( ucfirst( $operation ) . ' failed.' );
		}
		return (int) $result;
	}

	private function assert_read( string $operation ): void {
		if ( $this->wpdb->last_error !== '' ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Internal operation labels are fixed; UI output is escaped by callers.
			throw new \RuntimeException( ucfirst( $operation ) . ' failed.' );
		}
	}

	private function table_identifier(): string {
		return SchemaInspector::table_identifier( $this->table );
	}

	private function source_type( string $value ): string {
		if ( ! in_array( $value, [ 'posts', 'options' ], true ) ) {
			throw new \InvalidArgumentException( 'Unsupported reputation source.' );
		}
		return $value;
	}

	private function unsigned_id( string $value ): string {
		$value = ltrim( $value, '0' );
		$value = $value === '' ? '0' : $value;
		if ( ! ctype_digit( $value ) || strlen( $value ) > 20 ) {
			throw new \InvalidArgumentException( 'Invalid reputation source identifier.' );
		}
		return $value;
	}

	private function entity_key( string $source_type, string $source_id ): string {
		if ( $source_id === '0' ) {
			throw new \InvalidArgumentException( 'Invalid reputation source identifier.' );
		}
		$prefix = $source_type === 'posts' ? 'post:' : 'option:';
		$site = is_multisite() ? 'b' . str_pad( (string) get_current_blog_id(), 20, '0', STR_PAD_LEFT ) . ':' : '';
		return $site . $prefix . str_pad( $source_id, 20, '0', STR_PAD_LEFT );
	}

	public static function parse_entity( string $key ): ?array {
		if ( ! preg_match( '/^(?:b([0-9]{20}):)?(post|option):([0-9]{20})$/D', $key, $parts ) ) {
			return null;
		}
		$id = (int) $parts[3];
		$blog_id = ! empty( $parts[1] ) ? (int) $parts[1] : ( function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 1 );
		if ( $id <= 0 || $blog_id <= 0 ) {
			return null;
		}
		return [ 'id' => $id, 'blog_id' => $blog_id, 'type' => $parts[2], 'local_key' => $parts[2] . ':' . $parts[3] ];
	}
}
