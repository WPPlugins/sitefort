<?php
declare(strict_types=1);
namespace SiteFort\Modules\Scanner\Repository;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Modules\Scanner\Security\VerdictReceipt;
use SiteFort\Includes\InstallationScope;
use SiteFort\Includes\MasterKey;
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Signed verdict cache. Rows are sealed once their receipt passes Ed25519; unsealed rows are verified before use. */
final class VerdictCacheRepository {
    private const MAX_BATCH_FILES = 1000;
    private const SEAL_INFO = 'sitefort-verdict-cache-seal-v1';
    private const SEAL_BATCH_ROWS = 100;
    private const NATIVE_BUDGET_NS = 250000000;
    private const FALLBACK_BUDGET_NS = 2000000000;
    private const MAX_ROWS = 200000;
    private const EPOCH_OPTION = 'sitefort_verdict_cache_epoch_tag';
    private static $ready_tables = [];
    // Recount near the cap or after a minute; maintenance trims overshoot.
    private const RECOUNT_MARGIN = 20000;
    private const RECOUNT_SECONDS = 60;
    /** @var array<string,array{0:int,1:int}> Row upper bound and when it was counted. */
    private static $row_bounds = [];
    /** @var string|null Empty when MasterKey is unavailable. */
    private static $seal_key = null;
    private $db;
    private $table;
    private $metrics = [];
    public function metrics(): array { return $this->metrics; }
    private function tally( string $name ): void { $this->metrics[ $name ] = ( $this->metrics[ $name ] ?? 0 ) + 1; }
    private static function seal_key(): string {
        if ( null === self::$seal_key ) {
            self::$seal_key = '';
            // Scan workers must never create the key.
            if ( MasterKey::get_source() === 'constant' || file_exists( MasterKey::get_key_file_path() ) ) {
                try { self::$seal_key = hash_hkdf( 'sha256', MasterKey::get(), 32, self::SEAL_INFO ); }
                catch ( \Throwable $e ) { self::$seal_key = ''; }
            }
        }
        return self::$seal_key;
    }
    // cache_key is fixed-length hex.
    private static function seal( string $cache_key, string $receipt ): string {
        $key = self::seal_key();
        return '' === $key ? '' : hash_hmac( 'sha256', $cache_key . $receipt, $key );
    }
    /** @param array<string,array{0:string,1:string}> $verified cache_key => [ receipt, seal ] */
    private function persist_seals( array $verified ): void {
        foreach ( array_chunk( $verified, 100, true ) as $chunk ) {
            $when = implode( ' ', array_fill( 0, count( $chunk ), 'WHEN %s THEN %s' ) );
            $seals = []; $receipts = [];
            foreach ( $chunk as $key => [ $receipt, $seal ] ) { array_push( $seals, $key, $seal ); array_push( $receipts, $key, $receipt ); }
            // Skip rows edited since verification.
            $sql = 'UPDATE ' . $this->identifier() . " SET seal = CASE cache_key {$when} END WHERE cache_key IN ("
                . implode( ',', array_fill( 0, count( $chunk ), '%s' ) ) . ") AND receipt = CASE cache_key {$when} END";
            $this->db->query( $this->db->prepare( $sql, ...array_merge( $seals, array_keys( $chunk ), $receipts ) ) );
        }
    }
    private function begin_budget(): int { $this->metrics = []; return hrtime( true ); }
    private function over_budget( int $start ): bool {
        $elapsed = hrtime( true ) - $start;
        $this->metrics['verification_ms'] = (int) ( $elapsed / 1000000 );
        if ( $elapsed > ( VerdictReceipt::has_native_verifier() ? self::NATIVE_BUDGET_NS : self::FALLBACK_BUDGET_NS ) ) {
            $this->metrics['budget_exhausted'] = 1;
            return true;
        }
        return false;
    }
    public function __construct() { global $wpdb; $this->db = $wpdb; $this->table = InstallationScope::table_prefix() . 'sitefort_hash_cache'; }
    private function identifier(): string {
        if ( ! preg_match( '/\A[A-Za-z0-9_]{1,64}\z/', $this->table ) ) { throw new \RuntimeException( 'Invalid table' ); }
        return '`' . $this->table . '`';
    }
    private static function schema_current_for( string $table ): bool {
        $structure_ready = SchemaInspector::table_exists( $table )
            && SchemaInspector::has_columns( $table, [ 'cache_key', 'file_hash', 'scope', 'expires_at', 'created_at', 'epoch_tag', 'receipt', 'seal' ] )
            && SchemaInspector::has_indexes( $table, [ 'PRIMARY', 'idx_expiry', 'idx_epoch', 'idx_pending' ] )
            && self::has_receipt_primary_key( $table )
            && SchemaInspector::table_engine_ready( $table );
        if ( ! $structure_ready ) { return false; }
        $receipt = SchemaInspector::get_column( $table, 'receipt' );
        return preg_match( '/\Avarbinary\(([0-9]+)\)\z/i', (string) ( $receipt['Type'] ?? '' ), $size ) === 1 && (int) $size[1] >= 5500;
    }
    public static function is_schema_current(): bool {
        return self::schema_current_for( InstallationScope::table_prefix() . 'sitefort_hash_cache' );
    }
    public function ready(): bool {
        if ( ! array_key_exists( $this->table, self::$ready_tables ) ) {
            self::$ready_tables[ $this->table ] = self::schema_current_for( $this->table );
        }
        return self::$ready_tables[ $this->table ];
    }
    public static function has_receipt_primary_key( ?string $table = null ): bool {
        global $wpdb;
        $table = SchemaInspector::table_identifier( $table ?? InstallationScope::table_prefix() . 'sitefort_hash_cache' );
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Validated table name; schema verification.
        $indexes = $wpdb->get_results( "SHOW INDEX FROM {$table} WHERE Key_name = 'PRIMARY'", ARRAY_A );
        return '' === $wpdb->last_error && is_array( $indexes ) && count( $indexes ) === 1
            && $indexes[0]['Column_name'] === 'cache_key' && $indexes[0]['Sub_part'] === null;
    }

    /** The migration clears v1 rows before adding receipt keys. */
    public static function ensure_schema( bool $allow_empty_upgrade = false ): bool {
        global $wpdb;
        $repo = new self();
        $table_name = $repo->table;
        if ( SchemaInspector::table_exists( $table_name ) && ! SchemaInspector::has_columns( $table_name, [ 'cache_key' ] ) ) {
            if ( ! $allow_empty_upgrade ) { return false; }
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- identifier() validates the plugin table name.
            $count = $wpdb->get_var( 'SELECT COUNT(*) FROM ' . $repo->identifier() );
            if ( '' !== $wpdb->last_error || ! is_numeric( $count ) || (int) $count !== 0 ) { return false; }
        }
        $collate = SchemaInspector::validated_charset_collate( $wpdb );
        $table = $repo->identifier();
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        dbDelta( "CREATE TABLE {$table} (
            cache_key char(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
            file_hash char(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
            scope tinyint unsigned NOT NULL,
            expires_at bigint unsigned NOT NULL,
            created_at bigint unsigned NOT NULL,
            epoch_tag char(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
            receipt varbinary(5500) NOT NULL,
            seal char(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
            PRIMARY KEY  (cache_key),
            KEY idx_expiry (expires_at),
            KEY idx_epoch (epoch_tag),
            KEY idx_pending (seal(1))
        ) {$collate};" );
        SchemaInspector::flush_cache( $repo->table );
        if ( SchemaInspector::innodb_supported() ) {
            SchemaInspector::ensure_table_uses_innodb( $repo->table );
        }
        $ready = self::schema_current_for( $repo->table );
        self::$ready_tables[ $repo->table ] = $ready;
        return $ready;
    }

    /** Clear request-local state after a schema change. */
    public static function flush_schema_cache(): void {
        self::$ready_tables = [];
        self::$row_bounds = [];
    }

    /** Cleanup tag; signed receipts carry the full epoch. */
    private static function epoch_tag( string $epoch ): string { return substr( hash( 'sha256', $epoch ), 0, 16 ); }

    /** Record the current epoch for scheduled cleanup. */
    public static function remember_epoch( string $epoch ): void {
        $tag = self::epoch_tag( $epoch );
        if ( InstallationScope::get_option( self::EPOCH_OPTION ) !== $tag ) { InstallationScope::update_option( self::EPOCH_OPTION, $tag, false ); }
    }

    public function get_bulk( array $files, array $policy ): array {
        $start = $this->begin_budget();
        if ( ! $this->ready() || ! in_array( $policy['mode'] ?? '', [ 'shadow', 'enforce' ], true ) ) { return []; }
        $contexts = []; $lookups = [];
        foreach ( array_slice( $files, 0, self::MAX_BATCH_FILES ) as $file ) {
            try {
                $context = VerdictReceipt::context( $file ); $key = VerdictReceipt::cache_key( $context, $policy['epoch'] );
                $contexts[ $key ] = $context;
                $lookups[ $key ] = [ 'scope' => VerdictReceipt::CONTEXT, 'contexts' => [ $context ] ];
                // Package files require receipts for their package and path.
                if ( ! in_array( $context['type'], [ 'core', 'plugin', 'theme' ], true ) ) {
                    $content_key = VerdictReceipt::cache_key( $context, $policy['epoch'], VerdictReceipt::CONTENT );
                    if ( ! isset( $lookups[ $content_key ] ) ) { $lookups[ $content_key ] = [ 'scope' => VerdictReceipt::CONTENT, 'contexts' => [] ]; }
                    $lookups[ $content_key ]['contexts'][] = $context;
                }
            }
            catch ( \Throwable $e ) { continue; }
        }
        if ( ! $contexts ) { return []; }
        $found = []; $reseal = [];
        foreach ( array_chunk( array_keys( $lookups ), 300 ) as $keys ) {
            $sql = 'SELECT cache_key, receipt, seal FROM ' . $this->identifier() . ' WHERE cache_key IN (' . implode( ',', array_fill( 0, count( $keys ), '%s' ) ) . ') AND expires_at > %d';
            $rows = $this->db->get_results( $this->db->prepare( $sql, ...array_merge( $keys, [ time() ] ) ), ARRAY_A );
            if ( $this->db->last_error !== '' ) { $this->metrics['database_error'] = 1; break; }
            foreach ( is_array( $rows ) ? $rows : [] as $row ) {
                if ( $this->over_budget( $start ) ) { break 2; }
                $seal = self::seal( (string) $row['cache_key'], (string) $row['receipt'] );
                $sealed = '' !== $seal && hash_equals( $seal, (string) $row['seal'] );
                $this->tally( $sealed ? 'sealed_reads' : 'signature_reads' );
                $receipt = VerdictReceipt::verify( (string) $row['receipt'], null, null, true, ! $sealed );
                $lookup = $lookups[ $row['cache_key'] ] ?? null;
                if ( ! $receipt ) { $this->tally( 'invalid_receipts' ); continue; }
                if ( ! $sealed && '' !== $seal && hash_equals( VerdictReceipt::cache_key( $receipt, $receipt['epoch'], $receipt['scope'] ), (string) $row['cache_key'] ) ) {
                    $reseal[ $row['cache_key'] ] = [ (string) $row['receipt'], $seal ];
                }
                if ( ! $lookup || $receipt['scope'] !== $lookup['scope'] || $receipt['epoch'] !== $policy['epoch'] || ! in_array( (string) $receipt['key_id'], explode( ',', $policy['key_ids'] ), true ) || ( $receipt['verdict'] === 'safe' && $receipt['signature_version'] !== $policy['signature_version'] ) ) {
                    $this->tally( 'ineligible_receipts' );
                    continue;
                }
                if ( ! hash_equals( VerdictReceipt::cache_key( $receipt, $policy['epoch'], $receipt['scope'] ), $row['cache_key'] ) ) { continue; }
                foreach ( $lookup['contexts'] as $context ) {
                    $matches = true;
                    $expected = $receipt['scope'] === VerdictReceipt::CONTENT ? array_intersect_key( $context, [ 'hash' => true, 'profile' => true ] ) : $context;
                    foreach ( $expected as $name => $value ) { if ( $receipt[ $name ] !== $value ) { $matches = false; break; } }
                    if ( $receipt['scope'] === VerdictReceipt::CONTENT && ( $receipt['integrity'] !== 'not_applicable' || $receipt['baseline'] !== 'none' ) ) { $matches = false; }
                    if ( $matches && ( $receipt['scope'] === VerdictReceipt::CONTEXT || ! isset( $found[ $context['path'] ] ) ) ) { $found[ $context['path'] ] = $receipt; }
                }
            }
        }
        $this->metrics['context_misses'] = count( $contexts ) - count( $found );
        $this->over_budget( $start );
        if ( $reseal ) { $this->persist_seals( $reseal ); $this->metrics['resealed'] = count( $reseal ); }
        return $found;
    }

    public function store_bulk( array $files, array $results, ?array $policy ): int {
        $start = $this->begin_budget();
        if ( ! $policy || ! in_array( $policy['mode'], [ 'shadow', 'enforce' ], true ) || ! $this->ready() ) { return 0; }
        $entries = [];
        $files = array_slice( $files, 0, self::MAX_BATCH_FILES );
        $verify = true;
        foreach ( $files as $index => $file ) {
            // Over budget: store unsealed for seal_pending().
            if ( $verify && $this->over_budget( $start ) ) { $verify = false; $this->metrics['deferred_files'] = count( $files ) - $index; }
            try { $context = VerdictReceipt::context( $file ); } catch ( \Throwable $e ) { continue; }
            $result = $results[ $context['path'] ] ?? [];
            $fields = [ 'context_receipt' => VerdictReceipt::CONTEXT ];
            if ( ! in_array( $context['type'], [ 'core', 'plugin', 'theme' ], true ) ) { $fields['content_receipt'] = VerdictReceipt::CONTENT; }
            foreach ( $fields as $field => $scope ) {
                $encoded = $result[ $field ] ?? '';
                $receipt = is_string( $encoded ) ? VerdictReceipt::verify( $encoded, null, null, true, $verify ) : null;
                if ( ! $receipt || $receipt['scope'] !== $scope || $receipt['epoch'] !== $policy['epoch'] || $receipt['verdict'] !== ( $result['status'] ?? $result['type'] ?? '' ) || ! in_array( (string) $receipt['key_id'], explode( ',', $policy['key_ids'] ), true ) || ( $receipt['verdict'] === 'safe' && $receipt['signature_version'] !== $policy['signature_version'] ) ) { continue; }
                $matches = true;
                foreach ( $context as $name => $value ) { if ( $receipt[ $name ] !== $value ) { $matches = false; break; } }
                if ( ! $matches ) { continue; }
                $key = VerdictReceipt::cache_key( $context, $policy['epoch'], $scope );
                $entries[] = [ $key, $context['hash'], $scope, $receipt['expires_at'], time(), self::epoch_tag( $policy['epoch'] ), $encoded, $verify ? self::seal( $key, $encoded ) : '' ];
            }
        }
        if ( ! $entries || ! $this->reserve_capacity( count( $entries ), self::epoch_tag( $policy['epoch'] ) ) ) { return 0; }
        $written = 0;
        foreach ( array_chunk( $entries, 100 ) as $chunk ) {
            $sql = 'INSERT INTO ' . $this->identifier() . ' (cache_key,file_hash,scope,expires_at,created_at,epoch_tag,receipt,seal) VALUES ' . implode( ',', array_fill( 0, count( $chunk ), '(%s,%s,%d,%d,%d,%s,%s,%s)' ) ) . ' ON DUPLICATE KEY UPDATE seal=IF(VALUES(seal)=\'\' AND receipt=VALUES(receipt),seal,VALUES(seal)),receipt=VALUES(receipt),expires_at=VALUES(expires_at),created_at=VALUES(created_at),epoch_tag=VALUES(epoch_tag)';
            $params = [];
            foreach ( $chunk as $entry ) { $params = array_merge( $params, $entry ); }
            $result = $this->db->query( $this->db->prepare( $sql, ...$params ) );
            if ( $result !== false ) { $written += count( $chunk ); }
        }
        return $written;
    }

    /** @return bool|null True when done, false when over budget, null on a database error. */
    public function seal_pending( int $budget_ns ): ?bool {
        if ( ! $this->ready() || '' === self::seal_key() ) { return true; }
        $start = hrtime( true ); $cursor = '';
        while ( true ) {
            $sql = 'SELECT cache_key, receipt FROM ' . $this->identifier() . " WHERE seal = '' AND cache_key > %s AND expires_at > %d ORDER BY cache_key LIMIT %d";
            $rows = $this->db->get_results( $this->db->prepare( $sql, $cursor, time(), self::SEAL_BATCH_ROWS ), ARRAY_A );
            if ( '' !== $this->db->last_error ) { return null; }
            if ( ! $rows ) { return true; }
            $verified = []; $invalid = []; $done = true;
            foreach ( $rows as $row ) {
                if ( hrtime( true ) - $start > $budget_ns ) { $done = false; break; }
                $cursor = (string) $row['cache_key'];
                $receipt = VerdictReceipt::verify( (string) $row['receipt'] );
                if ( $receipt && hash_equals( VerdictReceipt::cache_key( $receipt, $receipt['epoch'], $receipt['scope'] ), $cursor ) ) {
                    $verified[ $cursor ] = [ (string) $row['receipt'], self::seal( $cursor, (string) $row['receipt'] ) ];
                } else { $invalid[] = $cursor; }
            }
            $this->persist_seals( $verified );
            if ( $invalid ) {
                $sql = 'DELETE FROM ' . $this->identifier() . " WHERE seal = '' AND cache_key IN (" . implode( ',', array_fill( 0, count( $invalid ), '%s' ) ) . ')';
                $this->db->query( $this->db->prepare( $sql, ...$invalid ) );
            }
            if ( '' !== $this->db->last_error ) { return null; }
            if ( ! $done ) { return false; }
        }
    }

    /** Reclaim expired rows first, then old epochs, then the earliest-expiring rows. */
    private function reserve_capacity( int $incoming, string $current_tag ): bool {
        [ $bound, $counted_at ] = self::$row_bounds[ $this->table ] ?? [ null, 0 ];
        if ( null === $bound || $bound + $incoming > self::MAX_ROWS - self::RECOUNT_MARGIN || time() - $counted_at > self::RECOUNT_SECONDS ) {
            $count = $this->db->get_var( 'SELECT COUNT(*) FROM ' . $this->identifier() );
            if ( ! is_numeric( $count ) ) { return false; }
            [ $bound, $counted_at ] = [ (int) $count, time() ];
        }
        $needed = $bound + $incoming - self::MAX_ROWS;
        $passes = [
            [ 'WHERE expires_at <= %d', [ time() ] ],
            [ 'WHERE epoch_tag <> %s', [ $current_tag ] ],
            [ '', [] ],
        ];
        foreach ( $passes as [ $where, $params ] ) {
            if ( $needed <= 0 ) { break; }
            $sql = 'DELETE FROM ' . $this->identifier() . ' ' . $where . ' ORDER BY expires_at LIMIT %d';
            $removed = $this->db->query( $this->db->prepare( $sql, ...array_merge( $params, [ min( 2000, $needed ) ] ) ) );
            if ( false === $removed ) { return false; }
            $needed -= $removed;
            $bound -= $removed;
        }
        if ( $needed > 0 ) { return false; }
        // Counts upserts too, so this stays an upper bound.
        self::$row_bounds[ $this->table ] = [ $bound + $incoming, $counted_at ];
        return true;
    }

    public function cleanup(): int {
        if ( ! $this->ready() ) { return 0; }
        $removed = (int) $this->db->query( $this->db->prepare( 'DELETE FROM ' . $this->identifier() . ' WHERE expires_at <= %d ORDER BY expires_at LIMIT 2000', time() ) );
        $tag = InstallationScope::get_option( self::EPOCH_OPTION );
        if ( is_string( $tag ) && preg_match( '/\A[a-f0-9]{16}\z/', $tag ) ) {
            $removed += (int) $this->db->query( $this->db->prepare( 'DELETE FROM ' . $this->identifier() . ' WHERE epoch_tag <> %s LIMIT 2000', $tag ) );
        }
        $count = $this->db->get_var( 'SELECT COUNT(*) FROM ' . $this->identifier() );
        if ( is_numeric( $count ) && (int) $count > self::MAX_ROWS ) {
            $removed += (int) $this->db->query( $this->db->prepare( 'DELETE FROM ' . $this->identifier() . ' ORDER BY expires_at LIMIT %d', min( 2000, (int) $count - self::MAX_ROWS ) ) );
        }
        unset( self::$row_bounds[ $this->table ] );
        return $removed;
    }
}
