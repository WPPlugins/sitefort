<?php
declare(strict_types=1);
namespace SiteFort\Modules\Scanner\Repository;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Modules\Scanner\Security\VerdictReceipt;
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Optional persistent evidence. Read paths perform SELECTs only; all rows are reverified. */
final class VerdictCacheRepository {
    private const MAX_BATCH_FILES = 1000;
    private const MAX_ROWS = 200000;
    private const EPOCH_OPTION = 'sitefort_verdict_cache_epoch_tag';
    private static $ready_tables = [];
    // Recount when within this many rows of the cap or when the bound is older than a minute,
    // so concurrent writers can only overshoot the soft cap briefly; maintenance trims the rest.
    private const RECOUNT_MARGIN = 20000;
    private const RECOUNT_SECONDS = 60;
    /** @var array<string,array{0:int,1:int}> Row upper bound and when it was counted. */
    private static $row_bounds = [];
    private $db;
    private $table;
    private $metrics = [];
    public function metrics(): array { return $this->metrics; }
    private function begin_budget(): int { $this->metrics = []; return hrtime( true ); }
    private function over_budget( int $start ): bool {
        $elapsed = hrtime( true ) - $start;
        $this->metrics['verification_ms'] = (int) ( $elapsed / 1000000 );
        if ( $elapsed > ( VerdictReceipt::has_native_verifier() ? 250000000 : 50000000 ) ) {
            $this->metrics['budget_exhausted'] = 1;
            return true;
        }
        return false;
    }
    public function __construct() { global $wpdb; $this->db = $wpdb; $this->table = $wpdb->prefix . 'sitefort_verdict_cache_v2'; }
    private function identifier(): string {
        if ( ! preg_match( '/\A[A-Za-z0-9_]{1,64}\z/', $this->table ) ) { throw new \RuntimeException( 'Invalid table' ); }
        return '`' . $this->table . '`';
    }
    private static function schema_current_for( string $table ): bool {
        $structure_ready = SchemaInspector::table_exists( $table )
            && SchemaInspector::has_columns( $table, [ 'cache_key', 'file_hash', 'scope', 'expires_at', 'created_at', 'epoch_tag', 'receipt' ] )
            && SchemaInspector::has_indexes( $table, [ 'PRIMARY', 'idx_expiry', 'idx_epoch' ] )
            && SchemaInspector::table_engine_ready( $table );
        if ( ! $structure_ready ) { return false; }
        $receipt = SchemaInspector::get_column( $table, 'receipt' );
        return preg_match( '/\Avarbinary\(([0-9]+)\)\z/i', (string) ( $receipt['Type'] ?? '' ), $size ) === 1 && (int) $size[1] >= 5500;
    }
    public static function is_schema_current(): bool {
        global $wpdb;
        return self::schema_current_for( $wpdb->prefix . 'sitefort_verdict_cache_v2' );
    }
    public function ready(): bool {
        if ( ! array_key_exists( $this->table, self::$ready_tables ) ) {
            self::$ready_tables[ $this->table ] = self::schema_current_for( $this->table );
        }
        return self::$ready_tables[ $this->table ];
    }
    public static function ensure_schema(): bool {
        global $wpdb;
        $repo = new self();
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
            PRIMARY KEY  (cache_key),
            KEY idx_expiry (expires_at),
            KEY idx_epoch (epoch_tag)
        ) {$collate};" );
        SchemaInspector::flush_cache( $repo->table );
        if ( SchemaInspector::innodb_supported() ) {
            SchemaInspector::ensure_table_uses_innodb( $repo->table );
        }
        $ready = self::is_schema_current();
        self::$ready_tables[ $repo->table ] = $ready;
        return $ready;
    }

    /** Unsigned and only used to pick deletions; receipts bind the epoch themselves. */
    private static function epoch_tag( string $epoch ): string { return substr( hash( 'sha256', $epoch ), 0, 16 ); }

    /** Lets maintenance purge rows from earlier epochs, which can never match again. */
    public static function remember_epoch( string $epoch ): void {
        $tag = self::epoch_tag( $epoch );
        if ( get_option( self::EPOCH_OPTION ) !== $tag ) { update_option( self::EPOCH_OPTION, $tag, false ); }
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
                // Content evidence can resolve bytes with no package integrity
                // claim. Component files always require their contextual lease.
                if ( ! in_array( $context['type'], [ 'core', 'plugin', 'theme' ], true ) ) {
                    $content_key = VerdictReceipt::cache_key( $context, $policy['epoch'], VerdictReceipt::CONTENT );
                    if ( ! isset( $lookups[ $content_key ] ) ) { $lookups[ $content_key ] = [ 'scope' => VerdictReceipt::CONTENT, 'contexts' => [] ]; }
                    $lookups[ $content_key ]['contexts'][] = $context;
                }
            }
            catch ( \Throwable $e ) { continue; }
        }
        if ( ! $contexts ) { return []; }
        $found = [];
        foreach ( array_chunk( array_keys( $lookups ), 300 ) as $keys ) {
            $sql = 'SELECT cache_key, receipt FROM ' . $this->identifier() . ' WHERE cache_key IN (' . implode( ',', array_fill( 0, count( $keys ), '%s' ) ) . ') AND expires_at > %d';
            $rows = $this->db->get_results( $this->db->prepare( $sql, ...array_merge( $keys, [ time() ] ) ), ARRAY_A );
            if ( $this->db->last_error !== '' ) { $this->metrics['database_error'] = 1; break; }
            foreach ( is_array( $rows ) ? $rows : [] as $row ) {
                if ( $this->over_budget( $start ) ) { break 2; }
                $receipt = VerdictReceipt::verify( (string) $row['receipt'] );
                $lookup = $lookups[ $row['cache_key'] ] ?? null;
                if ( ! $receipt ) { $this->metrics['invalid_receipts'] = ( $this->metrics['invalid_receipts'] ?? 0 ) + 1; continue; }
                if ( ! $lookup || $receipt['scope'] !== $lookup['scope'] || $receipt['epoch'] !== $policy['epoch'] || ! in_array( (string) $receipt['key_id'], explode( ',', $policy['key_ids'] ), true ) || ( $receipt['verdict'] === 'safe' && $receipt['signature_version'] !== $policy['signature_version'] ) ) {
                    $this->metrics['ineligible_receipts'] = ( $this->metrics['ineligible_receipts'] ?? 0 ) + 1;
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
        return $found;
    }

    public function store_bulk( array $files, array $results, ?array $policy ): int {
        $start = $this->begin_budget();
        if ( ! $policy || ! in_array( $policy['mode'], [ 'shadow', 'enforce' ], true ) || ! $this->ready() ) { return 0; }
        $entries = [];
        foreach ( array_slice( $files, 0, self::MAX_BATCH_FILES ) as $file ) {
            if ( $this->over_budget( $start ) ) { break; }
            try { $context = VerdictReceipt::context( $file ); } catch ( \Throwable $e ) { continue; }
            $result = $results[ $context['path'] ] ?? [];
            $fields = [ 'context_receipt' => VerdictReceipt::CONTEXT ];
            // Package files are only ever resolved by their contextual receipt.
            if ( ! in_array( $context['type'], [ 'core', 'plugin', 'theme' ], true ) ) { $fields['content_receipt'] = VerdictReceipt::CONTENT; }
            foreach ( $fields as $field => $scope ) {
                $encoded = $result[ $field ] ?? '';
                $receipt = is_string( $encoded ) ? VerdictReceipt::verify( $encoded ) : null;
                if ( ! $receipt || $receipt['scope'] !== $scope || $receipt['epoch'] !== $policy['epoch'] || $receipt['verdict'] !== ( $result['status'] ?? $result['type'] ?? '' ) || ! in_array( (string) $receipt['key_id'], explode( ',', $policy['key_ids'] ), true ) || ( $receipt['verdict'] === 'safe' && $receipt['signature_version'] !== $policy['signature_version'] ) ) { continue; }
                $matches = true;
                foreach ( $context as $name => $value ) { if ( $receipt[ $name ] !== $value ) { $matches = false; break; } }
                if ( ! $matches ) { continue; }
                $entries[] = [ VerdictReceipt::cache_key( $context, $policy['epoch'], $scope ), $context['hash'], $scope, $receipt['expires_at'], time(), self::epoch_tag( $policy['epoch'] ), $encoded ];
            }
        }
        if ( ! $entries || ! $this->reserve_capacity( count( $entries ), self::epoch_tag( $policy['epoch'] ) ) ) { return 0; }
        $written = 0;
        foreach ( array_chunk( $entries, 100 ) as $chunk ) {
            $sql = 'INSERT INTO ' . $this->identifier() . ' (cache_key,file_hash,scope,expires_at,created_at,epoch_tag,receipt) VALUES ' . implode( ',', array_fill( 0, count( $chunk ), '(%s,%s,%d,%d,%d,%s,%s)' ) ) . ' ON DUPLICATE KEY UPDATE receipt=VALUES(receipt),expires_at=VALUES(expires_at),created_at=VALUES(created_at),epoch_tag=VALUES(epoch_tag)';
            $params = [];
            foreach ( $chunk as $entry ) { $params = array_merge( $params, $entry ); }
            $result = $this->db->query( $this->db->prepare( $sql, ...$params ) );
            if ( $result !== false ) { $written += count( $chunk ); }
        }
        return $written;
    }

    /**
     * Make room for new rows without freezing a full cache. Reclaims expired rows,
     * then rows from earlier epochs, then the earliest-expiring rows, with bounded work.
     */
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
        // Upserts of existing keys are counted too, which keeps this an upper bound.
        self::$row_bounds[ $this->table ] = [ $bound + $incoming, $counted_at ];
        return true;
    }

    public function cleanup(): int {
        if ( ! $this->ready() ) { return 0; }
        $removed = (int) $this->db->query( $this->db->prepare( 'DELETE FROM ' . $this->identifier() . ' WHERE expires_at <= %d ORDER BY expires_at LIMIT 2000', time() ) );
        $tag = get_option( self::EPOCH_OPTION );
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
