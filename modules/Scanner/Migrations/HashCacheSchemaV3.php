<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Migrations;

use SiteFort\Core\Database\Migration;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\InstallationScope;
use SiteFort\Modules\Scanner\Repository\VerdictCacheRepository;

if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Upgrade the hash cache and remove the obsolete verdict table. */
final class HashCacheSchemaV3 implements Migration {
    public function module_key(): string { return 'scanner_verdict_cache'; }
    public function target_version(): int { return 4; }

    public function is_applied(): bool {
        $prefix = InstallationScope::table_prefix();
        return VerdictCacheRepository::is_schema_current()
            && ! $this->needs_reset( $prefix . 'sitefort_hash_cache' )
            && ! SchemaInspector::table_exists( $prefix . 'sitefort_verdict_cache_v2' );
    }

    public function apply(): bool {
        global $wpdb;
        $prefix = InstallationScope::table_prefix();
        $current = $prefix . 'sitefort_hash_cache';
        $reset = $this->needs_reset( $current );
        if ( $reset && ! $this->reset_legacy_schema( $current ) ) { return false; }
        if ( ! VerdictCacheRepository::is_schema_current() && ! VerdictCacheRepository::ensure_schema( $reset ) ) {
            return false;
        }

        // Keep v2 until the permanent table is ready.
        if ( ! VerdictCacheRepository::is_schema_current() ) { return false; }
        $table = $prefix . 'sitefort_verdict_cache_v2';
        if ( SchemaInspector::table_exists( $table ) ) {
            $identifier = SchemaInspector::table_identifier( $table );
            // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Disposable plugin-owned cache, after replacement schema verification.
            if ( false === $wpdb->query( "DROP TABLE {$identifier}" ) ) { return false; }
            self::flush();
            if ( SchemaInspector::table_exists( $table ) ) { return false; }
        }
        InstallationScope::delete_option( 'sitefort_hash_cache_keys' );
        self::flush();
        return $this->is_applied();
    }

    private function needs_reset( string $table ): bool {
        if ( ! SchemaInspector::table_exists( $table ) ) { return false; }
        if ( ! SchemaInspector::has_columns( $table, [ 'cache_key' ] ) ) { return true; }
        foreach ( [ 'verdict', 'last_seen_at', 'proof' ] as $column ) {
            if ( SchemaInspector::has_columns( $table, [ $column ] ) ) { return true; }
        }
        return SchemaInspector::has_indexes( $table, [ 'PRIMARY' ] ) && ! VerdictCacheRepository::has_receipt_primary_key( $table );
    }

    /** Clear v1 rows before changing columns and the primary key. */
    private function reset_legacy_schema( string $table ): bool {
        global $wpdb;
        $identifier = SchemaInspector::table_identifier( $table );
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Only disposable cache records; never scan results or settings.
        if ( false === $wpdb->query( "TRUNCATE TABLE {$identifier}" ) ) { return false; }
        $changes = [];
        if ( SchemaInspector::has_indexes( $table, [ 'PRIMARY' ] ) ) { $changes[] = 'DROP PRIMARY KEY'; }
        foreach ( [ 'verdict', 'last_seen_at', 'proof' ] as $column ) {
            if ( SchemaInspector::has_columns( $table, [ $column ] ) ) { $changes[] = 'DROP COLUMN `' . $column . '`'; }
        }
        if ( $changes ) {
            $sql = 'ALTER TABLE ' . $identifier . ' ' . implode( ', ', $changes );
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Fixed column names and validated plugin table; migration-only DDL.
            if ( false === $wpdb->query( $sql ) ) { return false; }
        }
        self::flush();
        return true;
    }

    private static function flush(): void {
        SchemaInspector::flush_cache();
        VerdictCacheRepository::flush_schema_cache();
    }
}
