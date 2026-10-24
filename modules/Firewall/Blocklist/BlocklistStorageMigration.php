<?php

declare(strict_types=1);

namespace SiteFort\Modules\Firewall\Blocklist;

use SiteFort\Core\Database\Migration;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\InstallationScope;
use SiteFort\Includes\SettingsStore;
use SiteFort\Modules\Firewall\ExtendedProtection\WafRuntimeStore;
use SiteFort\Modules\Firewall\FirewallSettings;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Moves the 1.8.x threat list tables into waf_runtime. The list is re-downloadable, so the
 * import is best effort; a pending migration would block every migration sorted after it.
 */
final class BlocklistStorageMigration implements Migration {

    private const TABLES = [ 'sitefort_blocklist', 'sitefort_blocklist_ranges' ];

    private const LEGACY_CACHE_TRANSIENT = 'sitefort_cloud_intel_blocklist';

    public function module_key(): string {
        return 'community_blocklist_storage';
    }

    public function target_version(): int {
        return 1;
    }

    public function is_applied(): bool {
        foreach ( self::TABLES as $suffix ) {
            if ( SchemaInspector::table_exists( InstallationScope::table_prefix() . $suffix ) ) {
                return false;
            }
        }

        return true;
    }

    public function apply(): bool {
        global $wpdb;

        $imported = $this->import();
        if ( ! $imported ) {
            BlocklistService::clear_waf_artifact();
            WafRuntimeStore::delete( 'blocklist_entries' );
        }
        // The first sync always downloads the current list.
        $meta = SettingsStore::get_field( SettingsStore::COL_STATE, 'community_blocklist_meta', [] );
        $meta = array_merge( is_array( $meta ) ? $meta : [], [ 'feed_version' => '', 'last_sync' => 0 ], $imported ? [] : [ 'total_entries' => 0 ] );
        SettingsStore::set_field( SettingsStore::COL_STATE, 'community_blocklist_meta', $meta );
        delete_transient( self::LEGACY_CACHE_TRANSIENT );

        foreach ( self::TABLES as $suffix ) {
            $identifier = SchemaInspector::table_identifier( InstallationScope::table_prefix() . $suffix );
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Drops a retired plugin table.
            if ( $wpdb->query( "DROP TABLE IF EXISTS {$identifier}" ) === false ) {
                return false;
            }
        }
        SchemaInspector::flush_cache();

        return $this->is_applied();
    }

    /** @return bool False when the list was not carried over. */
    private function import(): bool {
        global $wpdb;

        // The next sync would clear it anyway.
        $firewall = SettingsStore::get( SettingsStore::COL_FIREWALL, FirewallSettings::defaults() );
        if ( empty( $firewall['blocklist_enabled'] ) || ! CommunityFeed::connected() ) {
            return false;
        }
        $saved = WafRuntimeStore::get( 'blocklist_entries' );
        if ( is_array( $saved ) && is_array( $saved['ips'] ?? null ) && is_array( $saved['cidrs'] ?? null ) ) {
            return true;
        }

        $table = InstallationScope::table_prefix() . 'sitefort_blocklist';
        if ( ! SchemaInspector::table_exists( $table ) ) {
            return false;
        }
        $identifier = SchemaInspector::table_identifier( $table );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- One-time read of a validated plugin table.
        $rows = $wpdb->get_results( "SELECT `host`, `type` FROM {$identifier}", ARRAY_A );
        // wpdb can return an empty ARRAY_A result on a failed SELECT too.
        if ( ! is_array( $rows ) || $rows === [] || $wpdb->last_error !== '' ) {
            return false;
        }

        $ips   = [];
        $cidrs = [];
        foreach ( $rows as $row ) {
            if ( ( $row['type'] ?? '' ) === 'cidr' ) {
                $cidrs[] = (string) $row['host'];
            } else {
                $ips[] = (string) $row['host'];
            }
        }

        // A failed file write is rebuilt on the next sync; the index is authoritative.
        ( new BlocklistService( [] ) )->store( $ips, $cidrs );
        $saved = WafRuntimeStore::get( 'blocklist_entries' );

        return is_array( $saved ) && ( $saved['ips'] ?? null ) === $ips && ( $saved['cidrs'] ?? null ) === $cidrs;
    }
}
