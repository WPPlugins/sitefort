<?php

declare(strict_types=1);

namespace SiteFort\Modules\Firewall\Blocklist;

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\InstallationScope;
use SiteFort\Includes\SettingsStore;
use SiteFort\Modules\Firewall\FirewallLogger;
use SiteFort\Modules\Firewall\LockoutManager;
use SiteFort\Modules\Firewall\RuleEngine;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/** Completed-hour automated block counts for Intel. */
final class ProtectionStats {

    private const CURSOR_KEY = 'protection_stats_hour';
    private const MAX_HOURS = 48;
    private const CATEGORY_BY_TYPE = [
        'Community Blocklist'       => 'network_threat',
        'Sensitive Path'            => 'sensitive_path',
        'Sensitive Path Escalation' => 'sensitive_path',
        'Login Lockout'             => 'brute_force',
        'XML-RPC Login Lockout'     => 'brute_force',
        'XML-RPC'                   => 'brute_force',
        'Spoofed Crawler'           => 'malicious_bot',
        'Exploit Protection'        => 'virtual_patch',
    ];
    private const BAN_TYPES = [ 'IP Ban', 'XML-RPC IP Ban' ];
    // Exclude manual and rate-limit bans from threat statistics.
    private const AUTO_BAN_SOURCES = [ 'sensitive_path', 'virtual_patch' ];

    /**
     * @return array{0: array<int,array{hour:int,counts:array<string,int>}>, 1: int} Completed hours not yet reported, and the last of them.
     */
    public static function pending(): array {
        $end    = FirewallLogger::settled_before();
        $cursor = (int) SettingsStore::get_field( SettingsStore::COL_STATE, self::CURSOR_KEY, 0 );
        // Intel's window counts back from the current hour.
        $from   = max( $cursor + HOUR_IN_SECONDS, $end + HOUR_IN_SECONDS - self::MAX_HOURS * HOUR_IN_SECONDS );
        if ( $from >= $end || ! FirewallLogger::is_table_ready() ) {
            return [ [], max( $cursor, $end - HOUR_IN_SECONDS ) ];
        }

        global $wpdb;
        $table = esc_sql( SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_firewall_events' ) );
        $simple = array_keys( self::CATEGORY_BY_TYPE );
        // Group by IP or user agent only when classification needs it.
        // phpcs:disable WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Validated plugin table; hourly aggregates of its own log.
        $results = [
            $wpdb->get_results( $wpdb->prepare(
                "SELECT FLOOR(`event_time` / 3600) * 3600 AS `hour`, `attack_type`, '' AS `ip_address`, '' AS `user_agent`, COUNT(*) AS `blocked`
                 FROM {$table} WHERE `event_time` >= %d AND `event_time` < %d AND `attack_type` IN (" . implode( ',', array_fill( 0, count( $simple ), '%s' ) ) . ')
                 GROUP BY 1, 2',
                array_merge( [ $from, $end ], $simple )
            ), ARRAY_A ),
            $wpdb->get_results( $wpdb->prepare(
                "SELECT FLOOR(`event_time` / 3600) * 3600 AS `hour`, `attack_type`, `ip_address`, '' AS `user_agent`, COUNT(*) AS `blocked`
                 FROM {$table} WHERE `event_time` >= %d AND `event_time` < %d AND `attack_type` IN (" . implode( ',', array_fill( 0, count( self::BAN_TYPES ), '%s' ) ) . ')
                 GROUP BY 1, 2, 3',
                array_merge( [ $from, $end ], self::BAN_TYPES )
            ), ARRAY_A ),
            $wpdb->get_results( $wpdb->prepare(
                "SELECT FLOOR(`event_time` / 3600) * 3600 AS `hour`, `attack_type`, '' AS `ip_address`, `user_agent`, COUNT(*) AS `blocked`
                 FROM {$table} WHERE `event_time` >= %d AND `event_time` < %d AND `attack_type` = %s
                 GROUP BY 1, 2, 4",
                $from,
                $end,
                'Bot Ban'
            ), ARRAY_A ),
        ];
        // phpcs:enable WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        if ( $wpdb->last_error !== '' || in_array( false, array_map( 'is_array', $results ), true ) ) {
            return [ [], $cursor ];
        }
        return [ self::tally( array_merge( ...$results ), self::ban_sources() ), $end - HOUR_IN_SECONDS ];
    }

    public static function acknowledge( int $hour ): void {
        SettingsStore::set_field( SettingsStore::COL_STATE, self::CURSOR_KEY, $hour );
    }

    /**
     * @param array<int,array{hour:int|string,attack_type:string,ip_address:string,user_agent:string,blocked:int|string}> $rows
     * @param array<string,string> $ban_sources Ban entry (IP or CIDR) => source.
     * @return array<int,array{hour:int,counts:array<string,int>}>
     */
    public static function tally( array $rows, array $ban_sources ): array {
        $hours = [];
        $bots  = [];
        foreach ( $rows as $row ) {
            $type     = (string) $row['attack_type'];
            $category = self::CATEGORY_BY_TYPE[ $type ] ?? null;
            if ( $type === 'Bot Ban' ) {
                $ua       = (string) $row['user_agent'];
                $bots[ $ua ] ??= RuleEngine::classify_user_agent( $ua ) === RuleEngine::CLASS_MALICIOUS_SCANNER;
                $category = $bots[ $ua ] ? 'malicious_bot' : null;
            } elseif ( in_array( $type, self::BAN_TYPES, true ) ) {
                $entry    = RuleEngine::find_ip_match( (string) $row['ip_address'], array_keys( $ban_sources ) );
                $category = $entry !== null && in_array( $ban_sources[ $entry ] ?? '', self::AUTO_BAN_SOURCES, true ) ? 'auto_ban' : null;
            }
            if ( $category === null ) {
                continue;
            }
            $hour = (int) $row['hour'];
            $hours[ $hour ][ $category ] = ( $hours[ $hour ][ $category ] ?? 0 ) + (int) $row['blocked'];
        }

        ksort( $hours );
        $stats = [];
        foreach ( $hours as $hour => $counts ) {
            $stats[] = [ 'hour' => $hour, 'counts' => $counts ];
        }

        return $stats;
    }

    /** @return array<string,string> */
    private static function ban_sources(): array {
        $sources = [];
        foreach ( ( new LockoutManager() )->get_all( 'ban' ) as $entry ) {
            $sources[ (string) $entry['ip'] ] = (string) $entry['source'];
        }

        return $sources;
    }
}
