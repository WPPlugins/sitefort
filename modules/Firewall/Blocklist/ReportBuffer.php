<?php

declare(strict_types=1);

namespace SiteFort\Modules\Firewall\Blocklist;

use SiteFort\Includes\InstallationScope;
use SiteFort\Includes\SettingsStore;
use SiteFort\Modules\Firewall\FirewallSettings;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/** Pending observations, deduplicated by IP and type. */
class ReportBuffer {

    private const TRANSIENT_KEY = 'sitefort_network_report_buffer';
    private const TTL = DAY_IN_SECONDS;
    private const MAX_ENTRIES = 200;
    private const VALID_TYPES = [
        'failed_login',
        'sensitive_path',
        '404_flood',
        'xmlrpc',
        'virtual_patch',
    ];

    public static function add( string $ip, string $type ): void {
        $ip   = trim( $ip );
        $type = trim( $type );

        if ( $ip === '' || ! in_array( $type, self::VALID_TYPES, true ) ) {
            return;
        }

        $firewall = SettingsStore::get( SettingsStore::COL_FIREWALL, FirewallSettings::defaults() );
        if ( empty( $firewall['blocklist_enabled'] ) || ! CommunityFeed::connected() ) {
            return;
        }

        if ( ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
            return;
        }

        $buffer = self::get_buffer();
        $key    = $ip . '|' . $type;
        if ( isset( $buffer[ $key ] ) ) {
            return;
        }

        $buffer[ $key ] = [
            'ip'          => $ip,
            'type'        => $type,
            'observed_at' => time(),
        ];

        if ( count( $buffer ) > self::MAX_ENTRIES ) {
            $buffer = array_slice( $buffer, -self::MAX_ENTRIES, null, true );
        }

        InstallationScope::set_transient( self::TRANSIENT_KEY, $buffer, self::TTL );
    }

    /** @return array[] Oldest first. */
    public static function peek( int $limit = self::MAX_ENTRIES ): array {
        return array_values( array_slice( self::get_buffer(), 0, max( 0, $limit ) ) );
    }

    /** @param array[] $reports Entries returned by peek(). */
    public static function remove( array $reports ): void {
        $buffer = self::get_buffer();
        foreach ( $reports as $report ) {
            unset( $buffer[ ( $report['ip'] ?? '' ) . '|' . ( $report['type'] ?? '' ) ] );
        }

        if ( $buffer === [] ) {
            InstallationScope::delete_transient( self::TRANSIENT_KEY );
        } else {
            InstallationScope::set_transient( self::TRANSIENT_KEY, $buffer, self::TTL );
        }
    }

    private static function get_buffer(): array {
        $buffer = InstallationScope::get_transient( self::TRANSIENT_KEY );
        return is_array( $buffer ) ? $buffer : [];
    }
}
