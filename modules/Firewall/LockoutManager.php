<?php

declare(strict_types=1);

namespace SiteFort\Modules\Firewall;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

use SiteFort\Includes\SettingsStore;
use SiteFort\Includes\InstallationScope;

/**
 * Structured IP lockout manager.
 */
class LockoutManager {

    /**
     * Option key for lockout metadata.
     */
    private const META_OPTION = 'sitefort_ip_lockout_meta';

    /**
     * Maximum metadata entries to prevent unbounded growth.
     */
    private const MAX_META_ENTRIES = 1000;

    private static bool $expiry_check_ran = false;
    private static bool $protected_ban_cleanup_ran = false;

    /**
     * Get all lockout entries as a structured array.
     *
     * Parses both banned_ips and allowlist from firewall settings,
     * merges with stored metadata, and returns a unified list.
     *
     * @param string|null $filter_type Filter by 'ban' or 'allow'. Null returns all.
     * @return array List of lockout entry arrays.
     */
    public function get_all( ?string $filter_type = null ): array {
        $this->purge_protected_bans_if_present();

        $settings = FirewallSettings::get();
        $meta     = $this->get_meta();
        $entries  = [];
        $now      = time();

        if ( $filter_type === null || $filter_type === 'ban' ) {
            $banned = $this->parse_list( $settings['banned_ips'] ?? '' );
            foreach ( $banned as $ip ) {
                $m = $meta[ $ip ] ?? [];
                $expires_at = $m['expires_at'] ?? null;

                // Determine status based on expiry.
                $status = 'active';
                if ( $expires_at !== null && $now > (int) $expires_at ) {
                    $status = 'expired';
                }

                $entries[] = [
                    'ip'         => $ip,
                    'type'       => 'ban',
                    'source'     => $m['source'] ?? 'manual',
                    'reason'     => $m['reason'] ?? '',
                    'details'    => $this->entry_details( $m ),
                    'created_at' => $m['created_at'] ?? null,
                    'expires_at' => $expires_at,
                    'status'     => $status,
                ];
            }
        }

        if ( $filter_type === null || $filter_type === 'allow' ) {
            $allowed = $this->parse_list( $settings['allowlist'] ?? '' );
            foreach ( $allowed as $ip ) {
                $m = $meta[ $ip ] ?? [];
                $entries[] = [
                    'ip'         => $ip,
                    'type'       => 'allow',
                    'source'     => $m['source'] ?? 'manual',
                    'reason'     => $m['reason'] ?? '',
                    'details'    => $this->entry_details( $m ),
                    'created_at' => $m['created_at'] ?? null,
                    'expires_at' => null,
                    'status'     => 'active',
                ];
            }
        }

        // Sort newest first.
        usort( $entries, function ( $a, $b ) {
            return ( $b['created_at'] ?? 0 ) - ( $a['created_at'] ?? 0 );
        } );

        return $entries;
    }

    /** Permanent manual bans only. An entry without metadata is a manual rule from an older version. */
    public function portable_bans( string $entries ): string {
        $meta = $this->get_meta();
        return implode( "\n", array_values( array_filter( $this->parse_list( $entries ), static function ( string $ip ) use ( $meta ): bool {
            return self::is_manual_rule( $meta[$ip] ?? [] );
        } ) ) );
    }

    private static function is_manual_rule( array $entry ): bool {
        return empty( $entry['expires_at'] ) && ( $entry['source'] ?? 'manual' ) === 'manual';
    }

    /** A fresh read bypasses the request cache to see lockouts added by other requests. */
    public function configuration_metadata( bool $fresh = false ): array {
        if ( $fresh ) {
            InstallationScope::on_owner( static function (): void {
                wp_cache_delete( self::META_OPTION, 'options' );
            } );
        }
        return $this->get_meta();
    }

    /**
     * Prepare manual rules and metadata together without touching storage.
     *
     * Supplied lists replace the manual rules. Temporary and automatic bans stay
     * local, except where a supplied allowlist entry covers them.
     *
     * @return array{patch: array, metadata: array, events: array<int,array>, lifted: string[]}
     */
    public function prepare_configuration( array $current, array $patch ): array {
        $meta       = $this->get_meta();
        $old_bans   = $this->parse_list( (string) ( $current['banned_ips'] ?? '' ) );
        $old_allow  = $this->parse_list( (string) ( $current['allowlist'] ?? '' ) );
        $old_manual = $this->parse_list( $this->portable_bans( implode( "\n", $old_bans ) ) );
        $runtime    = array_values( array_diff( $old_bans, $old_manual ) );
        $manual     = array_key_exists( 'banned_ips', $patch ) ? $this->parse_list( (string) $patch['banned_ips'] ) : $old_manual;
        $allow      = array_key_exists( 'allowlist', $patch ) ? $this->parse_list( (string) $patch['allowlist'] ) : $old_allow;

        foreach ( array_diff( $manual, $old_manual ) as $entry ) {
            $rejection = ProtectedNetworkGuard::describe_block_rejection( $entry );
            if ( $rejection !== null ) {
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Returned as structured command data, never rendered here.
                throw new \InvalidArgumentException( sanitize_text_field( (string) $rejection['message'] ) );
            }
        }
        foreach ( $allow as $entry ) {
            $overlap = $this->find_overlapping_entry( $entry, $manual );
            if ( $overlap !== null ) {
                $message = sprintf(
                    /* translators: 1: allowlist entry, 2: conflicting block rule. */
                    __( 'Allowlist entry %1$s conflicts with block rule %2$s.', 'sitefort' ),
                    sanitize_text_field( $entry ),
                    sanitize_text_field( $overlap )
                );
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Returned as structured command data, never rendered here.
                throw new \InvalidArgumentException( $message );
            }
        }

        // A supplied allowlist entry lifts the temporary and automatic bans it covers.
        $lifted = array_values( array_filter( $runtime, function ( string $ip ) use ( $allow ): bool {
            return $this->find_overlapping_entry( $ip, $allow ) !== null;
        } ) );
        $bans = array_values( array_unique( array_merge( $manual, array_diff( $runtime, $lifted ) ) ) );

        $next_meta = $meta;
        foreach ( array_diff( array_merge( $old_bans, $old_allow ), $bans, $allow ) as $ip ) {
            unset( $next_meta[$ip] );
        }
        $events = [];
        foreach ( [ 'ban' => [ $manual, $old_manual, $old_bans ], 'allow' => [ $allow, $old_allow, $old_allow ] ] as $type => [ $incoming, $kept, $listed ] ) {
            foreach ( $incoming as $ip ) {
                // Keep local descriptive metadata only for unchanged permanent manual rules.
                if ( in_array( $ip, $kept, true ) ) {
                    continue;
                }
                $next_meta[$ip] = [ 'source' => 'manual', 'reason' => '', 'created_at' => time(), 'expires_at' => null ];
                if ( ! in_array( $ip, $listed, true ) ) {
                    $events[] = [ 'event' => 'added', 'ip' => $ip, 'type' => $type, 'source' => 'manual', 'reason' => '', 'expires_at' => null ];
                }
            }
        }
        foreach ( array_diff( $old_bans, $bans ) as $ip ) {
            $events[] = [ 'event' => 'removed', 'ip' => $ip, 'type' => 'ban', 'manual' => in_array( $ip, $old_manual, true ) ];
        }
        foreach ( array_diff( $old_allow, $allow ) as $ip ) {
            $events[] = [ 'event' => 'removed', 'ip' => $ip, 'type' => 'allow', 'manual' => true ];
        }

        if ( array_key_exists( 'banned_ips', $patch ) || $lifted !== [] ) {
            $patch['banned_ips'] = implode( "\n", $bans );
        }
        if ( array_key_exists( 'allowlist', $patch ) ) {
            $patch['allowlist'] = implode( "\n", $allow );
        }
        return [ 'patch' => $patch, 'metadata' => $next_meta, 'events' => $events, 'lifted' => $lifted ];
    }

    /** Fires the lockout-changed action for each rule change once the rules are saved. */
    public function dispatch_configuration_events( array $events ): void {
        foreach ( $events as $event ) {
            do_action( 'sitefort_firewall_lockout_changed', $event );
        }
    }

    /** Saves metadata exactly as given, so an import can restore its snapshot. */
    public function persist_configuration_metadata( array $metadata ): bool {
        if ( $this->get_meta() === $metadata ) {
            return true;
        }
        return InstallationScope::update_option( self::META_OPTION, $metadata, false );
    }

    /**
     * Count entries by type.
     *
     * @return array{ban: int, allow: int, total: int}
     */
    public function get_counts(): array {
        $this->purge_protected_bans_if_present();

        $settings = FirewallSettings::get();
        $ban_count   = count( $this->parse_list( $settings['banned_ips'] ?? '' ) );
        $allow_count = count( $this->parse_list( $settings['allowlist'] ?? '' ) );

        return [
            'ban'   => $ban_count,
            'allow' => $allow_count,
            'total' => $ban_count + $allow_count,
        ];
    }

    /**
     * Add an IP to the ban or allow list.
     *
     * @param string $ip      IP address, CIDR, or wildcard pattern.
     * @param string $type    'ban' or 'allow'.
     * @param array  $options {
     *     @type string $source   Origin: 'manual', 'waf', 'rate_limit', 'login'. Default 'manual'.
     *     @type string $reason   Human-readable reason. Default ''.
     *     @type array  $details  Structured trigger data for automatic bans: count, window (seconds), uri.
     *     @type int    $duration Duration in days. 0 = permanent. Default 0.
     * }
     * @return array{success: bool, message: string, code?: string}
     */
    public function add( string $ip, string $type = 'ban', array $options = [] ): array {
        $ip = $this->normalize_entry( $ip );
        if ( $ip === null ) {
            return [ 'success' => false, 'message' => __( 'Invalid IP address, CIDR, or wildcard.', 'sitefort' ), 'code' => 'invalid_entry' ];
        }

        $this->purge_protected_bans_if_present();

        if ( $type === 'ban' ) {
            $protected_rejection = ProtectedNetworkGuard::describe_block_rejection( $ip );
            if ( $protected_rejection !== null ) {
                return [
                    'success' => false,
                    'message' => $protected_rejection['message'],
                    'code'    => $protected_rejection['code'],
                ];
            }
        }

        $settings = FirewallSettings::get();
        $original_settings = $settings;
        $key      = $type === 'allow' ? 'allowlist' : 'banned_ips';
        $list     = $this->parse_list( $settings[ $key ] ?? '' );

        if ( in_array( $ip, $list, true ) ) {
            return [ 'success' => false, 'message' => __( 'This IP is already in the list.', 'sitefort' ), 'code' => 'already_present' ];
        }

        // Prevent adding the same IP to both lists.
        $other_key  = $type === 'allow' ? 'banned_ips' : 'allowlist';
        $other_list = $this->parse_list( $settings[ $other_key ] ?? '' );
        $replace_conflict = ! empty( $options['replace_conflict'] );
        $other_type = $type === 'allow' ? 'ban' : 'allow';
		$other_label = $type === 'allow' ? __( 'blocklist', 'sitefort' ) : __( 'allowlist', 'sitefort' );
        $same_entry_conflict = in_array( $ip, $other_list, true );

        if ( $same_entry_conflict && ! $replace_conflict ) {
            return [
                'success' => false,

				'message' => sprintf( /* translators: %s: blocklist or allowlist. */ __( 'This IP is already in the %s. Remove it first.', 'sitefort' ), $other_label ),
                'code'    => 'opposite_list_conflict',
            ];
        }

        $overlap_candidates = $same_entry_conflict
            ? array_values( array_filter( $other_list, static fn( string $entry ): bool => $entry !== $ip ) )
            : $other_list;

        $overlap_entry = $this->find_overlapping_entry( $ip, $overlap_candidates );
        if ( $overlap_entry !== null ) {
            return [
                'success' => false,
                'message' => sprintf(
                    /* translators: 1: conflicting list name, 2: IP address or network range. */ __('This entry conflicts with %1$s rule %2$s. Remove or narrow that rule first.', 'sitefort'),
                    $other_label,
                    $overlap_entry
                ),
                'code'    => 'overlap_conflict',
            ];
        }

        $list[]           = $ip;
        $settings[ $key ] = implode( "\n", $list );

        if ( $same_entry_conflict ) {
            $other_list = array_values( array_filter( $other_list, static fn( string $entry ): bool => $entry !== $ip ) );
            $settings[ $other_key ] = implode( "\n", $other_list );
        }

        // Store metadata.
        $duration   = (int) ( $options['duration'] ?? 0 );
        $expires_at = $duration > 0 ? time() + $duration * DAY_IN_SECONDS : null;

        $original_meta = $this->get_meta();
        $meta = $original_meta;
        $meta[ $ip ] = [
            'source'     => sanitize_key( $options['source'] ?? 'manual' ),
            'reason'     => sanitize_text_field( substr( $options['reason'] ?? '', 0, 500 ) ),
            'created_at' => time(),
            'expires_at' => $expires_at,
        ];
        $details = self::sanitize_details( $options['details'] ?? null );
        if ( $details !== null ) {
            $meta[ $ip ]['details'] = $details;
        }

        $persist_result = $this->persist_lockout_state( $original_settings, $settings, $original_meta, $meta );
        if ( ! $persist_result['success'] ) {
            return $persist_result;
        }

        if ( $same_entry_conflict ) {
            do_action( 'sitefort_firewall_lockout_changed', [
                'event'  => 'removed',
                'ip'     => $ip,
                'type'   => $other_type,
                'manual' => $other_type === 'allow' || self::is_manual_rule( $original_meta[ $ip ] ?? [] ),
            ] );
        }

        /**
         * Notify lockout consumers (e.g. Cloudflare sync) of lockout mutation.
         */
        do_action( 'sitefort_firewall_lockout_changed', [
            'event'      => 'added',
            'ip'         => $ip,
            'type'       => $type,
            'source'     => $meta[ $ip ]['source'],
            'reason'     => $meta[ $ip ]['reason'],
            'expires_at' => $expires_at,
        ] );

        if ( $same_entry_conflict ) {
            return [
                'success' => true,
                'message' => sprintf(
                    /* translators: 1: IP address, 2: previous list name, 3: destination list name. */ __('Moved %1$s from the %2$s to the %3$s.', 'sitefort'),
                    $ip,
                    $other_label,
                    $type === 'allow' ? 'allowlist' : 'blocklist'
                ),
                'code'    => 'moved',
            ];
        }

        return [ 'success' => true, 'message' => __( 'IP added successfully.', 'sitefort' ), 'code' => 'added' ];
    }

    /**
     * Remove an IP from the ban or allow list.
     *
     * @param string $ip   IP address to remove.
     * @param string $type 'ban' or 'allow'.
     * @return array{success: bool, message: string}
     */
    public function remove( string $ip, string $type = 'ban' ): array {
        $ip = $this->normalize_entry( $ip );
        if ( $ip === null ) {
            return [ 'success' => false, 'message' => __( 'Invalid IP address, CIDR, or wildcard.', 'sitefort' ) ];
        }
        $settings = FirewallSettings::get();
        $original_settings = $settings;
        $key      = $type === 'allow' ? 'allowlist' : 'banned_ips';
        $list     = $this->parse_list( $settings[ $key ] ?? '' );

        $original_count = count( $list );
        $list           = array_values( array_filter( $list, fn( $item ) => $item !== $ip ) );

        if ( count( $list ) === $original_count ) {
            return [ 'success' => false, 'message' => __( 'IP not found in the list.', 'sitefort' ) ];
        }

        $settings[ $key ] = implode( "\n", $list );

        // Clean up metadata.
        $original_meta = $this->get_meta();
        $meta = $original_meta;
        unset( $meta[ $ip ] );

        $persist_result = $this->persist_lockout_state( $original_settings, $settings, $original_meta, $meta );
        if ( ! $persist_result['success'] ) {
            return [ 'success' => false, 'message' => $persist_result['message'] ];
        }

        do_action( 'sitefort_firewall_lockout_changed', [
            'event'  => 'removed',
            'ip'     => $ip,
            'type'   => $type,
            'manual' => $type === 'allow' || self::is_manual_rule( $original_meta[ $ip ] ?? [] ),
        ] );

        return [ 'success' => true, 'message' => __( 'IP removed successfully.', 'sitefort' ) ];
    }

    /**
     * Replace the full manual allowlist with a canonical set of entries.
     *
     * @param string|array<int,string> $entries
     * @return array{success: bool, message: string, code?: string, changed?: bool}
     */
    public function replace_allowlist( $entries ): array {
        $settings = FirewallSettings::get();
        $original_settings = $settings;
        $current_allowlist = $this->parse_list( $settings['allowlist'] ?? '' );
        $next_allowlist    = RuleEngine::normalize_ip_entries( $entries, true );

        if ( $current_allowlist === $next_allowlist ) {
            return [
                'success' => true,
                'message' => __( 'Allowlist already matches the requested entries.', 'sitefort' ),
                'code'    => 'unchanged',
                'changed' => false,
            ];
        }

        $blocked_entries = $this->parse_list( $settings['banned_ips'] ?? '' );
        foreach ( $next_allowlist as $entry ) {
            $overlap_entry = $this->find_overlapping_entry( $entry, $blocked_entries );
            if ( $overlap_entry !== null ) {
                return [
                    'success' => false,
                    'message' => sprintf(
                        /* translators: %s: conflicting IP address or network range. */ __('This allowlist entry conflicts with blocklist rule %s. Remove or narrow that rule first.', 'sitefort'),
                        $overlap_entry
                    ),
                    'code'    => 'overlap_conflict',
                ];
            }
        }

        $settings['allowlist'] = implode( "\n", $next_allowlist );

        $original_meta = $this->get_meta();
        $meta          = $original_meta;
        $now           = time();
        $removed       = array_values( array_diff( $current_allowlist, $next_allowlist ) );
        $added         = array_values( array_diff( $next_allowlist, $current_allowlist ) );

        foreach ( $removed as $entry ) {
            unset( $meta[ $entry ] );
        }

        foreach ( $added as $entry ) {
            $meta[ $entry ] = [
                'source'     => 'manual',
                'reason'     => '',
                'created_at' => $now,
                'expires_at' => null,
            ];
        }

        $persist_result = $this->persist_lockout_state( $original_settings, $settings, $original_meta, $meta );
        if ( ! $persist_result['success'] ) {
            return [
                'success' => false,
                'message' => $persist_result['message'],
                'code'    => $persist_result['code'] ?? 'save_failed',
            ];
        }

        foreach ( $removed as $entry ) {
            do_action( 'sitefort_firewall_lockout_changed', [
                'event'  => 'removed',
                'ip'     => $entry,
                'type'   => 'allow',
                'manual' => true,
            ] );
        }

        foreach ( $added as $entry ) {
            do_action( 'sitefort_firewall_lockout_changed', [
                'event'      => 'added',
                'ip'         => $entry,
                'type'       => 'allow',
                'source'     => 'manual',
                'reason'     => '',
                'expires_at' => null,
            ] );
        }

        return [
            'success' => true,
            'message' => __( 'Allowlist updated successfully.', 'sitefort' ),
            'code'    => 'updated',
            'changed' => true,
        ];
    }

    /**
     * Purge all expired bans.
     *
     * Removes IPs whose ban has expired from the banned_ips list and metadata.
     *
     * @return int Number of entries purged.
     */
    public function purge_expired(): int {
        $settings = FirewallSettings::get();
        $original_settings = $settings;
        $banned   = $this->parse_list( $settings['banned_ips'] ?? '' );
        $original_meta = $this->get_meta();
        $meta     = $original_meta;
        $now      = time();
        $purged   = 0;
        $purged_entries = [];

        $remaining = [];
        foreach ( $banned as $ip ) {
            $m = $meta[ $ip ] ?? [];
            if ( ! empty( $m['expires_at'] ) && $now > (int) $m['expires_at'] ) {
                unset( $meta[ $ip ] );
                $purged++;
                $purged_entries[] = $ip;
            } else {
                $remaining[] = $ip;
            }
        }

        if ( $purged > 0 ) {
            $settings['banned_ips'] = implode( "\n", $remaining );
            $persist_result = $this->persist_lockout_state( $original_settings, $settings, $original_meta, $meta );
            if ( ! $persist_result['success'] ) {
                return 0;
            }

            foreach ( $purged_entries as $ip ) {
                do_action( 'sitefort_firewall_lockout_changed', [
                    'event' => 'expired',
                    'ip'    => $ip,
                    'type'  => 'ban',
                ] );
            }
        }

        return $purged;
    }

    public function purge_expired_if_due(): int {
        $protected_purged = $this->purge_protected_bans_if_present();

        if ( self::$expiry_check_ran ) {
            return $protected_purged;
        }

        self::$expiry_check_ran = true;
        $meta = $this->get_meta();
        if ( empty( $meta ) ) {
            return $protected_purged;
        }

        $now = time();
        foreach ( $meta as $entry ) {
            if ( ! is_array( $entry ) ) {
                continue;
            }

            $expires_at = isset( $entry['expires_at'] ) ? (int) $entry['expires_at'] : 0;
            if ( $expires_at > 0 && $now > $expires_at ) {
                return $protected_purged + $this->purge_expired();
            }
        }

        return $protected_purged;
    }

    // Internal helpers

    /**
     * Parse a newline-separated list into a trimmed, non-empty array.
     *
     * @param string|array $input
     * @return string[]
     */
    private function parse_list( $input ): array {
        return RuleEngine::normalize_ip_entries( $input, true );
    }

    private function normalize_entry( string $ip ): ?string {
        $entries = RuleEngine::normalize_ip_entries( [ $ip ], true );
        return ! empty( $entries ) ? (string) $entries[0] : null;
    }

    private function find_overlapping_entry( string $ip, array $entries ): ?string {
        foreach ( $entries as $entry ) {
            $candidate = (string) $entry;
            if ( RuleEngine::ip_entries_overlap( $ip, $candidate ) ) {
                return $candidate;
            }
        }

        return null;
    }

    private function purge_protected_bans_if_present(): int {
        if ( self::$protected_ban_cleanup_ran ) {
            return 0;
        }

        self::$protected_ban_cleanup_ran = true;

        $settings = FirewallSettings::get();
        $original_settings = $settings;
        $banned   = $this->parse_list( $settings['banned_ips'] ?? '' );
        if ( empty( $banned ) ) {
            return 0;
        }

        $original_meta = $this->get_meta();
        $meta = $original_meta;
        $remaining = [];
        $purged_entries = [];

        foreach ( $banned as $entry ) {
            if ( ProtectedNetworkGuard::describe_block_rejection( $entry ) !== null ) {
                unset( $meta[ $entry ] );
                $purged_entries[] = $entry;
                continue;
            }

            $remaining[] = $entry;
        }

        if ( empty( $purged_entries ) ) {
            return 0;
        }

        $settings['banned_ips'] = implode( "\n", $remaining );
        $persist_result = $this->persist_lockout_state( $original_settings, $settings, $original_meta, $meta );
        if ( ! $persist_result['success'] ) {
            return 0;
        }

        foreach ( $purged_entries as $entry ) {
            do_action( 'sitefort_firewall_lockout_changed', [
                'event'  => 'removed',
                'ip'     => $entry,
                'type'   => 'ban',
                'reason' => 'protected_network_cleanup',
            ] );
        }

        return count( $purged_entries );
    }

    /**
     * Keep only the known trigger fields so the admin UI can format them per locale.
     *
     * @param mixed $details
     * @return array{count?: int, window?: int, uri?: string}|null
     */
    private static function sanitize_details( $details ): ?array {
        if ( ! is_array( $details ) ) {
            return null;
        }

        $clean = [];
        if ( isset( $details['count'] ) && (int) $details['count'] > 0 ) {
            $clean['count'] = (int) $details['count'];
        }
        if ( isset( $details['window'] ) && (int) $details['window'] > 0 ) {
            $clean['window'] = (int) $details['window'];
        }
        if ( isset( $details['uri'] ) && is_string( $details['uri'] ) && $details['uri'] !== '' ) {
            $clean['uri'] = sanitize_text_field( substr( $details['uri'], 0, 190 ) );
        }

        return $clean === [] ? null : $clean;
    }

    /**
     * Structured details for an entry. Bans stored before details existed only carry the
     * English reason sentence, so the two automatic formats are parsed back out of it.
     *
     * @param array<string,mixed> $meta
     * @return array{count?: int, window?: int, uri?: string}|null
     */
    private function entry_details( array $meta ): ?array {
        $details = self::sanitize_details( $meta['details'] ?? null );
        if ( $details !== null ) {
            return $details;
        }

        $source = (string) ( $meta['source'] ?? '' );
        $reason = (string) ( $meta['reason'] ?? '' );
        if ( $source === 'sensitive_path' && preg_match( '/^Sensitive path probe threshold reached \((\d+) requests within (\d+) seconds\)\. Last URI: (.*)$/', $reason, $m ) ) {
            return self::sanitize_details( [ 'count' => $m[1], 'window' => $m[2], 'uri' => $m[3] ] );
        }
        if ( $source === 'rate_limit' && preg_match( '/^Scanner-pattern 404 volume: (\d+) probe requests within (\d+) minutes\.$/', $reason, $m ) ) {
            return self::sanitize_details( [ 'count' => $m[1], 'window' => (int) $m[2] * MINUTE_IN_SECONDS ] );
        }

        return null;
    }

    /**
     * Load metadata from wp_options.
     *
     * @return array<string, array>
     */
    private function get_meta(): array {
        $meta = InstallationScope::get_option( self::META_OPTION, [] );
        return is_array( $meta ) ? $meta : [];
    }

    private function save_firewall_settings( array $settings ): bool {
        return SettingsStore::save(
            SettingsStore::COL_FIREWALL,
            FirewallSettings::prepare_for_storage( FirewallSettings::sanitize( $settings ) )
        );
    }

    /**
     * Persist the firewall rules and lockout metadata as one logical unit.
     *
     * If the metadata write fails after the firewall rules were saved, the
     * firewall settings are rolled back so callers never receive a failure
     * while the rule change remains live locally.
     *
     * @param array $original_settings
     * @param array $next_settings
     * @param array $original_meta
     * @param array $next_meta
     * @return array{success: bool, message: string, code: string}
     */
    private function persist_lockout_state( array $original_settings, array $next_settings, array $original_meta, array $next_meta ): array {
        try {
            if ( ! $this->save_firewall_settings( $next_settings ) ) {
                return [ 'success' => false, 'message' => __( 'Failed to save firewall rules.', 'sitefort' ), 'code' => 'save_failed' ];
            }
        } catch ( \InvalidArgumentException $exception ) {
            return [ 'success' => false, 'message' => sanitize_text_field( $exception->getMessage() ), 'code' => 'settings_conflict' ];
        }

        if ( $this->save_meta( $next_meta ) ) {
            return [ 'success' => true, 'message' => '', 'code' => 'saved' ];
        }

        $settings_restored = false;
        $meta_restored     = false;

        try {
            $settings_restored = $this->save_firewall_settings( $original_settings );
        } catch ( \InvalidArgumentException $exception ) {
            $settings_restored = false;
        }

        $meta_restored = $this->save_meta( $original_meta );

        if ( ! $settings_restored || ! $meta_restored ) {
            sitefort_log(
                sprintf(
                    'SiteFort Firewall: lockout state rollback was incomplete after metadata save failure (settings_restored=%s, meta_restored=%s).',
                    $settings_restored ? 'yes' : 'no',
                    $meta_restored ? 'yes' : 'no'
                )
            );
        }

        return [ 'success' => false, 'message' => __( 'Failed to save firewall rules.', 'sitefort' ), 'code' => 'save_failed' ];
    }

    /**
     * Save metadata, pruning if over the limit.
     *
     * @param array $meta
     */
    private function save_meta( array $meta ): bool {
        $meta = $this->normalize_meta_for_save( $meta );

        $current = InstallationScope::get_option( self::META_OPTION, [] );
        if ( ! is_array( $current ) ) {
            $current = [];
        }
        $current = $this->normalize_meta_for_save( $current );

        if ( $current === $meta ) {
            return true;
        }

        return InstallationScope::update_option( self::META_OPTION, $meta, false );
    }

    /**
     * Normalize metadata before persistence and equality checks.
     *
     * @param array $meta
     * @return array
     */
    private function normalize_meta_for_save( array $meta ): array {
        if ( count( $meta ) <= self::MAX_META_ENTRIES ) {
            return $meta;
        }

        // Keep only the most recent entries by created_at.
        uasort( $meta, function ( $a, $b ) {
            return ( $b['created_at'] ?? 0 ) - ( $a['created_at'] ?? 0 );
        } );

        return array_slice( $meta, 0, self::MAX_META_ENTRIES, true );
    }
}
