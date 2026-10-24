<?php

declare(strict_types=1);

namespace SiteFort\Includes;

if ( ! defined( 'ABSPATH' ) ) { exit; }

use SiteFort\Modules\Cloud\SecureApi;
use SiteFort\Modules\Cloud\Service\CloudSettings;

/**
 * IntelEngine-powered IP detection probe.
 *
 * The plugin posts a one-time token and its probe URL to IntelEngine, which
 * calls that URL back from a known external IP. The callback finds where that
 * IP arrived and stores the header and chain position for IpDetector.
 *
 * Connected sites use the signed init route and the callback is signed with the
 * site secret. Sites without an account use the public route and send a one-time
 * callback key instead, but only after an admin has opened a firewall screen.
 */
class IpProbe {

    public const RECOMMENDATION_TRANSIENT = 'sitefort_ip_probe_recommendation';
    public const CHALLENGE_TRANSIENT       = 'sitefort_ip_probe_challenge';
    public const CALLBACK_KEY_TRANSIENT    = 'sitefort_ip_probe_callback_key';
    public const DISPATCH_LOCK_TRANSIENT   = 'sitefort_ip_probe_dispatched';
    public const NEXT_CHECK_OPTION         = 'sitefort_ip_probe_next_check';
    public const DISPATCH_STATE_OPTION     = 'sitefort_ip_probe_dispatch_state';
    public const PUBLIC_PROBE_ALLOWED_OPTION = 'sitefort_ip_probe_public_allowed';

    private const DISPATCH_LOCK_OPTION = 'sitefort_ip_probe_dispatch_lock';
    private const PUBLIC_INIT_PATH     = '/ip-detect/public-init';

    /** How long before the recorded topology is measured again. */
    public const PROBE_TTL = DAY_IN_SECONDS;

    /** How long a measurement stays enforceable. A changed hop voids it sooner. */
    public const EVIDENCE_TTL = 30 * DAY_IN_SECONDS;

    public const TOKEN_TTL              = 600;
    public const SEND_FAILURE_RETRY_TTL = 15 * MINUTE_IN_SECONDS;

    private const RETRY_AFTER_MIN          = 15 * MINUTE_IN_SECONDS;
    private const RETRY_AFTER_MAX          = 7 * DAY_IN_SECONDS;
    private const SIGNATURE_SKEW           = 15 * MINUTE_IN_SECONDS;

    /**
     * @return array{header: string, status: string, detected_at: int, chain_index?: int, origin_restored?: bool}|null
     */
    public static function get_recommendation(): ?array {
        $cached = self::read_shared( self::RECOMMENDATION_TRANSIENT );
        if ( ! is_array( $cached ) || empty( $cached['header'] ) ) {
            return null;
        }

        if ( ! self::within_evidence_window( $cached ) ) {
            self::delete_shared( self::RECOMMENDATION_TRANSIENT );
            return null;
        }

        return $cached;
    }

    /** One measurement per host: subsites behind the same edge see the same thing. */
    private static function shared_key( string $key ): string {
        $host = wp_parse_url( get_site_url(), PHP_URL_HOST );
        $host = is_string( $host ) ? strtolower( $host ) : '';

        return $key . '_' . substr( md5( $host ), 0, 8 );
    }

    /** @return mixed */
    private static function read_shared( string $key ) {
        return is_multisite()
            ? get_site_transient( self::shared_key( $key ) )
            : InstallationScope::get_transient( $key );
    }

    /** @param mixed $value */
    private static function write_shared( string $key, $value, int $ttl ): void {
        if ( is_multisite() ) {
            set_site_transient( self::shared_key( $key ), $value, $ttl );
            return;
        }

        InstallationScope::set_transient( $key, $value, $ttl );
    }

    private static function delete_shared( string $key ): void {
        if ( is_multisite() ) {
            delete_site_transient( self::shared_key( $key ) );
            return;
        }

        InstallationScope::delete_transient( $key );
    }

    /**
     * Run against the installation owner's option table. The host hash keeps mapped
     * domains independent while the unique option name provides the mutex.
     *
     * @return mixed
     */
    private static function with_dispatch_lock_store( callable $callback ) {
        return InstallationScope::on_owner( $callback );
    }

    private static function dispatch_lock_option_name(): string {
        return self::shared_key( self::DISPATCH_LOCK_OPTION );
    }

    /**
     * Atomically acquire the probe dispatch lock.
     *
     * @return string Owner token, or an empty string when another request owns it.
     */
    private static function acquire_dispatch_lock(): string {
        $option_name = self::dispatch_lock_option_name();
        $owner       = wp_generate_password( 32, false, false );
        $value       = $owner . '|' . ( time() + self::TOKEN_TTL );

        return (string) self::with_dispatch_lock_store(
            static function () use ( $option_name, $owner, $value ): string {
                global $wpdb;

                // option_name is unique, so only one concurrent request wins.
                if ( InstallationScope::add_option( $option_name, $value, '', 'no' ) ) {
                    return $owner;
                }

                // Reclaim an expired lock with compare-and-swap so contenders
                // cannot delete or replace a newer owner's claim.
                $current = InstallationScope::get_option( $option_name, null );
                if ( null === $current ) {
                    return InstallationScope::add_option( $option_name, $value, '', 'no' ) ? $owner : '';
                }

                if ( is_string( $current ) && self::dispatch_lock_expiry( $current ) >= time() ) {
                    return '';
                }

                $current_value = maybe_serialize( $current );

                $options_table = InstallationScope::options_table();
                // phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
                $reclaim_sql = $wpdb->prepare(
                    "UPDATE {$options_table} SET option_value = %s WHERE option_name = %s AND option_value = %s",
                    $value,
                    $option_name,
                    $current_value
                );
                // phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
                // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Atomic expired-lock reclamation.
                $reclaimed = $wpdb->query( $reclaim_sql );
                if ( $reclaimed > 0 ) {
                    self::flush_dispatch_lock_cache( $option_name );
                    return $owner;
                }

                return '';
            }
        );
    }

    private static function owns_dispatch_lock( string $owner ): bool {
        if ( '' === $owner ) {
            return false;
        }

        $lock = self::read_dispatch_lock();

        return $lock['expires'] >= time() && hash_equals( $lock['owner'], $owner );
    }

    private static function dispatch_lock_active(): bool {
        $lock = self::read_dispatch_lock();

        return $lock['expires'] >= time() && '' !== $lock['owner'];
    }

    /** @return array{owner: string, expires: int} */
    private static function read_dispatch_lock(): array {
        $option_name = self::dispatch_lock_option_name();
        $value = self::with_dispatch_lock_store(
            static function () use ( $option_name ) {
                return InstallationScope::get_option( $option_name, '' );
            }
        );
        $value = is_string( $value ) ? $value : '';
        $separator = strrpos( $value, '|' );

        if ( false === $separator ) {
            return [ 'owner' => '', 'expires' => 0 ];
        }

        return [
            'owner'   => substr( $value, 0, $separator ),
            'expires' => max( 0, (int) substr( $value, $separator + 1 ) ),
        ];
    }

    private static function dispatch_lock_expiry( string $value ): int {
        $separator = strrpos( $value, '|' );

        return false === $separator ? 0 : max( 0, (int) substr( $value, $separator + 1 ) );
    }

    private static function release_dispatch_lock( string $owner ): void {
        if ( '' === $owner ) {
            return;
        }

        $option_name = self::dispatch_lock_option_name();
        self::with_dispatch_lock_store(
            static function () use ( $option_name, $owner ): void {
                global $wpdb;

                $current = InstallationScope::get_option( $option_name, '' );
                if ( ! is_string( $current ) || ! str_starts_with( $current, $owner . '|' ) ) {
                    return;
                }

                $options_table = InstallationScope::options_table();
                // phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
                $delete_sql = $wpdb->prepare(
                    "DELETE FROM {$options_table} WHERE option_name = %s AND option_value = %s",
                    $option_name,
                    $current
                );
                // phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
                // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Owner-tokened mutex release.
                $wpdb->query( $delete_sql );
                self::flush_dispatch_lock_cache( $option_name );
            }
        );
    }

    private static function delete_dispatch_lock(): void {
        $option_name = self::dispatch_lock_option_name();
        self::with_dispatch_lock_store(
            static function () use ( $option_name ): void {
                InstallationScope::delete_option( $option_name );
            }
        );
    }

    private static function flush_dispatch_lock_cache( string $option_name ): void {
        InstallationScope::invalidate_option_cache( $option_name );
        InstallationScope::invalidate_option_cache( 'notoptions' );
    }

    /** Network-scoped keys a static list cannot name. */
    public static function clear_shared_state(): void {
        self::delete_shared( self::RECOMMENDATION_TRANSIENT );
        self::delete_dispatch_lock();
        // Clean up the pre-atomic lock left by older releases.
        self::delete_shared( self::DISPATCH_LOCK_TRANSIENT );
        InstallationScope::delete_transient( self::CHALLENGE_TRANSIENT );
    }

    public static function needs_refresh( ?array $recommendation = null ): bool {
        $rec = null !== $recommendation ? $recommendation : self::get_recommendation();
        if ( ! is_array( $rec ) ) {
            return true;
        }

        return ( time() - (int) ( $rec['detected_at'] ?? 0 ) ) >= self::PROBE_TTL;
    }

    public static function is_evidence_valid( ?array $recommendation = null ): bool {
        $rec = null !== $recommendation ? $recommendation : self::get_recommendation();

        return is_array( $rec ) && ! empty( $rec['header'] ) && self::within_evidence_window( $rec );
    }

    private static function within_evidence_window( array $recommendation ): bool {
        $detected_at = (int) ( $recommendation['detected_at'] ?? 0 );

        return $detected_at <= 0 || ( time() - $detected_at ) <= self::EVIDENCE_TTL;
    }

    /** @param array<string,mixed>|null $readiness Latest readiness payload. */
    public static function maybe_schedule( ?array $readiness = null ): void {
        $refresh_recommended = self::readiness_recommends_probe_refresh( $readiness );
        $blocker             = self::dispatch_blocker( false, $refresh_recommended );

        if ( '' !== $blocker ) {
            return;
        }

        self::dispatch_after_response( $refresh_recommended );
    }

    public static function dispatch_after_response( bool $refresh_recommended = false, bool $force = false ): void {
        $lock_owner = self::acquire_dispatch_lock();
        if ( '' === $lock_owner ) {
            return;
        }

        register_shutdown_function(
            static function () use ( $refresh_recommended, $force, $lock_owner ): void {
                RequestContext::finish_request();
                self::request_probe( $force, $refresh_recommended, $lock_owner );
            }
        );
    }

    /**
     * @return string '' when a probe may be sent, otherwise the reason it may not.
     */
    private static function dispatch_blocker( bool $force, bool $refresh_recommended, string $lock_owner = '' ): string {
        // Respect an in-flight lock from a pre-upgrade request until it expires.
        if ( false !== self::read_shared( self::DISPATCH_LOCK_TRANSIENT ) ) {
            return 'locked';
        }

        if ( self::dispatch_lock_active() && ! self::owns_dispatch_lock( $lock_owner ) ) {
            return 'locked';
        }

        if ( ! $force && ! $refresh_recommended && ! self::needs_refresh() ) {
            return 'fresh';
        }

        if ( ! $force ) {
            $next_check = (int) InstallationScope::get_option( self::NEXT_CHECK_OPTION, 0 );
            if ( $next_check > 0 && time() < $next_check ) {
                return 'backoff';
            }
        }

        // Without an account the site URL goes to SiteFort Cloud only after an admin asked for it.
        if ( ! $force && ! self::has_account() && ! self::public_probe_allowed() ) {
            return 'awaiting_admin';
        }

        return '';
    }

    /**
     * Record that an admin opened a firewall screen, which lets a site without an
     * account be probed from then on.
     */
    public static function allow_public_probe(): void {
        if ( ! self::public_probe_allowed() ) {
            InstallationScope::update_option( self::PUBLIC_PROBE_ALLOWED_OPTION, time(), false );
        }
    }

    private static function public_probe_allowed(): bool {
        return (int) InstallationScope::get_option( self::PUBLIC_PROBE_ALLOWED_OPTION, 0 ) > 0;
    }

    private static function has_account(): bool {
        $settings = CloudSettings::get_all();

        return ! empty( $settings['site_token'] ) && ! empty( $settings['site_secret'] );
    }

    /**
     * @return string 'dispatched' | 'locked' | 'fresh' | 'backoff' | 'awaiting_admin' | 'send_failed'
     */
    public static function request_probe( bool $force = false, bool $refresh_recommended = false, string $lock_owner = '' ): string {
        if ( '' === $lock_owner ) {
            $lock_owner = self::acquire_dispatch_lock();
        } elseif ( ! self::owns_dispatch_lock( $lock_owner ) ) {
            return 'locked';
        }

        if ( '' === $lock_owner ) {
            return 'locked';
        }

        $blocker = self::dispatch_blocker( $force, $refresh_recommended, $lock_owner );
        $now     = time();

        if ( '' !== $blocker ) {
            self::release_dispatch_lock( $lock_owner );
            return $blocker;
        }

        $settings = CloudSettings::get_all();
        $token    = $lock_owner;

        InstallationScope::set_transient( self::CHALLENGE_TRANSIENT, $token, self::TOKEN_TTL );
        self::record_dispatch_state( 'dispatching', $now, $now + self::TOKEN_TTL, $force );

        $probe_url = add_query_arg( 'token', $token, rest_url( 'sitefort/v1/firewall/ip-probe' ) );

        if ( self::has_account() ) {
            // A key left by an earlier unsigned probe would shadow the site secret.
            InstallationScope::delete_transient( self::CALLBACK_KEY_TRANSIENT );

            $api = new SecureApi(
                $settings['license_key'] ?? '',
                $settings['site_token'],
                $settings['site_secret']
            );

            $response = $api->post( 'services/ip-detect/init', [
                'probe_url'    => $probe_url,
                'site_url'     => get_site_url(),
                'callback_ttl' => self::TOKEN_TTL,
            ] );
        } else {
            if ( $force ) {
                self::allow_public_probe();
            }
            $response = self::post_public_init( $probe_url );
        }

        if ( ! is_array( $response ) || empty( $response['ok'] ) ) {
            $stored = InstallationScope::get_transient( self::CHALLENGE_TRANSIENT );
            if ( is_string( $stored ) && hash_equals( $stored, $token ) ) {
                InstallationScope::delete_transient( self::CHALLENGE_TRANSIENT );
                InstallationScope::delete_transient( self::CALLBACK_KEY_TRANSIENT );
                self::release_dispatch_lock( $lock_owner );
                $retry = is_array( $response ) && ! empty( $response['retry_after'] )
                    ? self::resolve_retry_after( $response )
                    : self::SEND_FAILURE_RETRY_TTL;
                self::record_dispatch_state( 'send_failed', $now, $now + $retry, $force, 'send_failed' );
                return 'send_failed';
            }

            // A valid callback completed before the HTTP client observed its response.
            self::release_dispatch_lock( $lock_owner );
            return 'dispatched';
        }

        // The callback owns the state once it has landed.
        $stored = InstallationScope::get_transient( self::CHALLENGE_TRANSIENT );
        if ( is_string( $stored ) && hash_equals( $stored, $token ) ) {
            self::record_dispatch_state( 'dispatched', $now, $now + self::resolve_retry_after( $response ), $force );
        }

        // The backoff is durable now; the callback may finish asynchronously.
        self::release_dispatch_lock( $lock_owner );

        return 'dispatched';
    }

    /**
     * @param string $token     One-time token from the query string.
     * @param string $ie_ip     IntelEngine's own address, to look for in headers.
     * @param string $signature HMAC over token, address and timestamp.
     * @return array{ok: bool, header?: string, status?: string, error?: string}
     */
    public static function handle_callback( string $token, string $ie_ip, string $signature = '', int $timestamp = 0 ): array {
        $stored = InstallationScope::get_transient( self::CHALLENGE_TRANSIENT );

        if ( ! is_string( $stored ) || '' === $stored || ! hash_equals( $stored, $token ) ) {
            return [ 'ok' => false, 'error' => 'invalid_token' ];
        }

        if ( ! filter_var( $ie_ip, FILTER_VALIDATE_IP ) ) {
            return [ 'ok' => false, 'error' => 'invalid_ip' ];
        }

        // Nothing is consumed until the caller proves it holds the site secret.
        if ( ! self::signature_valid( $token, $ie_ip, $timestamp, $signature ) ) {
            $now = time();
            self::record_dispatch_state( 'invalid_signature', $now, $now + self::SEND_FAILURE_RETRY_TTL, false, 'invalid_signature' );
            return [ 'ok' => false, 'error' => 'invalid_signature' ];
        }

        InstallationScope::delete_transient( self::CHALLENGE_TRANSIENT );
        InstallationScope::delete_transient( self::CALLBACK_KEY_TRANSIENT );
        self::delete_shared( self::DISPATCH_LOCK_TRANSIENT );

        $match           = self::locate_ip( $ie_ip );
        $remote_addr     = IpDetector::get_server_value( 'REMOTE_ADDR' );
        $origin_restored = self::normalize_for_compare( $remote_addr ) === self::normalize_for_compare( $ie_ip );

        // Absent everywhere means REMOTE_ADDR is the edge, not the visitor.
        if ( null === $match && ! $origin_restored ) {
            self::delete_shared( self::RECOMMENDATION_TRANSIENT );
            $now = time();
            self::record_dispatch_state( 'origin_not_observed', $now, $now + self::PROBE_TTL, false, 'origin_not_observed' );
            return [ 'ok' => false, 'error' => 'origin_not_observed' ];
        }

        $recommendation = [
            'header'          => null !== $match ? $match['header'] : 'REMOTE_ADDR',
            'chain_index'     => null !== $match ? $match['chain_index'] : -1,
            'status'          => null !== $match ? 'proxy' : 'direct',
            'origin_restored' => $origin_restored,
            'ie_ip'           => $ie_ip,
            'remote_addr'     => $remote_addr,
            'detected_at'     => time(),
        ];

        self::write_shared( self::RECOMMENDATION_TRANSIENT, $recommendation, self::EVIDENCE_TTL );

        // Resolve after storing so the check covers the recommendation now in effect.
        IpDetector::reset_cache();
        $resolved = IpDetector::get_ip( true );
        IpDetector::reset_cache();

        $recommendation['resolved_ip']        = $resolved;
        $recommendation['resolves_correctly'] = self::normalize_for_compare( $resolved ) === self::normalize_for_compare( $ie_ip );
        $recommendation['settings_signature'] = IpDetector::get_readiness_signature();

        self::write_shared( self::RECOMMENDATION_TRANSIENT, $recommendation, self::EVIDENCE_TTL );

        $now   = time();
        $state = self::get_dispatch_state();
        self::record_dispatch_state(
            'completed',
            (int) ( $state['attempted_at'] ?? $now ),
            $now + self::PROBE_TTL,
            ! empty( $state['forced'] )
        );

        return [
            'ok'              => true,
            'header'          => $recommendation['header'],
            'status'          => $recommendation['status'],
            'origin_restored' => $recommendation['origin_restored'],
        ];
    }

    /**
     * Ask the public route for a probe. The callback key travels only in this TLS body,
     * so a leaked probe URL alone cannot forge a callback.
     *
     * @return array<string,mixed>|null Decoded response, or null when the call failed.
     */
    private static function post_public_init( string $probe_url ): ?array {
        $key = wp_generate_password( 64, false, false );
        InstallationScope::set_transient( self::CALLBACK_KEY_TRANSIENT, $key, self::TOKEN_TTL );

        $version  = defined( 'SITEFORT_VERSION' ) ? (string) SITEFORT_VERSION : 'dev';
        // Short: on hosts without fastcgi_finish_request the admin's request waits for this.
        $response = wp_safe_remote_post( SecureApi::public_cloud_url( self::PUBLIC_INIT_PATH ), [
            'timeout'     => 5,
            'redirection' => 0,
            'sslverify'   => true,
            'headers'     => [
                'Content-Type' => 'application/json',
                'Accept'       => 'application/json',
                'User-Agent'   => 'SiteFort/' . preg_replace( '/[^A-Za-z0-9._+-]/', '', $version ),
            ],
            'body'        => (string) wp_json_encode( [
                'probe_url'    => $probe_url,
                'callback_key' => $key,
            ] ),
        ] );

        if ( is_wp_error( $response ) ) {
            return null;
        }

        $body = json_decode( (string) wp_remote_retrieve_body( $response ), true );

        return is_array( $body ) ? $body : null;
    }

    private static function signature_valid( string $token, string $ie_ip, int $timestamp, string $signature ): bool {
        if ( '' === $signature || $timestamp <= 0 || abs( time() - $timestamp ) > self::SIGNATURE_SKEW ) {
            return false;
        }

        $key    = InstallationScope::get_transient( self::CALLBACK_KEY_TRANSIENT );
        $secret = is_string( $key ) && '' !== $key
            ? $key
            : (string) ( CloudSettings::get_all()['site_secret'] ?? '' );
        if ( '' === $secret ) {
            return false;
        }

        $expected = hash_hmac( 'sha256', $token . '|' . $ie_ip . '|' . $timestamp, $secret );

        return hash_equals( $expected, $signature );
    }

    /** @param array<string,mixed> $response */
    private static function resolve_retry_after( array $response ): int {
        $retry_after = (int) ( $response['retry_after'] ?? 0 );

        if ( $retry_after <= 0 ) {
            return self::PROBE_TTL;
        }

        return max( self::RETRY_AFTER_MIN, min( self::RETRY_AFTER_MAX, $retry_after ) );
    }

    /**
     * @param array<string,mixed>|null $readiness
     */
    private static function readiness_recommends_probe_refresh( ?array $readiness = null ): bool {
        if ( ! is_array( $readiness ) ) {
            $cached = InstallationScope::get_transient( IpDetector::READINESS_TRANSIENT );
            $readiness = is_array( $cached ) ? $cached : null;
        }

        return is_array( $readiness ) && ! empty( $readiness['probe_refresh_recommended'] );
    }

    /**
     * @return array<string,mixed>
     */
    private static function get_dispatch_state(): array {
        $state = InstallationScope::get_option( self::DISPATCH_STATE_OPTION, [] );

        return is_array( $state ) ? $state : [];
    }

    /**
     * @return array{status: string, in_flight: bool, attempted_at: int, next_check: int}
     */
    public static function get_dispatch_status(): array {
        $state     = self::get_dispatch_state();
        $status    = (string) ( $state['status'] ?? '' );
        $in_flight = false !== InstallationScope::get_transient( self::CHALLENGE_TRANSIENT )
            || self::dispatch_lock_active()
            || false !== self::read_shared( self::DISPATCH_LOCK_TRANSIENT );

        // Still dispatching past the token means the callback never arrived.
        if ( in_array( $status, [ 'dispatching', 'dispatched' ], true ) && ! $in_flight ) {
            $status = 'unreachable';
        }

        return [
            'status'       => $status,
            'in_flight'    => $in_flight,
            'attempted_at' => max( 0, (int) ( $state['attempted_at'] ?? 0 ) ),
            'next_check'   => max( 0, (int) ( $state['next_check'] ?? 0 ) ),
        ];
    }

    private static function record_dispatch_state( string $status, int $attempted_at, int $next_check, bool $forced, string $error = '' ): void {
        InstallationScope::update_option( self::NEXT_CHECK_OPTION, $next_check, false );
        InstallationScope::update_option(
            self::DISPATCH_STATE_OPTION,
            [
                'status' => sanitize_key( $status ),
                'attempted_at' => max( 0, $attempted_at ),
                'next_check' => max( 0, $next_check ),
                'forced' => $forced,
                'error' => sanitize_key( $error ),
            ],
            false
        );
    }

    /**
     * Header and chain position holding an address, counted from the right.
     *
     * @return array{header: string, chain_index: int}|null
     */
    private static function locate_ip( string $ip ): ?array {
        $normalized = self::normalize_for_compare( $ip );

        foreach ( IpDetector::PROXY_HEADERS as $header ) {
            $raw = IpDetector::get_server_value( $header );
            if ( '' === $raw ) {
                continue;
            }

            $candidates = self::extract_ips_from_header( $header, (string) $raw );

            // Only parseable addresses, so the index matches what the detector
            // counts when replaying it.
            $valid = [];
            foreach ( $candidates as $candidate ) {
                if ( false !== filter_var( $candidate, FILTER_VALIDATE_IP ) ) {
                    $valid[] = $candidate;
                }
            }

            $total = count( $valid );
            for ( $i = $total - 1; $i >= 0; $i-- ) {
                if ( self::normalize_for_compare( $valid[ $i ] ) === $normalized ) {
                    return [
                        'header'      => $header,
                        'chain_index' => $total - 1 - $i,
                    ];
                }
            }
        }

        return null;
    }

    /**
     * Extract IP addresses from a header value, handling both comma-separated
     * lists (X-Forwarded-For) and RFC 7239 structured syntax (Forwarded).
     *
     * @param string $header Header key (e.g. 'HTTP_FORWARDED').
     * @param string $raw    Raw header value.
     * @return string[] List of IP addresses found.
     */
    private static function extract_ips_from_header( string $header, string $raw ): array {
        if ( 'HTTP_FORWARDED' === $header ) {
            // RFC 7239: for="[2001:db8::1]", for=198.51.100.178
            if ( preg_match_all( '/for=["\']?\[?([a-f0-9.:]+)\]?["\']?/i', $raw, $m ) ) {
                return array_map( [ self::class, 'strip_port' ], $m[1] );
            }
            return [];
        }

        // Standard comma-separated list (X-Forwarded-For, etc.).
        $parts = array_map( 'trim', explode( ',', $raw ) );
        return array_map( [ self::class, 'strip_port' ], $parts );
    }

    /**
     * Strip port suffix from an IP string (handles IPv4:port and [IPv6]:port).
     */
    private static function strip_port( string $ip ): string {
        $ip = trim( $ip );
        if ( str_starts_with( $ip, '[' ) ) {
            $close = strpos( $ip, ']' );
            if ( $close !== false ) {
                return substr( $ip, 1, $close - 1 );
            }
        }
        if ( strpos( $ip, '.' ) !== false && substr_count( $ip, ':' ) === 1 ) {
            return explode( ':', $ip, 2 )[0];
        }
        return $ip;
    }

    /**
     * Normalize an IP for comparison: lowercase, expand IPv6-mapped-IPv4.
     */
    private static function normalize_for_compare( string $ip ): string {
        if ( '' === $ip ) {
            return '';
        }
        $packed = @inet_pton( $ip );
        if ( false !== $packed ) {
            $normalized = @inet_ntop( $packed );
            if ( $normalized ) {
                return strtolower( $normalized );
            }
        }
        return strtolower( $ip );
    }
}
