<?php
declare(strict_types=1);
namespace SiteFort\Modules\Scanner\Service;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Modules\Scanner\Repository\VerdictCacheRepository;
use SiteFort\Modules\Scanner\Security\VerdictReceipt;
use SiteFort\Modules\Cloud\Service\CloudSettings;
use SiteFort\Includes\InstallationScope;
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Authenticated scan-scoped freshness. Stored policy fields alone never enable reuse.
 *
 * Admission sets freshness. Newer intelligence seen mid-scan never fails the scan:
 * files resolved under evidence it does not cover go back through the live cloud check.
 */
final class ScanCachePolicy {
    private const LOCAL_SOURCE = 'signed_local_cache';
    private static $clock_anchor = null;
    private static function key( string $scan_id ): string { return 'sitefort_cache_policy_' . hash( 'sha256', $scan_id ); }
    private static function site_binding(): string { return hash( 'sha256', (string) ( CloudSettings::get_all()['site_token'] ?? '' ) ); }

    private static function file_states(): ?string {
        $table = InstallationScope::table_prefix() . 'sitefort_file_states';
        return SchemaInspector::table_exists( $table ) ? SchemaInspector::table_identifier( $table ) : null;
    }

    /** Durable file-state markers survive eviction of optional policy/stat transients. */
    public static function has_local_hits( string $scan_id ): bool {
        global $wpdb;
        $table = self::file_states();
        if ( ! $table ) { return false; }
        // SchemaInspector validates and quotes the identifier; %i requires WordPress 6.2 (we support 6.0).
        // phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Fresh scan state cannot use an object-cache result; all values are bound below.
        $hit = $wpdb->get_var( $wpdb->prepare(
            "SELECT 1 FROM {$table} WHERE scan_id=%s AND state IN ('verified','safe')
             AND JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(scan_result),scan_result,'{}'),'$.source'))=%s LIMIT 1",
            $scan_id, self::LOCAL_SOURCE
        ) );
        // phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        // An unreadable state table must not skip the pre-publication check.
        return $wpdb->last_error !== '' || ! empty( $hit );
    }

    /**
     * Send files resolved under other evidence back to the live cloud check. Requeued
     * files are never resolved locally again, so each file is rechecked at most once.
     */
    private static function revalidate( string $scan_id, string $epoch, string $signature, bool $all ): int {
        global $wpdb;
        $table = self::file_states();
        if ( ! $table ) { return -1; }
        // SchemaInspector validates and quotes the identifier; retain WordPress 6.0 compatibility.
        // phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic scan-state mutation; all values are bound below.
        $updated = $wpdb->query( $wpdb->prepare(
            "UPDATE {$table} SET state='hash_complete', hash_status=NULL, scanned_with_signature=NULL, scan_result=NULL,
                error_code=NULL, error_message=NULL, available_at=0, updated_at=%d
             WHERE scan_id=%s AND state IN ('verified','safe')
             AND JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(scan_result),scan_result,'{}'),'$.source'))=%s
             AND (%d=1 OR NOT (JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(scan_result),scan_result,'{}'),'$.cache_epoch')) <=> %s)
                OR (state='safe' AND NOT (JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(scan_result),scan_result,'{}'),'$.cache_signature')) <=> %s)))",
            time(), $scan_id, self::LOCAL_SOURCE, $all ? 1 : 0, $epoch, $signature
        ) );
        // phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        if ( false === $updated || $wpdb->last_error !== '' ) {
            self::suspend( $scan_id );
            self::record( $scan_id, [ 'revalidation_database_error' => 1 ] );
            return -1;
        }
        $updated = (int) $updated;
        self::record( $scan_id, [ 'revalidated' => $updated ] );
        return $updated;
    }

    public static function accept( string $scan_id, $encoded, string $nonce ): bool {
        $policy = is_string( $encoded ) ? VerdictReceipt::verify( $encoded ) : null;
        if ( ! $policy || $policy['scope'] !== VerdictReceipt::POLICY || $policy['scan_id'] !== $scan_id || ! hash_equals( $nonce, $policy['nonce'] ) || ! hash_equals( self::site_binding(), $policy['site'] ) || abs( time() - $policy['issued_at'] ) > 300 ) {
            // An unverifiable answer teaches nothing new: stop local reuse, keep admission freshness.
            self::suspend( $scan_id );
            self::record( $scan_id, [ 'policy_unavailable' => 1 ] );
            return false;
        }
        $previous = self::latest( $scan_id );
        InstallationScope::set_transient( self::key( $scan_id ), [ 'receipt' => $encoded, 'nonce' => $nonce ], DAY_IN_SECONDS );
        VerdictCacheRepository::remember_epoch( $policy['epoch'] );
        // Admission has no prior policy and no hits; an evicted one is covered by the finalize sweep.
        $changed = $previous && ( $previous['epoch'] !== $policy['epoch'] || $previous['signature_version'] !== $policy['signature_version'] || $previous['mode'] !== $policy['mode'] );
        if ( $changed ) {
            self::revalidate( $scan_id, $policy['epoch'], $policy['signature_version'], $policy['mode'] !== 'enforce' );
        }
        return true;
    }

    /** Usable policy for new local reuse, or null. */
    public static function get( string $scan_id ): ?array {
        $now = microtime( true ); $monotonic = hrtime( true ) / 1000000000;
        if ( self::$clock_anchor === null ) { self::$clock_anchor = [ $now, $monotonic ]; }
        if ( abs( ( $now - self::$clock_anchor[0] ) - ( $monotonic - self::$clock_anchor[1] ) ) > 5 ) { return null; }
        $stored = InstallationScope::get_transient( self::key( $scan_id ) );
        if ( ! is_array( $stored ) || ! empty( $stored['suspended'] ) ) { return null; }
        return self::verified( $scan_id, $stored, true );
    }

    /** Most recently accepted policy, even if expired or suspended. Used only to decide what to recheck. */
    private static function latest( string $scan_id ): ?array {
        $stored = InstallationScope::get_transient( self::key( $scan_id ) );
        return is_array( $stored ) ? self::verified( $scan_id, $stored, false ) : null;
    }

    private static function verified( string $scan_id, array $stored, bool $check_time ): ?array {
        $policy = VerdictReceipt::verify( (string) ( $stored['receipt'] ?? '' ), null, null, $check_time );
        if ( ! $policy || $policy['scope'] !== VerdictReceipt::POLICY || $policy['scan_id'] !== $scan_id || ! hash_equals( self::site_binding(), $policy['site'] ) || ! hash_equals( (string) ( $stored['nonce'] ?? '' ), $policy['nonce'] ) ) { return null; }
        return $policy;
    }

    private static function suspend( string $scan_id ): void {
        $stored = InstallationScope::get_transient( self::key( $scan_id ) );
        if ( is_array( $stored ) && empty( $stored['suspended'] ) ) {
            InstallationScope::set_transient( self::key( $scan_id ), [ 'suspended' => true ] + $stored, DAY_IN_SECONDS );
        }
    }

    /** Live responses can reveal newer intelligence first. Their results stay valid; older local hits get rechecked. */
    public static function check_versions( string $scan_id, array $response ): void {
        $policy = self::get( $scan_id );
        if ( ! $policy ) { return; }
        if ( ! empty( $response['cache_unavailable'] ) ) {
            self::record( $scan_id, [ 'cache_unavailable' => 1 ] );
            return;
        }
        $epoch = (string) ( $response['hash_cache_epoch'] ?? '' );
        $signature = (string) ( $response['signature_version'] ?? '' );
        $epoch = $epoch !== '' ? $epoch : $policy['epoch'];
        $signature = $signature !== '' ? $signature : $policy['signature_version'];
        if ( $epoch === $policy['epoch'] && $signature === $policy['signature_version'] ) { return; }
        // Reuse resumes once a signed policy for the new versions arrives with the next heartbeat.
        self::suspend( $scan_id );
        self::record( $scan_id, [ 'policy_changed' => 1 ] );
        self::revalidate( $scan_id, $epoch, $signature, false );
    }

    /**
     * Before publishing, confirm local hits against the newest policy. An unreachable
     * Intel keeps admission-time freshness; a newer policy requeues what it does not cover.
     */
    public static function revalidate_before_finalize( string $scan_id ): bool {
        if ( ! self::has_local_hits( $scan_id ) ) { return true; }
        \SiteFort\Modules\Scanner\Queue\ScanWorker::heartbeat_admission_session( $scan_id, true );
        $latest = self::latest( $scan_id );
        if ( $latest ) {
            // Also catches hits applied by a worker that still held the previous policy.
            return self::revalidate( $scan_id, $latest['epoch'], $latest['signature_version'], $latest['mode'] !== 'enforce' ) >= 0;
        }
        return true;
    }

    public static function stats( string $scan_id ): array {
        $stats = InstallationScope::get_transient( 'sitefort_cache_stats_' . hash( 'sha256', $scan_id ) );
        return is_array( $stats ) ? $stats : [];
    }
    public static function record( string $scan_id, array $counts, string $prefix = '' ): void {
        $counts = array_filter( array_map( 'intval', $counts ), static function ( int $count ): bool { return $count > 0; } );
        if ( ! $counts ) { return; }
        $stats = self::stats( $scan_id );
        foreach ( $counts as $reason => $count ) { $stats[ $prefix . $reason ] = (int) ( $stats[ $prefix . $reason ] ?? 0 ) + $count; }
        InstallationScope::set_transient( 'sitefort_cache_stats_' . hash( 'sha256', $scan_id ), $stats, 7 * DAY_IN_SECONDS );
    }
    public static function forget( string $scan_id ): void { InstallationScope::delete_transient( self::key( $scan_id ) ); }
}
