<?php
declare(strict_types=1);
namespace SiteFort\Modules\Scanner\Service;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Modules\Scanner\Repository\IssueRepository;
use SiteFort\Modules\Scanner\Repository\VerdictCacheRepository;
use SiteFort\Modules\Scanner\Security\VerdictReceipt;
use SiteFort\Modules\Cloud\Service\CloudSettings;
use SiteFort\Includes\InstallationScope;
if ( ! defined( 'ABSPATH' ) ) { exit; }

final class ScanCachePolicy {
    private const LOCAL_SOURCE = 'signed_local_cache';
    private const DB_BATCH_SIZE = 250;
    private static $clock_anchor = null;
    private static $last_error = '';
    private static function key( string $scan_id ): string { return 'sitefort_cache_policy_' . hash( 'sha256', $scan_id ); }
    private static function site_binding(): string { return hash( 'sha256', (string) ( CloudSettings::get_all()['site_token'] ?? '' ) ); }

    private static function file_states(): ?string {
        $table = InstallationScope::table_prefix() . 'sitefort_file_states';
        return SchemaInspector::table_exists( $table ) ? SchemaInspector::table_identifier( $table ) : null;
    }

    /** Durable markers survive policy transient eviction. */
    public static function has_local_hits( string $scan_id ): bool {
        global $wpdb;
        $table = self::file_states();
        if ( ! $table ) { return false; }
        $after = 0;

        do {
            // phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Fresh scan state cannot use an object-cache result; the identifier is validated and all values are bound below.
            $prepared = $wpdb->prepare(
                "SELECT id, scan_result FROM {$table}
                 WHERE scan_id=%s AND state IN ('verified','safe') AND scan_result LIKE %s AND id>%d
                 ORDER BY id ASC LIMIT %d",
                $scan_id,
                self::local_source_pattern(),
                $after,
                self::DB_BATCH_SIZE
            );
            $rows = is_string( $prepared ) ? $wpdb->get_results( $prepared, ARRAY_A ) : null;
            // phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
            // An unreadable state table must not skip the pre-publication check.
            if ( ! is_array( $rows ) || $wpdb->last_error !== '' ) { return true; }

            foreach ( $rows as $row ) {
                $after = max( $after, (int) ( $row['id'] ?? 0 ) );
                if ( IssueRepository::json_text_field( $row['scan_result'] ?? null, 'source' ) === self::LOCAL_SOURCE ) {
                    return true;
                }
            }
        } while ( count( $rows ) === self::DB_BATCH_SIZE );

        return false;
    }

    /** Requeued files bypass local reuse. */
    private static function revalidate( string $scan_id, string $epoch, string $signature, bool $all ): int {
        global $wpdb;
        self::$last_error = '';
        $table = self::file_states();
        if ( ! $table ) { return -1; }
        $after = 0;
        $updated_total = 0;

        do {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Transaction control.
            if ( false === $wpdb->query( 'START TRANSACTION' ) ) {
                return self::revalidation_error( $scan_id, (string) $wpdb->last_error );
            }

            // phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic scan-state mutation; the identifier is validated and all values are bound below.
            $prepared = $wpdb->prepare(
                "SELECT id, state, scan_result FROM {$table}
                 WHERE scan_id=%s AND state IN ('verified','safe') AND scan_result LIKE %s AND id>%d
                 ORDER BY id ASC LIMIT %d FOR UPDATE",
                $scan_id,
                self::local_source_pattern(),
                $after,
                self::DB_BATCH_SIZE
            );
            $rows = is_string( $prepared ) ? $wpdb->get_results( $prepared, ARRAY_A ) : null;
            // phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
            if ( ! is_array( $rows ) || $wpdb->last_error !== '' ) {
                $error = (string) $wpdb->last_error;
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Transaction control.
                $wpdb->query( 'ROLLBACK' );
                return self::revalidation_error( $scan_id, $error );
            }

            $ids = [];
            foreach ( $rows as $row ) {
                $after = max( $after, (int) ( $row['id'] ?? 0 ) );
                if ( IssueRepository::json_text_field( $row['scan_result'] ?? null, 'source' ) !== self::LOCAL_SOURCE ) {
                    continue;
                }

                $epoch_changed = IssueRepository::json_text_field( $row['scan_result'] ?? null, 'cache_epoch' ) !== $epoch;
                $signature_changed = 'safe' === (string) ( $row['state'] ?? '' )
                    && IssueRepository::json_text_field( $row['scan_result'] ?? null, 'cache_signature' ) !== $signature;
                if ( $all || $epoch_changed || $signature_changed ) {
                    $ids[] = (int) $row['id'];
                }
            }

            if ( $ids ) {
                $placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
                $params = array_merge( [ time(), $scan_id ], $ids );
                // phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- The row IDs came from the locked plugin-owned table; all values are bound.
                $prepared_update = $wpdb->prepare(
                    "UPDATE {$table} SET state='hash_complete', hash_status=NULL, scanned_with_signature=NULL, scan_result=NULL,
                        error_code=NULL, error_message=NULL, available_at=0, updated_at=%d
                     WHERE scan_id=%s AND state IN ('verified','safe') AND id IN ({$placeholders})",
                    ...$params
                );
                $updated = is_string( $prepared_update ) ? $wpdb->query( $prepared_update ) : false;
                // phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
                if ( false === $updated || $wpdb->last_error !== '' || (int) $updated !== count( $ids ) ) {
                    $error = (string) $wpdb->last_error;
                    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Transaction control.
                    $wpdb->query( 'ROLLBACK' );
                    return self::revalidation_error( $scan_id, $error ?: 'Cached result rows changed during revalidation.' );
                }
                $updated_total += (int) $updated;
            }

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Transaction control.
            if ( false === $wpdb->query( 'COMMIT' ) ) {
                $error = (string) $wpdb->last_error;
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Transaction control.
                $wpdb->query( 'ROLLBACK' );
                return self::revalidation_error( $scan_id, $error );
            }
        } while ( count( $rows ) === self::DB_BATCH_SIZE );

        return $updated_total;
    }

    // Narrows rows to HashService's encoded marker; the decoded field stays authoritative.
    private static function local_source_pattern(): string {
        global $wpdb;
        return '%' . $wpdb->esc_like( '"source":"' . self::LOCAL_SOURCE . '"' ) . '%';
    }

    private static function revalidation_error( string $scan_id, string $error ): int {
        self::$last_error = substr( $error !== '' ? $error : 'Database operation failed during cached result revalidation.', 0, 300 );
        self::suspend( $scan_id );
        return -1;
    }

    public static function last_error(): string { return self::$last_error; }

    public static function accept( string $scan_id, $encoded, string $nonce ): bool {
        $policy = is_string( $encoded ) ? VerdictReceipt::verify( $encoded ) : null;
        if ( ! $policy || $policy['scope'] !== VerdictReceipt::POLICY || $policy['scan_id'] !== $scan_id || ! hash_equals( $nonce, $policy['nonce'] ) || ! hash_equals( self::site_binding(), $policy['site'] ) || abs( time() - $policy['issued_at'] ) > 300 ) {
            // Stop local reuse; admission freshness still holds.
            self::suspend( $scan_id );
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

    /** Requeue local hits when a live response reports newer intelligence. */
    public static function check_versions( string $scan_id, array $response ): void {
        if ( ! empty( $response['cache_unavailable'] ) ) { return; }
        $policy = self::get( $scan_id );
        if ( ! $policy ) { return; }
        $epoch = (string) ( $response['hash_cache_epoch'] ?? '' );
        $signature = (string) ( $response['signature_version'] ?? '' );
        $epoch = $epoch !== '' ? $epoch : $policy['epoch'];
        $signature = $signature !== '' ? $signature : $policy['signature_version'];
        if ( $epoch === $policy['epoch'] && $signature === $policy['signature_version'] ) { return; }
        // Reuse resumes once a signed policy for the new versions arrives with the next heartbeat.
        self::suspend( $scan_id );
        self::revalidate( $scan_id, $epoch, $signature, false );
    }

    /** Without a reachable Intel, admission-time freshness stands. */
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

    public static function forget( string $scan_id ): void { InstallationScope::delete_transient( self::key( $scan_id ) ); }
}
