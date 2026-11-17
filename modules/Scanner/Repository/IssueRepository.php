<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Repository;

use SiteFort\Modules\Scanner\Service\IssueType;
use SiteFort\Modules\Scanner\Service\DomainScanState;
use SiteFort\Modules\Scanner\Service\FindingFingerprint;
use SiteFort\Modules\Scanner\Service\ScanStatusService;
use SiteFort\Modules\Scanner\Schema\IssueStoreSchema;
use SiteFort\Core\Database\MigrationManager;
use SiteFort\Modules\Scanner\Repository\IssueDisplayContractBuilder;
use SiteFort\Modules\Scanner\Repository\IssueUIGroupingService;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Persists scanner findings and issue display state.
 */
class IssueRepository {

    private const STALE_CLEANUP_BATCH_SIZE = 250;

    /**
     * Ensure database tables exist.
     */
    public static function ensure_tables() {
        return IssueStoreSchema::ensure();
    }

    /**
     * Generate a stable issue hash.
     *
     * @param string $type Issue type.
     * @param string $stable_key Stable identifier.
     * @return string 64-character hex hash.
     */
    public static function generateHash( $type, $stable_key ) {
        $input = strtolower( $type ) . ':' . $stable_key;
        return hash( 'sha256', $input );
    }

    public static function verified_reputation_hashes( array $state, array $keys ): array {
        $hashes = [];
        foreach ( $keys as $key ) {
            if ( ! in_array( $key, [ 'domain_blacklist', 'ip_dnsbl' ], true ) ) { continue; }
            $hashes[] = self::generateHash( 'blocklist', $key );
            $field = $key === 'domain_blacklist' ? 'domain' : 'ip';
            $subject = $state[$key === 'domain_blacklist' ? 'site_host' : 'site_ip'] ?? '';
            if ( ! is_string( $subject ) || $subject === '' ) { continue; }
            $normalized = FindingFingerprint::apply( [ 'type' => 'blocklist', 'data' => [ $field => $subject ] ] );
            if ( isset( $normalized['hash'] ) ) { $hashes[] = $normalized['hash']; }
        }
        return array_values( array_unique( $hashes ) );
    }

    /**
     * Create a scan run record.
     */
    public static function createScanRun( $scan_id, $config, $started_at ) {
        if ( ! MigrationManager::ensure_module_current( 'scanner_issue_store', 'scanner-start' ) ) {
            return false;
        }

        global $wpdb;
        $table = InstallationScope::table_prefix() . 'sitefort_scan_runs';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Scan run insert.
        return $wpdb->insert( $table, [
            'scan_id'    => $scan_id,
            'config'     => wp_json_encode( $config ),
            'started_at' => $started_at
        ] );
    }

    /**
     * Stage an issue finding (Write to Instances/Staging).
     * Does NOT update the main active issues table.
     *
     * @param array $issue Issue data
     */
    public static function stage( $issue ) {
        if ( ! MigrationManager::ensure_module_current( 'scanner_issue_store', 'scanner-write' ) ) {
            return false;
        }

        $issue = FindingFingerprint::apply( is_array( $issue ) ? $issue : [] );
        global $wpdb;
        $table = InstallationScope::table_prefix() . 'sitefort_issue_instances';

        $hash = $issue['hash'] ?? '';
        if ( empty( $hash ) ) return false;
        $scan_run_id = isset( $issue['scan_id'] ) ? (string) $issue['scan_id'] : 'unknown';

        $data = [
            'issue_hash'        => $hash,
            'legacy_issue_hash' => $issue['legacy_issue_hash'] ?? null,
            'identity_version'  => max( 1, (int) ( $issue['identity_version'] ?? 1 ) ),
            'scan_run_id'       => $scan_run_id,
            'type'        => $issue['type'] ?? 'unknown',
            'severity'    => $issue['severity'] ?? 'medium',
            'status'      => $issue['status'] ?? 'unknown',
            'file_path'   => $issue['file'] ?? $issue['file_path'] ?? null,
            'message'     => $issue['message'] ?? null,
            'evidence'    => isset( $issue['data'] ) ? wp_json_encode( $issue['data'] ) : null,
            'created_at'  => time()
        ];

        $existing = self::get_row_prepared(
            "SELECT * FROM " . self::table_identifier( $table ) . " WHERE issue_hash = %s AND scan_run_id = %s ORDER BY id DESC LIMIT 1",
            $hash,
            $scan_run_id
        );

        if ( is_array( $existing ) ) {
            $merged = self::merge_staged_issue_payload( $existing, $issue );

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Staged issue update keeps one mutable row per hash within a scan run.
            return false !== $wpdb->update(
                $table,
                [
                    'legacy_issue_hash' => $merged['legacy_issue_hash'] ?? $data['legacy_issue_hash'] ?? $existing['legacy_issue_hash'] ?? null,
                    'identity_version'  => max( 1, (int) ( $existing['identity_version'] ?? 1 ), (int) ( $merged['identity_version'] ?? $data['identity_version'] ) ),
                    'type'      => $merged['type'] ?? $data['type'],
                    'severity'  => $merged['severity'] ?? $data['severity'],
                    'status'    => $merged['status'] ?? $data['status'],
                    'file_path' => $merged['file'] ?? $merged['file_path'] ?? $data['file_path'],
                    'message'   => $merged['message'] ?? $data['message'],
                    'evidence'  => isset( $merged['data'] ) ? wp_json_encode( $merged['data'] ) : $data['evidence'],
                ],
                [ 'id' => (int) $existing['id'] ],
                [ '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s' ],
                [ '%d' ]
            );
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Staged issue insert.
        return $wpdb->insert( $table, $data );
    }

    /**
     * Merge a repeated staged finding for the same scan/hash into one canonical row.
     *
     * @param array $existing_row
     * @param array $incoming_issue
     * @return array
     */
    private static function merge_staged_issue_payload( array $existing_row, array $incoming_issue ): array {
        $existing_data = [];
        if ( isset( $existing_row['evidence'] ) && is_string( $existing_row['evidence'] ) && $existing_row['evidence'] !== '' ) {
            $decoded = json_decode( $existing_row['evidence'], true );
            if ( is_array( $decoded ) ) {
                $existing_data = $decoded;
            }
        }

        $existing_issue = [
            'type'     => (string) ( $existing_row['type'] ?? 'unknown' ),
            'severity' => (string) ( $existing_row['severity'] ?? 'medium' ),
            'status'   => (string) ( $existing_row['status'] ?? 'unknown' ),
            'file'     => $existing_row['file_path'] ?? null,
            'message'  => $existing_row['message'] ?? null,
            'data'     => $existing_data,
        ];

        if ( ( $existing_issue['type'] ?? '' ) !== 'user' || ( $incoming_issue['type'] ?? '' ) !== 'user' ) {
            return $incoming_issue;
        }

        $preferred = self::select_preferred_user_issue( $existing_issue, $incoming_issue );
        $secondary = $preferred === $existing_issue ? $incoming_issue : $existing_issue;
        $preferred_data = isset( $preferred['data'] ) && is_array( $preferred['data'] ) ? $preferred['data'] : [];
        $secondary_data = isset( $secondary['data'] ) && is_array( $secondary['data'] ) ? $secondary['data'] : [];

        $preferred['data'] = self::merge_user_issue_data( $preferred_data, $secondary_data );
        return $preferred;
    }

    /**
     * Choose the stronger user-account issue when multiple detectors hit the same account.
     *
     * @param array $first
     * @param array $second
     * @return array
     */
    private static function select_preferred_user_issue( array $first, array $second ): array {
        $severity_rank = [
            'low'      => 0,
            'medium'   => 1,
            'high'     => 2,
            'critical' => 3,
        ];
        $reason_rank = [
            'privileged_creation_event_anomaly'    => 1000,
            'hidden_privileged_user'               => 900,
            'shadow_manage_capability'             => 850,
            'pattern_and_meta'                     => 800,
            'missing_meta'                         => 780,
            'malformed_privileged_capability_meta' => 750,
            'inconsistent_privileged_user_level'   => 730,
            'weak_password'                        => 720,
            'pattern_match'                        => 700,
        ];

        $first_reason = sanitize_key( (string) ( $first['data']['reason'] ?? '' ) );
        $second_reason = sanitize_key( (string) ( $second['data']['reason'] ?? '' ) );
        $first_score = ( $severity_rank[ strtolower( (string) ( $first['severity'] ?? 'low' ) ) ] ?? -1 ) * 10000
            + ( $reason_rank[ $first_reason ] ?? 0 );
        $second_score = ( $severity_rank[ strtolower( (string) ( $second['severity'] ?? 'low' ) ) ] ?? -1 ) * 10000
            + ( $reason_rank[ $second_reason ] ?? 0 );

        return $first_score >= $second_score ? $first : $second;
    }

    /**
     * Merge supplemental user-account context from multiple detectors.
     *
     * @param array $primary
     * @param array $secondary
     * @return array
     */
    private static function merge_user_issue_data( array $primary, array $secondary ): array {
        $merged = $primary;

        foreach ( [ 'user_id', 'user_login', 'user_email', 'blog_id', 'registered', 'expected_user_level', 'actual_user_level' ] as $key ) {
            if ( ! isset( $merged[ $key ] ) || $merged[ $key ] === '' || $merged[ $key ] === null ) {
                if ( isset( $secondary[ $key ] ) && $secondary[ $key ] !== '' && $secondary[ $key ] !== null ) {
                    $merged[ $key ] = $secondary[ $key ];
                }
            }
        }

        foreach ( [ 'roles', 'direct_caps', 'privilege_sources', 'missing_profile_meta', 'related_reasons', 'suppressed_reasons' ] as $list_key ) {
            $merged[ $list_key ] = self::merge_string_lists( $primary[ $list_key ] ?? [], $secondary[ $list_key ] ?? [] );
        }

        $primary_reason = sanitize_key( (string) ( $primary['reason'] ?? '' ) );
        $secondary_reason = sanitize_key( (string) ( $secondary['reason'] ?? '' ) );
        $merged['related_reasons'] = self::merge_string_lists(
            $merged['related_reasons'] ?? [],
            array_filter( [ $primary_reason, $secondary_reason ] )
        );
        $merged['suppressed_reasons'] = self::merge_string_lists(
            $merged['suppressed_reasons'] ?? [],
            array_filter( [ $secondary_reason ] )
        );

        $primary_evidence = isset( $primary['evidence'] ) && is_array( $primary['evidence'] ) ? $primary['evidence'] : [];
        $secondary_evidence = isset( $secondary['evidence'] ) && is_array( $secondary['evidence'] ) ? $secondary['evidence'] : [];
        $merged['evidence'] = self::merge_user_issue_evidence( $primary_evidence, $secondary_evidence );

        if ( empty( $merged['event'] ) && ! empty( $secondary['event'] ) ) {
            $merged['event'] = $secondary['event'];
        }

        return $merged;
    }

    /**
     * Merge nested evidence arrays for user-account findings.
     *
     * @param array $primary
     * @param array $secondary
     * @return array
     */
    private static function merge_user_issue_evidence( array $primary, array $secondary ): array {
        $merged = $primary;

        foreach ( $secondary as $key => $value ) {
            if ( ! array_key_exists( $key, $merged ) || $merged[ $key ] === '' || $merged[ $key ] === null ) {
                $merged[ $key ] = $value;
                continue;
            }

            if ( is_array( $merged[ $key ] ) && is_array( $value ) ) {
                $merged[ $key ] = self::merge_string_lists( $merged[ $key ], $value );
            }
        }

        return $merged;
    }

    /**
     * Merge string lists while preserving input order.
     *
     * @param mixed $first
     * @param mixed $second
     * @return array<int,string>
     */
    private static function merge_string_lists( $first, $second ): array {
        $values = [];
        foreach ( [ $first, $second ] as $list ) {
            if ( ! is_array( $list ) ) {
                continue;
            }

            foreach ( $list as $item ) {
                if ( ! is_string( $item ) ) {
                    continue;
                }

                $candidate = trim( $item );
                if ( $candidate === '' || in_array( $candidate, $values, true ) ) {
                    continue;
                }

                $values[] = $candidate;
            }
        }

        return $values;
    }

    /**
     * Commit a staged scan to the main issues table.
     *
     * @param string $scan_id
     */
    public static function commit( $scan_id, bool $manage_transaction = true ) {
        if ( ! MigrationManager::ensure_module_current( 'scanner_issue_store', 'scanner-write' ) ) {
            return false;
        }

        global $wpdb;
        $t_issues = InstallationScope::table_prefix() . 'sitefort_issues';
        $t_instances = InstallationScope::table_prefix() . 'sitefort_issue_instances';
        $t_ignored = InstallationScope::table_prefix() . 'sitefort_ignored_issues';
        $issues_identifier = self::table_identifier( $t_issues );
        $instances_identifier = self::table_identifier( $t_instances );
        $ignored_identifier = self::table_identifier( $t_ignored );

        // Count staged instances before committing (for validation).
        $staged_count = (int) self::get_var_prepared(
            "SELECT COUNT(*) FROM {$instances_identifier} WHERE scan_run_id = %s",
            $scan_id
        );

        if ( $staged_count === 0 ) {
            return 0;
        }

        if ( $manage_transaction && false === $wpdb->query( 'START TRANSACTION' ) ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
            return false;
        }

        if ( ! IgnoredIssueRepository::promote_legacy_aliases_for_scan( (string) $scan_id ) ) {
            if ( $manage_transaction ) {
                $wpdb->query( 'ROLLBACK' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
            }
            sitefort_log( '[SiteFort] Unable to migrate legacy suppression aliases for scan ' . sanitize_text_field( (string) $scan_id ) );
            return false;
        }

        // Upsert staged instances into the active issues table.

        $sql = "INSERT INTO {$issues_identifier}
                (issue_hash, legacy_issue_hash, identity_version, scan_id, type, severity, status, file_path, message, data, is_ignored, created_at, updated_at, first_seen_at, last_seen_at, resolved_at)
                SELECT
                    staged.issue_hash,
                    staged.legacy_issue_hash,
                    staged.identity_version,
                    staged.scan_run_id,
                    staged.type,
                    staged.severity,
                    staged.status,
                    staged.file_path,
                    staged.message,
                    staged.evidence,
                    CASE WHEN current_ignored.issue_hash IS NULL THEN 0 ELSE 1 END,
                    staged.created_at,
                    staged.created_at,
                    staged.created_at, -- first_seen default
                    staged.created_at, -- last_seen default
                    0 -- resolved_at
                FROM {$instances_identifier} staged
                LEFT JOIN {$ignored_identifier} current_ignored
                    ON current_ignored.issue_hash = staged.issue_hash
                WHERE staged.scan_run_id = %s
                ON DUPLICATE KEY UPDATE
                    legacy_issue_hash = COALESCE(VALUES(legacy_issue_hash), {$issues_identifier}.legacy_issue_hash),
                    identity_version = GREATEST(VALUES(identity_version), {$issues_identifier}.identity_version),
                    scan_id = VALUES(scan_id),
                    is_ignored = VALUES(is_ignored),
                    last_seen_at = VALUES(last_seen_at),
                    updated_at = VALUES(updated_at),
                    resolved_at = 0, -- Mark Active
                    -- Update metadata in case it changed
                    type = VALUES(type),
                    severity = VALUES(severity),
                    status = VALUES(status),
                    message = CASE
                        WHEN VALUES(type) = 'content'
                            AND {$issues_identifier}.message IS NOT NULL
                            AND {$issues_identifier}.message <> ''
                            AND CHAR_LENGTH({$issues_identifier}.message) <= 120
                        THEN {$issues_identifier}.message
                        ELSE VALUES(message)
                    END,
                    data = VALUES(data)";

        $result = self::query_prepared( $sql, $scan_id );

        if ( $result === false ) {
            if ( $manage_transaction ) {
                $wpdb->query( 'ROLLBACK' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
            }
            sitefort_log( sprintf(
                '[SiteFort] IssueRepository::commit() SQL FAILED for scan_id=%s. staged=%d, error=%s',
                $scan_id,
                $staged_count,
                $wpdb->last_error
            ) );
            return false;
        }

        if ( $manage_transaction && false === $wpdb->query( 'COMMIT' ) ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
            $wpdb->query( 'ROLLBACK' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
            return false;
        }

        return $result;
    }

    /**
     * Normalize file-skipped preservation options for stale cleanup.
     *
     * @param array<int,string> $safe_types Current publish type scope.
     * @param array             $options    Publish options.
     * @return array{types:array<int,string>,skip_reasons:array<int,string>}
     */
    private static function normalize_skipped_file_preservation_options( array $safe_types, array $options ): array {
        $raw = is_array( $options['preserve_skipped_file_findings'] ?? null )
            ? $options['preserve_skipped_file_findings']
            : [];

        $types = array_values(
            array_unique(
                array_filter(
                    (array) ( $raw['types'] ?? [] ),
                    static function ( $type ): bool {
                        return is_string( $type ) && preg_match( '/^[a-z_]+$/', $type );
                    }
                )
            )
        );

        if ( ! empty( $safe_types ) ) {
            $types = array_values( array_intersect( $types, $safe_types ) );
        }

        $skip_reasons = array_values(
            array_unique(
                array_filter(
                    (array) ( $raw['skip_reasons'] ?? [] ),
                    static function ( $reason ): bool {
                        return is_string( $reason ) && preg_match( '/^[a-z0-9_]+$/', $reason );
                    }
                )
            )
        );

        return [
            'types'        => $types,
            'skip_reasons' => $skip_reasons,
        ];
    }

    private static function delete_stale_issues(
        string $scan_id,
        string $where,
        array $params
    ): bool {
        $issues_identifier = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_issues' );
        $file_states_identifier = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_file_states' );
        $issue_alias = 'active_issues';
        $after = 0;

        do {
            $batch_params = array_merge( $params, [ $after, self::STALE_CLEANUP_BATCH_SIZE ] );
            $rows = self::get_results_prepared_checked(
                "SELECT {$issue_alias}.id, {$issue_alias}.type, {$issue_alias}.data
                 FROM {$issues_identifier} {$issue_alias}
                 WHERE {$where} AND {$issue_alias}.id > %d
                 ORDER BY {$issue_alias}.id ASC
                 LIMIT %d FOR UPDATE",
                ...$batch_params
            );
            if ( null === $rows ) {
                return false;
            }
            if ( ! $rows ) {
                return true;
            }

            $issue_ids = [];
            foreach ( $rows as $row ) {
                $issue_id = (int) ( $row['id'] ?? 0 );
                if ( $issue_id > 0 ) {
                    $issue_ids[] = $issue_id;
                    $after = max( $after, $issue_id );
                }
            }
            if ( ! $issue_ids ) {
                return false;
            }

            $id_placeholders = implode( ',', array_fill( 0, count( $issue_ids ), '%d' ) );
            $state_params = array_merge( [ $scan_id ], $issue_ids );
            $state_rows = self::get_results_prepared_checked(
                "SELECT {$issue_alias}.id AS issue_id, file_state.scan_result,
                        file_state.component_version, file_state.component_locale
                 FROM {$issues_identifier} {$issue_alias}
                 INNER JOIN {$file_states_identifier} file_state
                    ON file_state.file_path = {$issue_alias}.file_path
                    AND file_state.scan_id = %s
                 WHERE {$issue_alias}.id IN ({$id_placeholders})",
                ...$state_params
            );
            if ( null === $state_rows ) {
                return false;
            }

            $states_by_issue = [];
            foreach ( $state_rows as $state_row ) {
                $issue_id = (int) ( $state_row['issue_id'] ?? 0 );
                if ( $issue_id > 0 ) {
                    $states_by_issue[ $issue_id ][] = $state_row;
                }
            }

            $delete_ids = [];
            foreach ( $rows as $row ) {
                $issue_id = (int) ( $row['id'] ?? 0 );
                if ( $issue_id > 0 && ! self::preserve_stale_issue( $row, $states_by_issue[ $issue_id ] ?? [] ) ) {
                    $delete_ids[] = $issue_id;
                }
            }

            if ( $delete_ids ) {
                $delete_placeholders = implode( ',', array_fill( 0, count( $delete_ids ), '%d' ) );
                $delete_params = array_merge( $delete_ids, [ $scan_id ] );
                $deleted = self::query_prepared(
                    "DELETE FROM {$issues_identifier}
                     WHERE id IN ({$delete_placeholders})
                     AND resolved_at = 0
                     AND (scan_id != %s OR scan_id IS NULL)",
                    ...$delete_params
                );
                if ( false === $deleted || (int) $deleted !== count( $delete_ids ) ) {
                    return false;
                }
            }
        } while ( count( $rows ) === self::STALE_CLEANUP_BATCH_SIZE );

        return true;
    }

    // An unassessed file keeps its integrity finding unless a checksum mismatch's version or locale moved on.
    private static function preserve_stale_issue( array $issue, array $file_states ): bool {
        $type = (string) ( $issue['type'] ?? '' );
        if ( ! in_array( $type, [ 'integrity', 'modified', 'core' ], true ) ) {
            return false;
        }

        foreach ( $file_states as $file_state ) {
            if (
                self::json_text_field( $file_state['scan_result'] ?? null, 'integrity' ) === 'unassessed'
                && false === self::issue_baseline_changed( $issue['data'] ?? null, $file_state )
            ) {
                return true;
            }
        }

        return false;
    }

    private static function issue_baseline_changed( $issue_data, array $file_state ): ?bool {
        $changed = false;
        foreach ( [ 'version' => 'component_version', 'locale' => 'component_locale' ] as $data_key => $state_key ) {
            $recorded = self::json_text_field( $issue_data, $data_key ) ?? '';
            $current = isset( $file_state[ $state_key ] ) ? (string) $file_state[ $state_key ] : '';
            if ( $recorded !== '' && $current !== '' && $recorded !== $current ) {
                $changed = true;
            }
        }

        if ( ! $changed ) {
            return false;
        }

        // Null (no detection type) matches the old SQL, where NULL never preserved the finding.
        $detection_type = self::json_text_field( $issue_data, 'detection_type' );
        return null === $detection_type ? null : 'checksum_mismatch' === $detection_type;
    }

    public static function json_text_field( $encoded, string $field ): ?string {
        if ( ! is_string( $encoded ) || $encoded === '' ) {
            return null;
        }
        $decoded = json_decode( $encoded );
        if ( JSON_ERROR_NONE !== json_last_error() || ! is_object( $decoded ) || ! property_exists( $decoded, $field ) ) {
            return null;
        }
        $value = $decoded->{$field};
        if ( is_string( $value ) ) {
            return $value;
        }
        $normalized = wp_json_encode( $value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
        return false === $normalized ? null : $normalized;
    }

    /**
     * Publish a staged scan.
     *
     * @param string $scan_id
     * @param array  $types   Optional types to limit the publish scope.
     * @param array  $options Optional publish behavior flags.
     * @return bool
     */
    public static function publish( $scan_id, $types = [], array $options = [] ) {
        if ( ! $scan_id ) {
            return false;
        }

        global $wpdb;
        $issues_table = InstallationScope::table_prefix() . 'sitefort_issues';
        $instances_table = InstallationScope::table_prefix() . 'sitefort_issue_instances';
        $file_states_table = InstallationScope::table_prefix() . 'sitefort_file_states';

        $safe_types = [];
        if ( ! empty( $types ) ) {
            $safe_types = array_values( array_filter( $types, function ( $type ) {
                return is_string( $type ) && preg_match( '/^[a-z_]+$/', $type );
            } ) );

            // Abort if a scoped publish request contains no valid types.
            if ( empty( $safe_types ) ) {
                sitefort_log( sprintf(
                    '[SiteFort] publish() aborted: invalid type scope for scan_id=%s, raw_types=%s',
                    $scan_id,
                    wp_json_encode( $types )
                ) );
                return false;
            }
        }

        $skipped_file_preservation = self::normalize_skipped_file_preservation_options( $safe_types, $options );

        $staged_count = (int) self::get_var_prepared(
            "SELECT COUNT(*) FROM " . self::table_identifier( $instances_table ) . " WHERE scan_run_id = %s",
            $scan_id
        );

        // Read before the transaction: a failed read must not leave it open.
        try {
            $domain_state = DomainScanState::read( (string) $scan_id );
        } catch ( \RuntimeException $e ) {
            sitefort_log( sprintf( '[SiteFort] publish() aborted: %s scan_id=%s', $e->getMessage(), $scan_id ) );
            return false;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Transaction control.
        $wpdb->query( 'START TRANSACTION' );

        // 1) Promote staged findings to active issues.
        $commit_result = self::commit( $scan_id, false );
        if ( $commit_result === false ) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Transaction control.
            $wpdb->query( 'ROLLBACK' );
            sitefort_log( sprintf(
                '[SiteFort] publish() rollback: commit failed for scan_id=%s, staged=%d, types=%s',
                $scan_id,
                $staged_count,
                wp_json_encode( $safe_types )
            ) );
            return false;
        }

        // 2) Remove stale unresolved findings from previous scans in the scanned scope.
        $issues_identifier = self::table_identifier( $issues_table );
        $file_states_identifier = self::table_identifier( $file_states_table );
        $issue_alias = 'active_issues';

        $where = "{$issue_alias}.resolved_at = 0 AND ({$issue_alias}.scan_id != %s OR {$issue_alias}.scan_id IS NULL)";
        $params = [ $scan_id ];

        $where .= " AND NOT EXISTS (
            SELECT 1 FROM {$file_states_identifier} incomplete
            WHERE incomplete.scan_id = %s AND incomplete.file_path = {$issue_alias}.file_path
            AND {$issue_alias}.type IN ('integrity','modified','core','malware','fake_image')
            AND incomplete.state IN ('error','scan_skipped')
        )";
        $params[] = $scan_id;

		if ( ! is_array( $domain_state ) ) {
			// Only the reputation check verifies blocklist findings.
			$where .= " AND {$issue_alias}.type <> 'blocklist'";
		} else {
			$resolution = DomainScanState::resolution_policy( $domain_state );
			if ( ! $resolution['full'] ) {
                $verified = self::verified_reputation_hashes( $domain_state, $resolution['verified_keys'] );
				$blocklist_clauses = [];
				if ( $verified ) {
                    $slots = implode( ',', array_fill( 0, count( $verified ), '%s' ) );
					$blocklist_clauses[] = "{$issue_alias}.issue_hash IN ({$slots})";
                    $params = array_merge( $params, $verified );
				}
				if ( ! empty( $resolution['external_complete'] ) ) {
					$blocklist_clauses[] = "{$issue_alias}.data LIKE %s";
					$params[] = '%"subtype":"database_external_domain"%';
				}
				if ( $blocklist_clauses ) {
					$where .= " AND ({$issue_alias}.type <> 'blocklist' OR (" . implode( ' OR ', $blocklist_clauses ) . '))';
				} else {
                    $where .= " AND {$issue_alias}.type <> 'blocklist'";
                }
            }
        }

        if ( ! empty( $safe_types ) ) {
            $placeholders = implode( ',', array_fill( 0, count( $safe_types ), '%s' ) );
            $where .= " AND {$issue_alias}.type IN ($placeholders)";
            $params = array_merge( $params, $safe_types );
        }

        if ( ! empty( $skipped_file_preservation['types'] ) && ! empty( $skipped_file_preservation['skip_reasons'] ) ) {
            $type_placeholders = implode( ',', array_fill( 0, count( $skipped_file_preservation['types'] ), '%s' ) );
            $reason_placeholders = implode( ',', array_fill( 0, count( $skipped_file_preservation['skip_reasons'] ), '%s' ) );
            $where .= " AND NOT (
                {$issue_alias}.type IN ($type_placeholders)
                AND {$issue_alias}.file_path IS NOT NULL
                AND {$issue_alias}.file_path <> ''
                AND EXISTS (
                    SELECT 1
                    FROM {$file_states_identifier} skipped_files
                    WHERE skipped_files.scan_id = %s
                    AND skipped_files.skip_reason IN ($reason_placeholders)
                    AND skipped_files.file_path = {$issue_alias}.file_path
                    LIMIT 1
                )
            )";
            $params = array_merge(
                $params,
                $skipped_file_preservation['types'],
                [ $scan_id ],
                $skipped_file_preservation['skip_reasons']
            );
        }

        if ( ! self::delete_stale_issues( (string) $scan_id, $where, $params ) ) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Transaction control.
            $wpdb->query( 'ROLLBACK' );
            sitefort_log( sprintf(
                '[SiteFort] publish() rollback: stale cleanup failed for scan_id=%s, types=%s, db_error=%s',
                $scan_id,
                wp_json_encode( $safe_types ),
                $wpdb->last_error
            ) );
            return false;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Transaction control.
        $wpdb->query( 'COMMIT' );

        // 3) Publish pointer only after successful commit+swap.
        if ( ! \SiteFort\Includes\SettingsStore::set_field(
            \SiteFort\Includes\SettingsStore::COL_STATE,
            'published_scan_id',
            $scan_id
        ) ) {
            return false;
        }

        // 4) Keep only the latest scan artifacts for normal operation.
        self::pruneInstances( $scan_id );
        self::pruneScanRuns( $scan_id );

        return true;
    }

    /**
     * Discard staged instances for a scan (used for stop/fail paths).
     */
    public static function discardStaged( $scan_id ) {
        if ( ! $scan_id ) return 0;
        $table = InstallationScope::table_prefix() . 'sitefort_issue_instances';
        return (int) self::query_prepared(
            "DELETE FROM " . self::table_identifier( $table ) . " WHERE scan_run_id = %s",
            $scan_id
        );
    }

    /**
     * Delete a scan run record (used when a scan is stopped/aborted with no findings).
     */
    public static function discardScanRun( $scan_id ) {
        if ( ! $scan_id ) return 0;
        $table = InstallationScope::table_prefix() . 'sitefort_scan_runs';
        return (int) self::query_prepared(
            "DELETE FROM " . self::table_identifier( $table ) . " WHERE scan_id = %s",
            $scan_id
        );
    }

    /**
     * Update the scan run with frozen component_status and finished_at timestamp.
     * Called when a scan completes, stops, or fails to freeze the state.
     *
     * @param string $scan_id
     * @param array $component_status Frozen status map [slug => status]
     */
    public static function updateScanRunStatus( $scan_id, $component_status ) {
        if ( ! $scan_id ) return false;
        global $wpdb;
        $table = InstallationScope::table_prefix() . 'sitefort_scan_runs';

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Updates the plugin-owned scan-run row with its frozen completion state.
        return $wpdb->update(
            $table,
            [
                'component_status' => wp_json_encode( ScanStatusService::normalize_component_keys( $component_status ) ),
                'finished_at'      => time(),
            ],
            [ 'scan_id' => $scan_id ],
            [ '%s', '%d' ],
            [ '%s' ]
        );
    }

    /**
     * Get a scan run record by scan_id.
     *
     * @param string $scan_id
     * @return array|null
     */
    public static function getScanRun( $scan_id ) {
        if ( ! $scan_id ) return null;
        $table = InstallationScope::table_prefix() . 'sitefort_scan_runs';

        $row = self::get_row_prepared(
            "SELECT * FROM " . self::table_identifier( $table ) . " WHERE scan_id = %s",
            $scan_id
        );

        if ( $row && ! empty( $row['component_status'] ) ) {
            $decoded = json_decode( $row['component_status'], true );
            $row['component_status'] = is_array( $decoded ) ? ScanStatusService::normalize_component_keys( $decoded ) : [];
        }

        return $row ?: null;
    }

    /**
     * Keep instances for the published scan, delete everything else.
     */
    private static function pruneInstances( $keep_scan_id ) {
        $table = InstallationScope::table_prefix() . 'sitefort_issue_instances';
        self::query_prepared(
            "DELETE FROM " . self::table_identifier( $table ) . " WHERE scan_run_id != %s",
            $keep_scan_id
        );
    }

    /**
     * Keep the published scan run, delete everything else.
     */
    private static function pruneScanRuns( $keep_scan_id ) {
        $table = InstallationScope::table_prefix() . 'sitefort_scan_runs';
        self::query_prepared(
            "DELETE FROM " . self::table_identifier( $table ) . " WHERE scan_id != %s",
            $keep_scan_id
        );
    }

    /**
     * Retrieve current unresolved issues across scan runs.
     * Includes ignored and non-ignored records so UI tabs can split client-side.
     *
     * @param int|null $limit
     * @param int $offset
     * @return array
     */
    public static function getCurrentIssues( $limit = null, $offset = 0, $group_for_ui = false ) {
        $table = InstallationScope::table_prefix() . 'sitefort_issues';

        $query = "SELECT * FROM " . self::table_identifier( $table ) . " WHERE resolved_at = 0";
        $params = [];

        $effective_limit = $limit ?: 5000;
        if ( $group_for_ui ) {
            $query .= self::ui_priority_order_clause( '', 'updated_at' );
            return self::fetch_grouped_issue_page(
                $query,
                $params,
                $effective_limit,
                $offset,
                static function ( array $row ): array {
                    return self::enrichIssue( $row );
                }
            );
        } else {
            $query .= ' ORDER BY updated_at DESC LIMIT %d OFFSET %d';
            $params[] = $effective_limit;
            $params[] = $offset;
        }

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Bound with wpdb::prepare().
        $rows = self::get_results_prepared( $query, ...$params );
        if ( empty( $rows ) ) {
            return [];
        }

        $issues = array_map( [ self::class, 'enrichIssue' ], $rows );
        if ( $group_for_ui ) {
            return IssueUIGroupingService::group_and_slice( $issues, $effective_limit, $offset );
        }

        return $issues;
    }

    public static function getCurrentIssuesByType( string $type, int $limit = 500, int $offset = 0 ): array {
        $type = sanitize_key( $type );
        if ( $type === '' || $limit < 1 ) {
            return [];
        }

        $table = InstallationScope::table_prefix() . 'sitefort_issues';

        $rows = self::get_results_prepared(
            "SELECT * FROM " . self::table_identifier( $table ) . " WHERE resolved_at = 0 AND type = %s ORDER BY updated_at DESC LIMIT %d OFFSET %d",
            $type,
            $limit,
            max( 0, $offset )
        );

        if ( empty( $rows ) ) {
            return [];
        }

        return array_map( [ self::class, 'enrichIssue' ], $rows );
    }

    /**
     * Retrieve staged issues for a running scan.
     *
     * @param string $scan_id
     * @param int|null $limit
     * @param int $offset
     * @return array
     */
    public static function getStagedIssues( $scan_id, $limit = null, $offset = 0, $group_for_ui = false ) {
        $t_instances = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_issue_instances' );
        $t_issues = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_issues' );
        $t_ignored = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_ignored_issues' );
        $ignored_match = self::staged_issue_is_ignored_sql( 'i', $t_ignored, $t_instances );

        $sql = "SELECT i.*, CASE WHEN {$ignored_match} THEN 1 ELSE 0 END AS is_ignored, m.message AS published_message
             FROM {$t_instances} i
             LEFT JOIN {$t_issues} m ON i.issue_hash = m.issue_hash
             WHERE i.scan_run_id = %s";

        $params = [ $scan_id ];

        if ( $group_for_ui ) {
            $effective_limit = $limit ?: 5000;
            $sql .= self::ui_priority_order_clause( 'i.', 'created_at' );
            return self::fetch_grouped_issue_page(
                $sql,
                $params,
                $effective_limit,
                $offset,
                static function ( array $row ): array {
                    $row['file_path'] = $row['file_path'] ?? $row['id'];
                    $row['data'] = $row['evidence'] ?? null;
                    $row['is_ignored'] = isset($row['is_ignored']) ? (int)$row['is_ignored'] : 0;
                    $row = self::normalize_staged_content_row_message( $row );
                    return self::enrichIssue( $row );
                }
            );
        } elseif ( $limit !== null ) {
            $sql .= " LIMIT %d OFFSET %d";
            $params[] = $limit;
            $params[] = $offset;
        }

        $results = self::get_results_prepared( $sql, ...$params );

        if ( empty( $results ) ) {
            return [];
        }

        $issues = array_map( function($row) {
            $row['file_path'] = $row['file_path'] ?? $row['id'];
            $row['data'] = $row['evidence'] ?? null;
            $row['is_ignored'] = isset($row['is_ignored']) ? (int)$row['is_ignored'] : 0;
            $row = self::normalize_staged_content_row_message( $row );
            return self::enrichIssue( $row );
        }, $results );

        if ( $group_for_ui ) {
            $effective_limit = $limit ?: 5000;
            return IssueUIGroupingService::group_and_slice( $issues, $effective_limit, $offset );
        }

        return $issues;
    }

    private static function staged_issue_is_ignored_sql( string $alias, string $ignored_table, string $instances_table ): string {
        if ( ! preg_match( '/^[A-Za-z_][A-Za-z0-9_]*$/', $alias ) ) {
            throw new \InvalidArgumentException( 'Invalid staged issue alias.' );
        }

        return "(EXISTS (
                    SELECT 1 FROM {$ignored_table} current_marker
                    WHERE current_marker.issue_hash = {$alias}.issue_hash
                ) OR (
                    {$alias}.identity_version = 2
                    AND {$alias}.legacy_issue_hash IS NOT NULL
                    AND EXISTS (
                        SELECT 1 FROM {$ignored_table} legacy_marker
                        WHERE legacy_marker.issue_hash = {$alias}.legacy_issue_hash
                          AND legacy_marker.identity_version = 1
                    )
                    AND NOT EXISTS (
                        SELECT 1 FROM {$instances_table} earlier
                        WHERE earlier.scan_run_id = {$alias}.scan_run_id
                          AND earlier.legacy_issue_hash = {$alias}.legacy_issue_hash
                          AND earlier.identity_version = 2
                          AND (
                              earlier.created_at < {$alias}.created_at
                              OR (earlier.created_at = {$alias}.created_at AND earlier.id < {$alias}.id)
                          )
                    )
                ))";
    }

    private static function normalize_staged_content_row_message( array $row ): array {
        if ( sanitize_key( (string) ( $row['type'] ?? '' ) ) === 'content' ) {
            $published_message = isset( $row['published_message'] ) && is_string( $row['published_message'] )
                ? trim( $row['published_message'] )
                : '';

            if ( $published_message !== '' && strlen( $published_message ) <= 120 ) {
                $row['message'] = $published_message;
            }
        }

        unset( $row['published_message'] );
        return $row;
    }

    public static function getStagedIssuesByType( string $scan_id, string $type, int $limit = 500, int $offset = 0 ): array {
        $scan_id = sanitize_text_field( $scan_id );
        $type = sanitize_key( $type );
        if ( $scan_id === '' || $type === '' || $limit < 1 ) {
            return [];
        }

        $t_instances = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_issue_instances' );
        $t_issues = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_issues' );
        $t_ignored = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_ignored_issues' );
        $ignored_match = self::staged_issue_is_ignored_sql( 'i', $t_ignored, $t_instances );

        $rows = self::get_results_prepared(
            "SELECT i.*, CASE WHEN {$ignored_match} THEN 1 ELSE 0 END AS is_ignored, m.message AS published_message
             FROM {$t_instances} i
             LEFT JOIN {$t_issues} m ON i.issue_hash = m.issue_hash
             WHERE i.scan_run_id = %s AND i.type = %s
             LIMIT %d OFFSET %d",
            $scan_id,
            $type,
            $limit,
            max( 0, $offset )
        );

        if ( empty( $rows ) ) {
            return [];
        }

        return array_map( function ( $row ) {
            $row['file_path'] = $row['file_path'] ?? $row['id'];
            $row['data'] = $row['evidence'] ?? null;
            $row['is_ignored'] = isset( $row['is_ignored'] ) ? (int) $row['is_ignored'] : 0;
            $row = self::normalize_staged_content_row_message( $row );
            return self::enrichIssue( $row );
        }, $rows );
    }

    /**
     * Order raw rows by the same broad tiers used for grouped scanner cards.
     * This must run before LIMIT so later pages cannot contain higher-priority tiers.
     */
    private static function ui_priority_order_clause( string $prefix, string $recency_column ): string {
        $type = $prefix . 'type';
        $status = $prefix . 'status';
        $severity = $prefix . 'severity';
        $message = $prefix . 'message';
        $is_vulnerability = "(LOWER({$type}) IN ('vulnerability', 'vulnerabilities', 'vulnerable_plugin', 'vulnerability_group') OR LOWER({$status}) = 'vulnerable')";
        $is_archive = "(LOWER({$type}) = 'sensitive_data' AND LOWER({$message}) LIKE 'exposed site archive:%')";
        $is_skipped_file = "(LOWER({$type}) = 'skipped' AND LOWER({$status}) IN ('too_large', 'unreadable'))";

        return " ORDER BY CASE WHEN {$is_archive} OR {$is_skipped_file} THEN 3 WHEN {$is_vulnerability} AND LOWER({$severity}) = 'low' THEN 2 WHEN {$is_vulnerability} THEN 1 ELSE 0 END ASC, {$prefix}{$recency_column} DESC, {$prefix}issue_hash ASC";
    }

    /**
     * Fetch only as many raw rows as needed to build the requested grouped UI page.
     *
     * The previous implementation always hydrated the full heuristic window before
     * grouping. This preserves that window as the worst-case cap, but stops early
     * when enough grouped cards are available for the requested page.
     *
     * @param string   $base_query Base SELECT without LIMIT/OFFSET.
     * @param array    $base_params Prepared-query params for the base SELECT.
     * @param int      $limit Requested grouped issue count.
     * @param int      $offset Requested grouped issue offset.
     * @param callable $row_mapper Maps a raw DB row to an enriched issue.
     * @return array
     */
    private static function fetch_grouped_issue_page( string $base_query, array $base_params, int $limit, int $offset, callable $row_mapper ): array {
        $fetch_limit = IssueUIGroupingService::resolve_fetch_limit( $limit, $offset );
        $chunk_size  = IssueUIGroupingService::resolve_fetch_chunk_size( $limit );
        $issues      = [];
        $raw_offset  = 0;

        while ( $raw_offset < $fetch_limit ) {
            $chunk_limit = min( $chunk_size, $fetch_limit - $raw_offset );
            $query = $base_query . ' LIMIT %d OFFSET %d';
            $params = array_merge( $base_params, [ $chunk_limit, $raw_offset ] );
            $rows = self::get_results_prepared( $query, ...$params );

            if ( empty( $rows ) ) {
                break;
            }

            foreach ( $rows as $row ) {
                $mapped = $row_mapper( $row );
                if ( is_array( $mapped ) ) {
                    $issues[] = $mapped;
                }
            }

            if ( count( $rows ) < $chunk_limit ) {
                break;
            }

            if ( IssueUIGroupingService::has_enough_for_page( $issues, $limit, $offset ) ) {
                break;
            }

            $raw_offset += $chunk_limit;
        }

        if ( empty( $issues ) ) {
            return [];
        }

        return IssueUIGroupingService::group_and_slice( $issues, $limit, $offset );
    }

    /**
     * Save or update a single issue immediately.
     *
     * Staging/commit is the preferred scan-write path, but this method remains
     * for direct one-off persistence flows.
     */
    public static function save( $issue ) {
        if ( ! MigrationManager::ensure_module_current( 'scanner_issue_store', 'scanner-write' ) ) {
            return false;
        }

        $issue = FindingFingerprint::apply( is_array( $issue ) ? $issue : [] );
        global $wpdb;
        $table = InstallationScope::table_prefix() . 'sitefort_issues';

        $hash = $issue['hash'] ?? '';
        if ( empty( $hash ) ) {
            return false;
        }

        $is_ignored = self::isIgnored( $hash, (string) ( $issue['legacy_issue_hash'] ?? '' ) ) ? 1 : 0;

        $now = time();
        $created_at = $issue['created_at'] ?? $now;

        $data = [
            'issue_hash'        => $hash,
            'legacy_issue_hash' => $issue['legacy_issue_hash'] ?? null,
            'identity_version'  => max( 1, (int) ( $issue['identity_version'] ?? 1 ) ),
            'scan_id'           => $issue['scan_id'] ?? null,
            'type'          => $issue['type'] ?? 'unknown',
            'severity'      => $issue['severity'] ?? 'medium',
            'status'        => $issue['status'] ?? 'unknown',
            'file_path'     => $issue['file'] ?? $issue['file_path'] ?? null,
            'message'       => $issue['message'] ?? null,
            'data'          => isset( $issue['data'] ) ? wp_json_encode( $issue['data'] ) : null,
            'is_ignored'    => $is_ignored,
            'first_seen_at' => $created_at,
            'last_seen_at'  => $now,
            'created_at'    => $created_at,
            'updated_at'    => $now,
            'resolved_at'   => 0,
        ];

        $existing = self::getByHash( $hash );
        if ( is_array( $existing ) ) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Direct issue update.
            return false !== $wpdb->update(
                $table,
                [
                    'legacy_issue_hash' => $data['legacy_issue_hash'] ?? $existing['legacy_issue_hash'] ?? null,
                    'identity_version'  => max( (int) $data['identity_version'], (int) ( $existing['identity_version'] ?? 1 ) ),
                    'scan_id'      => $data['scan_id'],
                    'type'         => $data['type'],
                    'severity'     => $data['severity'],
                    'status'       => $data['status'],
                    'file_path'    => $data['file_path'],
                    'message'      => $data['message'],
                    'data'         => $data['data'],
                    'is_ignored'   => $data['is_ignored'],
                    'last_seen_at' => $data['last_seen_at'],
                    'updated_at'   => $data['updated_at'],
                    'resolved_at'  => 0,
                ],
                [ 'issue_hash' => $hash ]
            );
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Inserts the current plugin-owned issue row for a direct persistence flow.
        return false !== $wpdb->insert( $table, $data );
    }

    /**
     * Find an issue by hash.
     *
     * @param string $hash Issue hash
     * @return array|null Issue data or null
     */
    public static function find( $hash ) {
        $table = InstallationScope::table_prefix() . 'sitefort_issues';

        $row = self::get_row_prepared(
            "SELECT * FROM " . self::table_identifier( $table ) . " WHERE issue_hash = %s",
            $hash
        );

        if ( $row && ! empty( $row['data'] ) ) {
            $row['data'] = json_decode( $row['data'], true );
        }

        return $row;
    }

    /**
     * Find an active file-backed issue by stored file path.
     *
     * @param string $relative_path Normalized path relative to ABSPATH.
     * @return array|null Issue data or null.
     */
    public static function findByFilePath( string $relative_path ) {
        $relative_path = ltrim( wp_normalize_path( $relative_path ), '/' );
        if ( '' === $relative_path ) {
            return null;
        }

        $table = InstallationScope::table_prefix() . 'sitefort_issues';

        $absolute_path = wp_normalize_path( trailingslashit( ABSPATH ) . $relative_path );
        $row = self::get_row_prepared(
            "SELECT * FROM " . self::table_identifier( $table ) . " WHERE resolved_at = 0 AND (file_path = %s OR file_path = %s) ORDER BY updated_at DESC LIMIT 1",
            $relative_path,
            $absolute_path
        );

        if ( $row && ! empty( $row['data'] ) ) {
            $row['data'] = json_decode( $row['data'], true );
        }

        return $row ?: null;
    }

    /**
     * Check if an issue is ignored.
     *
     * @param string $hash Issue hash
     * @return bool
     */
    public static function isIgnored( $hash, $legacy_hash = '' ) {
        return IgnoredIssueRepository::is_ignored( (string) $hash, (string) $legacy_hash );
    }

    public static function ignore( $hash ) {
        if ( ! MigrationManager::ensure_module_current( 'scanner_issue_store', 'scanner-ignore' ) ) {
            return false;
        }
        return IgnoredIssueRepository::ignore( (string) $hash );
    }

    public static function unignore( $hash ) {
        if ( ! MigrationManager::ensure_module_current( 'scanner_issue_store', 'scanner-ignore' ) ) {
            return false;
        }
        return IgnoredIssueRepository::unignore( (string) $hash );
    }

    /**
     * Get all active (non-ignored) issues with pagination.
     *
     * @param int|null $limit Max records to return
     * @param int|null $offset Offset for pagination
     * @param string|null $type Filter by type
     * @return array Array of issues
     */
    public static function getActive( $limit = null, $offset = 0, $type = null ) {
        $table = InstallationScope::table_prefix() . 'sitefort_issues';

        $where = "WHERE is_ignored = 0 AND resolved_at = 0";
        $params = [];

        if ( $type ) {
            $where .= " AND type = %s";
            $params[] = $type;
        }

        $query = "SELECT * FROM " . self::table_identifier( $table ) . " {$where} ORDER BY created_at DESC";

        $effective_limit = $limit ?: 5000;
        $query .= ' LIMIT %d OFFSET %d';
        $params[] = $effective_limit;
        $params[] = $offset;

        $rows = self::get_results_prepared( $query, ...$params );

        return array_map( [ self::class, 'enrichIssue' ], $rows );
    }

    public static function getActivePrioritized( $limit = 50, $offset = 0, $type = null ) {
        return self::getPrioritizedIssues( false, $limit, $offset, $type );
    }

    public static function getIgnoredPrioritized( $limit = 50, $offset = 0, $type = null ) {
        return self::getPrioritizedIssues( true, $limit, $offset, $type );
    }

    public static function countCurrentNonSystem( bool $ignored = false ): int {
        $table = InstallationScope::table_prefix() . 'sitefort_issues';

        $skip_types = IssueType::informationalTypes();
        $placeholders = implode( ',', array_fill( 0, count( $skip_types ), '%s' ) );

        return (int) self::get_var_prepared(
            "SELECT COUNT(*) FROM " . self::table_identifier( $table ) . " WHERE is_ignored = %d AND resolved_at = 0 AND type NOT IN ($placeholders)",
            $ignored ? 1 : 0,
            ...$skip_types
        );
    }

    private static function getPrioritizedIssues( bool $ignored, $limit = 50, $offset = 0, $type = null ): array {
        $table = InstallationScope::table_prefix() . 'sitefort_issues';

        $where = 'WHERE is_ignored = %d AND resolved_at = 0';
        $params = [ $ignored ? 1 : 0 ];

        if ( $type ) {
            $where .= ' AND type = %s';
            $params[] = $type;
        } else {
            $skip_types = IssueType::informationalTypes();
            $placeholders = implode( ',', array_fill( 0, count( $skip_types ), '%s' ) );
            $where .= " AND type NOT IN ($placeholders)";
            $params = array_merge( $params, $skip_types );
        }

        $query = "SELECT * FROM " . self::table_identifier( $table ) . " {$where}
            ORDER BY
                CASE LOWER(severity)
                    WHEN 'critical' THEN 0
                    WHEN 'high' THEN 1
                    WHEN 'medium' THEN 2
                    WHEN 'low' THEN 3
                    WHEN 'info' THEN 4
                    ELSE 5
                END ASC,
                updated_at DESC,
                created_at DESC,
                id DESC
            LIMIT %d OFFSET %d";

        $effective_limit = max( 1, (int) ( $limit ?: 50 ) );
        $params[] = $effective_limit;
        $params[] = max( 0, (int) $offset );

        $rows = self::get_results_prepared( $query, ...$params );

        return array_map( [ self::class, 'enrichIssue' ], $rows );
    }

    /**
     * Get all issues (active + ignored) for frontend.
     *
     * @param int|null $limit
     * @param int|null $offset
     * @return array Array of issues with is_ignored flag
     */
    public static function getAll( $limit = null, $offset = 0, $scan_id = null ) {
        $table = InstallationScope::table_prefix() . 'sitefort_issues';

        $where_clauses = [];
        $params = [];

        if ( $scan_id ) {
            $where_clauses[] = "scan_id = %s";
            $params[] = $scan_id;
        }

        if ( ! empty( $where_clauses ) ) {
            $where_sql = "WHERE " . implode( " AND ", $where_clauses );
        } else {
            $where_sql = "";
        }
        $query = "SELECT * FROM " . self::table_identifier( $table ) . " {$where_sql} ORDER BY updated_at DESC";

        $effective_limit = $limit ?: 5000;
        $query .= " LIMIT %d OFFSET %d";
        $params[] = $effective_limit;
        $params[] = $offset;

        $rows = self::get_results_prepared( $query, ...$params );

        return array_map( [ self::class, 'enrichIssue' ], $rows );
    }

    /**
     * Fetch a single issue row by hash.
     *
     * @param string $hash Issue hash.
     * @return array|null Row as associative array, or null if not found.
     */
    public static function getByHash( string $hash ): ?array {
        $table = InstallationScope::table_prefix() . 'sitefort_issues';
        $row = self::get_row_prepared(
            "SELECT * FROM " . self::table_identifier( $table ) . " WHERE issue_hash = %s LIMIT 1",
            $hash
        );
        return is_array( $row ) ? $row : null;
    }

    /**
     * Delete a specific issue by hash.
     * Used for "Mark as Fixed" action.
     *
     * @param string $hash Issue hash
     * @return bool Success
     */
    public static function delete( $hash ) {
        global $wpdb;

        // Delete from issues table
        $issues_table = InstallationScope::table_prefix() . 'sitefort_issues';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Deletes a single plugin-owned issue row.
        $deleted = $wpdb->delete( $issues_table, [ 'issue_hash' => $hash ] );

        return $deleted !== false;
    }

    /**
     * Delete a staged issue instance by hash for a specific scan.
     *
     * @param string $scan_id Scan session ID.
     * @param string $hash Issue hash.
     * @return int Number of rows deleted.
     */
    public static function deleteStagedByHash( $scan_id, $hash ) {
        if ( ! $scan_id || ! $hash ) {
            return 0;
        }

        $table = InstallationScope::table_prefix() . 'sitefort_issue_instances';

        return (int) self::query_prepared(
            "DELETE FROM " . self::table_identifier( $table ) . " WHERE scan_run_id = %s AND issue_hash = %s",
            $scan_id,
            $hash
        );
    }

    /**
     * @param array<int,string> $file_paths
     * @param array<int,string> $types
     */
    public static function deleteOccurrencesBySubjects( array $file_paths, array $types, string $scan_id = '' ): void {
        $types = array_values( array_unique( array_filter( array_map( 'sanitize_key', $types ) ) ) );
        $normalized = [];
        foreach ( $file_paths as $file_path ) {
            $path = wp_normalize_path( (string) $file_path );
            if ( '' === $path ) {
                continue;
            }
            $root = defined( 'ABSPATH' ) ? wp_normalize_path( trailingslashit( ABSPATH ) ) : '';
            if ( '' !== $root && 0 === strpos( $path, $root ) ) {
                $normalized[] = $path;
                $normalized[] = ltrim( substr( $path, strlen( $root ) ), '/' );
            } else {
                $relative = ltrim( $path, '/' );
                $normalized[] = $relative;
                if ( '' !== $root ) {
                    $normalized[] = $root . $relative;
                }
            }
        }
        $normalized = array_values( array_unique( $normalized ) );
        if ( empty( $normalized ) || empty( $types ) ) {
            return;
        }

        $issues = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_issues' );
        $staged = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_issue_instances' );
        $path_placeholders = implode( ',', array_fill( 0, count( $normalized ), '%s' ) );
        $type_placeholders = implode( ',', array_fill( 0, count( $types ), '%s' ) );
        $params = array_merge( $normalized, $types );

        self::query_prepared(
            "DELETE FROM {$issues} WHERE file_path IN ({$path_placeholders}) AND type IN ({$type_placeholders})",
            ...$params
        );
        if ( '' !== $scan_id ) {
            self::query_prepared(
                "DELETE FROM {$staged} WHERE scan_run_id = %s AND file_path IN ({$path_placeholders}) AND type IN ({$type_placeholders})",
                $scan_id,
                ...$params
            );
        }
    }

    public static function updateIssueData( string $hash, array $data_updates ): bool {
        if ( $hash === '' ) {
            return false;
        }

        $row = self::find( $hash );
        if ( ! is_array( $row ) ) {
            return false;
        }

        $data = isset( $row['data'] ) && is_array( $row['data'] ) ? $row['data'] : [];
        $data = array_replace_recursive( $data, $data_updates );
        $encoded = wp_json_encode( $data );
        if ( ! is_string( $encoded ) ) {
            return false;
        }

        global $wpdb;
        $table = InstallationScope::table_prefix() . 'sitefort_issues';

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Updates one plugin-owned issue row.
        return false !== $wpdb->update(
            $table,
            [
                'data'       => $encoded,
                'updated_at' => time(),
            ],
            [ 'issue_hash' => $hash ],
            [ '%s', '%d' ],
            [ '%s' ]
        );
    }

    public static function updateStagedIssueData( string $scan_id, string $hash, array $data_updates ): bool {
        if ( $scan_id === '' || $hash === '' ) {
            return false;
        }

        $row = self::findStagedByHash( $scan_id, $hash );
        if ( ! is_array( $row ) ) {
            return false;
        }

        $data = isset( $row['data'] ) && is_array( $row['data'] ) ? $row['data'] : [];
        $data = array_replace_recursive( $data, $data_updates );
        $encoded = wp_json_encode( $data );
        if ( ! is_string( $encoded ) ) {
            return false;
        }

        global $wpdb;
        $table = InstallationScope::table_prefix() . 'sitefort_issue_instances';

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Updates one plugin-owned staged issue row.
        return false !== $wpdb->update(
            $table,
            [
                'evidence' => $encoded,
            ],
            [
                'scan_run_id' => $scan_id,
                'issue_hash'  => $hash,
            ],
            [ '%s' ],
            [ '%s', '%s' ]
        );
    }

    /**
     * Find a staged issue by hash within a scan.
     *
     * @param string $scan_id Scan session ID.
     * @param string $hash Issue hash.
     * @return array|null Issue data or null.
     */
    public static function findStagedByHash( $scan_id, $hash ) {
        if ( ! $scan_id || ! $hash ) {
            return null;
        }

        $table = InstallationScope::table_prefix() . 'sitefort_issue_instances';

        $row = self::get_row_prepared(
            "SELECT * FROM " . self::table_identifier( $table ) . " WHERE scan_run_id = %s AND issue_hash = %s",
            $scan_id,
            $hash
        );

        if ( $row && ! empty( $row['evidence'] ) ) {
            $decoded = json_decode( $row['evidence'], true );
            if ( is_array( $decoded ) ) {
                $row['data'] = $decoded;
            }
        }

        return $row ?: null;
    }

    /**
     * Find a staged file-backed issue by stored file path.
     *
     * @param string $scan_id Scan session ID.
     * @param string $relative_path Normalized path relative to ABSPATH.
     * @return array|null Issue data or null.
     */
    public static function findStagedByFilePath( string $scan_id, string $relative_path ) {
        $scan_id = sanitize_text_field( $scan_id );
        $relative_path = ltrim( wp_normalize_path( $relative_path ), '/' );
        if ( '' === $scan_id || '' === $relative_path ) {
            return null;
        }

        $table = InstallationScope::table_prefix() . 'sitefort_issue_instances';

        $absolute_path = wp_normalize_path( trailingslashit( ABSPATH ) . $relative_path );
        $row = self::get_row_prepared(
            "SELECT * FROM " . self::table_identifier( $table ) . " WHERE scan_run_id = %s AND (file_path = %s OR file_path = %s) ORDER BY created_at DESC LIMIT 1",
            $scan_id,
            $relative_path,
            $absolute_path
        );

        if ( $row && ! empty( $row['evidence'] ) ) {
            $decoded = json_decode( $row['evidence'], true );
            if ( is_array( $decoded ) ) {
                $row['data'] = $decoded;
            }
        }

        return $row ?: null;
    }

    /**
     * Get issue counts for dashboard.
     *
     * @return array ['active' => int, 'ignored' => int, 'by_type' => [...]]
     */
    public static function getCounts() {
        $table = InstallationScope::table_prefix() . 'sitefort_issues';

        // Informational types (system errors, skipped items) show as notices but never count toward totals.
        $skip_types = IssueType::informationalTypes();
        $placeholders = implode( ',', array_fill( 0, count( $skip_types ), '%s' ) );

        $active = (int) self::get_var_prepared(
            "SELECT COUNT(*) FROM " . self::table_identifier( $table ) . " WHERE is_ignored = 0 AND resolved_at = 0 AND type NOT IN ($placeholders)",
            ...$skip_types
        );
        $ignored = (int) self::get_var_prepared(
            "SELECT COUNT(*) FROM " . self::table_identifier( $table ) . " WHERE is_ignored = 1 AND resolved_at = 0 AND type NOT IN ($placeholders)",
            ...$skip_types
        );

        $by_type = self::get_results_prepared(
            "SELECT type, COUNT(*) as count FROM " . self::table_identifier( $table ) . " WHERE is_ignored = 0 AND resolved_at = 0 AND type NOT IN ($placeholders) GROUP BY type",
            ...$skip_types
        );

        $type_counts = [];
        foreach ( $by_type as $row ) {
            $type_counts[ $row['type'] ] = (int) $row['count'];
        }

        return [
            'active'       => $active,
            'ignored'      => $ignored,
            'by_type'      => $type_counts,
            'by_component' => self::map_type_counts_to_components( $type_counts ),
        ];
    }

    /** @return array<string,int> */
    public static function getStagedActiveComponentCounts( string $scan_id ): array {
        $scan_id = trim( $scan_id );
        if ( $scan_id === '' ) {
            return self::map_type_counts_to_components( [] );
        }

        $t_instances = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_issue_instances' );
        $t_ignored = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_ignored_issues' );
        $skip_types = IssueType::informationalTypes();
        $placeholders = implode( ',', array_fill( 0, count( $skip_types ), '%s' ) );
        $ignored_match = self::staged_issue_is_ignored_sql( 'i', $t_ignored, $t_instances );

        $rows = self::get_results_prepared(
            "SELECT i.type, COUNT(DISTINCT i.issue_hash) AS issue_count
             FROM {$t_instances} i
             WHERE i.scan_run_id = %s
               AND NOT {$ignored_match}
               AND i.type NOT IN ($placeholders)
             GROUP BY i.type",
            $scan_id,
            ...$skip_types
        );

        $type_counts = [];
        foreach ( $rows as $row ) {
            $type = sanitize_key( (string) ( $row['type'] ?? '' ) );
            if ( $type !== '' ) {
                $type_counts[ $type ] = (int) ( $row['issue_count'] ?? 0 );
            }
        }

        return self::map_type_counts_to_components( $type_counts );
    }

    /**
     * @param array<string,int> $type_counts
     * @return array<string,int>
     */
    private static function map_type_counts_to_components( array $type_counts ): array {
        $counts = [
            'file_scan'       => 0,
            'reputation'      => 0,
            'users'           => 0,
            'content'         => 0,
            'sensitive_data'  => 0,
            'vulnerabilities' => 0,
        ];

        foreach ( $type_counts as $type => $count ) {
            $type = sanitize_key( (string) $type );
            if ( in_array( $type, [ 'system_error', 'skipped' ], true ) ) {
                continue;
            }

            if ( in_array( $type, [ 'vulnerability', 'vulnerable_plugin' ], true ) ) {
                $component = 'vulnerabilities';
            } elseif ( $type === 'user' ) {
                $component = 'users';
            } elseif ( in_array( $type, [ 'content', 'page', 'post', 'comment' ], true ) ) {
                $component = 'content';
            } elseif ( in_array( $type, [ 'blocklist', 'reputation' ], true ) ) {
                $component = 'reputation';
            } elseif ( $type === 'sensitive_data' ) {
                $component = 'sensitive_data';
            } else {
                $component = 'file_scan';
            }

            $counts[ $component ] += max( 0, (int) $count );
        }

        return $counts;
    }

    /**
     * Get the highest severity among active (non-ignored, non-resolved) issues.
     *
     * @return string One of 'critical', 'high', 'medium', 'low', or 'none'.
     */
    public static function getMaxSeverity(): string {
        $table = InstallationScope::table_prefix() . 'sitefort_issues';

        $skip_types = IssueType::informationalTypes();
        $placeholders = implode( ',', array_fill( 0, count( $skip_types ), '%s' ) );

        $severity = self::get_var_prepared(
            "SELECT severity FROM " . self::table_identifier( $table ) . "
             WHERE is_ignored = 0 AND resolved_at = 0 AND type NOT IN ($placeholders)
             ORDER BY FIELD(severity, 'critical', 'high', 'medium', 'low')
             LIMIT 1",
            ...$skip_types
        );

        return $severity ? (string) $severity : 'none';
    }

    /**
     * Enrich raw DB row with presentation metadata.
     *
     * Delegates to IssueDisplayContractBuilder::enrich() which owns the full
     * enrichment pipeline (field normalization, display contract, action policy).
     *
     * @param array $row Raw DB row
     * @return array Enriched issue
     */
    private static function enrichIssue( array $row ): array {
        return IssueDisplayContractBuilder::enrich( $row );
    }

    /**
     * Count staged issues for a running scan.
     *
     * @param string $scan_id
     * @return int
     */
    public static function countStaged( $scan_id ) {
        $table = InstallationScope::table_prefix() . 'sitefort_issue_instances';
        return (int) self::get_var_prepared(
            "SELECT COUNT(*) FROM " . self::table_identifier( $table ) . " WHERE scan_run_id = %s",
            $scan_id
        );
    }

    private static function table_identifier( string $table ): string {
        if ( $table === '' || strlen( $table ) > 64 || ! preg_match( '/^[A-Za-z0-9_]+$/', $table ) ) {
            throw new \InvalidArgumentException( 'Invalid table identifier.' );
        }

        return '`' . str_replace( '`', '``', $table ) . '`';
    }

    /**
     * Run a prepared SELECT returning multiple rows.
     *
     * @param string $sql SQL with placeholders.
     * @param mixed  ...$params Query parameters.
     * @return array<int,array<string,mixed>>
     */
    private static function get_results_prepared( string $sql, ...$params ): array {
        global $wpdb;

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Bound with wpdb::prepare().
        $prepared = empty( $params ) ? $sql : $wpdb->prepare( $sql, ...$params );
        if ( ! is_string( $prepared ) || '' === $prepared ) {
            return [];
        }

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared repository query.
        $results = $wpdb->get_results( $prepared, ARRAY_A );
        return is_array( $results ) ? $results : [];
    }

    private static function get_results_prepared_checked( string $sql, ...$params ): ?array {
        global $wpdb;

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Bound with wpdb::prepare().
        $prepared = empty( $params ) ? $sql : $wpdb->prepare( $sql, ...$params );
        if ( ! is_string( $prepared ) || '' === $prepared ) {
            return null;
        }

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared repository query.
        $results = $wpdb->get_results( $prepared, ARRAY_A );
        if ( ! is_array( $results ) || $wpdb->last_error !== '' ) {
            return null;
        }

        return $results;
    }

    /**
     * Run a prepared SELECT returning one row.
     *
     * @param string $sql SQL with placeholders.
     * @param mixed  ...$params Query parameters.
     * @return array<string,mixed>|null
     */
    private static function get_row_prepared( string $sql, ...$params ): ?array {
        global $wpdb;

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Bound with wpdb::prepare().
        $prepared = empty( $params ) ? $sql : $wpdb->prepare( $sql, ...$params );
        if ( ! is_string( $prepared ) || '' === $prepared ) {
            return null;
        }

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared repository query.
        $row = $wpdb->get_row( $prepared, ARRAY_A );
        return is_array( $row ) ? $row : null;
    }

    /**
     * Run a prepared SELECT returning one scalar.
     *
     * @param string $sql SQL with placeholders.
     * @param mixed  ...$params Query parameters.
     * @return mixed
     */
    private static function get_var_prepared( string $sql, ...$params ) {
        global $wpdb;

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Bound with wpdb::prepare().
        $prepared = empty( $params ) ? $sql : $wpdb->prepare( $sql, ...$params );
        if ( ! is_string( $prepared ) || '' === $prepared ) {
            return null;
        }

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared repository query.
        return $wpdb->get_var( $prepared );
    }

    /**
     * Run a prepared write query.
     *
     * @param string $sql SQL with placeholders.
     * @param mixed  ...$params Query parameters.
     * @return int|false
     */
    private static function query_prepared( string $sql, ...$params ) {
        global $wpdb;

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Bound with wpdb::prepare().
        $prepared = empty( $params ) ? $sql : $wpdb->prepare( $sql, ...$params );
        if ( ! is_string( $prepared ) || '' === $prepared ) {
            return false;
        }

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared repository query.
        return $wpdb->query( $prepared );
    }

}
