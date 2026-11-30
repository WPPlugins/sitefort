<?php

declare(strict_types=1);

namespace SiteFort\Modules\AuditLog;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

use SiteFort\Includes\Interfaces\Module;
use SiteFort\Includes\IpDetector;
use SiteFort\Includes\Module_Loader;
use SiteFort\Includes\SafeUnserializer;
use SiteFort\Includes\SettingsStore;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Modules\Hardening\Hardening;
use SiteFort\Includes\InstallationScope;

class AuditLog implements Module {

    const TABLE_NAME = 'sitefort_audit_log';
    private const PRIVILEGED_EVENTS_OPTION = 'sitefort_privileged_account_events';
    private const PRIVILEGED_EVENTS_LIMIT = 300;
    private const CONTEXT_KEY = '_context';
    private const LEVELS = [ 'all', 'standard', 'warning' ];
    private const ROUTINE_CATEGORIES = [ 'settings', 'scanner', 'updates', 'content' ];
    private $plugin_name;
    private static bool $schema_repair_attempted = false;

    public function __construct( string $plugin_name, string $version ) {
        $this->plugin_name = $plugin_name;
    }

    public function initialize( Module_Loader $loader ) {
        // Authentication
        $loader->add_action( 'wp_login', $this, 'log_login', 10, 2 );
        $loader->add_action( 'wp_login_failed', $this, 'log_login_failed', 10, 2 );
        $loader->add_action( 'wp_logout', $this, 'log_user_logout' );
        $loader->add_action( 'sitefort_2fa_enrolled', $this, 'log_2fa_enrolled', 10, 2 );
        $loader->add_action( 'sitefort_2fa_disabled', $this, 'log_2fa_disabled', 10, 2 );
        $loader->add_action( 'sitefort_2fa_recovery_codes_regenerated', $this, 'log_2fa_recovery_codes_regenerated', 10, 2 );
        $loader->add_action( 'sitefort_2fa_verified', $this, 'log_2fa_verified', 10, 2 );
        $loader->add_action( 'sitefort_2fa_verification_failed', $this, 'log_2fa_verification_failed', 10, 2 );
        $loader->add_action( 'sitefort_2fa_challenge_locked', $this, 'log_2fa_challenge_locked', 10, 2 );
        $loader->add_action( 'sitefort_2fa_fallback_activated', $this, 'log_2fa_fallback_activated', 10, 2 );
        $loader->add_action( 'sitefort_2fa_unavailable', $this, 'log_2fa_unavailable', 10, 2 );
        $loader->add_action( 'sitefort_2fa_remembered_device', $this, 'log_2fa_remembered_device', 10, 2 );
        $loader->add_action( 'sitefort_2fa_method_changed', $this, 'log_2fa_method_changed', 10, 2 );
        $loader->add_action( 'sitefort_2fa_reset_by_admin', $this, 'log_2fa_reset_by_admin', 10, 2 );
        $loader->add_action( 'sitefort_2fa_grace_extended', $this, 'log_2fa_grace_extended', 10, 2 );
        $loader->add_action( 'sitefort_2fa_reminder_sent', $this, 'log_2fa_reminder_sent', 10, 2 );
        $loader->add_action( 'sitefort_2fa_imported', $this, 'log_2fa_imported', 10, 2 );

        // Plugins / Themes / Core
        $loader->add_action( 'activated_plugin', $this, 'log_plugin_activation' );
        $loader->add_action( 'deactivated_plugin', $this, 'log_plugin_deactivation' );
        $loader->add_action( 'switch_theme', $this, 'log_theme_switch' );
        $loader->add_action( 'upgrader_process_complete', $this, 'log_update_complete', 10, 2 );

        // User lifecycle
        $loader->add_action( 'user_register', $this, 'log_user_registration' );
        $loader->add_action( 'delete_user', $this, 'log_user_deletion' );
        $loader->add_action( 'wp_update_user', $this, 'log_user_update', 10, 2 );
        $loader->add_action( 'set_user_role', $this, 'log_role_set', 10, 3 );
        $loader->add_action( 'add_user_role', $this, 'record_privileged_role_added', 10, 2 );
        $loader->add_action( 'added_user_meta', $this, 'record_privileged_user_meta_added', 10, 4 );
        $loader->add_action( 'updated_user_meta', $this, 'record_privileged_user_meta_updated', 10, 4 );
        $loader->add_action( 'granted_super_admin', $this, 'record_privileged_super_admin_granted', 10, 1 );
        $loader->add_action( 'revoked_super_admin', $this, 'log_super_admin_revoked', 10, 1 );
        $loader->add_action( 'sitefort_admin_username_changed', $this, 'log_admin_username_changed', 10, 3 );

        // Password events
        $loader->add_action( 'retrieve_password', $this, 'log_password_reset_requested', 10, 1 );
        $loader->add_action( 'password_reset', $this, 'log_password_reset', 10, 2 );

        // Application passwords
        $loader->add_action( 'wp_create_application_password', $this, 'log_app_password_created', 10, 4 );
        $loader->add_action( 'wp_delete_application_password', $this, 'log_app_password_deleted', 10, 2 );

        // Settings
        $loader->add_action( 'updated_option', $this, 'log_option_update', 10, 3 );

        // Published content
        ( new ContentChangeMonitor() )->register( $loader );

        // API
        $loader->add_action( 'rest_api_init', $this, 'register_routes' );

        // Retention policy: schedule daily cleanup of old audit log entries.
        $loader->add_action( 'sitefort_audit_log_cleanup', $this, 'cleanup_old_entries' );
        if ( ! InstallationScope::wp_next_scheduled( 'sitefort_audit_log_cleanup' ) ) {
            InstallationScope::wp_schedule_event( time(), 'daily', 'sitefort_audit_log_cleanup' );
        }
    }

    /**
     * Delete old audit log entries (database + file).
     *
     * Database retention uses `data_retention_days` from global settings.
     * File retention uses `audit_file_retention_days` (separate setting).
     */
    public function cleanup_old_entries(): void {
        global $wpdb;
        $table = self::table_identifier( InstallationScope::table_prefix() . self::TABLE_NAME );

        $global_settings = SettingsStore::get( SettingsStore::COL_GLOBAL );

        // --- Database cleanup ---
        $db_days = isset( $global_settings['data_retention_days'] ) ? (int) $global_settings['data_retention_days'] : 90;
        $db_days = (int) apply_filters( 'sitefort_audit_log_retention_days', $db_days );
        if ( $db_days < 1 ) {
            $db_days = 90;
        }

        $cutoff = time() - ( $db_days * DAY_IN_SECONDS );
        // phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $sql = $wpdb->prepare( "DELETE FROM {$table} WHERE created_at < %d", $cutoff );
        // phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        if ( is_string( $sql ) && '' !== $sql ) {
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Applies retention cleanup to the plugin-owned audit log table.
            $wpdb->query( $sql );
        }

        // --- File cleanup ---
        $storage = $global_settings['audit_log_storage'] ?? 'database';
        if ( 'file' === $storage || 'both' === $storage ) {
            $file_days = isset( $global_settings['audit_file_retention_days'] ) ? (int) $global_settings['audit_file_retention_days'] : 90;
            if ( $file_days < 1 ) {
                $file_days = 90;
            }

            require_once __DIR__ . '/AuditFileLogger.php';
            AuditFileLogger::cleanup_old_files( $file_days );
        }
    }

    public function register_routes() {
        register_rest_route( $this->plugin_name . '/v1', '/audit/log', array(
            'methods' => 'GET',
            'callback' => array( $this, 'get_log_items' ),
            'permission_callback' => function () {
                return \SiteFort\Includes\Capabilities::can_manage_plugin();
            },
        ) );

        register_rest_route( $this->plugin_name . '/v1', '/audit/log', array(
            'methods' => 'DELETE',
            'callback' => array( $this, 'clear_all_logs' ),
            'permission_callback' => function () {
                return \SiteFort\Includes\Capabilities::can_manage_plugin();
            },
        ) );
    }

    /**
     * Delete all audit log entries (database + file).
     */
    public function clear_all_logs( \WP_REST_Request $request ) {
        global $wpdb;
        $table = self::table_identifier( InstallationScope::table_prefix() . self::TABLE_NAME );

        // TRUNCATE is faster but may be blocked; fall back to DELETE if so.
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- TRUNCATE targets a validated plugin-owned audit log table.
        $db_result = $wpdb->query( "TRUNCATE TABLE {$table}" );
        if ( false === $db_result ) {
            // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- DELETE fallback targets a validated plugin-owned audit log table.
            $db_result = $wpdb->query( "DELETE FROM {$table}" );
        }

        if ( false === $db_result ) {
            return rest_ensure_response( [ 'success' => false, 'message' => __( 'Failed to clear database logs.', 'sitefort' ) ] );
        }

        // Also clear file logs.
        require_once __DIR__ . '/AuditFileLogger.php';
        AuditFileLogger::purge_all();

        // Keep a tamper-evident marker and avoid suppression by info-level filters.
        self::add_log( 'Audit Log Cleared', [], 'warning', 'settings' );

        return rest_ensure_response( [ 'success' => true, 'message' => __( 'All log entries have been cleared.', 'sitefort' ) ] );
    }

    public function get_log_items( \WP_REST_Request $request ) {
        $per_page = max( 1, min( 500, (int) ( $request->get_param( 'per_page' ) ?: 15 ) ) );
        $page     = max( 1, (int) ( $request->get_param( 'page' ) ?: 1 ) );
        $filters  = [
            'severity' => sanitize_key( (string) $request->get_param( 'severity' ) ),
            'search'   => trim( sanitize_text_field( (string) $request->get_param( 'search' ) ) ),
        ];
        $counts   = self::count_entries( $filters );
        $severity = in_array( $filters['severity'], [ 'info', 'warning', 'critical' ], true ) ? $filters['severity'] : 'total';

        return rest_ensure_response( [
            'items'  => self::get_formatted_entries( $filters + [ 'limit' => $per_page, 'offset' => ( $page - 1 ) * $per_page ] ),
            'total'  => $counts[ $severity ],
            'counts' => $counts,
        ] );
    }

    /**
     * Read and format audit log rows for admin surfaces.
     *
     * @param array{
     *     limit?: int,
     *     offset?: int,
     *     category?: string,
     *     events?: array<int,string>,
     *     severity?: string,
     *     search?: string,
     *     summary_context?: string
     * } $args Query options.
     * @return array<int,array<string,mixed>>
     */
    public static function get_formatted_entries( array $args = [] ): array {
        global $wpdb;

        $limit           = isset( $args['limit'] ) ? (int) $args['limit'] : 100;
        $limit           = max( 1, min( 500, $limit ) );
        $offset          = max( 0, (int) ( $args['offset'] ?? 0 ) );
        $summary_context = isset( $args['summary_context'] ) ? sanitize_key( (string) $args['summary_context'] ) : 'default';

        $table = self::table_identifier( InstallationScope::table_prefix() . self::TABLE_NAME );
        [ $where, $params ] = self::entry_filters( $args );
        $prepared = self::prepare_dynamic_statement(
            $wpdb,
            "SELECT * FROM {$table}{$where} ORDER BY created_at DESC, id DESC LIMIT %d OFFSET %d",
            array_merge( $params, [ $limit, $offset ] )
        );

        $logs = [];
        if ( is_string( $prepared ) && '' !== $prepared ) {
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared audit query.
            $logs = $wpdb->get_results( $prepared, ARRAY_A );
        }
        if ( ! is_array( $logs ) ) {
            $logs = [];
        }

        $user_ids = array_unique(
            array_filter(
                array_map(
                    static function ( $log ): int {
                        return (int) ( $log['user_id'] ?? 0 );
                    },
                    $logs
                )
            )
        );

        $user_map = [];
        if ( ! empty( $user_ids ) ) {
            // blog_id 0 searches the whole network, not just the current site.
            $users = get_users( [ 'include' => $user_ids, 'blog_id' => 0 ] );
            foreach ( $users as $user ) {
                $user_map[ $user->ID ] = $user;
            }
        }

        $formatted     = [];
        $site_timezone = wp_timezone();
        foreach ( $logs as $log ) {
            $meta = json_decode( (string) ( $log['meta'] ?? '' ), true );
            if ( ! is_array( $meta ) ) {
                $meta = [];
            }
            $context = isset( $meta[ self::CONTEXT_KEY ] ) && is_array( $meta[ self::CONTEXT_KEY ] ) ? $meta[ self::CONTEXT_KEY ] : [];
            unset( $meta[ self::CONTEXT_KEY ] );

            $event      = (string) ( $log['event'] ?? '' );
            $meta       = self::normalize_details_for_response( $event, $meta );
            $user_id    = (int) ( $log['user_id'] ?? 0 );
            $user       = $user_map[ $user_id ] ?? null;
            $event_time = max( 0, (int) ( $log['created_at'] ?? 0 ) );
            $ip         = isset( $log['ip_address'] ) ? (string) $log['ip_address'] : '';
            $category   = isset( $log['category'] ) ? (string) $log['category'] : 'general';
            $actor      = (string) ( $context['actor'] ?? ( $user_id > 0 ? 'user' : 'system' ) );

            if ( isset( $context['roles'] ) && is_array( $context['roles'] ) ) {
                $role = self::normalize_logged_role_string( implode( ', ', $context['roles'] ) );
            } else {
                $role = $user instanceof \WP_User ? self::get_wordpress_role_display_for_user( $user ) : '';
            }

            // Username as recorded, so renamed or deleted accounts keep their history.
            $login = isset( $context['user_login'] ) && is_string( $context['user_login'] ) ? $context['user_login'] : '';
            if ( $user ) {
                $user_label = '' !== $login ? $login : $user->user_login;
            } elseif ( $user_id > 0 ) {
                $user_label = '' !== $login
                    ? sprintf( /* translators: %s: username of an account that no longer exists. */ __( '%s (deleted)', 'sitefort' ), $login )
                    : sprintf( /* translators: %d: ID of a user account that no longer exists. */ __( 'Deleted user #%d', 'sitefort' ), $user_id );
            } elseif ( 'User Login' === $event && is_string( $meta['username'] ?? null ) && '' !== $meta['username'] ) {
                // Logins recorded before 2.1.6 have no user ID.
                $user_label = $meta['username'];
                $actor      = 'user';
            } else {
                $user_label = 'unauthenticated' === $actor ? __( 'Not signed in', 'sitefort' ) : __( 'System', 'sitefort' );
            }

            $formatted[] = [
                'id'                => (int) ( $log['id'] ?? 0 ),
                'timestamp'         => gmdate( 'Y-m-d\TH:i:s\Z', $event_time ),
                'timestamp_display' => wp_date( 'Y-m-d H:i:s P', $event_time, $site_timezone ),
                'event_time'        => $event_time,
                'event'             => self::display_event_name( $event ),
                'event_key'         => $event,
                'user'              => $user_label,
                'user_id'           => $user_id,
                'actor'             => $actor,
                'ip'                => $ip,
                'ip_unverified'     => AuditContext::ip_is_unverified( $ip, $context ),
                'role'              => $role,
                'category'          => $category,
                'details'           => $meta,
                'request'           => array_intersect_key( $context, array_flip( [ 'channel', 'method', 'path', 'route' ] ) ),
                'revision_url'      => self::revision_url( $category, $meta ),
                'severity'          => isset( $log['level'] ) ? (string) $log['level'] : 'info',
                'summary'           => self::build_message( $event, $meta, $summary_context ),
            ];
        }

        return $formatted;
    }

    /**
     * Severity counts and distinct users for the filters, ignoring the severity filter itself.
     *
     * @param array<string,mixed> $args
     * @return array{total:int,info:int,warning:int,critical:int,users:int}
     */
    private static function count_entries( array $args = [] ): array {
        global $wpdb;

        unset( $args['severity'] );
        $table = self::table_identifier( InstallationScope::table_prefix() . self::TABLE_NAME );
        [ $where, $params ] = self::entry_filters( $args );
        $counts = [ 'total' => 0, 'info' => 0, 'warning' => 0, 'critical' => 0, 'users' => 0 ];

        $levels_sql = self::prepare_dynamic_statement( $wpdb, "SELECT level, COUNT(*) AS n FROM {$table}{$where} GROUP BY level", $params );
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared audit query.
        $rows = '' !== $levels_sql ? $wpdb->get_results( $levels_sql, ARRAY_A ) : [];
        foreach ( is_array( $rows ) ? $rows : [] as $row ) {
            $n     = (int) ( $row['n'] ?? 0 );
            $level = (string) ( $row['level'] ?? '' );
            $counts['total'] += $n;
            if ( 'info' === $level || 'warning' === $level ) {
                $counts[ $level ] += $n;
            } elseif ( 'error' === $level || 'critical' === $level ) {
                $counts['critical'] += $n;
            }
        }

        $users_where = '' === $where ? ' WHERE user_id > 0' : $where . ' AND user_id > 0';
        $users_sql   = self::prepare_dynamic_statement( $wpdb, "SELECT COUNT(DISTINCT user_id) FROM {$table}{$users_where}", $params );
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared audit query.
        $counts['users'] = '' !== $users_sql ? (int) $wpdb->get_var( $users_sql ) : 0;

        return $counts;
    }

    /**
     * @param array<string,mixed> $args
     * @return array{0:string,1:array<int,mixed>}
     */
    private static function entry_filters( array $args ): array {
        global $wpdb;

        $clauses = [];
        $params  = [];

        $category = isset( $args['category'] ) ? sanitize_key( (string) $args['category'] ) : '';
        if ( '' !== $category ) {
            $clauses[] = 'category = %s';
            $params[]  = $category;
        }

        $events = array_values(
            array_filter(
                array_map(
                    static fn( $event ): string => sanitize_text_field( (string) $event ),
                    isset( $args['events'] ) && is_array( $args['events'] ) ? $args['events'] : []
                ),
                static fn( string $event ): bool => '' !== $event
            )
        );
        if ( ! empty( $events ) ) {
            $clauses[] = 'event IN (' . implode( ', ', array_fill( 0, count( $events ), '%s' ) ) . ')';
            $params    = array_merge( $params, $events );
        }

        $severity = isset( $args['severity'] ) ? sanitize_key( (string) $args['severity'] ) : '';
        if ( 'info' === $severity || 'warning' === $severity ) {
            $clauses[] = 'level = %s';
            $params[]  = $severity;
        } elseif ( 'critical' === $severity ) {
            $clauses[] = "level IN ('error', 'critical')";
        }

        $search = isset( $args['search'] ) ? trim( (string) $args['search'] ) : '';
        if ( '' !== $search ) {
            $like      = '%' . $wpdb->esc_like( $search ) . '%';
            $clauses[] = "(event LIKE %s OR message LIKE %s OR ip_address LIKE %s OR meta LIKE %s OR user_id IN (SELECT ID FROM {$wpdb->users} WHERE user_login LIKE %s))";
            $params    = array_merge( $params, array_fill( 0, 5, $like ) );
        }

        return [ empty( $clauses ) ? '' : ' WHERE ' . implode( ' AND ', $clauses ), $params ];
    }

    private static function revision_url( string $category, array $meta ): string {
        $revision = (int) ( $meta['revision_id'] ?? 0 );
        // Revisions only hold the title, content and excerpt.
        if ( 'content' !== $category || $revision <= 0 || ! array_intersect( (array) ( $meta['changed'] ?? [] ), [ 'title', 'content', 'excerpt' ] ) ) {
            return '';
        }

        return get_admin_url( (int) ( $meta['blog_id'] ?? 0 ) ?: null, 'revision.php?revision=' . $revision );
    }

    /**
     * Normalize response details so the frontend receives stable values.
     *
     * @param string $event Event name.
     * @param array  $meta  Raw stored metadata.
     * @return array
     */
    private static function normalize_details_for_response( string $event, array $meta ): array {
        if ( 'Login Failed' === $event ) {
            $normalized_username = self::normalize_login_identifier( $meta['username'] ?? '' );
            $meta['username'] = '' !== $normalized_username ? $normalized_username : 'unknown';
        }

        if ( 'User Registered' === $event && isset( $meta['role'] ) && is_string( $meta['role'] ) ) {
            $meta['role'] = self::normalize_logged_role_string( $meta['role'] );
        }

        if ( 'User Role Changed' === $event ) {
            if ( isset( $meta['from'] ) && is_string( $meta['from'] ) ) {
                $meta['from'] = self::normalize_logged_role_string( $meta['from'], 'none' );
            }
            if ( isset( $meta['to'] ) && is_string( $meta['to'] ) ) {
                $meta['to'] = self::normalize_logged_role_string( $meta['to'], 'none' );
            }
        }

        return $meta;
    }

    /** Prefer core role labels and fall back to custom roles for audit display. */
    private static function get_wordpress_role_display_for_user( \WP_User $user, string $empty_display = '' ): string {
        $roles = is_array( $user->roles ) ? $user->roles : [];
        return self::normalize_logged_role_string( implode( ', ', $roles ), $empty_display );
    }

    /** Normalize a comma-delimited role string for audit display. */
    private static function normalize_logged_role_string( string $role_string, string $empty_display = '' ): string {
        $raw_roles = array_filter(
            array_map(
                'trim',
                explode( ',', $role_string )
            ),
            static function ( $role ): bool {
                return is_string( $role ) && '' !== $role;
            }
        );

        if ( empty( $raw_roles ) ) {
            return $empty_display;
        }

        $core_role_slugs = [
            'administrator',
            'editor',
            'author',
            'contributor',
            'subscriber',
        ];

        $preferred_roles = array_values(
            array_filter(
                $raw_roles,
                static function ( string $role ) use ( $core_role_slugs ): bool {
                    return in_array( $role, $core_role_slugs, true );
                }
            )
        );

        $roles_for_display = ! empty( $preferred_roles ) ? $preferred_roles : $raw_roles;
        $display_roles     = self::map_role_slugs_to_labels( $roles_for_display );

        if ( empty( $display_roles ) ) {
            return $empty_display;
        }

        return implode( ', ', $display_roles );
    }

    /** Map role slugs to unique display labels. */
    private static function map_role_slugs_to_labels( array $roles ): array {
        $wp_roles      = function_exists( 'wp_roles' ) ? wp_roles() : null;
        $display_roles = [];

        foreach ( $roles as $role ) {
            $label = $role;
            if ( $wp_roles && isset( $wp_roles->roles[ $role ]['name'] ) && is_string( $wp_roles->roles[ $role ]['name'] ) ) {
                $label = $wp_roles->roles[ $role ]['name'];
            } else {
                $label = ucwords( str_replace( '_', ' ', $role ) );
            }

            if ( ! in_array( $label, $display_roles, true ) ) {
                $display_roles[] = $label;
            }
        }

        return $display_roles;
    }

    /**
     * Convert stored audit event keys into user-facing labels.
     *
     * Storage keeps stable internal event identifiers; admin surfaces should
     * render normalized, human-readable titles.
     */
    private static function display_event_name( string $event ): string {
        switch ( $event ) {
            case 'scan_action_delete':
                return __('File Deleted', 'sitefort');
            case 'scan_action_quarantine':
                return __('File Quarantined', 'sitefort');
            case 'scan_action_repair':
                return __('File Repaired', 'sitefort');
            case 'scan_action_quarantine_restore':
                return __('Quarantine Restored', 'sitefort');
            case 'scan_action_quarantine_snapshot_restore':
                return 'Pre-Repair Backup Restored';
            case 'scan_action_quarantine_purge':
                return __('Quarantine Purged', 'sitefort');
            default:
                return $event;
        }
    }

    public static function is_enabled(): bool {
        $settings = SettingsStore::get( SettingsStore::COL_GLOBAL );
        return ! isset( $settings['audit_log_enabled'] ) || (bool) $settings['audit_log_enabled'];
    }

    public static function level(): string {
        $level = (string) ( SettingsStore::get( SettingsStore::COL_GLOBAL )['audit_log_level'] ?? 'standard' );
        return in_array( $level, self::LEVELS, true ) ? $level : 'standard';
    }

    /**
     * Add an entry to the audit log.
     *
     * Dispatches to database, file, or both based on the `audit_log_storage`
     * setting. Falls back to database if file write fails, and to error_log
     * if both fail.
     *
     * @param string $event    Event name.
     * @param array  $details  Additional details.
     * @param string $severity Log level (info, warning, error).
     * @param string $category Event category.
     */
    public static function add_log( $event, $details = [], $severity = 'info', $category = 'general' ) {
        // Skip logging when the audit tables are not available in isolated analysis environments.
        global $wpdb;
        if ( str_starts_with( $wpdb->prefix, 'wp_pc_' ) ) {
            return;
        }

        // Reentrancy guard: get_option() can trigger updated_option → add_log().
        static $logging_in_progress = false;
        if ( $logging_in_progress ) {
            return;
        }
        $logging_in_progress = true;

        try {
            $details = is_array( $details ) ? $details : [];
            $actor_user_id   = isset( $details['_actor_user_id'] ) ? (int) $details['_actor_user_id'] : 0;
            $unauthenticated = ! empty( $details['_unauthenticated'] );
            unset( $details['_actor_user_id'], $details['_actor_username'], $details['_unauthenticated'], $details[ self::CONTEXT_KEY ] );

            $user = $unauthenticated ? null : ( $actor_user_id > 0 ? get_userdata( $actor_user_id ) : wp_get_current_user() );
            $user = $user instanceof \WP_User && $user->exists() ? $user : null;
            $user_id = $user ? (int) $user->ID : 0;

            // Determine storage mode.
            $global_settings = SettingsStore::get( SettingsStore::COL_GLOBAL );

            // Apply log level filter before writing.
            $log_level = self::level();
            if ( 'warning' === $log_level ) {
                if ( 'info' === $severity ) {
                    $logging_in_progress = false;
                    return;
                }
            } elseif ( 'standard' === $log_level ) {
                if ( 'info' === $severity && in_array( $category, self::ROUTINE_CATEGORIES, true ) ) {
                    $logging_in_progress = false;
                    return;
                }
            }
            // 'all': no filtering.

            if ( $event !== 'Configuration Import' && ! self::is_enabled() ) {
                $logging_in_progress = false;
                return;
            }

            $storage = $global_settings['audit_log_storage'] ?? 'database';
            if ( ! in_array( $storage, [ 'database', 'file', 'both' ], true ) ) {
                $storage = 'database';
            }

            $resolution = IpDetector::resolve();
            $ip         = (string) $resolution['ip'];
            $message    = self::build_message( $event, $details );
            $context    = AuditContext::capture( $user, (string) $resolution['confidence'] );
            $stored     = $details + [ self::CONTEXT_KEY => $context ];
            $username   = $user ? $user->user_login : ( 'unauthenticated' === $context['actor'] ? __( 'Not signed in', 'sitefort' ) : __( 'System', 'sitefort' ) );

            $db_success   = false;
            $file_success = false;

            // --- Database logging ---
            if ( 'database' === $storage || 'both' === $storage ) {
                $db_success = self::write_to_database( $event, $message, $stored, $severity, $category, $user_id, $ip );
            }

            // --- File logging ---
            if ( 'file' === $storage || 'both' === $storage ) {
                require_once __DIR__ . '/AuditFileLogger.php';
                $file_success = AuditFileLogger::write( $event, $stored, $severity, $category, $user_id, $username, $ip );
            }

            // --- Graceful degradation: file-only mode but file failed → fall back to DB ---
            if ( 'file' === $storage && ! $file_success ) {
                $db_success = self::write_to_database( $event, $message, $stored, $severity, $category, $user_id, $ip );
            }

            // --- Last resort ---
            if ( ! $db_success && ! $file_success ) {
                @sitefort_log( 'SiteFort AuditLog: logging failed for event: ' . $event );
            }

            if ( $db_success || $file_success ) {
                // Fire hook for Cloud StatePush batching.
                do_action( 'sitefort_audit_log_entry', $event, [
                    'message'  => $message,
                    'details'  => $details,
                    'username' => $username,
                    'user_id'  => $user_id,
                    'ip'       => $ip,
                    'level'    => $severity,
                    'category' => $category,
                ] );

                // Backward-compatible hook used by Reporting cache busting.
                do_action( 'sitefort_audit_log_created' );
            }
        } finally {
            $logging_in_progress = false;
        }
    }

    /**
     * Build a human-readable message for an audit event.
     *
     * Mirrors the formatEventMessage() logic in the plugin admin React component
     * so the same rich descriptions are available in both the plugin UI and the
     * Console central audit view.
     *
     * @param string $event   Event name.
     * @param array  $details Event metadata.
     * @param string $context Consumer context for summary formatting.
     * @return string
     */
    public static function build_message( string $event, array $details, string $context = 'default' ): string {
        $raw_username = isset( $details['username'] ) && is_string( $details['username'] ) ? trim( $details['username'] ) : '';
        $u            = $raw_username !== '' ? '"' . $raw_username . '"' : __('A user', 'sitefort');
        $context      = sanitize_key( $context );
        $is_xmlrpc    = 'xml-rpc' === sanitize_key( (string) ( $details['authentication_channel'] ?? '' ) );

        switch ( $event ) {
            case 'Configuration Import':
                return sprintf( /* translators: 1: import outcome, 2: comma-separated settings sections. */ __( 'Configuration import: %1$s. Sections: %2$s.', 'sitefort' ), (string) ( $details['status'] ?? '' ), implode( ', ', (array) ( $details['sections'] ?? [] ) ) );

            // Authentication
            case 'User Login':
                return sprintf( /* translators: %s: user label. */ __('%s logged in successfully.', 'sitefort'), $u );
            case 'User Logout':
                return sprintf( /* translators: %s: user label. */ __('%s logged out.', 'sitefort'), $u );
            case 'Login Failed':
                $id = $raw_username !== '' ? $raw_username : 'unknown';
                if ( $is_xmlrpc ) {
                    return $id !== 'unknown'
                        ? sprintf( /* translators: %s: attempted username. */ __('Failed XML-RPC authentication attempt for "%s".', 'sitefort'), $id )
                        : __('Failed XML-RPC authentication attempt with unknown username.', 'sitefort');
                }
                return $id !== 'unknown'
                    ? sprintf( /* translators: %s: attempted username. */ __('Failed login attempt for "%s".', 'sitefort'), $id )
                    : __('Failed login attempt with unknown username.', 'sitefort');
            case 'Two-Factor Enabled': {
                $method_label = self::format_2fa_method_label( (string) ( $details['method'] ?? '' ) );
                return '' !== $method_label
                    ? sprintf( /* translators: 1: user label, 2: two-factor method. */ __('%1$s enabled two-factor authentication with %2$s.', 'sitefort'), $u, $method_label )
                    : sprintf( /* translators: %s: user label. */ __('%s enabled two-factor authentication.', 'sitefort'), $u );
            }
            case 'Two-Factor Disabled': {
                $method_label = self::format_2fa_method_label( (string) ( $details['previous_method'] ?? '' ) );
                return '' !== $method_label
                    ? sprintf( /* translators: 1: user label, 2: two-factor method. */ __('%1$s disabled two-factor authentication (%2$s).', 'sitefort'), $u, $method_label )
                    : sprintf( /* translators: %s: user label. */ __('%s disabled two-factor authentication.', 'sitefort'), $u );
            }
            case 'Recovery Codes Regenerated': {
                $remaining = isset( $details['recovery_codes_remaining'] ) ? (int) $details['recovery_codes_remaining'] : 0;
                return $remaining > 0
                    ? sprintf( /* translators: 1: user label, 2: available recovery code count. */ __('%1$s generated a new set of recovery codes (%2$d available).', 'sitefort'), $u, $remaining )
                    : sprintf( /* translators: %s: user label. */ __('%s generated a new set of recovery codes.', 'sitefort'), $u );
            }
            case 'Two-Factor Verified': {
                $method_label = self::format_2fa_method_label( (string) ( $details['method_used'] ?? $details['configured_method'] ?? '' ) );
                $remembered   = ! empty( $details['remember_device'] );

                if ( '' === $method_label ) {
                    return sprintf( /* translators: %s: user label. */ __('%s completed two-factor verification.', 'sitefort'), $u );
                }

                if ( $remembered && 'recovery' !== sanitize_key( (string) ( $details['method_used'] ?? $details['configured_method'] ?? '' ) ) ) {
                    return sprintf( /* translators: 1: user label, 2: two-factor method. */ __('%1$s completed two-factor verification with %2$s and trusted this device for future sign-ins.', 'sitefort'), $u, $method_label );
                }

                return sprintf( /* translators: 1: user label, 2: two-factor method. */ __('%1$s completed two-factor verification with %2$s.', 'sitefort'), $u, $method_label );
            }
            case 'Two-Factor Verification Failed': {
                $method_label = self::format_2fa_method_label( (string) ( $details['submitted_method'] ?? $details['configured_method'] ?? '' ) );
                $fail_count   = isset( $details['fail_count'] ) ? (int) $details['fail_count'] : 0;
                $max_failures = isset( $details['max_failures'] ) ? (int) $details['max_failures'] : 0;
                $base         = '' !== $method_label
                    ? sprintf( /* translators: 1: user label, 2: two-factor method. */ __('%1$s submitted an invalid %2$s code.', 'sitefort'), $u, $method_label )
                    : sprintf( /* translators: %s: user label. */ __('%s submitted an invalid two-factor verification code.', 'sitefort'), $u );

                if ( $fail_count > 0 && $max_failures > 0 ) {
                    return sprintf( /* translators: 1: verification failure sentence, 2: failed verification count, 3: verification attempt limit. */ __('%1$s Attempt %2$d of %3$d.', 'sitefort'), $base, $fail_count, $max_failures );
                }

                return $base;
            }
            case 'Two-Factor Challenge Locked': {
                $fail_count = isset( $details['fail_count'] ) ? (int) $details['fail_count'] : 0;
                return $fail_count > 0
                    ? sprintf( /* translators: 1: user label, 2: failed verification count. */ __('%1$s\'s two-factor challenge was locked after %2$d failed verification attempts.', 'sitefort'), $u, $fail_count )
                    : sprintf( /* translators: %s: user label. */ __('%s\'s two-factor challenge was locked after repeated failed verification attempts.', 'sitefort'), $u );
            }
            case 'Two-Factor Fallback Activated': {
                $from_label   = self::format_2fa_method_label( (string) ( $details['configured_method'] ?? '' ) );
                $to_label     = self::format_2fa_method_label( (string) ( $details['effective_method'] ?? '' ) );
                $reason_label = self::format_2fa_reason_label( (string) ( $details['reason'] ?? '' ) );

                if ( '' !== $from_label && '' !== $to_label && '' !== $reason_label ) {
                    return sprintf( /* translators: 1: user label, 2: previous two-factor method, 3: new two-factor method, 4: fallback or unavailability reason. */ __('%1$s\'s two-factor challenge switched from %2$s to %3$s because %4$s.', 'sitefort'), $u, $from_label, $to_label, $reason_label );
                }

                if ( '' !== $from_label && '' !== $to_label ) {
                    return sprintf( /* translators: 1: user label, 2: previous two-factor method, 3: new two-factor method. */ __('%1$s\'s two-factor challenge switched from %2$s to %3$s.', 'sitefort'), $u, $from_label, $to_label );
                }

                return sprintf( /* translators: %s: user label. */ __('%s\'s two-factor challenge switched to an alternate verification method.', 'sitefort'), $u );
            }
            case 'Two-Factor Unavailable': {
                $reason_label = self::format_2fa_reason_label( (string) ( $details['reason'] ?? '' ) );
                return '' !== $reason_label
                    ? sprintf( /* translators: 1: user label, 2: fallback or unavailability reason. */ __('%1$s could not continue two-factor verification because %2$s.', 'sitefort'), $u, $reason_label )
                    : sprintf( /* translators: %s: user label. */ __('%s could not continue two-factor verification because no available method could be used.', 'sitefort'), $u );
            }
            case 'Two-Factor Remembered Device Accepted':
                return sprintf( /* translators: %s: user label. */ __('%s bypassed the interactive two-factor challenge using a remembered device.', 'sitefort'), $u );
            case 'Two-Factor Method Changed': {
                $from_label = self::format_2fa_method_label( (string) ( $details['previous_method'] ?? '' ) );
                $to_label   = self::format_2fa_method_label( (string) ( $details['method'] ?? '' ) );
                return '' !== $from_label && '' !== $to_label
                    ? sprintf( /* translators: 1: user label, 2: previous two-factor method, 3: new two-factor method. */ __('%1$s changed the two-factor method from %2$s to %3$s.', 'sitefort'), $u, $from_label, $to_label )
                    : sprintf( /* translators: %s: user label. */ __('%s changed the two-factor method.', 'sitefort'), $u );
            }
            case 'Two-Factor Reset': {
                $actor = isset( $details['actor'] ) && is_string( $details['actor'] ) ? $details['actor'] : '';
                return '' !== $actor
                    ? sprintf( /* translators: 1: administrator username, 2: user label. */ __('%1$s reset two-factor authentication for %2$s.', 'sitefort'), $actor, $u )
                    : sprintf( /* translators: %s: user label. */ __('Two-factor authentication was reset for %s.', 'sitefort'), $u );
            }
            case 'Two-Factor Grace Extended': {
                $days  = isset( $details['days'] ) ? (int) $details['days'] : 0;
                $actor = isset( $details['actor'] ) && is_string( $details['actor'] ) ? $details['actor'] : '';
                return sprintf( /* translators: 1: administrator username, 2: user label, 3: number of days. */ _n( '%1$s set the two-factor setup deadline for %2$s to %3$d day from now.', '%1$s set the two-factor setup deadline for %2$s to %3$d days from now.', $days, 'sitefort' ), '' !== $actor ? $actor : __( 'An administrator', 'sitefort' ), $u, $days );
            }
            case 'Two-Factor Reminder Sent':
                return sprintf( /* translators: %s: user label. */ __('A two-factor setup reminder was emailed to %s.', 'sitefort'), $u );
            case 'Two-Factor Imported': {
                $actor = isset( $details['actor'] ) && is_string( $details['actor'] ) ? $details['actor'] : '';
                return '' !== $actor
                    ? sprintf( /* translators: 1: administrator username, 2: user label. */ __('%1$s imported Wordfence two-factor authentication for %2$s.', 'sitefort'), $actor, $u )
                    : sprintf( /* translators: %s: user label. */ __('Wordfence two-factor authentication was imported for %s.', 'sitefort'), $u );
            }

            // Password
            case 'Password Changed': {
                $via    = isset( $details['via'] ) && is_string( $details['via'] ) ? $details['via'] : '';
                $by     = isset( $details['changed_by'] ) && is_string( $details['changed_by'] ) ? $details['changed_by'] : '';
                $reason = isset( $details['reason'] ) && is_string( $details['reason'] ) ? $details['reason'] : '';
                if ( $reason !== '' ) {
                    $reason_labels = [
                        'expired'      => __('their password had expired', 'sitefort'),
                        'admin_forced' => __('an administrator required it', 'sitefort'),
                        'breached'     => __('their password appeared in a data breach', 'sitefort'),
                    ];
                    $label = $reason_labels[ $reason ] ?? $reason;
                    return sprintf( /* translators: 1: user label, 2: password-change reason. */ __('%1$s was required to set a new password (%2$s).', 'sitefort'), $u, $label );
                }
                if ( $via === 'admin' && $by !== '' ) return sprintf( /* translators: 1: administrator username, 2: user label. */ __( '"%1$s" changed the password for %2$s.', 'sitefort' ), $by, $u );
                if ( $via === 'profile' )             return sprintf( /* translators: %s: user label. */ __('%s changed their own password.', 'sitefort'), $u );
                if ( $via === 'system' )              return sprintf( /* translators: %s: user label. */ __('Password for %s was changed by the system.', 'sitefort'), $u );
                return sprintf( /* translators: %s: user label. */ __('Password for %s was changed.', 'sitefort'), $u );
            }

            case 'Password Reset Requested':
                return sprintf( /* translators: %s: user label. */ __('%s requested a password reset link.', 'sitefort'), $u );
            case 'Password Reset Completed':
                return sprintf( /* translators: %s: user label. */ __('%s set a new password using the reset link.', 'sitefort'), $u );

            // User management
            case 'User Registered': {
                $email      = isset( $details['email'] ) && is_string( $details['email'] ) ? $details['email'] : '';
                $role       = isset( $details['role'] ) && is_string( $details['role'] ) ? $details['role'] : '';
                $created_by = isset( $details['created_by'] ) && is_string( $details['created_by'] ) ? $details['created_by'] : '';
                // Identity is data; translate the complete sentence, not suffix fragments.
                $identity = $email !== '' ? sprintf( '"%s" (%s)', $raw_username, $email ) : $u;
                if ( 'self_registration' === $created_by ) {
                    return $role !== ''
                        ? sprintf( /* translators: 1: new user's identity, including email when available, 2: role name. */ __( 'New user account %1$s registered through the sign-up form with role %2$s.', 'sitefort' ), $identity, $role )
                        : sprintf( /* translators: %s: new user's identity, including email when available. */ __( 'New user account %s registered through the sign-up form.', 'sitefort' ), $identity );
                }
                if ( $role !== '' && $created_by !== '' ) {
                    return sprintf( /* translators: 1: new user's identity, including email when available, 2: role name, 3: creator username. */ __( 'New user account created for %1$s with role %2$s by "%3$s".', 'sitefort' ), $identity, $role, $created_by );
                }
                if ( $role !== '' ) {
                    return sprintf( /* translators: 1: new user's identity, including email when available, 2: role name. */ __( 'New user account created for %1$s with role %2$s.', 'sitefort' ), $identity, $role );
                }
                if ( $created_by !== '' ) {
                    return sprintf( /* translators: 1: new user's identity, including email when available, 2: creator username. */ __( 'New user account created for %1$s by "%2$s".', 'sitefort' ), $identity, $created_by );
                }
                return sprintf( /* translators: %s: new user's identity, including email when available. */ __( 'New user account created for %s.', 'sitefort' ), $identity );
            }

            case 'Application Password Created': {
                $app = isset( $details['app_name'] ) && is_string( $details['app_name'] ) ? $details['app_name'] : '';
                return $app !== ''
                    ? sprintf( /* translators: 1: user label, 2: application password name. */ __('%1$s created an application password named "%2$s".', 'sitefort'), $u, $app )
                    : sprintf( /* translators: %s: user label. */ __('%s created an application password.', 'sitefort'), $u );
            }
            case 'Application Password Deleted': {
                $app = isset( $details['app_name'] ) && is_string( $details['app_name'] ) ? $details['app_name'] : '';
                return $app !== ''
                    ? sprintf( /* translators: 1: user label, 2: application password name. */ __('%1$s deleted the application password named "%2$s".', 'sitefort'), $u, $app )
                    : sprintf( /* translators: %s: user label. */ __('%s deleted an application password.', 'sitefort'), $u );
            }

            case 'User Deleted':
                return sprintf( /* translators: %s: user label. */ __('User account %s was permanently deleted.', 'sitefort'), $u );
            case 'User Profile Updated':
                return isset( $details['change'] ) && $details['change'] === 'email'
                    ? sprintf( /* translators: %s: user label. */ __('%s updated their email address.', 'sitefort'), $u )
                    : sprintf( /* translators: %s: user label. */ __('%s updated their profile.', 'sitefort'), $u );
            case 'Super Admin Granted':
                return sprintf( /* translators: %s: user label. */ __('%s was granted Super Admin access to the network.', 'sitefort'), $u );
            case 'Super Admin Revoked':
                return sprintf( /* translators: %s: user label. */ __('%s no longer has Super Admin access to the network.', 'sitefort'), $u );
            case 'User Role Changed': {
                $from = isset( $details['from'] ) && is_string( $details['from'] ) ? $details['from'] : '';
                $to   = isset( $details['to'] ) && is_string( $details['to'] ) ? $details['to'] : '';
                return ( $from !== '' && $to !== '' )
                    ? sprintf( /* translators: 1: user label, 2: previous role, 3: new role. */ __('%1$s\'s role was changed from "%2$s" to "%3$s".', 'sitefort'), $u, $from, $to )
                    : sprintf( /* translators: %s: user label. */ __('%s\'s role was changed.', 'sitefort'), $u );
            }

            // Plugins / Themes / Core
            case 'Plugin Activated': {
                $plugin = isset( $details['plugin'] ) && is_string( $details['plugin'] ) ? $details['plugin'] : '';
                return $plugin !== '' ? sprintf( /* translators: %s: plugin name. */ __('Plugin "%s" was activated.', 'sitefort'), $plugin ) : __('A plugin was activated.', 'sitefort');
            }
            case 'Plugin Deactivated': {
                $plugin = isset( $details['plugin'] ) && is_string( $details['plugin'] ) ? $details['plugin'] : '';
                return $plugin !== '' ? sprintf( /* translators: %s: plugin name. */ __('Plugin "%s" was deactivated.', 'sitefort'), $plugin ) : __('A plugin was deactivated.', 'sitefort');
            }
            case 'Plugin Updated': {
                $plugin = isset( $details['plugin'] ) && is_string( $details['plugin'] ) ? $details['plugin'] : '';
                return $plugin !== '' ? sprintf( /* translators: %s: plugin name. */ __('Plugin "%s" was updated.', 'sitefort'), $plugin ) : __('A plugin was updated.', 'sitefort');
            }
            case 'Theme Switched': {
                $theme = isset( $details['theme'] ) && is_string( $details['theme'] ) ? $details['theme'] : '';
                return $theme !== '' ? sprintf( /* translators: %s: theme name. */ __('Active theme changed to "%s".', 'sitefort'), $theme ) : __('The active theme was changed.', 'sitefort');
            }
            case 'Theme Updated': {
                $theme = isset( $details['theme'] ) && is_string( $details['theme'] ) ? $details['theme'] : '';
                return $theme !== '' ? sprintf( /* translators: %s: theme name. */ __('Theme "%s" was updated.', 'sitefort'), $theme ) : __('A theme was updated.', 'sitefort');
            }
            case 'WordPress Core Updated':
                return __( 'WordPress core was updated.', 'sitefort' );

            // Settings
            case 'Hardening Settings Changed': {
                $changes = isset( $details['changes'] ) && is_array( $details['changes'] ) ? $details['changes'] : [];
                if ( empty( $changes ) ) return __('Hardening settings were updated.', 'sitefort');
                $labels = [
                    'disable_xmlrpc'             => 'XML-RPC',
                    'disable_directory_browsing' => __('Directory browsing protection', 'sitefort'),
                    'block_php_uploads'          => __( 'PHP upload blocking', 'sitefort' ),
                    'block_php_plugins'          => __('Plugin PHP blocking', 'sitefort'),
                    'block_php_themes'           => __('Theme PHP blocking', 'sitefort'),
                    'block_sensitive_files'      => __('Sensitive file protection', 'sitefort'),
                    'rename_login_url_enabled'   => __('Login URL renaming', 'sitefort'),
                    'enable_strong_passwords'    => __('Strong password enforcement', 'sitefort'),
                    'password_expiration_days'   => __('Password expiration', 'sitefort'),
                    'max_login_attempts_ip'      => __( 'IP lockout threshold', 'sitefort' ),
                    'max_login_attempts_user'    => __('User lockout threshold', 'sitefort'),
                    'check_breached_passwords'   => __('Breached password checking', 'sitefort'),
                    'captcha_enabled'            => __( 'CAPTCHA protection', 'sitefort' ),
                    'require_2fa_for_admins'     => __( 'Two-factor authentication requirement', 'sitefort' ),
                    'restrict_rest_api'          => __( 'REST API restriction', 'sitefort' ),
                    'hide_wp_version'            => __( 'WordPress version concealment', 'sitefort' ),
                    'password_policy_roles'      => __('Password policy roles', 'sitefort'),
                ];
                $parts = [];
                foreach ( $changes as $key => $val ) {
                    $label  = $labels[ $key ] ?? str_replace( '_', ' ', $key );
                    $to_val = is_array( $val ) ? ( $val['to'] ?? null ) : $val;
                    if ( is_bool( $to_val ) ) {
                        $parts[] = sprintf( $to_val ? /* translators: %s: setting label. */ __( '%s enabled', 'sitefort' ) : /* translators: %s: setting label. */ __( '%s disabled', 'sitefort' ), $label );
                    } else {
                        $parts[] = sprintf( /* translators: 1: setting label, 2: new setting value. */ __('%1$s set to "%2$s"', 'sitefort'), $label, self::stringify_message_value( $to_val ) );
                    }
                }
                return sprintf( /* translators: %1$s: comma-separated setting changes. */ __('Hardening settings updated: %1$s.', 'sitefort'), implode(', ', $parts));
            }

            case 'Site Setting Changed': {
                $option = isset( $details['option'] ) && is_string( $details['option'] ) ? $details['option'] : '';
                $from   = $details['from'] ?? null;
                $to     = $details['to'] ?? null;
                $option_labels = [
                    'siteurl'            => __('Site URL', 'sitefort'),
                    'home'               => __('Home URL', 'sitefort'),
                    'admin_email'        => __('Admin email address', 'sitefort'),
                    'users_can_register' => __('User registration', 'sitefort'),
                    'default_role'       => __('Default user role', 'sitefort'),
                    'active_plugins'     => __('Active plugins list', 'sitefort'),
                    'start_of_week'      => __('Week start day', 'sitefort'),
                ];
                $label = $option_labels[ $option ] ?? ( $option !== '' ? '"' . $option . '"' : __('A site setting', 'sitefort') );
                if ( $from !== null && $to !== null && $option !== 'active_plugins' ) {
                    return sprintf(
                        /* translators: 1: setting label, 2: previous setting value, 3: new setting value. */ __('%1$s was changed from "%2$s" to "%3$s".', 'sitefort'),
                        $label,
                        self::stringify_message_value( $from ),
                        self::stringify_message_value( $to )
                    );
                }
                return sprintf( /* translators: %s: setting label. */ __('%s was changed.', 'sitefort'), $label );
            }

            // Console connection gate
            case 'Console Gate Enabled':
                return __('Console was allowed to manage this site\'s connection.', 'sitefort');
            case 'Console Gate Disabled':
                return __('Console connection disabled locally.', 'sitefort');
            case 'Console Connection Requested':
                return __('Console requested a connection while local approval was required.', 'sitefort');
            case 'Console Connection Approved':
                return __('A pending Console connection request was approved.', 'sitefort');
            case 'Console Connection Dismissed':
                return __('A pending Console connection request was dismissed.', 'sitefort');
            case 'Console Connection Request Withdrawn':
                return __('Console withdrew its pending connection request.', 'sitefort');
            case 'Console Connection Grandfathered':
                return __('This site\'s existing Console connection was preserved when the local approval control was introduced.', 'sitefort');

            // Lockouts
            case 'IP Lockout': {
                $ip = isset( $details['ip'] ) && is_string( $details['ip'] ) ? $details['ip'] : 'unknown';
                $reason       = isset( $details['reason'] ) && is_string( $details['reason'] ) ? trim( $details['reason'] ) : '';
                $attempts     = isset( $details['triggered_after'] ) ? (int) $details['triggered_after'] : 0;
                $window_label = self::format_duration_label( isset( $details['window_seconds'] ) ? (int) $details['window_seconds'] : 0 );

                if ( 'login_protection' === $context ) {
                    if ( 'admin_username_attempt' === $reason ) {
                        return $is_xmlrpc
                            ? __( 'Tried the "admin" username over XML-RPC', 'sitefort' )
                            : __( 'Tried the "admin" username', 'sitefort' );
                    }
                    return self::lockout_trigger_label( $attempts, $window_label, $is_xmlrpc );
                }

                if ( 'admin_username_attempt' === $reason ) {
                    return $is_xmlrpc
                        ? sprintf( /* translators: %s: IP address. */ __( 'IP %s was locked immediately after a blocked XML-RPC "admin" username attempt.', 'sitefort' ), $ip )
                        : sprintf( /* translators: %s: IP address. */ __( 'IP %s was locked immediately after a blocked "admin" username attempt.', 'sitefort' ), $ip );
                }

                if ( $attempts > 0 && '' !== $window_label ) {
                    if ( $is_xmlrpc ) {
                        return sprintf(
                            /* translators: 1: IP address, 2: failed login attempt count, 3: observation window duration. */ __( 'IP %1$s was locked when an XML-RPC authentication failure reached the %2$d-attempt limit within %3$s.', 'sitefort' ),
                            $ip,
                            $attempts,
                            $window_label
                        );
                    }
                    return sprintf(
                        /* translators: 1: IP address, 2: failed login attempt count, 3: observation window duration. */ _n( 'IP %1$s was locked after %2$d failed login attempt within %3$s.', 'IP %1$s was locked after %2$d failed login attempts within %3$s.', $attempts, 'sitefort' ),
                        $ip,
                        $attempts,
                        $window_label
                    );
                }

                return $is_xmlrpc
                    ? sprintf( /* translators: %s: IP address. */ __( 'IP %s was locked out when an XML-RPC authentication failure triggered the configured limit.', 'sitefort' ), $ip )
                    : sprintf( /* translators: %s: IP address. */ __( 'IP %s was locked out after repeated failed login attempts.', 'sitefort' ), $ip );
            }
            case 'User Lockout': {
                $attempts      = isset( $details['triggered_after'] ) ? (int) $details['triggered_after'] : 0;
                $window_label  = self::format_duration_label( isset( $details['window_seconds'] ) ? (int) $details['window_seconds'] : 0 );
                $second_factor = 'two_factor_failures' === ( $details['reason'] ?? '' );

                if ( 'login_protection' === $context ) {
                    return $second_factor
                        ? __( 'Failed 2FA verification · All browsers', 'sitefort' )
                        : self::lockout_trigger_label( $attempts, $window_label, $is_xmlrpc );
                }

                if ( $attempts > 0 && '' !== $window_label ) {
                    if ( $is_xmlrpc ) {
                        return sprintf(
                            /* translators: 1: user label, 2: failed login attempt count, 3: observation window duration. */ __('%1$s was locked when an XML-RPC authentication failure reached the %2$d-attempt limit within %3$s.', 'sitefort'),
                            $u,
                            $attempts,
                            $window_label
                        );
                    }
                    if ( $second_factor ) {
                        return sprintf( /* translators: 1: user label, 2: failed sign-in attempt count, 3: observation window duration. */ _n( '%1$s locked after %2$d failed sign-in attempt in %3$s, ending with a wrong two-factor code. Applies to every browser.', '%1$s locked after %2$d failed sign-in attempts in %3$s, ending with a wrong two-factor code. Applies to every browser.', $attempts, 'sitefort' ), $u, $attempts, $window_label );
                    }

                    return sprintf( /* translators: 1: user label, 2: failed login attempt count, 3: observation window duration. */ _n( '%1$s was locked after %2$d failed login attempt within %3$s.', '%1$s was locked after %2$d failed login attempts within %3$s.', $attempts, 'sitefort' ), $u, $attempts, $window_label );
                }

                return $is_xmlrpc
                    ? sprintf( /* translators: %s: user label. */ __('%s was locked out when an XML-RPC authentication failure triggered the configured limit.', 'sitefort'), $u )
                    : sprintf( /* translators: %s: user label. */ __('%s was locked out after repeated failed login attempts.', 'sitefort'), $u );
            }
            case 'IP Lockout Cleared': {
                $ip = isset( $details['ip'] ) && is_string( $details['ip'] ) ? $details['ip'] : 'unknown';
                return ! empty( $details['attempts_reset'] )
                    ? sprintf( /* translators: %s: IP address. */ __('The login lockout for IP %s was lifted by an administrator and the failed-attempt counter was reset.', 'sitefort'), $ip )
                    : sprintf( /* translators: %s: IP address. */ __('The login lockout for IP %s was lifted by an administrator.', 'sitefort'), $ip );
            }
            case 'User Lockout Cleared':
                if ( ! empty( $details['attempts_reset'] ) ) {
                    return sprintf( /* translators: %s: user label. */ __('The login lockout for %s was lifted by an administrator and the failed-attempt counter was reset.', 'sitefort'), $u );
                }
                return sprintf( /* translators: %s: user label. */ __('The login lockout for %s was lifted by an administrator.', 'sitefort'), $u );

            // Published content
            case 'Content Changed':
            case 'Unauthorized Content Change':
            case 'Unauthenticated Content Change':
                return self::content_change_message( $event, $details );

            // Audit
            case 'Audit Log Cleared':
                return __('The audit log was cleared.', 'sitefort');

            // Scanner remediation
            case 'scan_action_delete': {
                $file = isset( $details['file'] ) && is_string( $details['file'] ) ? $details['file'] : __('the selected file', 'sitefort');
                $result = isset( $details['result'] ) && is_string( $details['result'] ) ? $details['result'] : '';
                if ( $result === 'missing' ) {
                    return sprintf( /* translators: %s: file path. */ __('Scanner dismissed the finding for %s because the file was already missing.', 'sitefort'), $file );
                }
                return sprintf( /* translators: %s: file path. */ __('Scanner permanently deleted %s.', 'sitefort'), $file );
            }
            case 'scan_action_quarantine': {
                $file = isset( $details['file'] ) && is_string( $details['file'] ) ? $details['file'] : __('the selected file', 'sitefort');
                return sprintf( /* translators: %s: file path. */ __('Scanner quarantined and deleted %s.', 'sitefort'), $file );
            }
            case 'scan_action_repair': {
                $file = isset( $details['file'] ) && is_string( $details['file'] ) ? $details['file'] : __('the selected file', 'sitefort');
                if ( ! empty( $details['repair_snapshot_id'] ) ) {
                    return sprintf( /* translators: %s: file path. */ __('Scanner repaired %s after saving a quarantine snapshot.', 'sitefort'), $file );
                }
                return sprintf( /* translators: %s: file path. */ __('Scanner repaired %s using the clean repository version.', 'sitefort'), $file );
            }
            case 'scan_action_quarantine_restore': {
                $file = isset( $details['file'] ) && is_string( $details['file'] ) ? $details['file'] : __('the selected file', 'sitefort');
                return sprintf( /* translators: %s: file path. */ __('Scanner restored %s from quarantine.', 'sitefort'), $file );
            }
            case 'scan_action_quarantine_snapshot_restore': {
                $file = isset( $details['file'] ) && is_string( $details['file'] ) ? $details['file'] : __('the selected file', 'sitefort');
                return sprintf( /* translators: %s: file path. */ __('Scanner restored %s from the pre-repair backup.', 'sitefort'), $file );
            }
            case 'scan_action_quarantine_purge': {
                if ( ! empty( $details['bulk'] ) ) {
                    $purged = isset( $details['purged_count'] ) ? max( 0, (int) $details['purged_count'] ) : 0;
                    $failed = isset( $details['failed_count'] ) ? max( 0, (int) $details['failed_count'] ) : 0;
                    $remaining = isset( $details['remaining'] ) ? max( 0, (int) $details['remaining'] ) : 0;
                    if ( $failed > 0 ) {
                        return sprintf( /* translators: 1: purged record count, 2: failed record count, 3: remaining record count. */ __('Scanner purged %1$d quarantine records; %2$d failed and %3$d remain.', 'sitefort'), $purged, $failed, $remaining );
                    }
                    return sprintf( /* translators: %d: purged record count. */ __('Scanner purged %d quarantine records from the vault.', 'sitefort'), $purged );
                }

                $file = isset( $details['file'] ) && is_string( $details['file'] ) ? $details['file'] : __('the selected file', 'sitefort');
                if ( ! empty( $details['expired'] ) ) {
                    return sprintf( /* translators: %s: file path. */ __('Scanner purged the expired quarantine record for %s.', 'sitefort'), $file );
                }
                return sprintf( /* translators: %s: file path. */ __('Scanner permanently purged the quarantine record for %s.', 'sitefort'), $file );
            }

            default:
                if ( empty( $details ) ) return $event . '.';
                $parts = [];
                foreach ( $details as $k => $v ) {
                    $key     = ucfirst( str_replace( '_', ' ', $k ) );
                    $val_str = self::stringify_message_value( $v );
                    $parts[] = $key . ': ' . $val_str;
                }
                return implode( ' · ', $parts );
        }
    }

    private static function content_change_message( string $event, array $details ): string {
        if ( ! empty( $details['more'] ) ) {
            $more = (int) $details['more'];
            return sprintf( /* translators: %d: number of content changes. */ _n( '%d more change to published content in the same request was not recorded individually.', '%d more changes to published content in the same request were not recorded individually.', $more, 'sitefort' ), $more );
        }

        $title = isset( $details['title'] ) && is_string( $details['title'] ) && '' !== trim( $details['title'] ) ? trim( $details['title'] ) : __( '(no title)', 'sitefort' );
        $type  = self::content_type_label( (string) ( $details['post_type'] ?? '' ) );

        switch ( (string) ( $details['action'] ?? '' ) ) {
            case 'published':
                $message = sprintf( /* translators: 1: content title, 2: content type, such as page. */ __( '"%1$s" (%2$s) was published.', 'sitefort' ), $title, $type );
                break;
            case 'unpublished':
                $message = sprintf( /* translators: 1: content title, 2: content type, such as page. */ __( '"%1$s" (%2$s) was unpublished.', 'sitefort' ), $title, $type );
                break;
            case 'trashed':
                $message = sprintf( /* translators: 1: content title, 2: content type, such as page. */ __( '"%1$s" (%2$s) was moved to the trash.', 'sitefort' ), $title, $type );
                break;
            case 'restored':
                $message = sprintf( /* translators: 1: content title, 2: content type, such as page. */ __( '"%1$s" (%2$s) was restored from the trash.', 'sitefort' ), $title, $type );
                break;
            case 'deleted':
                $message = sprintf( /* translators: 1: content title, 2: content type, such as page. */ __( '"%1$s" (%2$s) was permanently deleted.', 'sitefort' ), $title, $type );
                break;
            default:
                $message = sprintf( /* translators: 1: content title, 2: content type, such as page. */ __( '"%1$s" (%2$s) was updated.', 'sitefort' ), $title, $type );
        }

        $fields = array_filter(
            array_map( [ self::class, 'content_field_label' ], array_diff( (array) ( $details['changed'] ?? [] ), [ 'status' ] ) )
        );
        if ( ! empty( $fields ) && in_array( (string) ( $details['action'] ?? '' ), [ 'updated', 'published', 'unpublished' ], true ) ) {
            $message = sprintf( /* translators: 1: content change sentence, 2: comma-separated changed fields. */ __( '%1$s Changed: %2$s.', 'sitefort' ), $message, implode( ', ', $fields ) );
        }

        $ran_as = isset( $details['ran_as'] ) && is_string( $details['ran_as'] ) ? $details['ran_as'] : '';
        if ( 'Unauthenticated Content Change' === $event ) {
            return '' !== $ran_as
                ? sprintf( /* translators: 1: content change sentence, 2: username the request switched to. */ __( '%1$s No user was signed in. The change was saved as "%2$s".', 'sitefort' ), $message, $ran_as )
                : sprintf( /* translators: %s: content change sentence. */ __( '%s No user was signed in.', 'sitefort' ), $message );
        }

        if ( 'Unauthorized Content Change' === $event ) {
            $missing = wp_sprintf( '%l', array_unique( array_map( [ self::class, 'capability_label' ], array_filter( (array) ( $details['missing_caps'] ?? [] ), 'is_string' ) ) ) );
            $missing = '' !== $missing ? $missing : self::capability_label( 'edit_post' );
            return '' !== $ran_as
                ? sprintf( /* translators: 1: content change sentence, 2: list of missing permissions, such as "publish content", 3: username the request switched to. */ __( '%1$s This user is not allowed to %2$s. The change was saved as "%3$s".', 'sitefort' ), $message, $missing, $ran_as )
                : sprintf( /* translators: 1: content change sentence, 2: list of missing permissions, such as "publish content". */ __( '%1$s This user is not allowed to %2$s.', 'sitefort' ), $message, $missing );
        }

        return $message;
    }

    private static function content_type_label( string $post_type ): string {
        switch ( $post_type ) {
            case 'post':
                return __( 'post', 'sitefort' );
            case 'page':
                return __( 'page', 'sitefort' );
            case 'wp_template':
                return __( 'template', 'sitefort' );
            case 'wp_template_part':
                return __( 'template part', 'sitefort' );
            case 'wp_block':
                return __( 'pattern', 'sitefort' );
            case 'wp_navigation':
                return __( 'navigation menu', 'sitefort' );
        }

        $object = get_post_type_object( $post_type );
        return $object ? (string) $object->labels->singular_name : $post_type;
    }

    private static function content_field_label( $field ): string {
        switch ( $field ) {
            case 'title':
                return __( 'title', 'sitefort' );
            case 'content':
                return __( 'content', 'sitefort' );
            case 'excerpt':
                return __( 'excerpt', 'sitefort' );
            case 'author':
                return __( 'author', 'sitefort' );
            case 'slug':
                return __( 'URL slug', 'sitefort' );
            case 'password':
                return __( 'password protection', 'sitefort' );
            case 'parent':
                return __( 'parent page', 'sitefort' );
            case 'date':
                return __( 'publish date', 'sitefort' );
            case 'type':
                return __( 'content type', 'sitefort' );
            default:
                return '';
        }
    }

    private static function capability_label( string $cap ): string {
        $prefix = '';
        foreach ( [ 'edit_others_', 'edit_published_', 'edit_private_', 'delete_others_', 'delete_published_', 'delete_private_', 'publish_', 'edit_theme_options', 'delete_', 'edit_' ] as $candidate ) {
            if ( str_starts_with( $cap, $candidate ) ) {
                $prefix = $candidate;
                break;
            }
        }

        switch ( $prefix ) {
            case 'edit_others_':
                return __( 'edit other authors\' content', 'sitefort' );
            case 'edit_published_':
                return __( 'edit published content', 'sitefort' );
            case 'edit_private_':
                return __( 'edit private content', 'sitefort' );
            case 'delete_others_':
                return __( 'delete other authors\' content', 'sitefort' );
            case 'delete_published_':
                return __( 'delete published content', 'sitefort' );
            case 'delete_private_':
                return __( 'delete private content', 'sitefort' );
            case 'publish_':
                return __( 'publish content', 'sitefort' );
            case 'edit_theme_options':
                return __( 'edit templates and menus', 'sitefort' );
            case 'delete_':
                return __( 'delete content', 'sitefort' );
            case 'edit_':
                return __( 'edit content', 'sitefort' );
            default:
                return $cap;
        }
    }

    /** Compact lockout trigger for the Login Security Lockouts table. */
    private static function lockout_trigger_label( int $attempts, string $window_label, bool $is_xmlrpc ): string {
        if ( $attempts <= 0 || '' === $window_label ) {
            return __( 'Repeated failed attempts', 'sitefort' );
        }

        return $is_xmlrpc
            ? sprintf( /* translators: 1: failed attempt count, 2: time window, e.g. "5 minutes". */ _n( '%1$d failed XML-RPC attempt in %2$s', '%1$d failed XML-RPC attempts in %2$s', $attempts, 'sitefort' ), $attempts, $window_label )
            : sprintf( /* translators: 1: failed attempt count, 2: time window, e.g. "5 minutes". */ _n( '%1$d failed attempt in %2$s', '%1$d failed attempts in %2$s', $attempts, 'sitefort' ), $attempts, $window_label );
    }

    /**
     * Format a short human-readable duration label.
     */
    private static function format_duration_label( int $seconds ): string {
        if ( $seconds <= 0 ) {
            return '';
        }

        if ( 0 === $seconds % DAY_IN_SECONDS ) {
            $days = (int) round( $seconds / DAY_IN_SECONDS );
            return sprintf( /* translators: %d: duration in days. */ _n( '%d day', '%d days', $days, 'sitefort' ), $days );
        }

        if ( 0 === $seconds % HOUR_IN_SECONDS ) {
            $hours = (int) round( $seconds / HOUR_IN_SECONDS );
            return sprintf( /* translators: %d: duration in hours. */ _n( '%d hour', '%d hours', $hours, 'sitefort' ), $hours );
        }

        if ( 0 === $seconds % MINUTE_IN_SECONDS ) {
            $minutes = (int) round( $seconds / MINUTE_IN_SECONDS );
            return sprintf( /* translators: %d: duration in minutes. */ _n( '%d minute', '%d minutes', $minutes, 'sitefort' ), $minutes );
        }

        return sprintf( /* translators: %d: duration in seconds. */ _n( '%d second', '%d seconds', $seconds, 'sitefort' ), $seconds );
    }

    /**
     * Convert mixed audit metadata into stable human-readable strings.
     *
     * Prevents PHP from coercing arrays into "Array" during message building.
     *
     * @param mixed $value Raw detail value.
     * @return string
     */
    private static function stringify_message_value( $value ): string {
        if ( is_bool( $value ) ) {
            return $value ? 'true' : 'false';
        }

        if ( null === $value ) {
            return 'null';
        }

        if ( is_scalar( $value ) ) {
            return (string) $value;
        }

        $encoded = wp_json_encode( $value );
        return is_string( $encoded ) && '' !== $encoded ? $encoded : '[complex value]';
    }

    /**
     * Convert a stored 2FA method code into a human-readable label.
     */
    private static function format_2fa_method_label( string $method ): string {
        switch ( sanitize_key( $method ) ) {
            case 'totp':
                return __('Authenticator App', 'sitefort');
            case 'email':
                return __('Email Verification', 'sitefort');
            case 'recovery':
                return __('Recovery Code', 'sitefort');
            default:
                return '';
        }
    }

    /**
     * Convert a 2FA fallback or availability reason code into readable text.
     */
    private static function format_2fa_reason_label( string $reason ): string {
        switch ( sanitize_key( $reason ) ) {
            case 'totp_unavailable_email':
            case 'totp_unavailable_recovery':
            case 'totp_unavailable_no_recovery':
                return __('authenticator app data was unavailable', 'sitefort');
            case 'totp_disabled_email':
            case 'totp_disabled_recovery':
            case 'totp_disabled_no_recovery':
                return __('authenticator app verification is not allowed for this site', 'sitefort');
            case 'email_disabled_recovery':
                return __('email verification is not allowed for this site', 'sitefort');
            case 'email_unavailable_recovery':
            case 'email_unavailable_no_recovery':
                return __('email verification was unavailable', 'sitefort');
            case 'email_delivery_failed_no_recovery':
                return __('email delivery failed and no recovery method was available', 'sitefort');
            case 'session_storage_unavailable':
                return __('challenge storage was unavailable', 'sitefort');
            default:
                return '';
        }
    }

    /**
     * Write a single entry to the database table.
     *
     * @return bool True on success.
     */
    private static function write_to_database( string $event, string $message, array $meta, string $severity, string $category, int $user_id, string $ip ): bool {
        global $wpdb;
        $table = InstallationScope::table_prefix() . self::TABLE_NAME;
        $row = [
            'event'      => $event,
            'message'    => $message,
            'user_id'    => $user_id,
            'ip_address' => $ip,
            'level'      => $severity,
            'category'   => $category,
            'meta'       => wp_json_encode( $meta ),
            'created_at' => time(),
        ];

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Inserts a new row into the plugin-owned audit log table.
        $result = $wpdb->insert( $table, $row );

        if ( false === $result && self::maybe_repair_schema_for_write_error( (string) $wpdb->last_error ) ) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Retries the insert once after repairing an outdated plugin-owned schema.
            $result = $wpdb->insert( $table, $row );
        }

        return false !== $result;
    }

    public static function is_schema_current(): bool {
        $table = InstallationScope::table_prefix() . self::TABLE_NAME;

        if ( ! SchemaInspector::table_exists( $table ) ) {
            return false;
        }

        return SchemaInspector::has_columns(
            $table,
            [ 'event', 'message', 'user_id', 'ip_address', 'level', 'category', 'meta', 'created_at' ]
        );
    }

    public static function backfill_missing_categories(): void {
        if ( ! self::is_schema_current() ) {
            return;
        }

        $table = self::table_identifier( InstallationScope::table_prefix() . self::TABLE_NAME );

        self::backfill_category_group(
            $table,
            'authentication',
            [
                'User Login',
                'User Logout',
                'Login Failed',
                'Two-Factor Enabled',
                'Two-Factor Disabled',
                'Recovery Codes Regenerated',
                'Two-Factor Verified',
                'Two-Factor Verification Failed',
                'Two-Factor Challenge Locked',
                'Two-Factor Fallback Activated',
                'Two-Factor Unavailable',
                'Two-Factor Remembered Device Accepted',
                'Two-Factor Method Changed',
                'Two-Factor Reset',
                'Two-Factor Grace Extended',
                'Two-Factor Reminder Sent',
                'Two-Factor Imported',
                'Password Changed',
                'Password Reset Requested',
                'Password Reset Completed',
                'Application Password Created',
                'Application Password Deleted',
                'IP Lockout',
                'User Lockout',
                'IP Lockout Cleared',
                'User Lockout Cleared',
            ]
        );

        self::backfill_category_group(
            $table,
            'updates',
            [
                'Plugin Activated',
                'Plugin Deactivated',
                'Plugin Updated',
                'Theme Switched',
                'Theme Updated',
                'WordPress Core Updated',
            ]
        );

        self::backfill_category_group(
            $table,
            'settings',
            [
                'Hardening Settings Changed',
                'Site Setting Changed',
                'Audit Log Cleared',
            ]
        );
    }

    private static function backfill_category_group( string $table, string $category, array $events ): void {
        global $wpdb;

        if ( empty( $events ) ) {
            return;
        }

        $placeholders = implode( ', ', array_fill( 0, count( $events ), '%s' ) );
        $params = array_merge( [ $category ], $events );
        $sql = self::prepare_dynamic_statement(
            $wpdb,
            "UPDATE {$table}
             SET category = %s
             WHERE (category = '' OR category = 'general' OR category IS NULL)
               AND event IN ({$placeholders})",
            $params
        );

        if ( is_string( $sql ) && $sql !== '' ) {
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Backfills categories on the plugin-owned audit table after schema upgrade.
            $wpdb->query( $sql );
        }
    }

    private static function maybe_repair_schema_for_write_error( string $db_error ): bool {
        if ( self::$schema_repair_attempted ) {
            return false;
        }

        $error = strtolower( trim( $db_error ) );
        if ( $error === '' || ! str_contains( $error, 'unknown column' ) || ! str_contains( $error, 'category' ) ) {
            return false;
        }

        self::$schema_repair_attempted = true;

        \SiteFort\Core\Installer::ensure_audit_table_schema();
        self::backfill_missing_categories();

        return self::is_schema_current();
    }

    /**
     * Prepare a SQL statement with a dynamic placeholder count.
     *
     * @param \wpdb            $wpdb   WordPress database connection.
     * @param string           $sql    SQL template.
     * @param array<int,mixed> $params Positional prepare() arguments.
     * @return string
     */
    private static function prepare_dynamic_statement( \wpdb $wpdb, string $sql, array $params ): string {
        if ( empty( $params ) ) {
            return $sql;
        }

        // phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $prepared = call_user_func_array( [ $wpdb, 'prepare' ], array_merge( [ $sql ], $params ) );
        // phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

        return is_string( $prepared ) ? $prepared : '';
    }

    private static function table_identifier( string $table_name ): string {
        if ( $table_name === '' || strlen( $table_name ) > 64 || ! preg_match( '/^[A-Za-z0-9_]+$/', $table_name ) ) {
            throw new \InvalidArgumentException( 'Invalid table identifier.' );
        }

        return '`' . $table_name . '`';
    }

    // --- Event Handlers ---

    public function log_login( $user_login, $user ) {
        // wp_signon() fires wp_login before setting the current user.
        $user_id = $user instanceof \WP_User ? (int) $user->ID : 0;
        $this->add_log( 'User Login', self::with_subject_details( $user_id, [ 'username' => $user_login ] ), 'info', 'authentication' );
    }

    public function log_login_failed( $username, $error = null ) {
        $identifier = $this->resolve_failed_login_identifier( $username, $error );

        // Guard against false positives from non-credential auth hooks firing
        // during redirected/tokenized login-page GET requests.
        if ( ! $this->should_log_login_failed( $identifier ) ) {
            return;
        }

        $this->add_log(
            'Login Failed',
            [
                'username'               => $identifier,
                'authentication_channel' => Hardening::is_xmlrpc_authentication_request() ? 'xml-rpc' : 'login',
            ],
            'warning',
            'authentication'
        );
    }

    /**
     * Resolve a stable login identifier for failed login events.
     *
     * `wp_login_failed` can receive empty usernames in some auth paths.
     * Fall back to request payload where possible, then to "unknown".
     */
    private function resolve_failed_login_identifier( $username, $error = null ): string {
        $candidates = [ $username ];

	        // phpcs:disable WordPress.Security.NonceVerification.Missing
	        if ( isset( $_POST['log'] ) ) {
	            $candidates[] = sanitize_text_field( wp_unslash( $_POST['log'] ) );
	        }
	        if ( isset( $_POST['username'] ) ) {
	            $candidates[] = sanitize_text_field( wp_unslash( $_POST['username'] ) );
	        }
	        if ( isset( $_POST['user_login'] ) ) {
	            $candidates[] = sanitize_text_field( wp_unslash( $_POST['user_login'] ) );
	        }
	        // phpcs:enable WordPress.Security.NonceVerification.Missing

        // Some auth handlers attach user input to WP_Error data.
        if ( $error instanceof \WP_Error ) {
            foreach ( $error->get_error_codes() as $code ) {
                $error_data = $error->get_error_data( $code );
                if ( is_array( $error_data ) ) {
                    if ( isset( $error_data['username'] ) ) {
                        $candidates[] = $error_data['username'];
                    }
                    if ( isset( $error_data['user_login'] ) ) {
                        $candidates[] = $error_data['user_login'];
                    }
                }
            }
        }

        foreach ( $candidates as $candidate ) {
            $normalized = self::normalize_login_identifier( $candidate );
            if ( '' !== $normalized ) {
                return $normalized;
            }
        }

        return 'unknown';
    }

    /**
     * Merge a target user into audit details and force row ownership to that user.
     *
     * @param int   $user_id Subject user ID.
     * @param array $details Event details.
     * @return array
     */
    private static function with_subject_details( int $user_id, array $details = [] ): array {
        $details['_actor_user_id'] = $user_id;

        if ( empty( $details['username'] ) ) {
            $user = get_userdata( $user_id );
            if ( $user instanceof \WP_User ) {
                $details['username'] = $user->user_login;
            }
        }

        return $details;
    }

    /**
     * Decide whether a failed-login event should be persisted.
     *
     * Guards (applied in order):
     * 1. Trust only real credential submissions as defined by the Hardening
     *    module's failed-login signal policy.
     * 2. Deduplication: identical IP+identifier combos within 5 minutes are
     *    collapsed to one entry. The Hardening module handles lockouts.
     */
    private function should_log_login_failed( string $identifier ): bool {
        if ( ! Hardening::should_process_failed_login_signal( $identifier ) ) {
            return false;
        }

        $remote_ip = sanitize_text_field( (string) wp_unslash( $_SERVER['REMOTE_ADDR'] ?? '' ) );

        // Guard 2: deduplication within 5-minute window per IP+identifier.
        $ip  = class_exists( 'SiteFort\\Includes\\IpDetector' )
            ? \SiteFort\Includes\IpDetector::get_ip()
            : $remote_ip;
        $key = 'sitefort_alf_' . substr( md5( $identifier . '|' . $ip ), 0, 16 );

        if ( InstallationScope::get_transient( $key ) !== false ) {
            return false;
        }

        InstallationScope::set_transient( $key, 1, 5 * MINUTE_IN_SECONDS );
        return true;
    }

    /**
     * Normalize and sanitize attempted login identifiers.
     */
    private static function normalize_login_identifier( $candidate ): string {
        if ( ! is_scalar( $candidate ) ) {
            return '';
        }

        $raw = trim( wp_unslash( (string) $candidate ) );
        if ( '' === $raw ) {
            return '';
        }

        $sanitized = sanitize_user( $raw, false );
        if ( '' !== $sanitized ) {
            return $sanitized;
        }

        return sanitize_text_field( $raw );
    }

    private function get_plugin_display_name( string $plugin ): string {
        if ( ! function_exists( 'get_plugin_data' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $data = get_plugin_data( WP_PLUGIN_DIR . '/' . $plugin, false, false );
        return ! empty( $data['Name'] ) ? $data['Name'] : $plugin;
    }

    public function log_plugin_activation( $plugin ) {
        $this->add_log( 'Plugin Activated', [ 'plugin' => $this->get_plugin_display_name( $plugin ) ], 'info', 'plugins' );
    }

    public function log_plugin_deactivation( $plugin ) {
        $this->add_log( 'Plugin Deactivated', [ 'plugin' => $this->get_plugin_display_name( $plugin ) ], 'warning', 'plugins' );
    }

    public function log_theme_switch( $new_name, $new_theme = null ) {
        // WP 5.8+ sends WP_Theme object as second arg
        $theme_name = is_object( $new_theme ) ? $new_theme->get( 'Name' ) : $new_name;
        $this->add_log( 'Theme Switched', [ 'theme' => $theme_name ], 'info', 'themes' );
    }

    public function log_user_registration( $user_id ) {
        $current_user = wp_get_current_user();
        $user = get_userdata( $user_id );
        if ( ! $user ) {
            return;
        }
        $role     = self::get_wordpress_role_display_for_user( $user, 'none' );
        $severity = in_array( 'administrator', $user->roles, true ) ? 'warning' : 'info';
        $created_by = ( $current_user && $current_user->exists() ) ? $current_user->user_login : 'self_registration';
        $details    = [
            'username'   => $user->user_login,
            'email'      => $user->user_email,
            'role'       => $role,
            'created_by' => $created_by,
        ];
        if ( 'self_registration' === $created_by ) {
            $details['_actor_user_id'] = (int) $user_id;
        }
        $this->add_log( 'User Registered', $details, $severity, 'user' );

        if ( self::user_has_privileged_role( $user ) ) {
            self::record_privileged_account_event(
                'user_registered',
                (int) $user_id,
                [
                    'role'  => $role,
                    'roles' => is_array( $user->roles ) ? array_values( $user->roles ) : [],
                ]
            );
        }
    }

    public function log_user_deletion( $user_id ) {
        $user = get_userdata( $user_id );
        if ( $user ) {
            $this->add_log( 'User Deleted', [ 'username' => $user->user_login ], 'warning', 'user' );
        }
    }

    public function log_user_logout( $user_id = 0 ) {
        // wp_logout() clears the current user before firing.
        $this->add_log( 'User Logout', self::with_subject_details( (int) $user_id ), 'info', 'authentication' );
    }

    public function log_2fa_enrolled( $user_id, $details = [] ) {
        $this->add_log( 'Two-Factor Enabled', self::with_subject_details( (int) $user_id, is_array( $details ) ? $details : [] ), 'info', 'authentication' );
    }

    public function log_2fa_disabled( $user_id, $details = [] ) {
        $this->add_log( 'Two-Factor Disabled', self::with_subject_details( (int) $user_id, is_array( $details ) ? $details : [] ), 'warning', 'authentication' );
    }

    public function log_2fa_recovery_codes_regenerated( $user_id, $details = [] ) {
        $this->add_log( 'Recovery Codes Regenerated', self::with_subject_details( (int) $user_id, is_array( $details ) ? $details : [] ), 'warning', 'authentication' );
    }

    public function log_2fa_verified( $user_id, $details = [] ) {
        $this->add_log( 'Two-Factor Verified', self::with_subject_details( (int) $user_id, is_array( $details ) ? $details : [] ), 'info', 'authentication' );
    }

    public function log_2fa_verification_failed( $user_id, $details = [] ) {
        $this->add_log( 'Two-Factor Verification Failed', self::with_subject_details( (int) $user_id, is_array( $details ) ? $details : [] ), 'warning', 'authentication' );
    }

    public function log_2fa_challenge_locked( $user_id, $details = [] ) {
        $this->add_log( 'Two-Factor Challenge Locked', self::with_subject_details( (int) $user_id, is_array( $details ) ? $details : [] ), 'warning', 'authentication' );
    }

    public function log_2fa_fallback_activated( $user_id, $details = [] ) {
        $this->add_log( 'Two-Factor Fallback Activated', self::with_subject_details( (int) $user_id, is_array( $details ) ? $details : [] ), 'warning', 'authentication' );
    }

    public function log_2fa_unavailable( $user_id, $details = [] ) {
        $this->add_log( 'Two-Factor Unavailable', self::with_subject_details( (int) $user_id, is_array( $details ) ? $details : [] ), 'error', 'authentication' );
    }

    public function log_2fa_remembered_device( $user_id, $details = [] ) {
        $this->add_log( 'Two-Factor Remembered Device Accepted', self::with_subject_details( (int) $user_id, is_array( $details ) ? $details : [] ), 'info', 'authentication' );
    }

    public function log_2fa_method_changed( $user_id, $details = [] ) {
        $this->add_log( 'Two-Factor Method Changed', self::with_subject_details( (int) $user_id, is_array( $details ) ? $details : [] ), 'warning', 'authentication' );
    }

    public function log_2fa_reset_by_admin( $user_id, $details = [] ) {
        $this->add_log( 'Two-Factor Reset', self::with_subject_details( (int) $user_id, is_array( $details ) ? $details : [] ), 'warning', 'authentication' );
    }

    public function log_2fa_grace_extended( $user_id, $details = [] ) {
        $this->add_log( 'Two-Factor Grace Extended', self::with_subject_details( (int) $user_id, is_array( $details ) ? $details : [] ), 'info', 'authentication' );
    }

    public function log_2fa_reminder_sent( $user_id, $details = [] ) {
        $this->add_log( 'Two-Factor Reminder Sent', self::with_subject_details( (int) $user_id, is_array( $details ) ? $details : [] ), 'info', 'authentication' );
    }

    public function log_2fa_imported( $user_id, $details = [] ) {
        $this->add_log( 'Two-Factor Imported', self::with_subject_details( (int) $user_id, is_array( $details ) ? $details : [] ), 'info', 'authentication' );
    }

    public function log_user_update( $user_id, $old_user_data ) {
        $user = get_userdata( $user_id );
        if ( ! $user ) {
            return;
        }

        // $old_user_data is a WP_User object per the wp_update_user hook contract,
        // but some code paths (third-party plugins calling wp_update_user programmatically)
        // can deliver an array instead. Normalise defensively.
        if ( is_array( $old_user_data ) ) {
            $old_user_data = (object) $old_user_data;
        }
        if ( ! is_object( $old_user_data ) ) {
            return;
        }

        if ( $user->user_email !== ( $old_user_data->user_email ?? null ) ) {
            $this->add_log( 'User Profile Updated', [ 'username' => $user->user_login, 'change' => 'email' ], 'info', 'user' );
        }

        if ( $user->user_pass !== ( $old_user_data->user_pass ?? null ) ) {
            $current_user    = wp_get_current_user();
            $current_user_id = $current_user && $current_user->exists() ? $current_user->ID : 0;

            if ( 0 === $current_user_id ) {
                $details = [ 'username' => $user->user_login, 'via' => 'system' ];
            } elseif ( $current_user_id === $user_id ) {
                $details = [ 'username' => $user->user_login, 'via' => 'profile' ];
            } else {
                $details = [ 'username' => $user->user_login, 'via' => 'admin', 'changed_by' => $current_user->user_login ];
            }

            $this->add_log( 'Password Changed', $details, 'warning', 'user' );
        }
        // Role changes are handled by the set_user_role hook to avoid double-logging.
    }

    public function log_admin_username_changed( $user_id, $old_username, $new_username ) {
        $target_user_id = (int) $user_id;
        if ( $target_user_id <= 0 ) {
            return;
        }

        $current_user = wp_get_current_user();
        $details = [
            'user_id' => $target_user_id,
            'from'    => sanitize_text_field( (string) $old_username ),
            'to'      => sanitize_text_field( (string) $new_username ),
        ];

        if ( $current_user && $current_user->exists() ) {
            $details['changed_by'] = $current_user->user_login;
        }

        $this->add_log( 'Admin Username Changed', $details, 'warning', 'user' );

        self::record_privileged_account_event(
            'admin_username_changed',
            $target_user_id,
            [
                'old_username' => (string) $old_username,
                'new_username' => (string) $new_username,
                'changed_by'   => $details['changed_by'] ?? '',
            ]
        );
    }

    /**
     * Fires when a user's role is changed via WP_User::set_role() or wp_update_user().
     * Skips initial role assignment during user registration (old_roles is empty).
     */
    public function log_role_set( $user_id, $role, $old_roles ) {
        if ( empty( $old_roles ) ) {
            return;
        }
        $user = get_userdata( $user_id );
        if ( ! $user ) {
            return;
        }
        $this->add_log( 'User Role Changed', [
            'username' => $user->user_login,
            'from'     => self::normalize_logged_role_string( implode( ', ', (array) $old_roles ), 'none' ),
            'to'       => self::normalize_logged_role_string( (string) $role, 'none' ),
        ], 'warning', 'user' );

        if ( self::role_is_privileged( (string) $role ) ) {
            self::record_privileged_account_event(
                'role_set',
                (int) $user_id,
                [
                    'new_role'  => sanitize_key( (string) $role ),
                    'old_roles' => array_values( array_map( 'sanitize_key', (array) $old_roles ) ),
                ]
            );
        }
    }

    public function record_privileged_role_added( $user_id, $role ) {
        if ( ! self::role_is_privileged( (string) $role ) ) {
            return;
        }

        self::record_privileged_account_event(
            'role_added',
            (int) $user_id,
            [ 'role' => sanitize_key( (string) $role ) ]
        );
    }

    public function record_privileged_user_meta_added( $meta_id, $user_id, $meta_key, $meta_value ) {
        $this->record_privileged_user_meta_change( 'capability_meta_added', $meta_id, $user_id, $meta_key, $meta_value );
    }

    public function record_privileged_user_meta_updated( $meta_id, $user_id, $meta_key, $meta_value ) {
        $this->record_privileged_user_meta_change( 'capability_meta_updated', $meta_id, $user_id, $meta_key, $meta_value );
    }

    public function record_privileged_super_admin_granted( $user_id ) {
        $user = get_userdata( (int) $user_id );
        if ( $user ) {
            $this->add_log( 'Super Admin Granted', [ 'username' => $user->user_login ], 'warning', 'user' );
        }
        self::record_privileged_account_event(
            'super_admin_granted',
            (int) $user_id,
            [
                'blog_id' => 0,
                'role'    => 'super_admin',
            ]
        );
    }

    public function log_super_admin_revoked( $user_id ) {
        $user = get_userdata( (int) $user_id );
        if ( $user ) {
            $this->add_log( 'Super Admin Revoked', [ 'username' => $user->user_login ], 'warning', 'user' );
        }
    }

    private function record_privileged_user_meta_change( string $event_type, $meta_id, $user_id, $meta_key, $meta_value ): void {
        $key = (string) $meta_key;
        if ( ! self::is_capability_meta_key( $key ) || ! self::capability_payload_is_privileged( $meta_value ) ) {
            return;
        }

        self::record_privileged_account_event(
            $event_type,
            (int) $user_id,
            [
                'meta_id'  => max( 0, (int) $meta_id ),
                // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Audit event payload key, not a WP meta query argument.
                'meta_key' => sanitize_key( $key ),
                'blog_id'  => self::blog_id_from_capability_meta_key( $key ),
            ]
        );
    }

    private static function record_privileged_account_event( string $event_type, int $target_user_id, array $details ): void {
        if ( $target_user_id <= 0 ) {
            return;
        }

        $context = self::build_privileged_event_context( $target_user_id );
        if ( isset( $details['blog_id'] ) ) {
            $context['blog_id'] = max( 0, (int) $details['blog_id'] );
            unset( $details['blog_id'] );
        }

        $event = array_merge(
            $context,
            [
                'id'             => hash( 'sha256', microtime( true ) . '|' . wp_rand() . '|' . $event_type . '|' . $target_user_id ),
                'event_type'     => sanitize_key( $event_type ),
                'target_user_id' => $target_user_id,
                'captured_at'    => time(),
                'details'        => self::sanitize_privileged_event_details( $details ),
            ]
        );

        self::store_privileged_account_event( $event );
    }

    private static function build_privileged_event_context( int $target_user_id ): array {
        $actor = wp_get_current_user();
        $actor_id = $actor && $actor->exists() ? (int) $actor->ID : 0;
        $channel = AuditContext::channel();
        $query_keys = AuditContext::query_keys();
        $method = AuditContext::method();
        $flags = [];
        if ( $actor_id <= 0 ) {
            $flags[] = 'unauthenticated_actor';
        }
        if ( $channel === 'frontend' ) {
            $flags[] = 'frontend_request';
        }
        if ( $method === 'get' ) {
            $flags[] = 'get_request';
        }
        if ( ! empty( $query_keys ) ) {
            $flags[] = 'query_trigger';
        }

        return [
            'actor_user_id' => $actor_id,
            'blog_id'       => (int) get_current_blog_id(),
            'channel'       => $channel,
            'method'        => $method,
            'request_path'  => AuditContext::path(),
            'query_keys'    => $query_keys,
            'context_flags' => array_values( array_unique( $flags ) ),
            'target_exists' => get_userdata( $target_user_id ) instanceof \WP_User,
        ];
    }

    private static function store_privileged_account_event( array $event ): void {
        $events = is_multisite()
            ? InstallationScope::get_option( self::PRIVILEGED_EVENTS_OPTION, [] )
            : InstallationScope::get_option( self::PRIVILEGED_EVENTS_OPTION, [] );

        if ( ! is_array( $events ) ) {
            $events = [];
        }

        $dedupe_key = self::privileged_event_dedupe_key( $event );
        $now = time();
        foreach ( array_slice( $events, 0, 12 ) as $existing ) {
            if ( ! is_array( $existing ) ) {
                continue;
            }
            $existing_time = max( 0, (int) ( $existing['captured_at'] ?? 0 ) );
            if ( $existing_time >= ( $now - 2 ) && self::privileged_event_dedupe_key( $existing ) === $dedupe_key ) {
                return;
            }
        }

        array_unshift( $events, $event );
        $events = array_slice( $events, 0, self::PRIVILEGED_EVENTS_LIMIT );

        if ( is_multisite() ) {
            InstallationScope::update_option( self::PRIVILEGED_EVENTS_OPTION, $events );
        } else {
            InstallationScope::update_option( self::PRIVILEGED_EVENTS_OPTION, $events, false );
        }
    }

    private static function privileged_event_dedupe_key( array $event ): string {
        $details = isset( $event['details'] ) && is_array( $event['details'] ) ? $event['details'] : [];

        return implode(
            '|',
            [
                sanitize_key( (string) ( $event['event_type'] ?? '' ) ),
                max( 0, (int) ( $event['target_user_id'] ?? 0 ) ),
                max( 0, (int) ( $event['blog_id'] ?? 0 ) ),
                sanitize_key( (string) ( $details['role'] ?? $details['new_role'] ?? $details['meta_key'] ?? '' ) ),
                sanitize_text_field( (string) ( $details['new_username'] ?? $details['old_username'] ?? '' ) ),
            ]
        );
    }

    private static function sanitize_privileged_event_details( array $details ): array {
        $allowed = [];
        foreach ( [ 'role', 'new_role', 'meta_key' ] as $key ) {
            if ( isset( $details[ $key ] ) ) {
                $allowed[ $key ] = sanitize_key( (string) $details[ $key ] );
            }
        }
        foreach ( [ 'old_username', 'new_username', 'changed_by' ] as $key ) {
            if ( isset( $details[ $key ] ) ) {
                $allowed[ $key ] = sanitize_text_field( (string) $details[ $key ] );
            }
        }
        foreach ( [ 'meta_id' ] as $key ) {
            if ( isset( $details[ $key ] ) ) {
                $allowed[ $key ] = max( 0, (int) $details[ $key ] );
            }
        }
        foreach ( [ 'roles', 'old_roles' ] as $key ) {
            if ( isset( $details[ $key ] ) && is_array( $details[ $key ] ) ) {
                $allowed[ $key ] = array_values(
                    array_filter(
                        array_map( 'sanitize_key', $details[ $key ] ),
                        static fn( string $value ): bool => $value !== ''
                    )
                );
            }
        }

        return $allowed;
    }

    private static function user_has_privileged_role( \WP_User $user ): bool {
        foreach ( (array) $user->roles as $role ) {
            if ( self::role_is_privileged( (string) $role ) ) {
                return true;
            }
        }

        return user_can( $user, 'manage_options' );
    }

    private static function role_is_privileged( string $role ): bool {
        $role = sanitize_key( $role );
        if ( $role === 'administrator' || $role === 'super_admin' ) {
            return true;
        }
        if ( $role === '' || ! function_exists( 'wp_roles' ) ) {
            return false;
        }

        $roles = wp_roles();
        $definition = is_object( $roles ) && isset( $roles->roles[ $role ] ) && is_array( $roles->roles[ $role ] )
            ? $roles->roles[ $role ]
            : [];
        $caps = isset( $definition['capabilities'] ) && is_array( $definition['capabilities'] )
            ? $definition['capabilities']
            : [];

        foreach ( self::privileged_capability_names() as $cap ) {
            if ( ! empty( $caps[ $cap ] ) ) {
                return true;
            }
        }

        return false;
    }

    private static function capability_payload_is_privileged( $value ): bool {
        $payload = SafeUnserializer::maybe_unserialize_without_objects( $value );
        if ( is_array( $payload ) ) {
            foreach ( $payload as $key => $enabled ) {
                if ( ! $enabled ) {
                    continue;
                }
                $cap_or_role = sanitize_key( (string) $key );
                if ( $cap_or_role === 'administrator' || self::role_is_privileged( $cap_or_role ) || in_array( $cap_or_role, self::privileged_capability_names(), true ) ) {
                    return true;
                }
            }
        }

        $raw_payload = is_scalar( $value ) ? (string) $value : (string) wp_json_encode( $value );
        $raw = strtolower( $raw_payload );
        if ( strpos( $raw, 'administrator' ) !== false ) {
            return true;
        }
        foreach ( self::privileged_capability_names() as $cap ) {
            if ( strpos( $raw, $cap ) !== false ) {
                return true;
            }
        }

        return false;
    }

    private static function is_capability_meta_key( string $meta_key ): bool {
        global $wpdb;

        if ( ! is_multisite() ) {
            return $meta_key === $wpdb->prefix . 'capabilities';
        }

        $base = preg_quote( $wpdb->base_prefix, '/' );
        return preg_match( '/^' . $base . '(?:[0-9]+_)?capabilities$/', $meta_key ) === 1;
    }

    private static function blog_id_from_capability_meta_key( string $meta_key ): int {
        global $wpdb;

        if ( ! is_multisite() ) {
            return (int) get_current_blog_id();
        }

        $base = preg_quote( $wpdb->base_prefix, '/' );
        if ( preg_match( '/^' . $base . 'capabilities$/', $meta_key ) ) {
            return function_exists( 'get_main_site_id' ) ? (int) get_main_site_id() : 1;
        }
        if ( preg_match( '/^' . $base . '([0-9]+)_capabilities$/', $meta_key, $matches ) ) {
            return max( 1, (int) $matches[1] );
        }

        return (int) get_current_blog_id();
    }

    private static function privileged_capability_names(): array {
        return [
            'manage_options',
        ];
    }

    public function log_password_reset_requested( $user_login ) {
        // retrieve_password can fire with an email address if user entered email.
        if ( is_email( $user_login ) ) {
            $found = get_user_by( 'email', $user_login );
            if ( $found ) {
                $user_login = $found->user_login;
            }
        }
        $this->add_log( 'Password Reset Requested', [ 'username' => $user_login ], 'warning', 'user' );
    }

    public function log_password_reset( $user, $new_password ) {
        $this->add_log( 'Password Reset Completed', [ 'username' => $user->user_login ], 'warning', 'user' );
    }

    public function log_app_password_created( $user_id, $item, $new_password, $args ) {
        $user = get_userdata( $user_id );
        $this->add_log( 'Application Password Created', [
            'username' => $user ? $user->user_login : 'unknown',
            'app_name' => $item['name'] ?? 'unnamed',
        ], 'warning', 'user' );
    }

    public function log_app_password_deleted( $user_id, $item ) {
        $user = get_userdata( $user_id );
        $this->add_log( 'Application Password Deleted', [
            'username' => $user ? $user->user_login : 'unknown',
            'app_name' => $item['name'] ?? 'unnamed',
        ], 'warning', 'user' );
    }

    public function log_option_update( $option, $old_value, $value ) {
        // List of sensitive options to track
        $sensitive_options = [
            'siteurl', 'home', 'admin_email', 'users_can_register', 
            'default_role', 'active_plugins', 'start_of_week'
        ];

        if ( in_array( $option, $sensitive_options, true ) ) {
             $this->add_log( 'Site Setting Changed', [ 'option' => $option, 'from' => $old_value, 'to' => $value ], 'warning', 'settings' );
        }
    }

    public function log_update_complete( $upgrader_object, $options ) {
        if ( $options['action'] === 'update' && $options['type'] === 'plugin' ) {
            if ( isset( $options['plugins'] ) ) {
                foreach ( $options['plugins'] as $plugin ) {
                     $this->add_log( 'Plugin Updated', [ 'plugin' => $this->get_plugin_display_name( $plugin ) ], 'info', 'updates' );
                }
            }
        }
        if ( $options['action'] === 'update' && $options['type'] === 'theme' ) {
             if ( isset( $options['themes'] ) ) {
                foreach ( $options['themes'] as $theme ) {
                     $this->add_log( 'Theme Updated', [ 'theme' => $theme ], 'info', 'updates' );
                }
            }
        }
        if ( $options['action'] === 'update' && $options['type'] === 'core' ) {
            $this->add_log( 'WordPress Core Updated', [], 'info', 'updates' );
        }
    }

}
