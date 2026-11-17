<?php

declare(strict_types=1);

namespace SiteFort\Modules\Firewall\API;

use SiteFort\Includes\AdminFilesystemCredentials;
use SiteFort\Includes\IpDetector;
use SiteFort\Includes\IpProbe;
use SiteFort\Includes\IpUtils;
use SiteFort\Includes\ProxyPresets;
use SiteFort\Includes\SettingsStore;
use SiteFort\Modules\Cloudflare\Manager as CloudflareManager;
use SiteFort\Modules\Firewall\Blocklist\BlocklistService;
use SiteFort\Modules\Firewall\ExtendedProtection\Manager as ExtendedProtectionManager;
use SiteFort\Modules\Firewall\Firewall;
use SiteFort\Modules\Firewall\FirewallBypass;
use SiteFort\Modules\Firewall\RuleEngine;
use SiteFort\Modules\Firewall\FirewallConfigService;
use SiteFort\Modules\Firewall\FirewallLogger;
use SiteFort\Modules\Firewall\FirewallSettings;
use SiteFort\Modules\Firewall\GeoIP\GeoIPService;
use SiteFort\Modules\Firewall\GeoIP\MaxMindDownloader;
use SiteFort\Modules\Firewall\LockoutManager;
use SiteFort\Modules\Firewall\ExploitProtection\ExploitApi;
use SiteFort\Modules\Firewall\ExploitProtection\ExploitGuard;

use WP_REST_Server;
use WP_REST_Request;
use WP_REST_Response;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class FirewallApi {
    private const USER_INI_ADVISORY_ACK_KEY = 'waf_user_ini_advisory_ack';
    private const HISTOGRAM_MAX_BUCKETS = 96;
    // Country codes are cosmetic; cap lookups so a slow disk can't slow the log.
    private const GEOIP_MAX_LOOKUPS = 100;
    private const GEOIP_TIME_BUDGET = 0.05;
    private const EVENT_COLUMNS = 'id, blog_id, event_time, ip_address, request_uri, http_method, http_status, attack_type, user_agent, user_id, rule_ref, rule_flags, rule_endpoint';

    public function register_routes() {
        // --- Existing routes ---

        register_rest_route( 'sitefort/v1', '/firewall/settings', [
            [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [ $this, 'get_settings' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
            [
                'methods'             => WP_REST_Server::CREATABLE,
                'callback'            => [ $this, 'update_settings' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );

         register_rest_route( 'sitefort/v1', '/firewall/ip', [
            [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [ $this, 'get_detected_ip' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );

        register_rest_route( 'sitefort/v1', '/firewall/ip/diagnose', [
            [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [ $this, 'diagnose_ip' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );

        register_rest_route( 'sitefort/v1', '/firewall/proxy-presets', [
            [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [ $this, 'get_proxy_presets' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );

        // --- GeoIP routes ---

        register_rest_route( 'sitefort/v1', '/firewall/geoip/settings', [
            [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [ $this, 'get_geoip_settings' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
            [
                'methods'             => WP_REST_Server::CREATABLE,
                'callback'            => [ $this, 'update_geoip_settings' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );

        register_rest_route( 'sitefort/v1', '/firewall/geoip/credentials', [
            [
                'methods'             => WP_REST_Server::DELETABLE,
                'callback'            => [ $this, 'delete_geoip_credentials' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );
        register_rest_route( 'sitefort/v1', '/firewall/geoip/update-db', [
            [
                'methods'             => WP_REST_Server::CREATABLE,
                'callback'            => [ $this, 'update_geoip_db' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );

        register_rest_route( 'sitefort/v1', '/firewall/geoip/lookup', [
            [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [ $this, 'geoip_lookup' ],
                'permission_callback' => [ $this, 'check_permission' ],
                'args'                => [
                    'ip' => [
                        'required'          => true,
                        'type'              => 'string',
                        // Validation runs before sanitization, so trim here to
                        // accept copy-pasted values with surrounding whitespace.
                        'validate_callback' => function( $param ) {
                            return filter_var( trim( (string) $param ), FILTER_VALIDATE_IP ) !== false;
                        },
                        'sanitize_callback' => 'sanitize_text_field',
                    ],
                ],
            ],
        ] );

        // --- Blocklist routes ---

        register_rest_route( 'sitefort/v1', '/firewall/blocklist/settings', [
            [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [ $this, 'get_blocklist_settings' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
            [
                'methods'             => WP_REST_Server::CREATABLE,
                'callback'            => [ $this, 'update_blocklist_settings' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );

        register_rest_route( 'sitefort/v1', '/firewall/blocklist/sync', [
            [
                'methods'             => WP_REST_Server::CREATABLE,
                'callback'            => [ $this, 'sync_blocklist' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );

        register_rest_route( 'sitefort/v1', '/firewall/blocklist/stats', [
            [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [ $this, 'get_blocklist_stats' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );

        register_rest_route( 'sitefort/v1', '/firewall/extended-protection', [
            [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [ $this, 'get_extended_protection_status' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
            [
                'methods'             => WP_REST_Server::CREATABLE,
                'callback'            => [ $this, 'update_extended_protection' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );

        register_rest_route( 'sitefort/v1', '/firewall/extended-protection/user-ini-advisory/acknowledge', [
            [
                'methods'             => WP_REST_Server::CREATABLE,
                'callback'            => [ $this, 'acknowledge_extended_protection_user_ini_advisory' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );

        // --- IP Lockout management routes ---

        register_rest_route( 'sitefort/v1', '/firewall/lockouts', [
            [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [ $this, 'get_lockouts' ],
                'permission_callback' => [ $this, 'check_permission' ],
                'args'                => [
                    'type' => [
                        'required' => false,
                        'type'     => 'string',
                        'enum'     => [ 'ban', 'allow' ],
                    ],
                ],
            ],
            [
                'methods'             => WP_REST_Server::CREATABLE,
                'callback'            => [ $this, 'add_lockout' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );

        register_rest_route( 'sitefort/v1', '/firewall/lockouts/remove', [
            [
                'methods'             => WP_REST_Server::CREATABLE,
                'callback'            => [ $this, 'remove_lockout' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );

        register_rest_route( 'sitefort/v1', '/firewall/lockouts/purge-expired', [
            [
                'methods'             => WP_REST_Server::CREATABLE,
                'callback'            => [ $this, 'purge_expired_lockouts' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );

        // --- IP probe routes ---

        // Public endpoint: receives the IntelEngine callback. No auth required
        // because IntelEngine cannot authenticate as a WP admin. Security is
        // provided by the one-time token validated inside the handler.
        register_rest_route( 'sitefort/v1', '/firewall/ip-probe', [
            [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [ $this, 'handle_ip_probe_callback' ],
                'permission_callback' => '__return_true',
                'args'                => [
                    'token' => [
                        'required'          => true,
                        'type'              => 'string',
                        'sanitize_callback' => 'sanitize_text_field',
                    ],
                    'ip' => [
                        'required'          => true,
                        'type'              => 'string',
                        'sanitize_callback' => 'sanitize_text_field',
                    ],
                    'sig' => [
                        'required'          => false,
                        'type'              => 'string',
                        'default'           => '',
                        'sanitize_callback' => 'sanitize_text_field',
                    ],
                    'ts' => [
                        'required' => false,
                        'type'     => 'integer',
                        'default'  => 0,
                    ],
                ],
            ],
        ] );

        register_rest_route( 'sitefort/v1', '/firewall/ip-probe/trigger', [
            [
                'methods'             => WP_REST_Server::CREATABLE,
                'callback'            => [ $this, 'trigger_ip_probe' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );

        // --- Firewall event log ---

        register_rest_route( 'sitefort/v1', '/firewall/events', [
            [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [ $this, 'get_events' ],
                'permission_callback' => [ $this, 'check_permission' ],
                'args'                => array_merge( self::event_filter_args(), [
                    'event_id' => [ 'type' => 'integer', 'default' => 0, 'minimum' => 0 ],
                    'per_page' => [ 'type' => 'integer', 'default' => 50, 'minimum' => 1, 'maximum' => 200 ],
                    'page'     => [ 'type' => 'integer', 'default' => 1,  'minimum' => 1 ],
                    'group'    => [ 'type' => 'boolean', 'default' => false ],
                    // Exports page through every row and need none of the per-page extras.
                    'rows_only' => [ 'type' => 'boolean', 'default' => false ],
                ] ),
            ],
        ] );

        register_rest_route( 'sitefort/v1', '/firewall/events/summary', [
            [
                'methods'             => WP_REST_Server::READABLE,
                'callback'            => [ $this, 'get_event_summary' ],
                'permission_callback' => [ $this, 'check_permission' ],
                'args'                => self::event_filter_args(),
            ],
        ] );

        register_rest_route( 'sitefort/v1', '/firewall/events/clear', [
            [
                'methods'             => WP_REST_Server::CREATABLE,
                'callback'            => [ $this, 'clear_events' ],
                'permission_callback' => [ $this, 'check_permission' ],
            ],
        ] );
    }

    public function check_permission() {
        return \SiteFort\Includes\Capabilities::can_manage_plugin();
    }

    /** Filters shared by the event list and its summary. */
    private static function event_filter_args(): array {
        return [
            'attack_type' => [ 'type' => 'string',  'default' => '' ],
            'ip'          => [ 'type' => 'string',  'default' => '' ],
            'uri'         => [ 'type' => 'string',  'default' => '' ],
            'method'      => [ 'type' => 'string',  'default' => '' ],
            'status'      => [ 'type' => 'integer', 'default' => 0, 'minimum' => 0, 'maximum' => 599 ],
            'user_agent'  => [ 'type' => 'string',  'default' => '' ],
            'since'       => [ 'type' => 'integer', 'default' => 0 ],
            'until'       => [ 'type' => 'integer', 'default' => 0 ],
        ];
    }

    /**
     * WHERE clause for the log filters. Path filters also match their
     * query-string variants, like the dashboard's Paths breakdown.
     *
     * @return array{0:string,1:array<int,int|string>}
     */
    private static function event_filter_where( WP_REST_Request $request, bool $ignore_type = false ): array {
        global $wpdb;

        $attack_type = $ignore_type ? '' : sanitize_text_field( (string) $request->get_param( 'attack_type' ) );
        $ip          = sanitize_text_field( (string) $request->get_param( 'ip' ) );
        $uri         = sanitize_text_field( (string) $request->get_param( 'uri' ) );
        $method      = strtoupper( sanitize_text_field( (string) $request->get_param( 'method' ) ) );
        $status      = (int) $request->get_param( 'status' );
        // Exact match, so the full stored string must survive sanitizing.
        $user_agent  = wp_check_invalid_utf8( (string) $request->get_param( 'user_agent' ) );
        $since       = (int) $request->get_param( 'since' );
        $until       = (int) $request->get_param( 'until' );

        $where  = is_multisite() ? [ 'blog_id >= %d' ] : [ 'blog_id = %d' ];
        $params = [ is_multisite() ? 0 : get_current_blog_id() ];

        if ( $since > 0 ) {
            $where[]  = 'event_time >= %d';
            $params[] = $since;
        }
        if ( $until > 0 ) {
            $where[]  = 'event_time <= %d';
            $params[] = $until;
        }
        if ( $attack_type !== '' ) {
            $where[]  = 'attack_type LIKE %s';
            $params[] = '%' . $wpdb->esc_like( $attack_type ) . '%';
        }
        if ( $ip !== '' ) {
            if ( filter_var( $ip, FILTER_VALIDATE_IP ) ) {
                $where[]  = 'ip_address = %s';
                $params[] = $ip;
            } else {
                $where[]  = 'ip_address LIKE %s';
                $params[] = $wpdb->esc_like( $ip ) . '%';
            }
        }
        if ( $uri !== '' ) {
            $where[]  = '(request_uri = %s OR request_uri LIKE %s)';
            $params[] = $uri;
            $params[] = $wpdb->esc_like( $uri ) . '?%';
        }
        if ( $method !== '' ) {
            $where[]  = 'http_method = %s';
            $params[] = $method;
        }
        if ( $status > 0 ) {
            $where[]  = 'http_status = %d';
            $params[] = $status;
        }
        if ( $user_agent !== '' ) {
            $where[]  = 'user_agent = %s';
            $params[] = $user_agent;
        }

        return [ 'WHERE ' . implode( ' AND ', $where ), $params ];
    }

    /** Thresholds the log quotes when it explains a block. */
    private static function event_limits(): array {
        $settings = FirewallConfigService::load_effective_settings();

        return [
            'rate_limit_requests'      => (int) ( $settings['rate_limit_requests'] ?? 60 ),
            'rate_limit_404'           => (int) ( $settings['rate_limit_404'] ?? 10 ),
            'attack_strike_threshold'  => (int) ( $settings['attack_strike_threshold'] ?? 3 ),
            'attack_strike_window'     => (int) ( $settings['attack_strike_window'] ?? 600 ),
        ];
    }

    /** @param array<string,mixed> $row */
    private static function event_item( array $row ): array {
        $item = [
            'id'          => (int) $row['id'],
            'blog_id' => (int) ( $row['blog_id'] ?? 0 ),
            'timestamp'   => gmdate( 'Y-m-d\TH:i:s\Z', (int) $row['event_time'] ),
            'event_time'  => (int) $row['event_time'],
            'ip_address'  => (string) $row['ip_address'],
            'request_uri' => (string) $row['request_uri'],
            'http_method' => (string) $row['http_method'],
            'http_status' => (int) $row['http_status'],
            'attack_type' => (string) $row['attack_type'],
            'user_agent'  => (string) $row['user_agent'],
        ];
        if ( in_array( (string) $row['attack_type'], [ ExploitGuard::ATTACK_TYPE, 'Sensitive Path', 'Scanner Probe' ], true ) ) {
            $item['rule_ref']      = (string) ( $row['rule_ref'] ?? '' );
            $item['rule_endpoint'] = (string) ( $row['rule_endpoint'] ?? '' );
            $item['exploit_action'] = ExploitApi::event_action( $row );
        }
        return $item;
    }

    /**
     * GET /sitefort/v1/firewall/events
     *
     * Returns paginated firewall events with optional filters. With
     * `group`, identical requests (IP, path, type, status, method) collapse
     * into one item carrying a count and first/last seen times. Grouped pages
     * report `has_more` instead of totals: counting every group costs as much
     * as building the page.
     *
     * @param WP_REST_Request $request
     * @return WP_REST_Response
     */
    public function get_events( WP_REST_Request $request ): WP_REST_Response {
        $grouped = (bool) $request->get_param( 'group' );

        if ( ! FirewallLogger::is_table_ready() ) {
            return new WP_REST_Response( [
                'items'       => [],
                'total'       => 0,
                'event_total' => 0,
                'pages'       => 1,
                'has_more'    => false,
                'type_counts' => [],
                'ip_states'   => new \stdClass(),
                'viewer_ip'   => IpDetector::get_ip(),
                'limits'      => self::event_limits(),
            ] );
        }

        global $wpdb;
        $table = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_firewall_events' );

        $per_page = (int) $request->get_param( 'per_page' );
        $page     = (int) $request->get_param( 'page' );
        $offset   = ( $page - 1 ) * $per_page;

        [ $where_sql, $params ] = self::event_filter_where( $request );
        $event_id = (int) $request->get_param( 'event_id' );
        if ( $event_id > 0 ) {
            $where_sql .= ' AND id = %d';
            $params[]   = $event_id;
        }
        $columns = self::EVENT_COLUMNS;

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $event_total = (int) $wpdb->get_var(
            $wpdb->prepare( "SELECT COUNT(*) FROM {$table} {$where_sql}", ...$params )
        );

        $items = [];
        if ( $grouped ) {
            $total  = null;
            // One extra group tells whether a next page exists.
            $groups = $wpdb->get_results( $wpdb->prepare(
                "SELECT blog_id, ip_address, SUBSTRING_INDEX(request_uri, '?', 1) AS path, attack_type, http_status, http_method,
                        COUNT(*) AS cnt, MIN(event_time) AS first_seen, MAX(event_time) AS last_seen, MAX(id) AS sample_id,
                        COUNT(DISTINCT user_agent) AS ua_count, COUNT(DISTINCT request_uri) AS uri_count
                 FROM {$table} {$where_sql}
                 GROUP BY blog_id, ip_address, path, attack_type, http_status, http_method
                 ORDER BY last_seen DESC, sample_id DESC
                 LIMIT %d OFFSET %d",
                ...array_merge( $params, [ $per_page + 1, $offset ] )
            ), ARRAY_A );
            $has_more = count( (array) $groups ) > $per_page;
            $groups   = array_slice( (array) $groups, 0, $per_page );

            $sample_ids = array_map( 'intval', array_column( $groups, 'sample_id' ) );
            $samples    = [];
            if ( ! empty( $sample_ids ) ) {
                $placeholders = implode( ', ', array_fill( 0, count( $sample_ids ), '%d' ) );
                $sample_rows  = $wpdb->get_results( $wpdb->prepare(
                    "SELECT {$columns} FROM {$table} WHERE id IN ($placeholders)",
                    ...$sample_ids
                ), ARRAY_A );
                foreach ( (array) $sample_rows as $row ) {
                    $samples[ (int) $row['id'] ] = $row;
                }
            }

            foreach ( $groups as $group ) {
                $sample = $samples[ (int) $group['sample_id'] ] ?? null;
                if ( null === $sample ) {
                    continue;
                }
                $items[] = array_merge( self::event_item( $sample ), [
                    'count'      => (int) $group['cnt'],
                    'first_seen' => (int) $group['first_seen'],
                    'last_seen'  => (int) $group['last_seen'],
                    'ua_count'   => (int) $group['ua_count'],
                    'uri_count'  => (int) $group['uri_count'],
                ] );
            }
        } else {
            $total    = $event_total;
            $has_more = $page * $per_page < $total;
            $rows     = $wpdb->get_results( $wpdb->prepare(
                "SELECT {$columns} FROM {$table} {$where_sql} ORDER BY event_time DESC, id DESC LIMIT %d OFFSET %d",
                ...array_merge( $params, [ $per_page, $offset ] )
            ), ARRAY_A );
            foreach ( (array) $rows as $row ) {
                $items[] = self::event_item( $row );
            }
        }

        // The type dropdown lists alternatives, so its counts ignore the type filter.
        // Paging never changes them; the app keeps the page-1 counts.
        $rows_only   = (bool) $request->get_param( 'rows_only' );
        $type_counts = null;
        if ( $page === 1 && ! $rows_only ) {
            [ $type_where, $type_params ] = self::event_filter_where( $request, true );
            $type_rows   = $wpdb->get_results( $wpdb->prepare(
                "SELECT attack_type, COUNT(*) AS cnt FROM {$table} {$type_where} GROUP BY attack_type ORDER BY cnt DESC LIMIT 50",
                ...$type_params
            ), ARRAY_A );
            $type_counts = [];
            foreach ( (array) $type_rows as $row ) {
                $type_counts[] = [ 'type' => (string) $row['attack_type'], 'count' => (int) $row['cnt'] ];
            }
        }
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber,PluginCheck.Security.DirectDB.UnescapedDBParameter

        $pages    = null === $total ? null : max( 1, (int) ceil( $total / $per_page ) );
        $response = new WP_REST_Response( [
            'items'       => $items,
            'total'       => $total,
            'event_total' => $event_total,
            'pages'       => $pages,
            'has_more'    => $has_more,
            'type_counts' => $type_counts,
            'ip_states'   => $rows_only ? new \stdClass() : self::event_ip_states( array_column( $items, 'ip_address' ) ),
            'viewer_ip'   => IpDetector::get_ip(),
            'limits'      => $rows_only ? null : self::event_limits(),
        ], 200 );

        if ( null !== $total ) {
            $response->header( 'X-WP-Total',      (string) $total );
            $response->header( 'X-WP-TotalPages', (string) $pages );
        }

        return $response;
    }

    /**
     * GET /sitefort/v1/firewall/events/summary
     *
     * Activity histogram and top values for the current log filters.
     */
    public function get_event_summary( WP_REST_Request $request ): WP_REST_Response {
        $summary = [
            'total'      => 0,
            'first_seen' => 0,
            'last_seen'  => 0,
            'histogram'  => null,
            'top'        => [ 'ips' => [], 'paths' => [], 'types' => [] ],
        ];

        if ( ! FirewallLogger::is_table_ready() ) {
            return new WP_REST_Response( $summary );
        }

        global $wpdb;
        $table = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_firewall_events' );
        [ $where_sql, $params ] = self::event_filter_where( $request );

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $stats = $wpdb->get_row( $wpdb->prepare(
            "SELECT COUNT(*) AS total, MIN(event_time) AS first_seen, MAX(event_time) AS last_seen FROM {$table} {$where_sql}",
            ...$params
        ), ARRAY_A );

        $summary['total'] = (int) ( $stats['total'] ?? 0 );
        if ( $summary['total'] === 0 ) {
            return new WP_REST_Response( $summary );
        }
        $summary['first_seen'] = (int) $stats['first_seen'];
        $summary['last_seen']  = (int) $stats['last_seen'];

        $since = (int) $request->get_param( 'since' );
        $until = (int) $request->get_param( 'until' );
        $start = $since > 0 ? $since : $summary['first_seen'];
        // Exclusive end.
        $end   = ( $until > 0 ? $until : max( time(), $summary['last_seen'] ) ) + 1;
        $size  = self::histogram_bucket_size( max( 1, $end - $start ) );
        // Whole days start at site-local midnight; shorter bars on their own boundary.
        if ( $size >= DAY_IN_SECONDS ) {
            $start = ( new \DateTimeImmutable( '@' . $start ) )->setTimezone( wp_timezone() )->setTime( 0, 0 )->getTimestamp();
        } else {
            $start -= $start % $size;
        }
        $count = (int) ceil( ( $end - $start ) / $size );

        $bucket_rows = $wpdb->get_results( $wpdb->prepare(
            "SELECT FLOOR((event_time - %d) / %d) AS bucket, COUNT(*) AS cnt FROM {$table} {$where_sql} GROUP BY bucket",
            ...array_merge( [ $start, $size ], $params )
        ), ARRAY_A );
        $counts = array_fill( 0, $count, 0 );
        foreach ( (array) $bucket_rows as $row ) {
            $bucket = (int) $row['bucket'];
            if ( $bucket >= 0 && $bucket < $count ) {
                $counts[ $bucket ] = (int) $row['cnt'];
            }
        }
        $summary['histogram'] = [ 'start' => $start, 'end' => $end, 'size' => $size, 'counts' => $counts ];

        $top_columns = [
            'ips'   => [ 'ip_address', "ip_address <> ''" ],
            'paths' => [ "SUBSTRING_INDEX(request_uri, '?', 1)", "request_uri <> ''" ],
            'types' => [ 'attack_type', "attack_type <> ''" ],
        ];
        foreach ( $top_columns as $key => [ $column, $not_empty ] ) {
            $rows = $wpdb->get_results( $wpdb->prepare(
                "SELECT {$column} AS value, COUNT(*) AS cnt FROM {$table} {$where_sql} AND {$not_empty}
                 GROUP BY value ORDER BY cnt DESC LIMIT 5",
                ...$params
            ), ARRAY_A );
            foreach ( (array) $rows as $row ) {
                $summary['top'][ $key ][] = [ 'value' => (string) $row['value'], 'count' => (int) $row['cnt'] ];
            }
        }
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber,PluginCheck.Security.DirectDB.UnescapedDBParameter

        return new WP_REST_Response( $summary );
    }

    /**
     * Smallest bucket that keeps the histogram within its bar budget, in
     * natural units only (minute, 5/15 minutes, hour, day, week).
     */
    private static function histogram_bucket_size( int $span ): int {
        $sizes = [
            MINUTE_IN_SECONDS,
            5 * MINUTE_IN_SECONDS,
            15 * MINUTE_IN_SECONDS,
            HOUR_IN_SECONDS,
            DAY_IN_SECONDS,
            WEEK_IN_SECONDS,
        ];
        foreach ( $sizes as $size ) {
            if ( (int) ceil( $span / $size ) <= self::HISTOGRAM_MAX_BUCKETS ) {
                return $size;
            }
        }

        return (int) ceil( $span / self::HISTOGRAM_MAX_BUCKETS );
    }

    /**
     * Rule and location state for the IPs on one log page. The block flags
     * match the dashboard's Top Threats so both surfaces offer the same actions.
     *
     * @param string[] $ips
     * @return array<string,array<string,mixed>>|\stdClass
     */
    private static function event_ip_states( array $ips ) {
        $ips = array_unique( array_filter( $ips, 'strlen' ) );
        if ( empty( $ips ) ) {
            return new \stdClass();
        }

        $settings = FirewallConfigService::load_effective_settings();
        $banned   = array_flip( RuleEngine::normalize_ip_entries( (string) ( $settings['banned_ips'] ?? '' ), true ) );
        $allowed  = array_flip( RuleEngine::normalize_ip_entries( (string) ( $settings['allowlist'] ?? '' ), true ) );
        $geo      = self::log_geoip();
        $started  = microtime( true );
        $lookups  = 0;

        $states = [];
        foreach ( $ips as $ip ) {
            $normalized = RuleEngine::normalize_ip( $ip );
            $country    = null;
            if ( null !== $geo && $lookups < self::GEOIP_MAX_LOOKUPS && microtime( true ) - $started < self::GEOIP_TIME_BUDGET ) {
                ++$lookups;
                try {
                    $country = $geo->lookup_exact_ip( $ip );
                } catch ( \Throwable $e ) {
                    // A damaged database must not break the log; skip the remaining lookups.
                    $geo = null;
                }
            }
            $states[ $ip ] = [
                'blocked'   => isset( $banned[ $normalized ] ),
                'allowed'   => isset( $allowed[ $normalized ] ),
                'server'    => FirewallBypass::is_server_ip( $ip ),
                'protected' => null !== \SiteFort\Modules\Firewall\ProtectedNetworkGuard::describe_block_rejection( $ip ),
                'country'   => $country,
            ];
        }
        return $states;
    }

    /**
     * The local GeoIP database, or null when it is missing, unreadable, or
     * damaged. Sites without a MaxMind key simply show no country codes.
     */
    private static function log_geoip(): ?GeoIPService {
        try {
            $geo = new GeoIPService();
            return $geo->has_usable_mmdb() ? $geo : null;
        } catch ( \Throwable $e ) {
            return null;
        }
    }

    /**
     * POST /sitefort/v1/firewall/events/clear
     *
     * Time-budgeted; reports `remaining` so the app keeps calling until drained.
     */
    public function clear_events(): WP_REST_Response {
        $result = FirewallLogger::clear_events( is_multisite() ? 0 : get_current_blog_id() );
        if ( $result === null ) {
            return new WP_REST_Response( [
                'success' => false,
                'message' => __( 'Log maintenance is currently running. Retry in a moment.', 'sitefort' ),
            ], 503 );
        }

        // Drop pending WAF file logs too or the next ingest refills the table.
        // The files are installation-wide; only the owner clears them.
        if ( InstallationScope::is_owner() ) {
            $data_dir = WP_CONTENT_DIR . '/sitefort-data';
            $pending  = glob( $data_dir . '/waf-blocks.*.php' ) ?: [];
            $pending[] = $data_dir . '/waf-blocks.php';
            foreach ( $pending as $file ) {
                if ( is_file( $file ) ) {
                    wp_delete_file( $file );
                }
            }
        }

        if ( $result['deleted'] > 0 ) {
            \SiteFort\Modules\AuditLog\AuditLog::add_log(
                'Firewall Log Cleared',
                [
                    'deleted_events'   => $result['deleted'],
                    'remaining_events' => $result['remaining'],
                ],
                'warning',
                'firewall'
            );
        }

        return new WP_REST_Response( [
            'success'   => true,
            'deleted'   => $result['deleted'],
            'remaining' => $result['remaining'],
        ], 200 );
    }

    /**
     * Escape a plugin-owned table identifier for direct interpolation.
     */
    private static function table_identifier( string $table ): string {
        if ( $table === '' || strlen( $table ) > 64 || ! preg_match( '/^[A-Za-z0-9_]+$/', $table ) ) {
            throw new \InvalidArgumentException( 'Invalid table identifier.' );
        }

        return '`' . str_replace( '`', '``', $table ) . '`';
    }

    // Existing endpoints

    public function get_settings() {
        // Opening a firewall screen (page or setup wizard) is the admin's go-ahead for an
        // IP check on sites without an account.
        if ( ! class_exists( 'SiteFort\\Includes\\IpProbe' ) ) {
            require_once dirname( __DIR__, 3 ) . '/includes/IpProbe.php';
        }
        IpProbe::allow_public_probe();
        IpProbe::maybe_schedule();

        $redacted = FirewallSettings::redact_sensitive_keys( $this->get_effective_firewall_settings() );

        return new WP_REST_Response( $this->with_computed_settings_flags( $redacted ) );
    }

    /**
     * Decorate redacted settings with read-only computed flags returned by both the
     * GET and the update responses so the UI sees the same shape either way.
     *
     * @param array<string, mixed> $redacted
     * @return array<string, mixed>
     */
    private function with_computed_settings_flags( array $redacted ): array {
        $waf_status = $this->get_extended_waf_status();
        $redacted['extended_waf_active'] = (bool) ( $waf_status['active'] ?? false );
        $redacted['extended_waf_server_type'] = sanitize_text_field( (string) ( $waf_status['server_type'] ?? '' ) );
        $redacted['bot_policy_matrix'] = RuleEngine::get_bot_policy_matrix();
        $redacted['robots_txt_static'] = \SiteFort\Modules\Firewall\AiTrainingRobots::static_robots_txt_present();

        return $redacted;
    }

    public function update_settings( WP_REST_Request $request ) {
        $params = $request->get_json_params();
        if ( ! is_array( $params ) ) {
            return new WP_REST_Response( [ 'error' => __( 'Invalid JSON', 'sitefort' ) ], 400 );
        }

        $current = FirewallSettings::get();
        $previous_settings = $current;
        $requested_allowlist = array_key_exists( 'allowlist', $params ) ? $params['allowlist'] : null;
        $patch_result = $this->apply_interactive_settings_patch( $current, $params, [ 'banned_ips', 'allowlist' ] );
        if ( $patch_result instanceof WP_REST_Response ) {
            return $patch_result;
        }
        $new_settings = $patch_result['settings'];

        if ( ! $this->save_interactive_firewall_settings(
            $new_settings,
            is_array( $patch_result['readiness'] ?? null ) ? $patch_result['readiness'] : null
        ) ) {
            return new \WP_Error(
                'sitefort_firewall_save_failed',
                __( 'Failed to save firewall settings.', 'sitefort' ),
                [ 'status' => 500 ]
            );
        }

        $cloudflare_sync = [ 'status' => 'skipped' ];
        $needs_cloudflare_sync = $this->did_cloudflare_relevant_firewall_settings_change( $previous_settings, $new_settings );
        $lockouts_payload = null;
        if ( $requested_allowlist !== null ) {
            $lockout_manager = new LockoutManager();
            $allowlist_result = $lockout_manager->replace_allowlist( $requested_allowlist );
            if ( ! $allowlist_result['success'] ) {
                if ( ! $this->save_interactive_firewall_settings( $previous_settings ) ) {
                    return new \WP_Error(
                        'sitefort_firewall_rollback_failed',
                        __( 'Firewall settings rollback failed after the allowlist update error.', 'sitefort' ),
                        [ 'status' => 500 ]
                    );
                }

                $code = sanitize_key( (string) ( $allowlist_result['code'] ?? 'sitefort_allowlist_update_failed' ) );
                $status = in_array( $code, [ 'overlap_conflict', 'settings_conflict' ], true ) ? 409 : 400;

                return new \WP_Error(
                    $code,
                    (string) $allowlist_result['message'],
                    [ 'status' => $status ]
                );
            }

            if ( ! empty( $allowlist_result['changed'] ) ) {
                $needs_cloudflare_sync = true;
                $lockouts_payload = [
                    'entries' => $lockout_manager->get_all(),
                    'counts'  => $lockout_manager->get_counts(),
                ];
            }
        }

        if ( $needs_cloudflare_sync ) {
            $cloudflare_sync = $this->maybe_reconcile_cloudflare_edge();
        }

        $blocklist_sync = $this->maybe_sync_blocklist_on_enable( $previous_settings, $new_settings );
        $response_settings = $this->with_computed_settings_flags(
            FirewallSettings::redact_sensitive_keys( $this->get_effective_firewall_settings() )
        );

        $response = [
            'message'        => $this->append_cloudflare_sync_message( __('Settings saved successfully.', 'sitefort'), $cloudflare_sync ),
            'settings'       => $response_settings,
            'blocklist_sync' => $blocklist_sync,
            'cloudflare_sync' => $cloudflare_sync,
        ];

        if ( is_array( $lockouts_payload ) ) {
            $response['lockouts'] = $lockouts_payload;
        }

        return new WP_REST_Response( $response );
    }

    public function get_detected_ip() {
        $settings        = $this->get_effective_firewall_settings();
        $resolution      = IpDetector::get_detection_details( $settings );
        $diagnostic      = IpDetector::detect_best_configuration();
        $remote_addr     = IpDetector::get_server_value( 'REMOTE_ADDR' );
        $trusted_proxies = IpDetector::resolve_trusted_proxies( $settings );
        $implicit_hop    = IpDetector::is_internal_hop( $remote_addr );
        $is_trusted      = ( ! empty( $trusted_proxies ) && IpUtils::ip_in_range_list( $remote_addr, $trusted_proxies ) )
            || $implicit_hop;
        $selected_header = sanitize_text_field( (string) ( $settings['proxy_header'] ?? '' ) );
        $selected_entry  = null;

        if ( '' !== $selected_header ) {
            foreach ( $diagnostic['all_headers'] as $header_entry ) {
                if ( ! is_array( $header_entry ) ) {
                    continue;
                }

                if ( (string) ( $header_entry['header'] ?? '' ) !== $selected_header ) {
                    continue;
                }

                $selected_entry = $header_entry;
                break;
            }
        }

        if ( ! class_exists( 'SiteFort\\Includes\\IpProbe' ) ) {
            require_once dirname( __DIR__, 3 ) . '/includes/IpProbe.php';
        }
        $probe = IpProbe::get_recommendation();

        return new WP_REST_Response( [
            'ip'            => $resolution['ip'],
            'source'        => $resolution['source'],
            'source_key'    => $resolution['source_key'],
            'source_mode'   => $resolution['source_mode'],
            'restored_from' => $resolution['restored_from'],
            'origin_enforcement_mode' => FirewallConfigService::get_origin_enforcement_mode( $settings ),
            'remote_addr'   => $remote_addr,
            'trusted_proxy' => $is_trusted,
            'implicit_hop'  => $implicit_hop,
            'proxy_preset'  => $settings['trusted_proxy_preset'] ?? 'none',
            'trusted_count' => count( $trusted_proxies ),
            'readiness'     => IpDetector::get_readiness( $settings ),
            'probe'         => $probe ? [
                'status'      => $probe['status'],
                'header'      => $probe['header'],
                'origin_restored' => ! empty( $probe['origin_restored'] ),
                'detected_at' => $probe['detected_at'],
                'fresh'       => ! IpProbe::needs_refresh( $probe ),
            ] : null,
            'probe_dispatch' => IpProbe::get_dispatch_status(),
            'review'        => [
                'selected_header'         => $selected_header,
                'selected_header_present' => ! empty( $selected_entry['present'] ),
                'selected_header_ip'      => sanitize_text_field( (string) ( $selected_entry['ip'] ?? '' ) ),
                'recommended_header'      => sanitize_text_field( (string) ( $diagnostic['recommended']['header'] ?? '' ) ),
                'recommended_ip'          => sanitize_text_field( (string) ( $diagnostic['recommended']['ip'] ?? '' ) ),
                'recommended_mode'        => sanitize_text_field( (string) ( $diagnostic['recommended_mode'] ?? '' ) ),
                'suggested_preset'        => sanitize_text_field( (string) ( $diagnostic['suggested_preset'] ?? 'none' ) ),
                'has_proxy'               => ! empty( $diagnostic['has_proxy'] ),
                'origin_restored'         => ! empty( $diagnostic['origin_restored'] ),
            ],
        ] );
    }

    /**
     * GET /firewall/ip/diagnose
     * Full diagnostic of all proxy headers and suggested configuration.
     */
    public function diagnose_ip() {
        return new WP_REST_Response( IpDetector::detect_best_configuration() );
    }

    /**
     * GET /firewall/ip-probe (public)
     * Receives the IntelEngine callback and stores the probe recommendation.
     */
    public function handle_ip_probe_callback( WP_REST_Request $request ): WP_REST_Response {
        if ( ! class_exists( 'SiteFort\\Includes\\IpProbe' ) ) {
            require_once dirname( __DIR__, 3 ) . '/includes/IpProbe.php';
        }

        // REMOTE_ADDR here is IntelEngine, not a visitor.
        add_filter( 'sitefort_request_is_measurable', '__return_false' );
        $token  = sanitize_text_field( (string) $request->get_param( 'token' ) );
        $ie_ip  = sanitize_text_field( (string) $request->get_param( 'ip' ) );
        $sig    = sanitize_text_field( (string) $request->get_param( 'sig' ) );
        $ts     = (int) $request->get_param( 'ts' );
        $result = IpProbe::handle_callback( $token, $ie_ip, $sig, $ts );

        if ( ! $result['ok'] ) {
            return new WP_REST_Response( $result, 400 );
        }

        // Recompute on the next real admin request. Readiness must not be cached
        // from here: REMOTE_ADDR is IntelEngine's address, not a visitor's.
        IpDetector::reset_cache();
        InstallationScope::delete_transient( IpDetector::READINESS_TRANSIENT );
        Firewall::invalidate_runtime_assets_reconcile_cache();

        return new WP_REST_Response( $result, 200 );
    }

    /**
     * POST /firewall/ip-probe/trigger (admin)
     * Initiates a fresh IntelEngine probe for this site.
     */
    public function trigger_ip_probe(): WP_REST_Response {
        if ( ! class_exists( 'SiteFort\\Includes\\IpProbe' ) ) {
            require_once dirname( __DIR__, 3 ) . '/includes/IpProbe.php';
        }
        $status = IpProbe::request_probe( true );
        $ok     = $status === 'dispatched';
        return new WP_REST_Response(
            [ 'ok' => $ok, 'message' => $ok ? 'probe_dispatched' : $status ],
            $ok ? 200 : 409
        );
    }

    /**
     * GET /firewall/proxy-presets
     * List available proxy provider presets.
     */
    public function get_proxy_presets() {
        return new WP_REST_Response( [
            'presets' => ProxyPresets::get_all(),
        ] );
    }

    // GeoIP endpoints

    /**
     * GET /firewall/geoip/settings
     * Returns GeoIP-related settings and database info.
     */
    public function get_geoip_settings() {
        $settings = $this->get_merged_settings();
        $downloader = new MaxMindDownloader();
        $db_info    = $downloader->get_db_info();
        $provider_status = FirewallSettings::get_geoip_provider_status();
        $db_info['usable'] = ! empty( $provider_status['local_provider_ready'] );

        $has_key = ! empty( $settings['geoip_license_key'] ) && ! empty( $settings['geoip_account_id'] );

        return new WP_REST_Response( [
            'geoip_enabled'        => (bool) ( $settings['geoip_enabled'] ?? false ) && ! empty( $provider_status['can_enable_country_blocking'] ),
            'geoip_mode'           => $settings['geoip_mode'] ?? 'block_list',
            'geoip_countries'      => $settings['geoip_countries'] ?? '',
            'geoip_key_configured' => $has_key,
            'geoip_key_hint'       => $has_key ? ( strlen( $settings['geoip_license_key'] ) > 4 ? substr( $settings['geoip_license_key'], -4 ) : '****' ) : '',
            'geoip_license_key'    => '',
            'geoip_account_id'     => $settings['geoip_account_id'] ?? '',
            'database'             => $db_info,
            'needs_update'         => $downloader->needs_update(),
            'local_provider_ready' => ! empty( $provider_status['local_provider_ready'] ),
            'cloudflare_edge_rule_ready' => ! empty( $provider_status['cloudflare_edge_rule_ready'] ),
            'cloudflare_origin_header_ready' => ! empty( $provider_status['cloudflare_origin_header_ready'] ),
            'origin_fallback_ready' => ! empty( $provider_status['origin_fallback_ready'] ),
            'cloudflare_detected' => ! empty( $provider_status['cloudflare_detected'] ),
            'server_restored_remote_addr' => ! empty( $provider_status['server_restored_remote_addr'] ),
            'origin_restored_diagnostic' => ! empty( $provider_status['origin_restored_diagnostic'] ),
            'provenance_failure_reason' => (string) ( $provider_status['provenance_failure_reason'] ?? '' ),
            'can_enable_country_blocking' => ! empty( $provider_status['can_enable_country_blocking'] ),
        ] );
    }

    /**
     * POST /firewall/geoip/settings
     * Update GeoIP-related settings.
     */
    public function update_geoip_settings( WP_REST_Request $request ) {
        $params = $request->get_json_params();
        if ( ! is_array( $params ) ) {
            return new WP_REST_Response( [ 'error' => __( 'Invalid JSON', 'sitefort' ) ], 400 );
        }

        // The Integrations page sends this flag so Save & Verify re-checks even
        // unchanged credentials; it is not a firewall setting, so pull it out
        // before patching.
        $force_verify = ! empty( $params['verify_credentials'] );
        unset( $params['verify_credentials'] );

        $previous_settings = FirewallSettings::get();
        $patch_result = $this->apply_interactive_settings_patch( $previous_settings, $params, [ 'banned_ips', 'allowlist' ] );
        if ( $patch_result instanceof WP_REST_Response ) {
            return $patch_result;
        }
        $current = $patch_result['settings'];

        // Verify MaxMind credentials against the MaxMind API before persisting
        // anything, so bad credentials are rejected instead of saved.
        $account_id  = trim( (string) ( $current['geoip_account_id'] ?? '' ) );
        $license_key = trim( (string) ( $current['geoip_license_key'] ?? '' ) );
        $credentials_changed = $account_id !== trim( (string) ( $previous_settings['geoip_account_id'] ?? '' ) )
            || $license_key !== trim( (string) ( $previous_settings['geoip_license_key'] ?? '' ) );
        $credentials_verified = false;

        if ( $force_verify && ( '' === $account_id || '' === $license_key ) ) {
            return new WP_REST_Response(
                [
                    'success' => false,
                    'code'    => 'sitefort_geoip_no_key',
                    'message' => __( 'MaxMind account ID and license key are both required.', 'sitefort' ),
                ],
                400
            );
        }

        if ( ( $credentials_changed || $force_verify ) && '' !== $account_id && '' !== $license_key ) {
            $verify = ( new MaxMindDownloader() )->verify_credentials( $account_id, $license_key );
            if ( is_wp_error( $verify ) ) {
                $message = $verify->get_error_message();
                if ( 'sitefort_geoip_auth_failed' === $verify->get_error_code() ) {
                    $message .= __(' Your settings have not been saved.', 'sitefort');
                }
                return new WP_REST_Response(
                    [
                        'success' => false,
                        'code'    => $verify->get_error_code(),
                        'message' => $message,
                    ],
                    400
                );
            }
            $credentials_verified = true;
        }

        if ( ! $this->save_interactive_firewall_settings(
            $current,
            is_array( $patch_result['readiness'] ?? null ) ? $patch_result['readiness'] : null
        ) ) {
            return new WP_REST_Response(
                [
                    'success' => false,
                    'message' => __( 'Failed to save country blocking settings.', 'sitefort' ),
                ],
                500
            );
        }
        $cloudflare_sync = $this->did_cloudflare_relevant_firewall_settings_change( $previous_settings, $current )
            ? $this->maybe_reconcile_cloudflare_edge()
            : [ 'status' => 'skipped' ];

        return new WP_REST_Response(
            [
                'success'              => true,
                'message'              => $this->append_cloudflare_sync_message( __('Country blocking settings saved successfully.', 'sitefort'), $cloudflare_sync ),
                'settings'             => FirewallSettings::redact_sensitive_keys( $current ),
                'cloudflare_sync'      => $cloudflare_sync,
                'credentials_verified' => $credentials_verified,
            ]
        );
    }

    /**
     * POST /firewall/geoip/update-db
     * Download/update the MaxMind GeoLite2-Country database using the stored
     * credentials. Credentials are only ever written through the verified
     * settings flow, never through this endpoint.
     */
    public function update_geoip_db() {
        $settings    = $this->get_merged_settings();
        $account_id  = trim( (string) ( $settings['geoip_account_id'] ?? '' ) );
        $license_key = trim( (string) ( $settings['geoip_license_key'] ?? '' ) );

        if ( '' === $account_id || '' === $license_key ) {
            return new WP_REST_Response( [ 'error' => __( 'MaxMind account ID and license key are both required.', 'sitefort' ) ], 400 );
        }

        $downloader = new MaxMindDownloader();
        $result     = $downloader->download( $account_id, $license_key );

        if ( is_wp_error( $result ) ) {
            $status = 'sitefort_geoip_auth_failed' === $result->get_error_code() ? 400 : 502;
            return new WP_REST_Response( [
                'error' => $result->get_error_message(),
            ], $status );
        }

        $provider_status = FirewallSettings::get_geoip_provider_status();

        return new WP_REST_Response( [
            'success'  => true,
            'database' => array_merge(
                $downloader->get_db_info(),
                [ 'usable' => ! empty( $provider_status['local_provider_ready'] ) ]
            ),
        ] );
    }

    /**
     * DELETE /firewall/geoip/credentials
     * Remove the stored MaxMind credentials and the downloaded database.
     * Country blocking settings are kept so reconnecting restores behavior.
     */
    public function delete_geoip_credentials() {
        // persist_runtime_secrets() ignores blank keys by design (so generic
        // saves can't wipe the secret), so the encrypted key is cleared here.
        FirewallSettings::store_geoip_license_key( '' );

        $current = FirewallSettings::get();
        $current['geoip_account_id']  = '';
        $current['geoip_license_key'] = '';

        if ( ! $this->save_interactive_firewall_settings( $current ) ) {
            return new WP_REST_Response(
                [
                    'success' => false,
                    'message' => __( 'Failed to remove the MaxMind credentials.', 'sitefort' ),
                ],
                500
            );
        }

        if ( ! ( new MaxMindDownloader() )->delete_database() ) {
            return new WP_REST_Response(
                [
                    'success' => true,
                    'message' => __( 'MaxMind credentials removed, but the downloaded database file could not be deleted.', 'sitefort' ),
                ]
            );
        }

        return new WP_REST_Response( [
            'success' => true,
            'message' => __( 'MaxMind credentials and country database removed.', 'sitefort' ),
        ] );
    }

    /**
     * GET /firewall/geoip/lookup?ip=x.x.x.x
     * Look up country information for an IP address.
     */
    public function geoip_lookup( WP_REST_Request $request ) {
        $ip      = trim( (string) $request->get_param( 'ip' ) );
        $service = new GeoIPService();
        $result  = $service->lookup_exact_ip( (string) $ip );

        if ( $result === null ) {
            return new WP_REST_Response( [
                'ip'    => $ip,
                'found' => false,
            ] );
        }

        return new WP_REST_Response( [
            'ip'           => $ip,
            'found'        => true,
            'country_code' => $result['country_code'],
            'country_name' => $result['country_name'],
        ] );
    }

    // Blocklist endpoints

    /**
     * GET /firewall/blocklist/settings
     * Returns blocklist-related settings.
     */
    public function get_blocklist_settings() {
        $settings = $this->get_merged_settings();

        return new WP_REST_Response( [
            'blocklist_enabled'              => (bool) ( $settings['blocklist_enabled'] ?? false ),
        ] );
    }

    /**
     * POST /firewall/blocklist/settings
     * Update blocklist-related settings.
     */
    public function update_blocklist_settings( WP_REST_Request $request ) {
        $params = $request->get_json_params();
        if ( ! is_array( $params ) ) {
            return new WP_REST_Response( [ 'error' => __( 'Invalid JSON', 'sitefort' ) ], 400 );
        }

        $current = FirewallSettings::get();
        $previous_settings = $current;
        $patch_result = $this->apply_interactive_settings_patch( $current, $params, [ 'banned_ips', 'allowlist' ] );
        if ( $patch_result instanceof WP_REST_Response ) {
            return $patch_result;
        }
        $current = $patch_result['settings'];

        if ( ! $this->save_interactive_firewall_settings(
            $current,
            is_array( $patch_result['readiness'] ?? null ) ? $patch_result['readiness'] : null
        ) ) {
            return new WP_REST_Response(
                [
                    'success' => false,
                    'message' => __( 'Failed to save network threat protection settings.', 'sitefort' ),
                ],
                500
            );
        }
        $blocklist_sync = $this->maybe_sync_blocklist_on_enable( $previous_settings, $current );

        return new WP_REST_Response( [
            'success'        => true,
            'settings'       => FirewallSettings::redact_sensitive_keys( $current ),
            'blocklist_sync' => $blocklist_sync,
        ] );
    }

    /**
     * POST /firewall/blocklist/sync
     * Trigger an immediate blocklist sync.
     */
    public function sync_blocklist() {
        $settings = $this->get_merged_settings();
        $service  = new BlocklistService( $settings );
        $stats    = $service->sync();

        return new WP_REST_Response( [
            'success' => true,
            'stats'   => $stats,
        ] );
    }

    /**
     * GET /firewall/blocklist/stats
     * Get blocklist statistics.
     */
    public function get_blocklist_stats() {
        $settings = $this->get_merged_settings();
        $service  = new BlocklistService( $settings );
        $stats    = $service->get_stats();
        if ( ! isset( $stats['total_entries'] ) ) {
            $stats['total_entries'] = (int) ( $stats['entry_count'] ?? 0 );
        }

        return new WP_REST_Response( $stats );
    }

    /**
     * GET /firewall/extended-protection
     * Get the status of extended protection features.
     */
    public function get_extended_protection_status() {
        $waf_status = $this->serialize_extended_waf_status( $this->get_extended_waf_status() );

        // If the .user.ini deny rule is still missing on disk but the server-rule
        // writer can apply it, run a sync before returning status.
        if ( ! empty( $waf_status['user_ini_public_protection_required'] ) ) {
            $this->sync_server_rules_after_waf_change();
            $waf_status = $this->serialize_extended_waf_status( $this->get_extended_waf_status() );
        }

        return new WP_REST_Response( $waf_status );
    }

    /**
     * POST /firewall/extended-protection/user-ini-advisory/acknowledge
     * Hide the current .user.ini advisory for the current Nginx rule set when
     * this host cannot verify Nginx activation automatically.
     */
    public function acknowledge_extended_protection_user_ini_advisory() {
        $state = $this->get_server_rule_state_for_waf();
        $advisory = $this->build_user_ini_protection_advisory( $this->get_extended_waf_status(), $state );

        if ( empty( $advisory['acknowledgeable'] ) || empty( $advisory['sync_hash'] ) ) {
            return new WP_REST_Response( [
                'message' => __( 'This advisory cannot be acknowledged for the current configuration.', 'sitefort' ),
            ], 400 );
        }

        SettingsStore::set_field(
            SettingsStore::COL_STATE,
            self::USER_INI_ADVISORY_ACK_KEY,
            [
                'sync_hash'       => (string) $advisory['sync_hash'],
                'acknowledged_at' => time(),
            ]
        );

        $waf_status = $this->serialize_extended_waf_status( $this->get_extended_waf_status() );

        return new WP_REST_Response( [
            'success' => true,
            'message' => __( 'Runtime advisory hidden until the Nginx rule set changes.', 'sitefort' ),
            'status'  => $waf_status,
        ] );
    }

    /**
     * POST /firewall/extended-protection
     * Update WAF installation or extended firewall settings.
     */
    public function update_extended_protection( WP_REST_Request $request ) {
        $params = $request->get_json_params();
        if ( ! is_array( $params ) ) {
            return new WP_REST_Response( [ 'error' => __( 'Invalid JSON', 'sitefort' ) ], 400 );
        }

        $action = sanitize_key( (string) ( $params['action'] ?? '' ) );
        if ( $action === 'install' ) {
            if ( ! class_exists( '\SiteFort\Modules\Firewall\ExtendedProtection\Manager' ) ) {
                return new WP_REST_Response( [ 'error' => __( 'Extended protection manager is unavailable.', 'sitefort' ) ], 500 );
            }

            $current_status = $this->serialize_extended_waf_status( ExtendedProtectionManager::get_status() );
            if ( $this->extended_protection_action_already_satisfied( 'install', $current_status ) ) {
                return new WP_REST_Response( [
                    'success' => true,
                    'message' => $this->build_extended_protection_message( $current_status, 'install' ),
                    'active'  => (bool) ( $current_status['active'] ?? false ),
                    'status'  => $current_status,
                ], ! empty( $current_status['pending_activation'] ) ? 202 : 200 );
            }

            $fs_error = AdminFilesystemCredentials::ensure_rest_access(
                $request,
                'extended_protection',
                [ ExtendedProtectionManager::class, 'can_install_without_credentials' ]
            );
            if ( $fs_error ) {
                return $fs_error;
            }

            $result = ExtendedProtectionManager::install();
            if ( empty( $result['success'] ) ) {
                $status = $this->serialize_extended_waf_status( ExtendedProtectionManager::get_status() );
                $message = sanitize_text_field( (string) ( $result['error'] ?? __('Failed to install extended protection.', 'sitefort') ) );

                return new WP_REST_Response(
                    [
                        'success' => false,
                        'message' => $message,
                        'status'  => $status,
                    ],
                    500
                );
            }

            // Persist the server-rule managed block immediately so the .user.ini deny
            // rule is in place without waiting for the next admin_init drift sync.
            $this->sync_server_rules_after_waf_change();

            $status = $this->serialize_extended_waf_status( ExtendedProtectionManager::get_status() );
            if ( ! $this->extended_protection_install_reached_target_state( $status ) ) {
                return new WP_REST_Response(
                    [
                        'success' => false,
                        'message' => $this->build_extended_protection_target_failure_message( $status, 'install' ),
                        'method'  => sanitize_key( (string) ( $result['method'] ?? '' ) ),
                        'active'  => (bool) ( $status['active'] ?? false ),
                        'status'  => $status,
                    ],
                    500
                );
            }

            return new WP_REST_Response( [
                'success'  => true,
                'message'  => $this->build_extended_protection_message( $status, 'install' ),
                'method'   => sanitize_key( (string) ( $result['method'] ?? '' ) ),
                'active'   => (bool) ( $status['active'] ?? false ),
                'status'   => $status,
            ], ! empty( $status['pending_activation'] ) ? 202 : 200 );
        }

        if ( $action === 'uninstall' ) {
            if ( ! class_exists( '\SiteFort\Modules\Firewall\ExtendedProtection\Manager' ) ) {
                return new WP_REST_Response( [ 'error' => __( 'Extended protection manager is unavailable.', 'sitefort' ) ], 500 );
            }

            $current_status = $this->serialize_extended_waf_status( ExtendedProtectionManager::get_status() );
            if ( $this->extended_protection_action_already_satisfied( 'uninstall', $current_status ) ) {
                $already_uninstalled = empty( $current_status['pending_deactivation'] )
                    && empty( $current_status['transition_operation'] )
                    && empty( $current_status['manual_deactivation_required'] );
                return new WP_REST_Response( [
                    'success'             => true,
                    'message'             => $this->build_extended_protection_message( $current_status, 'uninstall', $already_uninstalled ),
                    'active'              => (bool) ( $current_status['active'] ?? false ),
                    'already_uninstalled' => $already_uninstalled,
                    'status'              => $current_status,
                ], ! empty( $current_status['pending_deactivation'] ) ? 202 : 200 );
            }

            $fs_error = AdminFilesystemCredentials::ensure_rest_access(
                $request,
                'extended_protection',
                [ ExtendedProtectionManager::class, 'can_uninstall_without_credentials' ]
            );
            if ( $fs_error ) {
                return $fs_error;
            }

            $result = ExtendedProtectionManager::uninstall();
            if ( empty( $result['success'] ) ) {
                return new WP_REST_Response(
                    [
                        'message' => sanitize_text_field( (string) ( $result['error'] ?? __('Failed to remove extended protection.', 'sitefort') ) ),
                        'status'  => $this->serialize_extended_waf_status( ExtendedProtectionManager::get_status() ),
                    ],
                    500
                );
            }

            // Refresh the managed block so the .user.ini deny rule is removed when no
            // longer needed (or kept in sync if other contributors still require it).
            $this->sync_server_rules_after_waf_change();

            $status = $this->serialize_extended_waf_status( ExtendedProtectionManager::get_status() );
            $already_uninstalled = ! empty( $result['already_uninstalled'] ) && empty( $status['manual_deactivation_required'] );
            if ( ! $this->extended_protection_uninstall_reached_target_state( $status ) ) {
                return new WP_REST_Response(
                    [
                        'success'             => false,
                        'message'             => $this->build_extended_protection_target_failure_message( $status, 'uninstall' ),
                        'active'              => (bool) ( $status['active'] ?? false ),
                        'already_uninstalled' => $already_uninstalled,
                        'status'              => $status,
                    ],
                    500
                );
            }

            $message = $this->build_extended_protection_message( $status, 'uninstall', $already_uninstalled );
            $previous_prepend_path = sanitize_text_field( (string) ( $result['previous_prepend_path'] ?? '' ) );
            if ( ! $already_uninstalled && $previous_prepend_path !== '' ) {
                $message .= ' Re-enable the preserved startup file manually if that integration is still required.';
            }

            return new WP_REST_Response( [
                'success'             => true,
                'message'             => $message,
                'active'              => (bool) ( $status['active'] ?? false ),
                'already_uninstalled' => $already_uninstalled,
                'status'              => $status,
            ], ! empty( $status['pending_deactivation'] ) ? 202 : 200 );
        }

        $current = FirewallSettings::get();
        $previous_settings = $current;
        $patch_result = $this->apply_interactive_settings_patch( $current, $params, [ 'banned_ips', 'allowlist' ] );
        if ( $patch_result instanceof WP_REST_Response ) {
            return $patch_result;
        }
        $current = $patch_result['settings'];

        if ( ! $this->save_interactive_firewall_settings(
            $current,
            is_array( $patch_result['readiness'] ?? null ) ? $patch_result['readiness'] : null
        ) ) {
            return new WP_REST_Response(
                [
                    'success' => false,
                    'message' => __( 'Failed to save extended protection settings.', 'sitefort' ),
                ],
                500
            );
        }
        $blocklist_sync = $this->maybe_sync_blocklist_on_enable( $previous_settings, $current );
        $status = $this->get_extended_waf_status();

        return new WP_REST_Response( [
            'success'        => true,
            'settings'       => FirewallSettings::redact_sensitive_keys( $current ),
            'active'         => (bool) ( $status['active'] ?? false ),
            'status'         => $status,
            'blocklist_sync' => $blocklist_sync,
        ] );
    }

    // IP Lockout management endpoints

    /**
     * GET /firewall/lockouts
     * Returns all IP lockout entries (bans + allowlist) as structured data.
     */
    public function get_lockouts( WP_REST_Request $request ) {
        $type    = $request->get_param( 'type' );
        $manager = new LockoutManager();
        $entries = $manager->get_all( $type );
        $counts  = $manager->get_counts();

        return new WP_REST_Response( [
            'entries' => $entries,
            'counts'  => $counts,
        ] );
    }

    /**
     * POST /firewall/lockouts
     * Add an IP to the ban or allow list.
     */
    public function add_lockout( WP_REST_Request $request ) {
        $params = $request->get_json_params();
        if ( ! is_array( $params ) ) {
            return new \WP_Error( 'sitefort_lockout_invalid_json', __( 'Invalid JSON.', 'sitefort' ), [ 'status' => 400 ] );
        }

        $ip   = sanitize_text_field( trim( $params['ip'] ?? '' ) );
        $type = in_array( $params['type'] ?? '', [ 'ban', 'allow' ], true ) ? $params['type'] : 'ban';

        if ( '' === $ip ) {
            return new \WP_Error( 'sitefort_lockout_missing_ip', __( 'IP address is required.', 'sitefort' ), [ 'status' => 400 ] );
        }

        $manager = new LockoutManager();
        $result  = $manager->add( $ip, $type, [
            'source'           => sanitize_key( $params['source'] ?? 'manual' ),
            'reason'           => sanitize_text_field( $params['reason'] ?? '' ),
            'duration'         => (int) ( $params['duration'] ?? 0 ),
            'replace_conflict' => ! empty( $params['replace_conflict'] ),
        ] );

        if ( ! $result['success'] ) {
            $code = sanitize_key( (string) ( $result['code'] ?? 'sitefort_lockout_error' ) );
            $status = in_array( $code, [ 'opposite_list_conflict', 'overlap_conflict', 'settings_conflict' ], true ) ? 409 : 400;
            return new \WP_Error( $code, (string) $result['message'], [ 'status' => $status ] );
        }
        $cloudflare_sync = $this->maybe_reconcile_cloudflare_edge();

        return new WP_REST_Response( [
            'success' => true,
            'message' => $this->append_cloudflare_sync_message( (string) $result['message'], $cloudflare_sync ),
            'entries' => $manager->get_all(),
            'counts'  => $manager->get_counts(),
            'cloudflare_sync' => $cloudflare_sync,
        ] );
    }

    /**
     * POST /firewall/lockouts/remove
     * Remove an IP from the ban or allow list.
     */
    public function remove_lockout( WP_REST_Request $request ) {
        $params = $request->get_json_params();
        if ( ! is_array( $params ) ) {
            return new \WP_Error( 'sitefort_lockout_invalid_json', __( 'Invalid JSON.', 'sitefort' ), [ 'status' => 400 ] );
        }

        $ip   = sanitize_text_field( trim( $params['ip'] ?? '' ) );
        $type = in_array( $params['type'] ?? '', [ 'ban', 'allow' ], true ) ? $params['type'] : 'ban';

        if ( '' === $ip ) {
            return new \WP_Error( 'sitefort_lockout_missing_ip', __( 'IP address is required.', 'sitefort' ), [ 'status' => 400 ] );
        }

        $manager = new LockoutManager();
        $result  = $manager->remove( $ip, $type );

        if ( ! $result['success'] ) {
            return new \WP_Error( 'sitefort_lockout_remove_failed', (string) $result['message'], [ 'status' => 400 ] );
        }
        $cloudflare_sync = $this->maybe_reconcile_cloudflare_edge();

        return new WP_REST_Response( [
            'success' => true,
            'message' => $this->append_cloudflare_sync_message( (string) $result['message'], $cloudflare_sync ),
            'entries' => $manager->get_all(),
            'counts'  => $manager->get_counts(),
            'cloudflare_sync' => $cloudflare_sync,
        ] );
    }

    /**
     * POST /firewall/lockouts/purge-expired
     * Remove all expired bans.
     */
    public function purge_expired_lockouts() {
        $manager = new LockoutManager();
        $purged  = $manager->purge_expired();
        $cloudflare_sync = $purged > 0 ? $this->maybe_reconcile_cloudflare_edge() : [ 'status' => 'skipped' ];

        return new WP_REST_Response( [
            'success' => true,
            'purged'  => $purged,
            'message' => $purged > 0 ? $this->append_cloudflare_sync_message( sprintf( /* translators: %d: purged entry count. */ __('Purged %d expired entries.', 'sitefort'), $purged ), $cloudflare_sync ) : '',
            'entries' => $manager->get_all(),
            'counts'  => $manager->get_counts(),
            'cloudflare_sync' => $cloudflare_sync,
        ] );
    }

    // Helpers

    /**
     * When the blocklist is newly enabled, an empty list downloads in the background; an existing
     * list is re-published locally and follows the regular schedule. The save never waits on the feed.
     *
     * @param array<string,mixed> $previous_settings
     * @param array<string,mixed> $new_settings
     * @return array{triggered: bool, queued?: bool, success: bool}
     */
    private function maybe_sync_blocklist_on_enable( array $previous_settings, array $new_settings ): array {
        $was_enabled = ! empty( $previous_settings['blocklist_enabled'] );
        $is_enabled  = ! empty( $new_settings['blocklist_enabled'] );
        if ( $was_enabled || ! $is_enabled ) {
            return [
                'triggered' => false,
                'success'   => true,
            ];
        }

        $queued = ( new BlocklistService( $new_settings ) )->on_enabled();

        return [
            'triggered' => $queued,
            'queued'    => $queued,
            'success'   => true,
        ];
    }

    /**
     * Reconcile Cloudflare edge state immediately for admin-driven rule changes.
     *
     * @return array{status:string,message?:string}
     */
    private function maybe_reconcile_cloudflare_edge(): array {
        if ( ! class_exists( '\SiteFort\Modules\Cloudflare\Manager' ) ) {
            return [ 'status' => 'skipped' ];
        }

        $manager  = new CloudflareManager();
        $settings = $manager->get_admin_settings();
        if ( empty( $settings['enabled'] ) || empty( $settings['configured'] ) ) {
            return [ 'status' => 'skipped' ];
        }

        $result = $manager->reconcile( true );
        if ( is_wp_error( $result ) ) {
            return [
                'status'  => 'failed',
                'message' => sanitize_text_field( $result->get_error_message() ),
            ];
        }

        if ( ! empty( $result['busy'] ) ) {
            return [
                'status'  => 'pending',
                'message' => sanitize_text_field( (string) ( $result['message'] ?? __('Cloudflare synchronization is already running.', 'sitefort') ) ),
            ];
        }

        if ( ! empty( $result['pending'] ) ) {
            return [
                'status'  => 'pending',
                'message' => sanitize_text_field( (string) ( $result['message'] ?? __('Cloudflare update is still processing.', 'sitefort') ) ),
            ];
        }

        if ( ! empty( $result['warning'] ) ) {
            return [
                'status'  => 'warning',
                'message' => sanitize_text_field( (string) ( $result['message'] ?? __('Cloudflare update completed with a warning.', 'sitefort') ) ),
            ];
        }

        return [ 'status' => 'synced' ];
    }

    /**
     * @param array{status:string,message?:string} $cloudflare_sync
     */
    private function append_cloudflare_sync_message( string $message, array $cloudflare_sync ): string {
        $status = (string) ( $cloudflare_sync['status'] ?? 'skipped' );
        $sync_message = trim( (string) ( $cloudflare_sync['message'] ?? '' ) );

        if ( $status === 'failed' ) {
            return $message . ( $sync_message !== ''
                ? sprintf( /* translators: %1$s: Cloudflare synchronization error message. */ __(' Local firewall updated, but Cloudflare sync failed: %1$s', 'sitefort'), $sync_message)
                : __(' Local firewall updated, but Cloudflare sync failed.', 'sitefort')
            );
        }

        if ( $status === 'pending' ) {
            return $message . ( $sync_message !== ''
                ? sprintf( /* translators: %1$s: Cloudflare synchronization status message. */ __(' Cloudflare update is still processing: %1$s', 'sitefort'), $sync_message)
                : __(' Cloudflare update is still processing.', 'sitefort')
            );
        }

        if ( $status === 'warning' ) {
            return $message . ( $sync_message !== ''
                ? sprintf( /* translators: %1$s: Cloudflare synchronization warning. */ __(' Cloudflare sync warning: %1$s', 'sitefort'), $sync_message)
                : __(' Cloudflare update completed with a warning.', 'sitefort')
            );
        }

        return $message;
    }

    /**
     * @param array<string,mixed> $current
     * @param array<string,mixed> $params
     * @param array<int,string>   $locked_keys
     * @return array{settings: array<string,mixed>, readiness: ?array<string,mixed>}|WP_REST_Response
     */
    private function apply_interactive_settings_patch( array $current, array $params, array $locked_keys ) {
        try {
            return FirewallConfigService::apply_patch(
                $current,
                $params,
                $locked_keys,
                FirewallConfigService::CONTEXT_INTERACTIVE
            );
        } catch ( \InvalidArgumentException $exception ) {
            return new WP_REST_Response(
                [
                    'error' => sanitize_text_field( $exception->getMessage() ),
                ],
                400
            );
        }
    }

    /**
     * Persist firewall settings and immediately sync the effective
     * origin-enforcement verdict for non-interactive consumers.
     *
     * @param array<string,mixed>      $settings
     * @param array<string,mixed>|null $readiness
     */
    private function save_interactive_firewall_settings( array $settings, ?array $readiness = null ): bool {
        $settings = FirewallSettings::sanitize( $settings );

        if ( ! FirewallSettings::persist_runtime_secrets( $settings ) ) {
            return false;
        }

        if ( ! SettingsStore::save( SettingsStore::COL_FIREWALL, FirewallSettings::prepare_for_storage( $settings ) ) ) {
            return false;
        }

        if ( ! is_array( $readiness ) ) {
            $state = FirewallConfigService::reconcile_runtime_mode_from_sanitized( $settings );
            $settings = $state['settings'];
            $readiness = is_array( $state['readiness'] ?? null ) ? $state['readiness'] : null;
        }

        FirewallConfigService::sync_effective_mode_state(
            $settings,
            FirewallConfigService::get_origin_enforcement_mode( $settings ),
            $readiness
        );

        return true;
    }

    /**
     * @return array<string,mixed>
     */
    private function get_extended_waf_status(): array {
        if ( ! class_exists( '\SiteFort\Modules\Firewall\ExtendedProtection\Manager' ) ) {
            return [
                'active'      => false,
                'server_type' => '',
            ];
        }

        $status = ExtendedProtectionManager::get_status();
        if ( ! is_array( $status ) ) {
            return [
                'active'      => false,
                'server_type' => '',
            ];
        }

        return $status;
    }

    /**
     * Whether a requested WAF target is already the durable desired state or
     * already converging toward it. This check intentionally runs before
     * filesystem credential challenges so cached host propagation does not
     * block a same-target user action.
     *
     * @param 'install'|'uninstall' $action
     * @param array<string,mixed>   $status
     */
    private function extended_protection_action_already_satisfied( string $action, array $status ): bool {
        if ( $action === 'install' ) {
            if ( ! empty( $status['activation_failed'] ) ) {
                return false;
            }

            if ( ! empty( $status['fallback_cleanup_required'] ) ) {
                return false;
            }

            return ! empty( $status['desired_active'] )
                && (
                    ! empty( $status['active'] )
                    || ! empty( $status['pending_activation'] )
                    || (string) ( $status['transition_operation'] ?? '' ) === 'install'
                    || ! empty( $status['manual_configuration_required'] )
                );
        }

        if ( ! empty( $status['pending_deactivation'] ) || (string) ( $status['transition_operation'] ?? '' ) === 'uninstall' ) {
            return empty( $status['pending_deactivation_cleanup_required'] );
        }

        return empty( $status['active'] )
            && empty( $status['desired_active'] )
            && empty( $status['installed_on_disk'] )
            && empty( $status['pending_activation'] )
            && empty( $status['manual_configuration_required'] );
    }

    /**
     * @param array<string,mixed> $status
     */
    private function extended_protection_install_reached_target_state( array $status ): bool {
        if ( ! empty( $status['activation_failed'] ) ) {
            return false;
        }

        if ( ! empty( $status['fallback_cleanup_required'] ) ) {
            return false;
        }

        if ( array_key_exists( 'desired_active', $status ) && ! (bool) $status['desired_active'] ) {
            return false;
        }

        return ! empty( $status['active'] )
            || ! empty( $status['pending_activation'] )
            || ! empty( $status['manual_configuration_required'] );
    }

    /**
     * @param array<string,mixed> $status
     */
    private function extended_protection_uninstall_reached_target_state( array $status ): bool {
        if ( ! empty( $status['pending_deactivation'] ) ) {
            return empty( $status['pending_deactivation_cleanup_required'] );
        }

        return empty( $status['active'] )
            && empty( $status['desired_active'] )
            && empty( $status['installed_on_disk'] )
            && empty( $status['pending_activation'] )
            && empty( $status['manual_configuration_required'] );
    }

    /**
     * @param array<string,mixed> $status
     * @param 'install'|'uninstall' $action
     */
    private function build_extended_protection_target_failure_message( array $status, string $action ): string {
        if ( $action === 'install' ) {
            if ( ! empty( $status['activation_failed'] ) ) {
                $message = isset( $status['activation_failure_message'] ) ? trim( (string) $status['activation_failure_message'] ) : '';
                return $message !== '' ? $message : $this->build_extended_protection_confirmation_failure_message( $status );
            }

            if ( ! empty( $status['fallback_cleanup_required'] ) ) {
                $message = isset( $status['fallback_cleanup_message'] ) ? trim( (string) $status['fallback_cleanup_message'] ) : '';
                return $message !== '' ? $message : __( 'Server-Level WAF activation was confirmed, but the Early Loader fallback could not be removed.', 'sitefort' );
            }

            if ( array_key_exists( 'desired_active', $status ) && ! (bool) $status['desired_active'] ) {
                return __( 'Server-Level WAF files are installed, but SiteFort could not save the enabled state.', 'sitefort' );
            }

            return $this->build_extended_protection_confirmation_failure_message( $status );
        }

        if ( ! empty( $status['pending_deactivation_cleanup_required'] ) ) {
            $message = isset( $status['pending_deactivation_message'] ) ? trim( (string) $status['pending_deactivation_message'] ) : '';
            return $message !== '' ? $message : __( 'Server-Level WAF removal could not finish because SiteFort startup files remain on this server.', 'sitefort' );
        }

        return __( 'Server-Level WAF removal was requested, but your server still reports active server-level enforcement.', 'sitefort' );
    }

    private function build_extended_protection_confirmation_failure_message( array $status ): string {
        $server_type = sanitize_key( (string) ( $status['server_type'] ?? '' ) );

        if ( in_array( $server_type, [ 'apache_mod', 'apache_cgi' ], true ) ) {
            return __( 'Server-Level WAF files are installed, but Apache did not confirm PHP startup enforcement. Review the auto_prepend_file rule, firewall origin enforcement, and WordPress loopback access.', 'sitefort' );
        }

        if ( 'litespeed' === $server_type ) {
            return __( 'Server-Level WAF files are installed, but LiteSpeed did not confirm PHP startup enforcement. Review LiteSpeed PHP configuration, firewall origin enforcement, and WordPress loopback access.', 'sitefort' );
        }

        if ( 'nginx_fpm' === $server_type ) {
            return __( 'Server-Level WAF files are installed, but PHP-FPM did not confirm startup enforcement. Review .user.ini or auto_prepend_file configuration, firewall origin enforcement, and WordPress loopback access.', 'sitefort' );
        }

        return __( 'Server-Level WAF files are installed, but runtime enforcement could not be confirmed. Review PHP auto_prepend_file configuration, firewall origin enforcement, and WordPress loopback access.', 'sitefort' );
    }

    /**
     * Load firewall settings with effective origin mode reconciled for the
     * current request context.
     *
     * This keeps settings reads aligned with the same readiness verdict used
     * by runtime enforcement instead of trusting a potentially stale saved mode.
     *
     * @return array<string,mixed>
     */
    private function get_effective_firewall_settings(): array {
        return FirewallConfigService::load_effective_settings();
    }

    /**
     * Run a synchronous ServerConfigWriter sync after a WAF install/uninstall so the
     * .user.ini deny rule (contributed via the sitefort_server_rules_nginx filter) is
     * persisted to the managed include file immediately. Failures are tolerated: the
     * admin_init drift sync remains as a backstop and the WAF status will still report
     * user_ini_public_protection_required when the writer cannot apply the rule.
     */
    private function sync_server_rules_after_waf_change(): void {
        if ( ! class_exists( '\\SiteFort\\Includes\\ServerConfigWriter' ) ) {
            return;
        }

        $state = \SiteFort\Includes\ServerConfigWriter::get_state();
        if ( empty( $state['write_enabled'] ) || empty( $state['writable'] ) ) {
            return;
        }

        if ( \SiteFort\Includes\ServerConfigWriter::write() ) {
            \SiteFort\Includes\ServerConfigWriter::clear_sync_failure();
        }
    }

    /**
     * @param array<string, mixed> $waf_status
     * @return array<string, mixed>
     */
    private function serialize_extended_waf_status( array $waf_status ): array {
        $server_rule_state = $this->get_server_rule_state_for_waf();
        $user_ini_advisory = $this->build_user_ini_protection_advisory( $waf_status, $server_rule_state );

        return [
            'active'             => ! empty( $waf_status['active'] ),
            'desired_active'     => ! empty( $waf_status['desired_active'] ),
            'active_layer'       => sanitize_key( (string) ( $waf_status['active_layer'] ?? '' ) ),
            'transition_operation' => sanitize_key( (string) ( $waf_status['transition_operation'] ?? '' ) ),
            'fallback_context'   => sanitize_key( (string) ( $waf_status['fallback_context'] ?? '' ) ),
            'fallback_message'   => isset( $waf_status['fallback_message'] ) ? sanitize_text_field( (string) $waf_status['fallback_message'] ) : null,
            'cooldown_active'    => ! empty( $waf_status['cooldown_active'] ),
            'cooldown_message'   => isset( $waf_status['cooldown_message'] ) ? sanitize_text_field( (string) $waf_status['cooldown_message'] ) : '',
            'installed_on_disk'  => ! empty( $waf_status['installed_on_disk'] ),
            'can_uninstall'      => ! empty( $waf_status['installed_on_disk'] )
                || ! empty( $waf_status['pending_activation'] )
                || ! empty( $waf_status['pending_deactivation'] )
                || ! empty( $waf_status['manual_configuration_required'] )
                || ! empty( $waf_status['activation_failed'] )
                || ! empty( $waf_status['bootstrap_exists'] )
                || ( ! empty( $waf_status['active'] ) && (string) ( $waf_status['active_layer'] ?? '' ) !== '' ),
            'pending_activation' => ! empty( $waf_status['pending_activation'] ),
            'pending_message'    => isset( $waf_status['pending_message'] ) ? sanitize_text_field( (string) $waf_status['pending_message'] ) : null,
            'activation_failed'  => ! empty( $waf_status['activation_failed'] ),
            'activation_failure_message' => isset( $waf_status['activation_failure_message'] ) ? sanitize_text_field( (string) $waf_status['activation_failure_message'] ) : null,
            'pending_deactivation' => ! empty( $waf_status['pending_deactivation'] ),
            'pending_deactivation_message' => isset( $waf_status['pending_deactivation_message'] ) ? sanitize_text_field( (string) $waf_status['pending_deactivation_message'] ) : null,
            'pending_deactivation_cache_wait' => ! empty( $waf_status['pending_deactivation_cache_wait'] ),
            'pending_deactivation_cleanup_required' => ! empty( $waf_status['pending_deactivation_cleanup_required'] ),
            'manual_deactivation_required' => ! empty( $waf_status['manual_deactivation_required'] ),
            'manual_deactivation_message' => isset( $waf_status['manual_deactivation_message'] ) ? sanitize_text_field( (string) $waf_status['manual_deactivation_message'] ) : null,
            'manual_configuration_required' => ! empty( $waf_status['manual_configuration_required'] ),
            'manual_configuration_message' => isset( $waf_status['manual_configuration_message'] ) ? sanitize_text_field( (string) $waf_status['manual_configuration_message'] ) : null,
            'server_type' => sanitize_key( (string) ( $waf_status['server_type'] ?? '' ) ),
            'fallback_cleanup_required' => ! empty( $waf_status['fallback_cleanup_required'] ),
            'fallback_cleanup_message' => isset( $waf_status['fallback_cleanup_message'] ) ? sanitize_text_field( (string) $waf_status['fallback_cleanup_message'] ) : null,
            'user_ini_public_protection_required' => ! empty( $user_ini_advisory['required'] ),
            'user_ini_public_protection_title' => sanitize_text_field( (string) ( $user_ini_advisory['title'] ?? '' ) ),
            'user_ini_public_protection_message' => isset( $user_ini_advisory['message'] ) ? sanitize_text_field( (string) $user_ini_advisory['message'] ) : null,
            'user_ini_public_protection_action' => sanitize_key( (string) ( $user_ini_advisory['action'] ?? '' ) ),
            'user_ini_public_protection_action_label' => sanitize_text_field( (string) ( $user_ini_advisory['action_label'] ?? '' ) ),
            'user_ini_public_protection_secondary_action' => sanitize_key( (string) ( $user_ini_advisory['secondary_action'] ?? '' ) ),
            'user_ini_public_protection_secondary_action_label' => sanitize_text_field( (string) ( $user_ini_advisory['secondary_action_label'] ?? '' ) ),
            'user_ini_public_protection_tertiary_action' => sanitize_key( (string) ( $user_ini_advisory['tertiary_action'] ?? '' ) ),
            'user_ini_public_protection_tertiary_action_label' => sanitize_text_field( (string) ( $user_ini_advisory['tertiary_action_label'] ?? '' ) ),
            'user_ini_public_protection_acknowledgeable' => ! empty( $user_ini_advisory['acknowledgeable'] ),
            'chained_prepend_preserved' => trim( (string) ( $waf_status['chained_prepend_path'] ?? '' ) ) !== '',
        ];
    }

    /**
     * @return array<string,mixed>
     */
    private function get_server_rule_state_for_waf(): array {
        if ( ! class_exists( '\\SiteFort\\Includes\\ServerConfigWriter' ) ) {
            return [];
        }

        $state = \SiteFort\Includes\ServerConfigWriter::get_state();
        return is_array( $state ) ? $state : [];
    }

    /**
     * @param array<string,mixed> $waf_status
     * @param array<string,mixed> $server_rule_state
     * @return array<string,mixed>
     */
    private function build_user_ini_protection_advisory( array $waf_status, array $server_rule_state ): array {
        $base_required = ! empty( $waf_status['user_ini_public_protection_required'] );
        $server_type   = (string) ( $waf_status['server_type'] ?? '' );
        $bootstrap_exists = ! empty( $waf_status['bootstrap_exists'] );
        $server_rule_banner = isset( $server_rule_state['banner'] ) && is_array( $server_rule_state['banner'] )
            ? $server_rule_state['banner']
            : [];
        $server_rule_verification = isset( $server_rule_state['verification'] ) && is_array( $server_rule_state['verification'] )
            ? $server_rule_state['verification']
            : [];
        $server_rule_sync_hash = is_string( $server_rule_state['sync_hash'] ?? null ) ? (string) $server_rule_state['sync_hash'] : '';
        $verification_status = is_string( $server_rule_verification['status'] ?? null ) ? (string) $server_rule_verification['status'] : '';
        $server_rule_requires_attention = false;

        if ( $server_type === 'nginx_fpm' && $bootstrap_exists ) {
            $server_rule_requires_attention = ! empty( $server_rule_banner['show'] );
        }

        // Dismissible whenever the banner is showing for a server-rule reason. The dismissal is
        // bound to the current sync_hash, so the banner reappears automatically if the
        // underlying rules or verification state change.
        $acknowledgeable = $server_rule_requires_attention && $server_rule_sync_hash !== '';
        $acknowledged = $this->is_user_ini_advisory_acknowledged( $server_rule_sync_hash );
        $required = ( $base_required || $server_rule_requires_attention ) && ! ( $acknowledgeable && $acknowledged );

        $title = __( 'Action needed to protect the WAF config file', 'sitefort' );
        $message = isset( $waf_status['user_ini_public_protection_message'] ) ? trim( (string) $waf_status['user_ini_public_protection_message'] ) : '';
        $action = '';
        $action_label = '';
        $secondary_action = '';
        $secondary_action_label = '';
        $tertiary_action = '';
        $tertiary_action_label = '';

        if ( $server_rule_requires_attention ) {
            $message = $this->build_user_ini_protection_message_from_server_rule( $verification_status, $message );
            $action = is_string( $server_rule_banner['action'] ?? null ) ? (string) $server_rule_banner['action'] : '';
            $action_label = is_string( $server_rule_banner['action_label'] ?? null ) ? (string) $server_rule_banner['action_label'] : '';
            $secondary_action = is_string( $server_rule_banner['secondary_action'] ?? null ) ? (string) $server_rule_banner['secondary_action'] : '';
            $secondary_action_label = is_string( $server_rule_banner['secondary_action_label'] ?? null ) ? (string) $server_rule_banner['secondary_action_label'] : '';
            $tertiary_action = is_string( $server_rule_banner['tertiary_action'] ?? null ) ? (string) $server_rule_banner['tertiary_action'] : '';
            $tertiary_action_label = is_string( $server_rule_banner['tertiary_action_label'] ?? null ) ? (string) $server_rule_banner['tertiary_action_label'] : '';
        }

        if ( $required ) {
            [
                'action' => $action,
                'action_label' => $action_label,
                'secondary_action' => $secondary_action,
                'secondary_action_label' => $secondary_action_label,
                'tertiary_action' => $tertiary_action,
                'tertiary_action_label' => $tertiary_action_label,
            ] = $this->normalize_user_ini_protection_actions(
                $verification_status
            );
        }

        if ( $message === '' ) {
            $message = __( 'Make sure your Nginx server block includes the generated rules that block public access to the WAF config file (.user.ini).', 'sitefort' );
        }

        return [
            'required'               => $required,
            'title'                  => $title,
            'message'                => $message,
            'action'                 => $action,
            'action_label'           => $action_label,
            'secondary_action'       => $secondary_action,
            'secondary_action_label' => $secondary_action_label,
            'tertiary_action'        => $tertiary_action,
            'tertiary_action_label'  => $tertiary_action_label,
            'acknowledgeable'        => $acknowledgeable,
            'sync_hash'              => $server_rule_sync_hash,
        ];
    }

    private function build_user_ini_protection_message_from_server_rule( string $verification_status, string $fallback_message ): string {
        switch ( $verification_status ) {
            case 'failed':
            case 'pending':
            case 'unavailable':
                return __( 'SiteFort added rules to block public access to the WAF config file (.user.ini), but Nginx is not loading them yet. Include the generated rules in your active Nginx server block, then verify.', 'sitefort' );
            case 'unsupported':
                return __('This host does not support automatic verification. Confirm manually that your Nginx server block includes the generated rules that block public access to the WAF config file (.user.ini).', 'sitefort');
            default:
                return $fallback_message !== ''
                    ? $fallback_message
                    : __('Make sure your Nginx server block includes the generated rules that block public access to the WAF config file (.user.ini).', 'sitefort');
        }
    }

    /**
     * Action identifiers and labels for the WAF advisory.
     *
     * @return array{action:string,action_label:string,secondary_action:string,secondary_action_label:string,tertiary_action:string,tertiary_action_label:string}
     */
    private function normalize_user_ini_protection_actions( string $verification_status ): array {
        $action = 'open_manual_rules';
        $action_label = __( 'Open Manual Rules', 'sitefort' );
        $secondary_action = 'open_advanced_server_settings';
        $secondary_action_label = __( 'Change Config Path', 'sitefort' );
        $tertiary_action = '';
        $tertiary_action_label = '';

        if ( in_array( $verification_status, [ 'failed', 'pending', 'unavailable' ], true ) ) {
            $secondary_action = 'verify';
            $secondary_action_label = __( 'Verify Activation', 'sitefort' );
            $tertiary_action = 'open_advanced_server_settings';
            $tertiary_action_label = __( 'Change Config Path', 'sitefort' );
        }

        return [
            'action' => $action,
            'action_label' => $action_label,
            'secondary_action' => $secondary_action,
            'secondary_action_label' => $secondary_action_label,
            'tertiary_action' => $tertiary_action,
            'tertiary_action_label' => $tertiary_action_label,
        ];
    }

    private function is_user_ini_advisory_acknowledged( string $sync_hash ): bool {
        if ( $sync_hash === '' ) {
            return false;
        }

        $state = SettingsStore::get_field( SettingsStore::COL_STATE, self::USER_INI_ADVISORY_ACK_KEY, [] );
        if ( ! is_array( $state ) ) {
            return false;
        }

        return is_string( $state['sync_hash'] ?? null ) && hash_equals( $sync_hash, (string) $state['sync_hash'] );
    }

    /**
     * Build the canonical user-facing message for WAF install/uninstall transitions.
     *
     * @param array<string, mixed> $status
     * @param 'install'|'uninstall' $action
     */
    private function build_extended_protection_message( array $status, string $action, bool $already_uninstalled = false ): string {
        if ( $action === 'install' ) {
            if ( ! empty( $status['manual_configuration_required'] ) ) {
                $message = isset( $status['manual_configuration_message'] ) ? trim( (string) $status['manual_configuration_message'] ) : '';
                return $message !== '' ? $message : __( 'Server-level WAF is installed. Manual PHP configuration is required to finish activation.', 'sitefort' );
            }

            if ( ! empty( $status['pending_activation'] ) ) {
                $pending_message = isset( $status['pending_message'] ) ? trim( (string) $status['pending_message'] ) : '';
                return $pending_message !== '' ? $pending_message : __( 'Server-level WAF installed. Activation is pending.', 'sitefort' );
            }

            if ( ! empty( $status['activation_failed'] ) ) {
                $message = isset( $status['activation_failure_message'] ) ? trim( (string) $status['activation_failure_message'] ) : '';
                return $message !== '' ? $message : $this->build_extended_protection_confirmation_failure_message( $status );
            }

            if ( ! empty( $status['fallback_cleanup_required'] ) ) {
                $message = isset( $status['fallback_cleanup_message'] ) ? trim( (string) $status['fallback_cleanup_message'] ) : '';
                return $message !== '' ? $message : __( 'Server-level WAF is active, but the Early Loader fallback could not be removed yet.', 'sitefort' );
            }

            if ( ! empty( $status['active'] ) ) {
                if ( ! empty( $status['chained_prepend_preserved'] ) ) {
                    return __( 'Server-level WAF installed and active. The existing startup file is preserved in the SiteFort bootstrap.', 'sitefort' );
                }

                return __( 'Server-level WAF installed and active.', 'sitefort' );
            }

            if ( ! empty( $status['installed_on_disk'] ) ) {
                if ( ! empty( $status['chained_prepend_preserved'] ) ) {
                    return __( 'Server-level WAF installed. The existing startup file is preserved while runtime activation is verified.', 'sitefort' );
                }

                return __( 'Server-level WAF installed. Runtime activation is still being verified.', 'sitefort' );
            }

            return __( 'Server-level WAF install completed.', 'sitefort' );
        }

        if ( ! empty( $status['manual_deactivation_required'] ) ) {
            $message = isset( $status['manual_deactivation_message'] ) ? trim( (string) $status['manual_deactivation_message'] ) : '';
            return $message !== '' ? $message : __( 'Server-level WAF enforcement is disabled, but the host still has a manual PHP startup reference to the SiteFort bootstrap.', 'sitefort' );
        }

        if ( $already_uninstalled ) {
            return __( 'Server-level WAF was already off. Nothing to remove.', 'sitefort' );
        }

        if ( ! empty( $status['pending_deactivation'] ) ) {
            $pending_message = isset( $status['pending_deactivation_message'] ) ? trim( (string) $status['pending_deactivation_message'] ) : '';
            return $pending_message !== '' ? $pending_message : __('The server-level Web Application Firewall (WAF) has been disabled. The server is now applying the update.', 'sitefort');
        }

        return __( 'Server-level WAF removed.', 'sitefort' );
    }

    /**
     * Cloudflare mirrors only a subset of local firewall settings directly.
     *
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private function get_cloudflare_relevant_firewall_state( array $settings ): array {
        $settings = FirewallSettings::sanitize( $settings );

        return [
            'geoip_enabled'        => ! empty( $settings['geoip_enabled'] ),
            'geoip_mode'           => (string) ( $settings['geoip_mode'] ?? 'block_list' ),
            'geoip_countries'      => (string) ( $settings['geoip_countries'] ?? '' ),
            'banned_user_agents'   => (string) ( $settings['banned_user_agents'] ?? '' ),
            'trusted_user_agents'  => (string) ( $settings['trusted_user_agents'] ?? '' ),
        ];
    }

    /**
     * Determine whether a local firewall edit requires Cloudflare edge re-sync.
     *
     * @param array<string,mixed> $previous_settings
     * @param array<string,mixed> $current_settings
     */
    private function did_cloudflare_relevant_firewall_settings_change( array $previous_settings, array $current_settings ): bool {
        return $this->get_cloudflare_relevant_firewall_state( $previous_settings ) !== $this->get_cloudflare_relevant_firewall_state( $current_settings );
    }

    /**
     * Stored firewall settings merged with defaults and runtime secrets.
     * Callers must pass the result through redact_sensitive_keys() before
     * returning it to the client.
     */
    private function get_merged_settings(): array {
        return FirewallSettings::get();
    }

}
