<?php

declare(strict_types=1);

namespace SiteFort\Modules\Reporting;

if ( ! defined( 'ABSPATH' ) ) {
	 exit;
}

use SiteFort\Includes\Interfaces\Module;
use SiteFort\Includes\Module_Loader;
use SiteFort\Includes\SettingsStore;
use SiteFort\Includes\ServerConfigWriter;
use SiteFort\Modules\Firewall\FirewallConfigService;
use SiteFort\Modules\Firewall\ExtendedProtection\Manager as ExtendedProtectionManager;
use SiteFort\Modules\Firewall\FirewallLogger;
use SiteFort\Modules\Hardening\Hardening;
use SiteFort\Modules\Hardening\LockoutRegistry;
use SiteFort\Modules\Cloud\Services\SiteHealthScore;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\InstallationScope;

/**
 * The Reporting module class.
 *
 * Handles generating security reports and summaries.
 *
 */
class Reporting implements Module {

	private $plugin_name;

	/**
	 * Default digest settings.
	 */
	private const DIGEST_DEFAULTS = [
		'digest_enabled'   => false,
		'digest_frequency' => 'weekly',
		'digest_recipient' => '',
	];

	/**
	 * EmailDigest instance.
	 */
	private ?EmailDigest $email_digest = null;

	/**
	 * Escape a plugin-owned table identifier for direct interpolation.
	 */
	private static function table_identifier( string $table ): string {
		if ( $table === '' || strlen( $table ) > 64 || ! preg_match( '/^[A-Za-z0-9_]+$/', $table ) ) {
			throw new \InvalidArgumentException( 'Invalid table identifier.' );
		}

		return '`' . str_replace( '`', '``', $table ) . '`';
	}

	private static function format_utc_timestamp( int $timestamp ): string {
		$timestamp = max( 0, $timestamp );
		return gmdate( 'Y-m-d\TH:i:s\Z', $timestamp );
	}

	private static function parse_utc_timestamp( string $timestamp ): int {
		$timestamp = trim( $timestamp );
		if ( '' === $timestamp ) {
			return 0;
		}

		if ( ctype_digit( $timestamp ) ) {
			return (int) $timestamp;
		}

		$normalized = (string) preg_replace( '/\s+/', 'T', $timestamp, 1 );
		$normalized = (string) preg_replace( '/\s+(Z|[+-]\d{2}:?\d{2})$/i', '$1', $normalized );
		if ( preg_match( '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/', $normalized ) ) {
			$normalized .= 'Z';
		} elseif ( ! preg_match( '/(?:Z|[+-]\d{2}:?\d{2})$/i', $normalized ) ) {
			return 0;
		}

		$parsed = strtotime( $normalized );
		return false === $parsed ? 0 : (int) $parsed;
	}

	/** Dashboard activity presets mapped to their length in days. */
	private const ACTIVITY_PRESETS = [ '24h' => 1, '7d' => 7, '30d' => 30, '90d' => 90 ];

	/** Longest custom activity range; matches the 90-day purged-count retention. */
	private const ACTIVITY_MAX_DAYS = 90;

	/** Lookback for the dashboard's targeted-usernames list. */
	private const TARGETED_USERNAMES_DAYS = 7;

	/** Newest failed logins read when ranking targeted usernames. */
	private const TARGETED_USERNAMES_SAMPLE = 5000;

	/** Activity parts a dashboard card can ask for; no section returns all of them. */
	private const ACTIVITY_SECTIONS = [ 'series', 'top', 'feed' ];

	/** Feed lookbacks tried before the full range, so busy sites only read recent rows. */
	private const FEED_WINDOWS = [ DAY_IN_SECONDS, WEEK_IN_SECONDS, 30 * DAY_IN_SECONDS ];

	/** One transient holds every locale of the stats payload. */
	private const STATS_CACHE_KEY = 'sitefort_dashboard_stats';

	private const STATS_CACHE_TTL = 60;

	/**
	 * Skips repeat busts in one request (bulk actions log many audit rows).
	 * A long process that changes data again after another request refilled
	 * the cache leaves it stale for at most the TTL.
	 */
	private static bool $stats_cache_busted = false;

	private static function site_timezone_cache_key(): string {
		$timezone = wp_timezone();
		$now      = new \DateTimeImmutable( 'now', $timezone );
		return md5( $timezone->getName() . '|' . (string) $timezone->getOffset( $now ) );
	}

	/**
	 * Busiest source IPs in the firewall log for a window, with each IP's most
	 * frequent attack type and whether it is already on the block list.
	 * Server and proxy addresses are flagged because blocking them either does
	 * nothing (the firewall skips the server's own requests) or is refused.
	 *
	 * @param string[] $banned_ips Exact entries from the firewall block list.
	 * @return array<int,array{ip:string,count:int,last_seen:int,attack_type:string,blocked:bool,server:bool,protected:bool}>
	 */
	private static function top_blocked_sources( string $fw_table, int $since, int $until, array $banned_ips, int $limit = 5 ): array {
		global $wpdb;
        $blog_scope = is_multisite() ? '1=1' : 'blog_id = ' . (int) get_current_blog_id();

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT ip_address, COUNT(*) AS cnt, MAX(event_time) AS last_seen
			 FROM $fw_table
			 WHERE event_time >= %d AND event_time < %d AND {$blog_scope} AND ip_address <> ''
			 GROUP BY ip_address
			 ORDER BY cnt DESC, last_seen DESC
			 LIMIT %d",
			$since,
			$until,
			$limit
		), ARRAY_A );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		if ( empty( $rows ) ) {
			return [];
		}

		$ips          = array_column( $rows, 'ip_address' );
		$placeholders = implode( ', ', array_fill( 0, count( $ips ), '%s' ) );
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- one %s per selected IP.
		$type_rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT ip_address, attack_type, COUNT(*) AS cnt
			 FROM $fw_table
			 WHERE event_time >= %d AND event_time < %d AND {$blog_scope} AND ip_address IN ($placeholders)
			 GROUP BY ip_address, attack_type",
			...array_merge( [ $since, $until ], $ips )
		), ARRAY_A );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber

		$top_type = [];
		foreach ( (array) $type_rows as $row ) {
			$ip = (string) $row['ip_address'];
			if ( ! isset( $top_type[ $ip ] ) || (int) $row['cnt'] > $top_type[ $ip ]['cnt'] ) {
				$top_type[ $ip ] = [ 'type' => (string) $row['attack_type'], 'cnt' => (int) $row['cnt'] ];
			}
		}

		$banned  = array_flip( $banned_ips );
		$sources = [];
		foreach ( $rows as $row ) {
			$ip        = (string) $row['ip_address'];
			$sources[] = [
				'ip'          => $ip,
				'count'       => (int) $row['cnt'],
				'last_seen'   => (int) $row['last_seen'],
				'attack_type' => $top_type[ $ip ]['type'] ?? '',
				'blocked'     => isset( $banned[ $ip ] ),
				'server'      => \SiteFort\Modules\Firewall\FirewallBypass::is_server_ip( $ip ),
				'protected'   => null !== \SiteFort\Modules\Firewall\ProtectedNetworkGuard::describe_block_rejection( $ip ),
			];
		}

		return $sources;
	}

	/**
	 * Most frequent attack types in a window. Rate-limit rows carry a
	 * "(Bot class: ...)" suffix in several spellings, so they are merged here.
	 *
	 * @return array<int,array{type:string,count:int}>
	 */
	private static function top_attack_types( string $fw_table, int $since, int $until, int $limit = 5 ): array {
		global $wpdb;
        $blog_scope = is_multisite() ? '1=1' : 'blog_id = ' . (int) get_current_blog_id();

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT attack_type, COUNT(*) AS cnt FROM $fw_table
			 WHERE event_time >= %d AND event_time < %d AND {$blog_scope}
			 GROUP BY attack_type
			 ORDER BY cnt DESC
			 LIMIT 100",
			$since,
			$until,
		), ARRAY_A );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		$merged = [];
		foreach ( (array) $rows as $row ) {
			$type = trim( (string) $row['attack_type'] );
			if ( preg_match( '/^rate limit/i', $type ) ) {
				$type = 'Rate Limit';
			}
			$type            = $type !== '' ? $type : 'Unknown';
			$merged[ $type ] = ( $merged[ $type ] ?? 0 ) + (int) $row['cnt'];
		}
		arsort( $merged );

		$types = [];
		foreach ( array_slice( $merged, 0, $limit, true ) as $type => $count ) {
			$types[] = [ 'type' => (string) $type, 'count' => (int) $count ];
		}
		return $types;
	}

	/**
	 * Most requested paths in a window, query strings dropped so probes for the
	 * same file group together.
	 *
	 * @return array<int,array{path:string,count:int}>
	 */
	private static function top_targets( string $fw_table, int $since, int $until, int $limit = 5 ): array {
		global $wpdb;
        $blog_scope = is_multisite() ? '1=1' : 'blog_id = ' . (int) get_current_blog_id();

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT SUBSTRING_INDEX(request_uri, '?', 1) AS path, COUNT(*) AS cnt FROM $fw_table
			 WHERE event_time >= %d AND event_time < %d AND {$blog_scope} AND request_uri <> ''
			 GROUP BY path
			 ORDER BY cnt DESC
			 LIMIT %d",
			$since,
			$until,
			$limit
		), ARRAY_A );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		$targets = [];
		foreach ( (array) $rows as $row ) {
			$targets[] = [ 'path' => (string) $row['path'], 'count' => (int) $row['cnt'] ];
		}
		return $targets;
	}

	/** Day-bucket CASE for a table's own timestamp column. */
	private static function bucket_case_sql( string $column, int $windows ): string {
		$sql = 'CASE';

		for ( $i = 0; $i < $windows; $i++ ) {
			$sql .= ' WHEN ' . $column . ' >= %d AND ' . $column . ' < %d THEN %d';
		}

		return $sql . ' END';
	}

	public function __construct( string $plugin_name, string $version ) {
		$this->plugin_name = $plugin_name;
	}

	public function initialize( Module_Loader $loader ) {
        // Bust the dashboard stats cache when anything material changes.
        $loader->add_action( 'sitefort_settings_saved_firewall', $this, 'bust_stats_cache', 10, 0 );
        $loader->add_action( 'sitefort_settings_saved_hardening', $this, 'bust_stats_cache', 10, 0 );
        $loader->add_action( 'sitefort_settings_saved_twofa',    $this, 'bust_stats_cache', 10, 0 );
        $loader->add_action( 'sitefort_lockout_activated',       $this, 'bust_stats_cache', 10, 0 );
        $loader->add_action( 'sitefort_lockout_cleared',         $this, 'bust_stats_cache', 10, 0 );
        $loader->add_action( 'sitefort_firewall_lockout_changed',$this, 'bust_stats_cache', 10, 0 );
        $loader->add_action( 'sitefort_scan_completed',          $this, 'bust_stats_cache', 10, 0 );
        $loader->add_action( 'sitefort_scan_results_changed',    $this, 'bust_stats_cache', 10, 0 );
        $loader->add_action( 'sitefort_audit_log_created',       $this, 'bust_stats_cache_for_audit_entry', 10, 0 );
        $loader->add_action( 'sitefort_server_rule_state_changed', $this, 'bust_stats_cache', 10, 0 );

        // API
        $loader->add_action( 'rest_api_init', $this, 'register_routes' );

        $digest_settings = $this->get_digest_settings();
        $this->email_digest = new EmailDigest( $digest_settings );

        // Register the cron hook for email digest.
        $loader->add_action( 'sitefort_email_digest', $this->email_digest, 'send_digest', 10, 0 );

        // Schedule digest on init (only reschedules if settings changed).
        $this->email_digest->schedule_digest();
	}

    /**
     * Get digest settings merged with defaults.
     *
     * @return array
     */
    private function get_digest_settings(): array {
        $saved = SettingsStore::get_field( SettingsStore::COL_STATE, 'digest_settings', [] );
        if ( ! is_array( $saved ) ) {
            $saved = [];
        }
        return array_merge( self::DIGEST_DEFAULTS, $saved );
    }

    public function register_routes() {
        register_rest_route( $this->plugin_name . '/v1', '/reporting/stats', array(
            'methods' => 'GET',
            'callback' => array( $this, 'get_stats' ),
            'permission_callback' => function () {
                return \SiteFort\Includes\Capabilities::can_manage_plugin();
            },
        ) );

        register_rest_route( $this->plugin_name . '/v1', '/reporting/activity', array(
            'methods'             => 'GET',
            'callback'            => array( $this, 'get_activity' ),
            'permission_callback' => function () {
                return \SiteFort\Includes\Capabilities::can_manage_plugin();
            },
            'args'                => array(
                'range' => array( 'type' => 'string', 'sanitize_callback' => 'sanitize_key' ),
                'from'  => array( 'type' => 'string', 'sanitize_callback' => 'sanitize_text_field' ),
                'to'    => array( 'type' => 'string', 'sanitize_callback' => 'sanitize_text_field' ),
                'section' => array( 'type' => 'string', 'enum' => self::ACTIVITY_SECTIONS ),
            ),
        ) );
    }

    /**
     * Load dashboard activity for a range. Each card asks for one section so a
     * request only runs the queries that card shows; no section returns all.
     */
    public function get_activity( \WP_REST_Request $request ) {
        $now   = time();
        $range = self::resolve_activity_range(
            (string) $request->get_param( 'range' ),
            (string) $request->get_param( 'from' ),
            (string) $request->get_param( 'to' ),
            $now
        );
        if ( is_wp_error( $range ) ) {
            return $range;
        }

        $section  = (string) $request->get_param( 'section' );
        $sections = in_array( $section, self::ACTIVITY_SECTIONS, true ) ? [ $section ] : self::ACTIVITY_SECTIONS;

        $cache_key = 'sitefort_dashboard_activity_' . md5( $range['key'] . '|' . $range['from'] . '|' . $range['to'] . '|' . implode( ',', $sections ) . '|' . self::site_timezone_cache_key() . '|' . get_current_blog_id() );
        // Add the viewer IP after reading the shared cache.
        $viewer_ip = \SiteFort\Includes\IpDetector::get_ip();
        $cached    = InstallationScope::get_transient( $cache_key );
        if ( false !== $cached && is_array( $cached ) ) {
            return rest_ensure_response( array_merge( $cached, [ 'viewer_ip' => $viewer_ip ] ) );
        }

        $audit_table = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_audit_log' );
        // Runtime reads trust the migration registry; information_schema checks stay with migrations.
        $fw_table    = FirewallLogger::is_table_ready() ? self::table_identifier( InstallationScope::table_prefix() . 'sitefort_firewall_events' ) : '';
        $blog_id     = get_current_blog_id();
        $windows     = $range['windows'];
        $start       = $windows[0]['start'];
        $end         = $windows[ count( $windows ) - 1 ]['end'];
        // Purged rows are kept as daily buckets, so they cannot be placed in an hour.
        $with_purged = 'day' === $range['bucket'];

        $activity = [
            'generated_at' => $now,
            'range'        => [
                'key'    => $range['key'],
                'from'   => $range['from'],
                'to'     => $range['to'],
                'start'  => $start,
                'end'    => $end,
                'bucket' => $range['bucket'],
            ],
        ];

        if ( in_array( 'series', $sections, true ) ) {
            $prev_start = '24h' === $range['key']
                ? $start - ( $end - $start )
                : ( new \DateTimeImmutable( '@' . $start ) )->setTimezone( wp_timezone() )
                    ->modify( '-' . ( 'day' === $range['bucket'] ? count( $windows ) : 1 ) . ' days' )->getTimestamp();
            $activity += self::activity_series( $audit_table, $fw_table, $windows, $prev_start, $blog_id, $with_purged );
        }

        if ( in_array( 'top', $sections, true ) ) {
            $activity += self::activity_top( $fw_table, $start, $end, $blog_id, $with_purged );
        }

        if ( in_array( 'feed', $sections, true ) ) {
            $activity['recent_events'] = self::dashboard_feed( $audit_table, $fw_table, $start, $end );
        }

        InstallationScope::set_transient( $cache_key, $activity, 60 );

        return rest_ensure_response( array_merge( $activity, [ 'viewer_ip' => $viewer_ip ] ) );
    }

    /**
     * Chart buckets, range totals, and the previous period's totals for the
     * change line. Pass an empty $fw_table when the firewall log is not ready.
     *
     * @param array<int,array{key:string,start:int,end:int}> $windows
     * @return array{series:array<int,array<string,mixed>>,totals:array<string,int>,previous:array<string,int>}
     */
    private static function activity_series( string $audit_table, string $fw_table, array $windows, int $prev_start, int $blog_id, bool $with_purged ): array {
        global $wpdb;
        $blog_scope = is_multisite() ? '1=1' : 'blog_id = ' . (int) get_current_blog_id();

        $start        = $windows[0]['start'];
        $end          = $windows[ count( $windows ) - 1 ]['end'];
        $case_binds   = [];
        foreach ( $windows as $idx => $window ) {
            $case_binds[] = $window['start'];
            $case_binds[] = $window['end'];
            $case_binds[] = $idx;
        }
        $audit_counts = array_fill( 0, count( $windows ), 0 );
        $fw_counts    = array_fill( 0, count( $windows ), 0 );

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- The CASE builders add a matched %d per window; sniff can't see the dynamic count.
        $audit_case = self::bucket_case_sql( 'created_at', count( $windows ) );
        foreach ( (array) $wpdb->get_results( $wpdb->prepare(
            "SELECT ($audit_case) AS bucket, COUNT(*) AS cnt FROM $audit_table
             WHERE created_at >= %d AND created_at < %d AND category = 'authentication' AND level IN ('warning', 'critical', 'error')
             GROUP BY bucket",
            ...array_merge( $case_binds, [ $start, $end ] )
        ) ) as $row ) {
            if ( null !== $row->bucket && isset( $audit_counts[ (int) $row->bucket ] ) ) {
                $audit_counts[ (int) $row->bucket ] = (int) $row->cnt;
            }
        }
        if ( $fw_table !== '' ) {
            $fw_case = self::bucket_case_sql( 'event_time', count( $windows ) );
            foreach ( (array) $wpdb->get_results( $wpdb->prepare(
                "SELECT ($fw_case) AS bucket, COUNT(*) AS cnt FROM $fw_table
                 WHERE event_time >= %d AND event_time < %d AND {$blog_scope}
                 GROUP BY bucket",
                ...array_merge( $case_binds, [ $start, $end ] )
            ) ) as $row ) {
                if ( null !== $row->bucket && isset( $fw_counts[ (int) $row->bucket ] ) ) {
                    $fw_counts[ (int) $row->bucket ] = (int) $row->cnt;
                }
            }
        }
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber

        $series = [];
        foreach ( $windows as $idx => $window ) {
            $firewall = $fw_counts[ $idx ] + ( $with_purged ? FirewallLogger::count_purged_between( $window['start'], $window['end'], $blog_id ) : 0 );
            $series[] = [
                'key'            => $window['key'],
                'start'          => $window['start'],
                'end'            => $window['end'],
                'firewall'       => $firewall,
                'authentication' => $audit_counts[ $idx ],
                'count'          => $firewall + $audit_counts[ $idx ],
            ];
        }

        // Totals come from the bars so the headline always matches the chart.
        $firewall       = (int) array_sum( array_column( $series, 'firewall' ) );
        $authentication = (int) array_sum( $audit_counts );

        return [
            'series'   => $series,
            'totals'   => [
                'blocked'        => $firewall + $authentication,
                'firewall'       => $firewall,
                'authentication' => $authentication,
                'unique_sources' => self::unique_source_count( $fw_table, $start, $end ),
            ],
            'previous' => self::activity_period_counts( $audit_table, $fw_table, $prev_start, $start, $blog_id, $with_purged ),
        ];
    }

    /**
     * Busiest sources, attack types, and paths, plus the firewall total their
     * shares are measured against.
     *
     * @return array{firewall_total:int,top_sources:array<int,array<string,mixed>>,top_attack_types:array<int,array{type:string,count:int}>,top_targets:array<int,array{path:string,count:int}>}
     */
    private static function activity_top( string $fw_table, int $start, int $end, int $blog_id, bool $with_purged ): array {
        if ( $fw_table === '' ) {
            return [ 'firewall_total' => 0, 'top_sources' => [], 'top_attack_types' => [], 'top_targets' => [] ];
        }

        global $wpdb;
        $blog_scope = is_multisite() ? '1=1' : 'blog_id = ' . (int) get_current_blog_id();
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $firewall_total = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM $fw_table WHERE event_time >= %d AND event_time < %d AND {$blog_scope}",
            $start,
            $end,
        ) );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        if ( $with_purged ) {
            $firewall_total += FirewallLogger::count_purged_between( $start, $end, $blog_id );
        }

        $firewall_settings = FirewallConfigService::load_effective_settings();
        $banned_ips        = array_values( array_filter( array_map( 'trim', explode( "\n", (string) ( $firewall_settings['banned_ips'] ?? '' ) ) ) ) );

        return [
            'firewall_total'   => $firewall_total,
            'top_sources'      => self::top_blocked_sources( $fw_table, $start, $end, $banned_ips ),
            'top_attack_types' => self::top_attack_types( $fw_table, $start, $end ),
            'top_targets'      => self::top_targets( $fw_table, $start, $end ),
        ];
    }

    /**
     * Turn a preset (24h, 7d, 30d, 90d) or a custom from/to date pair into
     * site-local buckets. One calendar day uses hourly buckets, longer spans daily.
     *
     * @return array{key:string,from:string,to:string,bucket:string,windows:array<int,array{key:string,start:int,end:int}>}|\WP_Error
     */
    private static function resolve_activity_range( string $preset, string $from, string $to, int $now ) {
        $timezone = wp_timezone();
        $today    = ( new \DateTimeImmutable( '@' . $now ) )->setTimezone( $timezone )->setTime( 0, 0, 0 );

        if ( $from !== '' || $to !== '' ) {
            $first = \DateTimeImmutable::createFromFormat( '!Y-m-d', $from, $timezone );
            $last  = \DateTimeImmutable::createFromFormat( '!Y-m-d', $to, $timezone );
            if ( ! $first || ! $last || $first->format( 'Y-m-d' ) !== $from || $last->format( 'Y-m-d' ) !== $to ) {
                return new \WP_Error( 'sitefort_invalid_range', __( 'Use YYYY-MM-DD dates for the activity range.', 'sitefort' ), [ 'status' => 400 ] );
            }
            if ( $first > $last || $last > $today ) {
                return new \WP_Error( 'sitefort_invalid_range', __( 'The start date must be on or before the end date, and the end date cannot be in the future.', 'sitefort' ), [ 'status' => 400 ] );
            }
            $days = (int) $first->diff( $last )->days + 1;
            if ( $days > self::ACTIVITY_MAX_DAYS ) {
                return new \WP_Error( 'sitefort_invalid_range', sprintf( /* translators: %d: maximum number of days. */ __( 'Activity ranges can cover at most %d days.', 'sitefort' ), self::ACTIVITY_MAX_DAYS ), [ 'status' => 400 ] );
            }
            $day_end = $last->modify( '+1 day' )->getTimestamp();
            $hours   = (int) ceil( ( $day_end - $first->getTimestamp() ) / HOUR_IN_SECONDS );

            return [
                'key'     => 'custom',
                'from'    => $from,
                'to'      => $to,
                'bucket'  => 1 === $days ? 'hour' : 'day',
                'windows' => 1 === $days ? self::hour_windows( $first, $hours, $day_end ) : self::day_windows_from( $first, $days ),
            ];
        }

        $preset = isset( self::ACTIVITY_PRESETS[ $preset ] ) ? $preset : '7d';
        if ( '24h' === $preset ) {
            $hour    = ( new \DateTimeImmutable( '@' . $now ) )->setTimezone( $timezone );
            $hour    = $hour->setTime( (int) $hour->format( 'G' ), 0, 0 );
            $first   = ( new \DateTimeImmutable( '@' . ( $hour->getTimestamp() - 23 * HOUR_IN_SECONDS ) ) )->setTimezone( $timezone );
            $windows = self::hour_windows( $first, 24 );
        } else {
            $windows = self::day_windows_from( $today->modify( '-' . ( self::ACTIVITY_PRESETS[ $preset ] - 1 ) . ' days' ), self::ACTIVITY_PRESETS[ $preset ] );
        }

        return [
            'key'     => $preset,
            'from'    => wp_date( 'Y-m-d', $windows[0]['start'] ),
            'to'      => wp_date( 'Y-m-d', $windows[ count( $windows ) - 1 ]['end'] - 1 ),
            'bucket'  => '24h' === $preset ? 'hour' : 'day',
            'windows' => $windows,
        ];
    }

    /** @return array<int,array{key:string,start:int,end:int}> */
    private static function day_windows_from( \DateTimeImmutable $first, int $days ): array {
        $windows = [];
        for ( $i = 0; $i < $days; $i++ ) {
            $day       = $first->modify( '+' . $i . ' days' );
            $windows[] = [
                'key'   => $day->format( 'Y-m-d' ),
                'start' => $day->getTimestamp(),
                'end'   => $day->modify( '+1 day' )->getTimestamp(),
            ];
        }
        return $windows;
    }

    /** @return array<int,array{key:string,start:int,end:int}> */
    private static function hour_windows( \DateTimeImmutable $first, int $hours, int $until = 0 ): array {
        $windows = [];
        $start   = $first->getTimestamp();
        // Use elapsed hours across DST changes; local hour labels may repeat or skip.
        for ( $i = 0; $i < $hours; $i++ ) {
            $window_start = $start + $i * HOUR_IN_SECONDS;
            $windows[]    = [
                'key'   => wp_date( 'Y-m-d H:00', $window_start ),
                'start' => $window_start,
                'end'   => $until > 0 ? min( $until, $window_start + HOUR_IN_SECONDS ) : $window_start + HOUR_IN_SECONDS,
            ];
        }
        return $windows;
    }

    /**
     * Blocked requests in one period, split by source. Pass an empty $fw_table
     * when the firewall log is not ready.
     *
     * @return array{blocked:int,firewall:int,authentication:int}
     */
    private static function activity_period_counts( string $audit_table, string $fw_table, int $start, int $end, int $blog_id, bool $with_purged ): array {
        global $wpdb;
        $blog_scope = is_multisite() ? '1=1' : 'blog_id = ' . (int) get_current_blog_id();

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $authentication = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM $audit_table WHERE created_at >= %d AND created_at < %d AND category = 'authentication' AND level IN ('warning', 'critical', 'error')",
            $start,
            $end
        ) );
        $firewall = $fw_table !== '' ? (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM $fw_table WHERE event_time >= %d AND event_time < %d AND {$blog_scope}",
            $start,
            $end,
        ) ) : 0;
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

        if ( $with_purged ) {
            $firewall += FirewallLogger::count_purged_between( $start, $end, $blog_id );
        }

        return [
            'blocked'        => $firewall + $authentication,
            'firewall'       => $firewall,
            'authentication' => $authentication,
        ];
    }

    /** Distinct IPs in the firewall log for a period; purged rows have no IPs to count. */
    private static function unique_source_count( string $fw_table, int $start, int $end ): int {
        if ( $fw_table === '' ) {
            return 0;
        }

        global $wpdb;
        $blog_scope = is_multisite() ? '1=1' : 'blog_id = ' . (int) get_current_blog_id();
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $count = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(DISTINCT NULLIF(ip_address, '')) FROM $fw_table WHERE event_time >= %d AND event_time < %d AND {$blog_scope}",
            $start,
            $end,
        ) );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

        return $count;
    }

    public function get_stats( \WP_REST_Request $request ) {
        // Return a cached response for up to 60 seconds to avoid hammering the
        // DB when the "Refresh Data" button is clicked rapidly. A change of
        // origin mode or timezone invalidates it.
        $firewall_settings = FirewallConfigService::load_effective_settings();
        $cache_context = FirewallConfigService::get_origin_enforcement_mode( $firewall_settings ) . '|' . self::site_timezone_cache_key();
        $locale        = get_locale();
        $cached        = InstallationScope::get_transient( self::STATS_CACHE_KEY );
        $cached        = is_array( $cached ) && ( $cached['context'] ?? '' ) === $cache_context && is_array( $cached['locales'] ?? null )
            ? $cached['locales']
            : [];
        if ( is_array( $cached[ $locale ] ?? null ) && (int) ( $cached[ $locale ]['generated_at'] ?? 0 ) + self::STATS_CACHE_TTL > time() ) {
            return rest_ensure_response( $cached[ $locale ] );
        }

        global $wpdb;
        $blog_scope = is_multisite() ? '1=1' : 'blog_id = ' . (int) get_current_blog_id();
        $audit_table = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_audit_log' );
        $fw_table    = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_firewall_events' );
        $scan_table  = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_scan_queue' );
        // Runtime reads trust the migration registry; information_schema checks stay with migrations.
        $fw_table_ready = FirewallLogger::is_table_ready();

        $now             = time();

        // Canonical queue status is "complete". Include legacy "completed"
        // for backward compatibility with older installations/data. Queue
        // updated_at is the completion time; older rows only have created_at.
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $scan_row = $wpdb->get_row( $wpdb->prepare(
            "SELECT COUNT(*) AS runs, MAX(CASE WHEN updated_at > 0 THEN updated_at ELSE created_at END) AS last_at
             FROM $scan_table WHERE status IN (%s, %s)",
            'complete',
            'completed'
        ) );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $scans_run = (int) ( $scan_row->runs ?? 0 );

        $hardening_settings = SettingsStore::get( SettingsStore::COL_HARDENING );

        $firewall_enabled = FirewallConfigService::is_origin_enforcement_active( $firewall_settings );
        $firewall_mode    = FirewallConfigService::get_origin_enforcement_mode( $firewall_settings );

        // Use the same key the Hardening module actually writes: 'limit_login_attempts_enabled'.
        $login_protection = ! empty( $hardening_settings['limit_login_attempts_enabled'] );

        $extended_waf_status = [
            'active' => false,
        ];
        if ( class_exists( ExtendedProtectionManager::class ) ) {
            $extended_waf_status = ExtendedProtectionManager::get_status();
        }

        // Use the canonical hardening baseline so reporting matches setup
        // widgets, posture floors, and the active controls surfaced in Console.
        $hardening_tweaks = is_array( $hardening_settings )
            ? Hardening::count_effective_hardening_controls( $hardening_settings )
            : 0;

        // Determine overall health level.
        $health = 'protected';
        $health_issues = [];

        if ( ! $firewall_enabled ) {
            $health = 'at_risk';
            $health_issues[] = [
                'id'           => $firewall_mode === FirewallConfigService::MODE_DISABLED ? 'firewall_disabled' : 'firewall_not_enforcing',
                'severity'     => 'high',
                'title'        => $firewall_mode === FirewallConfigService::MODE_DISABLED
                    ? __('Web Application Firewall is disabled', 'sitefort')
                    : __('Web Application Firewall is not enforcing at the origin', 'sitefort'),
                'description'  => $firewall_mode === FirewallConfigService::MODE_DISABLED
                    ? __('Your site is not protected against SQL injection, cross-site scripting, and other common attack vectors.', 'sitefort')
                    : __( 'SiteFort is holding local firewall enforcement because visitor IP detection has not been safely validated for this environment.', 'sitefort' ),
                'action_label' => $firewall_mode === FirewallConfigService::MODE_DISABLED ? __('Enable Firewall', 'sitefort') : __('Fix IP Detection', 'sitefort'),
                'action_target' => 'firewall',
            ];
        }
        if ( ! $login_protection ) {
            if ( $health !== 'at_risk' ) {
                $health = 'needs_attention';
            }
            $health_issues[] = [
                'id'           => 'login_protection_disabled',
                'severity'     => 'high',
                'title'        => __( 'Login protection is not configured', 'sitefort' ),
                'description'  => __( 'Brute force attacks, credential stuffing, and automated login attempts are not being blocked.', 'sitefort' ),
                'action_label' => __( 'Configure Login Security', 'sitefort' ),
                'action_target' => 'login-security',
            ];
        }
        if ( $scans_run === 0 ) {
            if ( $health === 'protected' ) {
                $health = 'needs_attention';
            }
            $cloud_settings = \SiteFort\Modules\Cloud\Service\CloudSettings::get_all();
            $has_account    = ! empty( $cloud_settings['site_token'] ) && ! empty( $cloud_settings['site_secret'] );
            $health_issues[] = [
                'id'           => 'no_scans',
                'severity'     => 'medium',
                'title'        => __( 'No security scans have been performed', 'sitefort' ),
                'description'  => $has_account
                    ? __( 'Run a scan to check for malware, suspicious files, and known vulnerabilities in your plugins and themes.', 'sitefort' )
                    : __( 'Malware scans and vulnerability checks need a free account. Create one to run the first scan.', 'sitefort' ),
                'action_label' => $has_account ? __( 'Run First Scan', 'sitefort' ) : __( 'Create Free Account', 'sitefort' ),
                'action_target' => $has_account ? 'scanner' : 'license',
            ];
        }
        if ( $hardening_tweaks === 0 ) {
            if ( $health === 'protected' ) {
                $health = 'needs_attention';
            }
            $health_issues[] = [
                'id'           => 'no_hardening',
                'severity'     => 'medium',
                'title'        => __( 'No hardening tweaks are enabled', 'sitefort' ),
                'description'  => __( 'Enable security hardening to hide sensitive information, block file editor access, and restrict unnecessary features.', 'sitefort' ),
                'action_label' => __( 'Review Hardening', 'sitefort' ),
                'action_target' => 'hardening',
            ];
        }

        $server_rule_issue = self::build_server_rule_health_issue();
        if ( $server_rule_issue !== null ) {
            if ( $server_rule_issue['severity'] === 'high' ) {
                $health = 'at_risk';
            } elseif ( $health === 'protected' ) {
                $health = 'needs_attention';
            }
            $health_issues[] = $server_rule_issue;
        }

        $banned_ips_raw  = $firewall_settings['banned_ips'] ?? '';
        $banned_ips_list = array_filter( array_map( 'trim', explode( "\n", $banned_ips_raw ) ) );
        $banned_ips_count = count( $banned_ips_list );

        $allowlist_raw   = $firewall_settings['allowlist'] ?? '';
        $allowlist_list  = array_filter( array_map( 'trim', explode( "\n", $allowlist_raw ) ) );
        $allowlist_count = count( $allowlist_list );

        // One grouped read of open findings feeds the vulnerability card, the
        // malware status, and the health score below.
        $issue_breakdown = SiteHealthScore::active_issue_breakdown();
        $vuln_summary    = [
            'total_active' => 0,
            'by_severity'  => [ 'critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0 ],
            'max_severity' => 'none',
        ];
        $sev_priority = [ 'critical' => 4, 'high' => 3, 'medium' => 2, 'low' => 1 ];
        $max_priority = 0;
        foreach ( $issue_breakdown['vulnerability'] ?? [] as $sev => $cnt ) {
            $vuln_summary['total_active'] += $cnt;
            if ( isset( $vuln_summary['by_severity'][ $sev ] ) ) {
                $vuln_summary['by_severity'][ $sev ] = $cnt;
            }
            if ( isset( $sev_priority[ $sev ] ) && $sev_priority[ $sev ] > $max_priority ) {
                $max_priority = $sev_priority[ $sev ];
                $vuln_summary['max_severity'] = $sev;
            }
        }

        $state_last_scan = (int) SettingsStore::get_field( SettingsStore::COL_STATE, 'last_scan_time', 0 );
        $last_scan_time  = ! empty( $scan_row->last_at )
            ? (int) $scan_row->last_at
            : ( $state_last_scan > 0 ? $state_last_scan : null );

        $malware_status = 'not_scanned';
        if ( $scans_run > 0 ) {
            $malware_status = array_sum( $issue_breakdown['malware'] ?? [] ) > 0 ? 'infected' : 'clean';
        }

        $plugin_updates     = 0;
        $theme_updates      = 0;
        $core_update        = false;

        $plugin_update_data = get_site_transient( 'update_plugins' );
        if ( is_object( $plugin_update_data ) && ! empty( $plugin_update_data->response ) ) {
            if ( ! function_exists( 'get_plugins' ) ) {
                require_once ABSPATH . 'wp-admin/includes/plugin.php';
            }
            $installed = get_plugins();
            foreach ( (array) $plugin_update_data->response as $plugin_file => $update_info ) {
                if ( ! isset( $installed[ $plugin_file ] ) ) {
                    continue; // Plugin was removed; transient is stale.
                }
                $current = $installed[ $plugin_file ]['Version'] ?? '0';
                $newest  = is_object( $update_info ) ? ( $update_info->new_version ?? '0' ) : '0';
                if ( version_compare( $current, $newest, '<' ) ) {
                    $plugin_updates++;
                }
            }
        }

        $theme_update_data = get_site_transient( 'update_themes' );
        if ( is_object( $theme_update_data ) && ! empty( $theme_update_data->response ) ) {
            $installed_themes = wp_get_themes();
            foreach ( (array) $theme_update_data->response as $stylesheet => $update_info ) {
                if ( ! isset( $installed_themes[ $stylesheet ] ) ) {
                    continue; // Theme removed; transient is stale.
                }
                $current = $installed_themes[ $stylesheet ]->get( 'Version' ) ?? '0';
                $newest  = is_array( $update_info ) ? ( $update_info['new_version'] ?? '0' ) : '0';
                if ( version_compare( $current, $newest, '<' ) ) {
                    $theme_updates++;
                }
            }
        }

        $core_update_data = get_site_transient( 'update_core' );
        if ( is_object( $core_update_data ) && ! empty( $core_update_data->updates ) ) {
            foreach ( (array) $core_update_data->updates as $core_item ) {
                if ( isset( $core_item->response ) && ! in_array( $core_item->response, [ 'noupdate', 'development' ], true ) ) {
                    $core_update = true;
                    break;
                }
            }
        }

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $failed_logins = $wpdb->get_row( $wpdb->prepare(
            "SELECT COALESCE(SUM(created_at >= %d), 0) AS cur, COALESCE(SUM(created_at < %d), 0) AS prev
             FROM $audit_table WHERE created_at >= %d AND event = %s",
            $now - DAY_IN_SECONDS,
            $now - DAY_IN_SECONDS,
            $now - 2 * DAY_IN_SECONDS,
            'Login Failed'
        ) );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $targeted = self::targeted_usernames( $audit_table, $now - self::TARGETED_USERNAMES_DAYS * DAY_IN_SECONDS );

        $active_lockouts      = LockoutRegistry::get_active_lockouts( 10 );
        $active_ip_lockouts   = $active_lockouts['ips'];
        $active_user_lockouts = $active_lockouts['users'];

        $ip_lockout_meta = InstallationScope::get_option( 'sitefort_ip_lockout_meta', [] );
        $ip_lockout_meta = is_array( $ip_lockout_meta ) ? $ip_lockout_meta : [];
        $source_counts   = [];
        $recent_bans     = [];
        $temporary_bans  = 0;

        foreach ( $banned_ips_list as $ip ) {
            $meta   = is_array( $ip_lockout_meta[ $ip ] ?? null ) ? $ip_lockout_meta[ $ip ] : [];
            $source = ! empty( $meta['source'] ) ? (string) $meta['source'] : 'manual';
            $source_counts[ $source ] = ( $source_counts[ $source ] ?? 0 ) + 1;
            $expires_at = isset( $meta['expires_at'] ) ? (int) $meta['expires_at'] : 0;
            if ( $expires_at > $now ) {
                $temporary_bans++;
            }
            $recent_bans[] = [
                'ip'         => (string) $ip,
                'source'     => $source,
                'reason'     => (string) ( $meta['reason'] ?? '' ),
                'created_at' => isset( $meta['created_at'] ) ? (int) $meta['created_at'] : null,
                'expires_at' => $expires_at > 0 ? $expires_at : null,
            ];
        }
        // Entries without metadata predate tracking; list them last.
        usort( $recent_bans, static fn( array $a, array $b ): int => ( $b['created_at'] ?? 0 ) <=> ( $a['created_at'] ?? 0 ) );

        $denied_by_block_list = 0;
        if ( $fw_table_ready ) {
            // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
            $denied_by_block_list = (int) $wpdb->get_var( $wpdb->prepare(
                "SELECT COUNT(*) FROM $fw_table WHERE event_time >= %d AND {$blog_scope} AND attack_type = %s",
                $now - 7 * DAY_IN_SECONDS,
                'IP Ban'
            ) );
            // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        }
        arsort( $source_counts );
        $bans_by_source = [];
        foreach ( $source_counts as $source => $count ) {
            $bans_by_source[] = [ 'source' => $source, 'count' => $count ];
        }

        $site_health      = SiteHealthScore::calculate( $issue_breakdown );
        $health_label     = (string) ( $site_health['health_label'] ?? 'Fair' );
        $scanner_summary  = isset( $site_health['scanner_summary'] ) && is_array( $site_health['scanner_summary'] )
            ? $site_health['scanner_summary']
            : [
                'total_active' => 0,
                'by_severity'  => [ 'critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0 ],
                'max_severity' => 'none',
                'by_type'      => [],
            ];

        $stats = [
            'generated_at'          => $now,
            'system_health'         => [
                'status'           => $health,
                'firewall'         => $firewall_enabled,
                'login_protection' => $login_protection,
                'server_level_waf'       => ! empty( $extended_waf_status['active'] ),
                'hardening_tweaks'       => $hardening_tweaks,
                'hardening_tweaks_total' => count( Hardening::get_recommended_hardening_keys() ),
                'issues'                 => $health_issues,
            ],
            'banned_ips_count'      => $banned_ips_count,
            'allowlist_count'       => $allowlist_count,
            'vulnerability_summary' => $vuln_summary,
            'health_label'          => $health_label,
            'scanner_summary'       => $scanner_summary,
            'last_scan_time'        => $last_scan_time,
            'malware_status'        => $malware_status,
            'updates_needed'        => [
                'plugins' => $plugin_updates,
                'themes'  => $theme_updates,
                'core'    => $core_update,
            ],
            'active_lockouts'       => [
                'ips'   => $active_ip_lockouts,
                'users' => $active_user_lockouts,
            ],
            'bans_by_source'        => $bans_by_source,
            'login_insights'        => [
                'failed_24h'         => (int) ( $failed_logins->cur ?? 0 ),
                'failed_prev_24h'    => (int) ( $failed_logins->prev ?? 0 ),
                'two_factor'         => self::admin_two_factor_coverage(),
                'targeted_usernames' => $targeted['items'],
                'targeted_days'      => self::TARGETED_USERNAMES_DAYS,
                'targeted_sampled'   => $targeted['sampled'],
            ],
            'ip_rules'              => [
                'temporary'     => $temporary_bans,
                'denied_7d'     => $denied_by_block_list,
                'recent'        => array_slice( $recent_bans, 0, 3 ),
            ],
        ];

        // Busted via the action hooks registered in initialize() whenever
        // settings or scan data change.
        $cached = array_filter( $cached, static function ( $entry ): bool {
            return is_array( $entry ) && (int) ( $entry['generated_at'] ?? 0 ) + self::STATS_CACHE_TTL > time();
        } );
        $cached[ $locale ] = $stats;
        InstallationScope::set_transient( self::STATS_CACHE_KEY, [ 'context' => $cache_context, 'locales' => $cached ], self::STATS_CACHE_TTL );
        // A later change in this same request must clear the copy just stored.
        self::$stats_cache_busted = false;

		return rest_ensure_response( $stats );
	}

    /**
     * Build a dashboard health issue when server hardening is enabled but not
     * enforcing on the live site.
     *
     * @return array<string,string>|null
     */
    private static function build_server_rule_health_issue(): ?array {
        $state = ServerConfigWriter::get_state();
        if ( empty( $state['desired_rules_present'] ) ) {
            return null;
        }

        $banner = is_array( $state['banner'] ?? null ) ? (array) $state['banner'] : [];
        if ( empty( $banner['show'] ) ) {
            return null;
        }

        $verification = is_array( $state['verification'] ?? null ) ? (array) $state['verification'] : [];
        $mode         = is_string( $state['mode'] ?? null ) ? (string) $state['mode'] : 'none';
        $status       = is_string( $verification['status'] ?? null ) ? (string) $verification['status'] : 'pending';
        $severity     = in_array( $status, [ 'failed' ], true ) || in_array( $mode, [ 'manual_only', 'sync_failed', 'repair_required' ], true )
            ? 'high'
            : 'medium';

        $title = is_string( $banner['title'] ?? null ) ? trim( (string) $banner['title'] ) : '';
        if ( $title === '' ) {
            $title = __( 'Server hardening needs attention', 'sitefort' );
        }

        $description = is_string( $banner['message'] ?? null ) ? trim( (string) $banner['message'] ) : '';
        if ( $description === '' ) {
            $description = __( 'SiteFort could not confirm that server-level hardening protections are active on the live site.', 'sitefort' );
        }

        return [
            'id'            => 'server_hardening_attention',
            'severity'      => $severity,
            'title'         => $title,
            'description'   => $description,
            'action_label'  => __( 'Review Hardening', 'sitefort' ),
            'action_target' => 'hardening',
        ];
    }

    /**
     * Group security events in [$since, $until) from 15-minute SQL buckets into
     * bursts. Each query returns at most 1000 buckets.
     *
     * @return array<int,array<string,mixed>>
     */
    private static function dashboard_feed( string $audit_table, string $fw_table, int $since, int $until, int $limit = 20 ): array {
        $bucket  = 15 * MINUTE_IN_SECONDS;
        $buckets = self::recent_feed_buckets( 'authentication', $audit_table, $since, $until, $limit, $bucket );
        if ( $fw_table !== '' ) {
            $buckets = array_merge( $buckets, self::recent_feed_buckets( 'firewall', $fw_table, $since, $until, $limit, $bucket ) );
        }

        $all = self::collapse_dashboard_feed_events( self::group_feed_buckets( $buckets, $bucket ), PHP_INT_MAX );

        // Include each source's newest events for the feed filters.
        $groups = [];
        $taken  = [ 'firewall' => 0, 'authentication' => 0 ];
        foreach ( $all as $index => $group ) {
            $source = (string) $group['source'];
            if ( $index < $limit || ( $taken[ $source ] ?? 0 ) < $limit ) {
                $groups[]          = $group;
                $taken[ $source ] = ( $taken[ $source ] ?? 0 ) + 1;
            }
        }

        $usernames = self::recent_failed_login_usernames( $audit_table, $since, $until );
        foreach ( $groups as &$group ) {
            $group['timestamp'] = self::format_utc_timestamp( (int) $group['event_time'] );
            if ( 'Login Failed' === $group['event'] && isset( $usernames[ $group['ip_address'] ] ) ) {
                $group['usernames'] = $usernames[ $group['ip_address'] ];
            }
        }
        unset( $group );

        return $groups;
    }

    /**
     * Buckets for one feed source from the shortest lookback that holds its
     * newest $limit bursts. A lookback is used only when each of those bursts
     * starts more than one bucket after the cutoff, so none is cut short.
     *
     * @return array<int,array<string,mixed>>
     */
    private static function recent_feed_buckets( string $source, string $table, int $since, int $until, int $limit, int $bucket ): array {
        // Preset ranges end at the next midnight, so measure lookbacks from now.
        $anchor = min( $until, time() );
        foreach ( self::FEED_WINDOWS as $lookback ) {
            $start = $anchor - $lookback;
            if ( $start <= $since ) {
                break;
            }

            $buckets = self::query_feed_buckets( $source, $table, $start, $until, $bucket );
            $bursts  = self::collapse_dashboard_feed_events( self::group_feed_buckets( $buckets, $bucket ), $limit );
            if ( count( $bursts ) >= $limit && min( array_column( $bursts, 'first_seen' ) ) - $start > $bucket ) {
                return $buckets;
            }
        }

        return self::query_feed_buckets( $source, $table, $since, $until, $bucket );
    }

    /**
     * Security events for one source in 15-minute buckets, newest first.
     * Admin activity (logins, plugin updates, settings) belongs in the full
     * Audit Log, not the security feed.
     *
     * @return array<int,array<string,mixed>>
     */
    private static function query_feed_buckets( string $source, string $table, int $since, int $until, int $bucket ): array {
        global $wpdb;
        $blog_scope = is_multisite() ? '1=1' : 'blog_id = ' . (int) get_current_blog_id();

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        if ( 'authentication' === $source ) {
            $rows = $wpdb->get_results( $wpdb->prepare(
                "SELECT event, level, user_id, ip_address, FLOOR(created_at / %d) AS b,
                        COUNT(*) AS cnt, MIN(created_at) AS first_t, MAX(created_at) AS last_t, MAX(id) AS max_id
                 FROM $table
                 WHERE created_at >= %d AND created_at < %d AND event IN (%s, %s, %s, %s)
                 GROUP BY event, level, user_id, ip_address, b
                 ORDER BY last_t DESC
                 LIMIT 1000",
                $bucket,
                $since,
                $until,
                'Login Failed',
                'IP Lockout',
                'User Lockout',
                'REST API Blocked'
            ), ARRAY_A );

            $buckets = [];
            foreach ( (array) $rows as $row ) {
                $buckets[] = [
                    'id'          => (string) $row['max_id'],
                    'event'       => (string) $row['event'],
                    'severity'    => (string) $row['level'],
                    'source'      => 'authentication',
                    'user_id'     => (int) $row['user_id'],
                    'ip_address'  => (string) $row['ip_address'],
                    'occurrences' => (int) $row['cnt'],
                    'first_seen'  => (int) $row['first_t'],
                    'event_time'  => (int) $row['last_t'],
                ];
            }
            return $buckets;
        }

        $rows = $wpdb->get_results( $wpdb->prepare(
            "SELECT ip_address, attack_type, FLOOR(event_time / %d) AS b,
                    COUNT(*) AS cnt, MIN(event_time) AS first_t, MAX(event_time) AS last_t, MAX(id) AS max_id
             FROM $table
             WHERE event_time >= %d AND event_time < %d AND {$blog_scope}
             GROUP BY ip_address, attack_type, b
             ORDER BY last_t DESC
             LIMIT 1000",
            $bucket,
            $since,
            $until,
        ), ARRAY_A );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

        $buckets = [];
        foreach ( (array) $rows as $row ) {
            // The in-WP limiter and the bootstrap WAF spell rate-limit rows differently.
            $event     = preg_match( '/^rate limit/i', (string) $row['attack_type'] ) ? 'Rate Limit' : (string) $row['attack_type'];
            $buckets[] = [
                'id'          => 'fw_' . $row['max_id'],
                'event'       => $event,
                'severity'    => FirewallLogger::get_severity( $event ),
                'source'      => 'firewall',
                'user_id'     => 0,
                'ip_address'  => (string) $row['ip_address'],
                'occurrences' => (int) $row['cnt'],
                'first_seen'  => (int) $row['first_t'],
                'event_time'  => (int) $row['last_t'],
            ];
        }
        return $buckets;
    }

    /**
     * Join same-key buckets into bursts while the gap between them is at most
     * $gap seconds. Other keys may be interleaved; they do not break a burst.
     *
     * @param array<int,array<string,mixed>> $buckets
     * @return array<int,array<string,mixed>> Newest burst first.
     */
    private static function group_feed_buckets( array $buckets, int $gap ): array {
        usort( $buckets, static fn( array $a, array $b ): int => $b['event_time'] <=> $a['event_time'] );

        $groups = [];
        $open   = [];
        foreach ( $buckets as $item ) {
            $key = implode( '|', [ $item['source'], $item['event'], $item['severity'], $item['user_id'], $item['ip_address'] ] );
            if ( isset( $open[ $key ] ) && ( $groups[ $open[ $key ] ]['first_seen'] - $item['event_time'] ) <= $gap ) {
                $index                           = $open[ $key ];
                $groups[ $index ]['occurrences'] += $item['occurrences'];
                $groups[ $index ]['first_seen']   = min( $groups[ $index ]['first_seen'], $item['first_seen'] );
                continue;
            }
            $open[ $key ] = count( $groups );
            $groups[]     = $item;
        }

        return $groups;
    }

    /**
     * Usernames recently tried per IP, from a capped sample of failed logins.
     *
     * @return array<string,string[]>
     */
    private static function recent_failed_login_usernames( string $audit_table, int $since, int $until ): array {
        global $wpdb;

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $rows = $wpdb->get_results( $wpdb->prepare(
            "SELECT ip_address, meta FROM $audit_table WHERE created_at >= %d AND created_at < %d AND event = %s ORDER BY created_at DESC LIMIT 300",
            $since,
            $until,
            'Login Failed'
        ), ARRAY_A );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

        $by_ip = [];
        foreach ( (array) $rows as $row ) {
            $meta     = json_decode( (string) $row['meta'], true );
            $username = is_array( $meta ) ? sanitize_user( (string) ( $meta['username'] ?? '' ), true ) : '';
            $ip       = (string) $row['ip_address'];
            if ( $username === '' || $ip === '' ) {
                continue;
            }
            $by_ip[ $ip ][ $username ] = true;
        }

        return array_map( static fn( array $names ): array => array_keys( $names ), $by_ip );
    }

    /**
     * Usernames tried in failed logins since $since, most attempts first. Each
     * one is matched to a local account so guesses that hit a real login, and
     * admins without 2FA, stand out. Counts come from the newest
     * TARGETED_USERNAMES_SAMPLE rows; `sampled` says when older rows were left out.
     *
     * @return array{items:array<int,array{username:string,attempts:int,ips:int,exists:bool,is_admin:bool,has_2fa:bool}>,sampled:bool}
     */
    private static function targeted_usernames( string $audit_table, int $since, int $limit = 5 ): array {
        global $wpdb;

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $rows = $wpdb->get_results( $wpdb->prepare(
            "SELECT ip_address, meta FROM $audit_table WHERE created_at >= %d AND event = %s ORDER BY created_at DESC LIMIT %d",
            $since,
            'Login Failed',
            self::TARGETED_USERNAMES_SAMPLE + 1
        ), ARRAY_A );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

        $rows    = (array) $rows;
        $sampled = count( $rows ) > self::TARGETED_USERNAMES_SAMPLE;
        $names   = [];
        foreach ( array_slice( $rows, 0, self::TARGETED_USERNAMES_SAMPLE ) as $row ) {
            $meta     = json_decode( (string) $row['meta'], true );
            $username = is_array( $meta ) && is_scalar( $meta['username'] ?? null ) ? sanitize_user( trim( (string) $meta['username'] ), false ) : '';
            if ( $username === '' ) {
                continue;
            }
            // WordPress logins are case-insensitive, so "Admin" and "admin" are one target.
            $key = strtolower( $username );
            if ( ! isset( $names[ $key ] ) ) {
                $names[ $key ] = [ 'username' => $username, 'attempts' => 0, 'ips' => [] ];
            }
            $names[ $key ]['attempts']++;
            $names[ $key ]['ips'][ (string) $row['ip_address'] ] = true;
        }
        uasort( $names, static fn( array $a, array $b ): int => $b['attempts'] <=> $a['attempts'] );

        $items = [];
        foreach ( array_slice( $names, 0, $limit ) as $entry ) {
            $user = get_user_by( 'login', $entry['username'] );
            if ( ! $user && is_email( $entry['username'] ) ) {
                $user = get_user_by( 'email', $entry['username'] );
            }
            $items[] = [
                'username' => $entry['username'],
                'attempts' => $entry['attempts'],
                'ips'      => count( array_filter( array_keys( $entry['ips'] ), 'strlen' ) ),
                'exists'   => (bool) $user,
                'is_admin' => $user ? user_can( $user, 'manage_options' ) : false,
                'has_2fa'  => $user ? \SiteFort\Modules\TwoFactor\LoginInterstitial::is_2fa_enabled_for_user( (int) $user->ID ) : false,
            ];
        }

        return [ 'items' => $items, 'sampled' => $sampled ];
    }

    /**
     * Administrators on this site and how many have confirmed 2FA.
     *
     * @return array{enabled:bool,admins:int,admins_enrolled:int}
     */
    private static function admin_two_factor_coverage(): array {
        global $wpdb;

        $settings  = SettingsStore::get( SettingsStore::COL_TWOFA );
        $admin_ids = \SiteFort\Modules\TwoFactor\UserDirectory::user_ids_with_role( 'administrator' );
        $enrolled  = 0;

        $table = self::table_identifier( InstallationScope::table_prefix() . 'sitefort_two_factor' );
        if ( $admin_ids !== [] && SchemaInspector::table_exists( InstallationScope::table_prefix() . 'sitefort_two_factor' ) ) {
            $placeholders = implode( ', ', array_fill( 0, count( $admin_ids ), '%d' ) );
            // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- one %d per admin ID.
            $enrolled = (int) $wpdb->get_var( $wpdb->prepare(
                "SELECT COUNT(*) FROM $table WHERE is_enabled = 1 AND confirmed_at IS NOT NULL AND user_id IN ($placeholders)",
                ...$admin_ids
            ) );
            // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber
        }

        return [
            'enabled'         => ! empty( $settings['enabled'] ),
            'admins'          => count( $admin_ids ),
            'admins_enrolled' => $enrolled,
        ];
    }

    /**
     * Collapse adjacent duplicate security events into short burst summaries.
     *
     * Match source, event, severity, user and IP within 15 minutes.
     * Related firewall denials can also form a sensitive-path escalation.
     *
     * @param array<int,array<string,mixed>> $events
     * @param int                            $limit
     * @return array<int,array<string,mixed>>
     */
    private static function collapse_dashboard_feed_events( array $events, int $limit = 20 ): array {
        $collapsed    = [];
        $burst_window = 15 * MINUTE_IN_SECONDS;

        foreach ( $events as $event ) {
            $event_time = (int) ( $event['event_time'] ?? 0 );
            if ( $event_time <= 0 ) {
                $event_time = self::parse_utc_timestamp( (string) ( $event['timestamp'] ?? '' ) );
            }

            $event['event_time']  = $event_time;
            $event['occurrences'] = max( 1, (int) ( $event['occurrences'] ?? 1 ) );

            $last_index = count( $collapsed ) - 1;
            if ( $last_index >= 0 ) {
                $last_event = $collapsed[ $last_index ];
                $correlated_firewall_enforcement =
                    ( $last_event['source'] ?? '' ) === 'firewall'
                    && ( $event['source'] ?? '' ) === 'firewall'
                    && (string) ( $last_event['ip_address'] ?? '' ) !== ''
                    && (string) ( $last_event['ip_address'] ?? '' ) === (string) ( $event['ip_address'] ?? '' )
                    && ( (int) $last_event['event_time'] - $event_time ) <= $burst_window
                    && self::is_sensitive_path_escalation_pair( (string) ( $last_event['event'] ?? '' ), (string) ( $event['event'] ?? '' ) );

                if ( $correlated_firewall_enforcement ) {
                    $collapsed[ $last_index ]['event'] = 'Sensitive Path Escalation';
                    $collapsed[ $last_index ]['severity'] = self::max_dashboard_severity(
                        (string) ( $last_event['severity'] ?? 'warning' ),
                        (string) ( $event['severity'] ?? 'warning' )
                    );
                    $collapsed[ $last_index ]['occurrences'] = (int) $last_event['occurrences'] + (int) $event['occurrences'];
                    $collapsed[ $last_index ]['first_seen']  = min( (int) ( $last_event['first_seen'] ?? $last_event['event_time'] ), (int) ( $event['first_seen'] ?? $event_time ) );
                    continue;
                }

                $same_event = ( $last_event['event'] ?? '' ) === ( $event['event'] ?? '' )
                    && ( $last_event['severity'] ?? '' ) === ( $event['severity'] ?? '' )
                    && ( $last_event['source'] ?? '' ) === ( $event['source'] ?? '' )
                    && (int) ( $last_event['user_id'] ?? 0 ) === (int) ( $event['user_id'] ?? 0 )
                    && (string) ( $last_event['ip_address'] ?? '' ) === (string) ( $event['ip_address'] ?? '' );

                if ( $same_event && ( (int) $last_event['event_time'] - $event_time ) <= $burst_window ) {
                    $collapsed[ $last_index ]['occurrences'] = (int) $last_event['occurrences'] + (int) $event['occurrences'];
                    $collapsed[ $last_index ]['first_seen']  = min( (int) ( $last_event['first_seen'] ?? $last_event['event_time'] ), (int) ( $event['first_seen'] ?? $event_time ) );
                    continue;
                }
            }

            $collapsed[] = $event;
        }

        return array_slice( $collapsed, 0, $limit );
    }

    private static function is_sensitive_path_escalation_pair( string $left, string $right ): bool {
        $pair = [ $left, $right ];
        sort( $pair );

        return $pair === [ 'IP Ban', 'Sensitive Path' ]
            || $pair === [ 'IP Ban', 'Sensitive Path Escalation' ]
            || $pair === [ 'IP Ban', 'Scanner Probe' ];
    }

    private static function max_dashboard_severity( string $left, string $right ): string {
        $rank = [
            'critical' => 4,
            'error'    => 3,
            'warning'  => 2,
            'info'     => 1,
        ];

        return ( $rank[ $left ] ?? 0 ) >= ( $rank[ $right ] ?? 0 ) ? $left : $right;
    }

    /**
     * Bust the dashboard stats cache.
     *
     * Hooked into any action that changes the underlying data so the next
     * REST call reflects the new state without waiting for the 60 s TTL.
     */
    public function bust_stats_cache() {
        if ( self::$stats_cache_busted ) {
            return;
        }
        self::$stats_cache_busted = true;
        InstallationScope::delete_transient( self::STATS_CACHE_KEY );
    }

    /**
     * Only admin, cron, and WP-CLI audit entries bust the cache. Attack traffic
     * (failed logins, blocked REST calls) logs on every request, so those counts
     * refresh on the TTL instead.
     */
    public function bust_stats_cache_for_audit_entry() {
        $trusted = ( function_exists( 'is_user_logged_in' ) && is_user_logged_in() )
            || wp_doing_cron()
            || ( defined( 'WP_CLI' ) && WP_CLI );
        if ( $trusted ) {
            $this->bust_stats_cache();
        }
    }

}
