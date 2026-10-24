<?php

declare(strict_types=1);

namespace SiteFort\Modules\Firewall\Blocklist;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

use SiteFort\Includes\DataDirectoryProtection;
use SiteFort\Includes\FilesystemMutation;
use SiteFort\Includes\SettingsStore;
use SiteFort\Modules\Firewall\ExtendedProtection\Manager as ExtendedProtectionManager;
use SiteFort\Modules\Firewall\ExtendedProtection\WafRuntimeStore;
use SiteFort\Includes\InstallationScope;
use SiteFort\Modules\Firewall\ExtendedProtection\ConfigWriter;

/**
 * Network Threat Protection list. waf_runtime rows: blocklist_entries (downloaded copy),
 * blocklist:4:NN / blocklist:6:NNNN (packed range buckets), blocklist_meta (signature and
 * bucket digests). waf-blocklist.php is the opcache'd copy for hosts that can write files.
 */
class BlocklistService {
    private const CRON_SCHEDULE = 'sitefort_blocklist_interval';
    /** 1.8.x schedule. */
    private const LEGACY_CRON_SCHEDULE = 'sixhours';
    private const STATE_KEY_META = 'community_blocklist_meta';
    private const STATE_KEY_WAF_SIGNATURE = 'waf_signature';
    private const WAF_BLOCKLIST_FILE = 'waf-blocklist.php';
    private const ENTRIES_KEY = 'blocklist_entries';
    private const BUCKET_PREFIX = 'blocklist:';
    private const MIN_FETCH_GAP = 600;
    public const CRON_HOOK = 'sitefort_blocklist_sync';
    /** Until Intel returns this site's interval. */
    private const DEFAULT_SYNC_INTERVAL = HOUR_IN_SECONDS;
    private const MIN_SYNC_INTERVAL = 900;
    private const MAX_SYNC_INTERVAL = 7 * DAY_IN_SECONDS;
    private const ARTIFACT_FORMAT = 2;
    /** 2 was the 1.8.x range table. */
    private const INDEX_FORMAT = 3;
    private const SYNC_LOCK_OPTION = 'sitefort_blocklist_sync_lock';
    private const SYNC_LOCK_TTL = 900;

    private array $settings;

    /**
     * @var array{ips: array<string,bool>, ipv4_ranges: array<int,array{0:int,1:int}>, ipv6_ranges: array<int,array{0:string,1:string}>}|null
     */
    private ?array $file_lookup = null;

    private bool $file_lookup_loaded = false;

    /**
     * @var array<string,bool>
     */
    private array $results = [];

    public function __construct( array $settings ) {
        $this->settings = $settings;
    }

    /**
     * @return array{total_entries: int, errors: string[], synced_at: int, up_to_date?: bool}
     */
    public function sync(): array {
        if ( ! $this->acquire_sync_lock() ) {
            $stats = $this->get_stats();

            return [
                'total_entries' => (int) ( $stats['entry_count'] ?? 0 ),
                'errors'        => [ __('A threat list update is already in progress.', 'sitefort') ],
                'synced_at'     => (int) ( $stats['last_sync'] ?? 0 ),
            ];
        }

        try {
            $now       = time();
            $meta      = self::get_meta();
            $existing  = $this->count_entries();
            $last_sync = (int) ( $meta['last_sync'] ?? 0 );
            $has_list  = (string) ( $meta[ self::STATE_KEY_WAF_SIGNATURE ] ?? '' ) !== '';

            if ( $last_sync > 0 && ( $now - $last_sync ) < self::MIN_FETCH_GAP && $has_list ) {
                $repair = $this->ensure_artifacts_current();
                if ( $repair !== null ) {
                    self::update_meta( [ 'errors' => $repair ] );
                }

                return [
                    'total_entries' => $existing,
                    'errors'        => $repair ?? [],
                    'synced_at'     => $last_sync,
                    'up_to_date'    => true,
                ];
            }

            $fetched = CommunityFeed::fetch( $has_list ? (string) ( $meta['feed_version'] ?? '' ) : '' );
            $this->apply_sync_interval( $fetched['sync_interval'] );

            // A list that can no longer refresh stops applying.
            if ( in_array( $fetched['status'], [ CommunityFeed::STATUS_NOT_CONNECTED, CommunityFeed::STATUS_NOT_ENTITLED ], true ) ) {
                $errors = $fetched['status'] === CommunityFeed::STATUS_NOT_ENTITLED
                    ? [ __('Network Threat Protection is not included in this site\'s plan.', 'sitefort') ]
                    : [];
                if ( $has_list ) {
                    self::clear_waf_artifact();
                    WafRuntimeStore::delete( self::ENTRIES_KEY );
                    $this->reset_lookups();
                }
                self::update_meta( [ 'errors' => $errors, 'last_attempt' => $now, 'total_entries' => 0, 'feed_version' => '' ] );

                return [ 'total_entries' => 0, 'errors' => $errors, 'synced_at' => $last_sync ];
            }

            if ( $fetched['status'] === CommunityFeed::STATUS_UNCHANGED ) {
                $errors = $this->ensure_artifacts_current() ?? [];
                self::update_meta( [ 'last_sync' => $errors === [] ? $now : $last_sync, 'last_attempt' => $now, 'errors' => $errors ] );

                return [ 'total_entries' => $existing, 'errors' => $errors, 'synced_at' => $errors === [] ? $now : $last_sync ];
            }

            if ( $fetched['status'] !== CommunityFeed::STATUS_OK ) {
                if ( $fetched['status'] === CommunityFeed::STATUS_RATE_LIMITED ) {
                    $errors = [ $existing > 0
                        ? __('The threat feed rate limit was reached. The saved threat list remains active, and SiteFort retries on the next sync.', 'sitefort')
                        : __('The threat feed rate limit was reached. SiteFort retries on the next sync.', 'sitefort') ];
                } elseif ( $fetched['status'] === CommunityFeed::STATUS_REQUEST_FAILED ) {
                    $errors = [ $existing > 0
                        ? __('Threat updates are temporarily unavailable. The saved threat list remains active. SiteFort will retry automatically.', 'sitefort')
                        : __('Threat updates are temporarily unavailable. SiteFort will retry automatically.', 'sitefort') ];
                } else {
                    $errors = [ $existing > 0
                        ? __('The threat feed returned no valid entries. The saved threat list remains active.', 'sitefort')
                        : __('The threat feed returned no entries. SiteFort retries on the next sync.', 'sitefort') ];
                }

                if ( $existing > 0 ) {
                    $errors = array_merge( $errors, $this->ensure_artifacts_current() ?? [] );
                }
                $meta = self::update_meta( [ 'errors' => $errors, 'last_attempt' => $now ] );

                return [ 'total_entries' => $existing, 'errors' => $errors, 'synced_at' => (int) ( $meta['last_sync'] ?? 0 ) ];
            }

            [ $ips, $cidrs ] = $this->split_entries( $fetched['entries'] );
            $errors = $this->store( $ips, $cidrs );
            if ( $errors !== [] ) {
                self::update_meta( [ 'last_attempt' => $now, 'errors' => $errors ] );
                return [ 'total_entries' => $this->count_entries(), 'errors' => $errors, 'synced_at' => $last_sync ];
            }
            self::update_meta( [
                'last_sync'    => $now,
                'last_attempt' => $now,
                'feed_version' => $fetched['version'],
                'errors'       => $errors,
            ] );

            return [ 'total_entries' => count( $ips ) + count( $cidrs ), 'errors' => $errors, 'synced_at' => $now ];
        } finally {
            $this->release_sync_lock();
        }
    }

    /** Reports go out every run; the feed downloads only once due. */
    public function run_scheduled(): void {
        CommunityReporter::deliver();

        // Due from the last success, with slack for WP-Cron drift.
        if ( time() - (int) ( self::get_meta()['last_sync'] ?? 0 ) >= self::sync_interval() - 300 ) {
            $this->sync();
        }
    }

    /**
     * @param string[] $ips
     * @param string[] $cidrs
     * @return string[] Errors.
     */
    public function store( array $ips, array $cidrs ): array {
        $signature = self::build_waf_artifact_signature( $ips, $cidrs );
        return $this->publish( $ips, $cidrs, $signature, true );
    }

    /**
     * @return string[] Errors.
     */
    private function publish( array $ips, array $cidrs, string $signature, bool $save_entries = false ): array {
        $errors = [];
        $ranges = self::merged_ranges( array_merge( $cidrs, self::host_ranges( $ips ) ) );
        $entries = $save_entries ? [ 'signature' => $signature, 'ips' => array_values( $ips ), 'cidrs' => array_values( $cidrs ) ] : null;
        if ( ! self::write_index( $ranges, $signature, count( $ips ), count( $cidrs ), $entries ) ) {
            return [ __('Failed to save the threat list.', 'sitefort') ];
        }

        // Expose the signature only once the index has committed.
        self::update_meta( [
            self::STATE_KEY_WAF_SIGNATURE => $signature,
            'total_entries' => count( $ips ) + count( $cidrs ),
            'ip_count' => count( $ips ), 'cidr_count' => count( $cidrs ),
        ] );
        $this->reset_lookups();

        // Managed hosts cannot write runtime files.
        if ( ! ExtendedProtectionManager::should_use_managed_runtime_storage()
            && ! $this->write_waf_blocklist_file( $ips, $cidrs, $ranges, $signature ) ) {
            $errors[] = __('Failed to refresh the pre-WordPress threat list cache. Runtime lookups will continue protecting the site until the cache is rebuilt.', 'sitefort');
        }

        $this->refresh_waf_policy_config();

        return $errors;
    }

    /**
     * @param array<int,array{family:int,start:string,end:string}> $ranges Merged ranges.
     */
    private static function write_index( array $ranges, string $signature, int $ip_count, int $cidr_count, ?array $entries = null ): bool {
        return WafRuntimeStore::atomic( static function () use ( $ranges, $signature, $ip_count, $cidr_count, $entries ): bool {
            if ( $entries !== null && ! WafRuntimeStore::put( self::ENTRIES_KEY, $entries ) ) {
                return false;
            }
            return self::write_index_rows( $ranges, $signature, $ip_count, $cidr_count );
        } );
    }

    private static function write_index_rows( array $ranges, string $signature, int $ip_count, int $cidr_count ): bool {
        $buckets = [];
        foreach ( $ranges as $range ) {
            foreach ( self::split_by_bucket( $range['start'], $range['end'] ) as $key => $part ) {
                $buckets[ $key ] = ( $buckets[ $key ] ?? '' ) . $part;
            }
        }

        $previous = WafRuntimeStore::get( WafRuntimeStore::KEY_BLOCKLIST_META );
        $previous = is_array( $previous ) && (int) ( $previous['range_format'] ?? 0 ) === self::INDEX_FORMAT && is_array( $previous['buckets'] ?? null )
            ? $previous['buckets']
            : [];

        $digests = [];
        foreach ( $buckets as $key => $packed ) {
            $digests[ $key ] = md5( $packed );
            if ( ( $previous[ $key ] ?? '' ) !== $digests[ $key ] && ! WafRuntimeStore::put( $key, [ 'r' => base64_encode( $packed ) ] ) ) {
                return false;
            }
        }
        foreach ( array_diff_key( $previous, $buckets ) as $key => $unused ) {
            if ( ! WafRuntimeStore::delete( (string) $key ) ) {
                return false;
            }
        }

        return WafRuntimeStore::put( WafRuntimeStore::KEY_BLOCKLIST_META, [
            'signature'    => $signature,
            'range_format' => self::INDEX_FORMAT,
            'buckets'      => $digests,
            'ip_count'     => $ip_count,
            'cidr_count'   => $cidr_count,
            'updated_at'   => time(),
        ] );
    }

    /**
     * Buckets are the first byte for IPv4 and the first two for IPv6.
     *
     * @return array<string,string> Bucket key => packed start.end.
     */
    private static function split_by_bucket( string $start, string $end ): array {
        $width = strlen( $start ) === 4 ? 1 : 2;
        $first = (int) hexdec( bin2hex( substr( $start, 0, $width ) ) );
        $last  = (int) hexdec( bin2hex( substr( $end, 0, $width ) ) );
        $rest  = strlen( $start ) - $width;
        $parts = [];
        for ( $prefix = $first; $prefix <= $last; $prefix++ ) {
            $head = hex2bin( str_pad( dechex( $prefix ), $width * 2, '0', STR_PAD_LEFT ) );
            $parts[ self::bucket_key( $head . str_repeat( "\0", $rest ) ) ] =
                ( $prefix === $first ? $start : $head . str_repeat( "\0", $rest ) ) .
                ( $prefix === $last ? $end : $head . str_repeat( "\xff", $rest ) );
        }

        return $parts;
    }

    private static function bucket_key( string $packed ): string {
        return strlen( $packed ) === 4
            ? self::BUCKET_PREFIX . '4:' . bin2hex( $packed[0] )
            : self::BUCKET_PREFIX . '6:' . bin2hex( substr( $packed, 0, 2 ) );
    }

    /**
     * @param string[] $ips
     * @return string[] Each IP as a single-address CIDR.
     */
    private static function host_ranges( array $ips ): array {
        return array_map( static fn( string $ip ): string => $ip . ( str_contains( $ip, ':' ) ? '/128' : '/32' ), $ips );
    }

    /**
     * @return array<string,mixed>
     */
    private static function get_meta(): array {
        $meta = SettingsStore::get_field( SettingsStore::COL_STATE, self::STATE_KEY_META, [] );

        return is_array( $meta ) ? $meta : [];
    }

    /**
     * @param array<string,mixed> $fields
     * @return array<string,mixed>
     */
    private static function update_meta( array $fields ): array {
        $meta = array_merge( self::get_meta(), $fields );
        SettingsStore::set_field( SettingsStore::COL_STATE, self::STATE_KEY_META, $meta );

        return $meta;
    }

    /**
     * @param string[] $entries Normalized entries.
     * @return array{0: string[], 1: string[]} Exact IPs and CIDRs.
     */
    private function split_entries( array $entries ): array {
        $ips   = [];
        $cidrs = [];
        foreach ( $entries as $entry ) {
            if ( str_contains( $entry, '/' ) ) {
                $cidrs[] = $entry;
            } else {
                $ips[] = $entry;
            }
        }

        return [ $ips, $cidrs ];
    }

    private static function index_current( string $signature ): bool {
        $runtime = WafRuntimeStore::get( WafRuntimeStore::KEY_BLOCKLIST_META );

        return is_array( $runtime )
            && (int) ( $runtime['range_format'] ?? 0 ) === self::INDEX_FORMAT
            && hash_equals( $signature, (string) ( $runtime['signature'] ?? '' ) );
    }

    private function artifacts_current( string $signature ): bool {
        if ( ! self::index_current( $signature ) ) {
            return false;
        }
        if ( ExtendedProtectionManager::should_use_managed_runtime_storage() ) {
            return true;
        }

        $data = self::read_waf_blocklist_file();

        return is_array( $data )
            && (int) ( $data['format'] ?? 0 ) === self::ARTIFACT_FORMAT
            && hash_equals( $signature, (string) ( $data['signature'] ?? '' ) );
    }

    /**
     * @return string[]|null Republish errors, or null when the artifacts were current.
     */
    private function ensure_artifacts_current(): ?array {
        $signature = (string) ( self::get_meta()[ self::STATE_KEY_WAF_SIGNATURE ] ?? '' );
        if ( $signature !== '' && $this->artifacts_current( $signature ) ) {
            return null;
        }

        $stored = self::stored_entries();
        if ( $stored === null ) {
            return null;
        }

        return $this->publish( $stored['ips'], $stored['cidrs'], $stored['signature'] );
    }

    /**
     * @return array{signature: string, ips: string[], cidrs: string[]}|null
     */
    private static function stored_entries(): ?array {
        $stored = WafRuntimeStore::get( self::ENTRIES_KEY );
        if ( ! is_array( $stored ) || ! is_array( $stored['ips'] ?? null ) || ! is_array( $stored['cidrs'] ?? null ) ) {
            return null;
        }

        return [
            'signature' => self::build_waf_artifact_signature( $stored['ips'], $stored['cidrs'] ),
            'ips'       => array_map( 'strval', $stored['ips'] ),
            'cidrs'     => array_map( 'strval', $stored['cidrs'] ),
        ];
    }

    public function is_blocked( string $ip ): bool {
        if ( empty( $this->settings['blocklist_enabled'] ) ) {
            return false;
        }

        $packed = @inet_pton( $ip );
        if ( $packed === false ) {
            return false;
        }

        $ip = (string) inet_ntop( $packed );
        if ( ! isset( $this->results[ $ip ] ) ) {
            $lookup = $this->file_lookup();
            $this->results[ $ip ] = $lookup !== null
                ? isset( $lookup['ips'][ $ip ] ) || self::ranges_contain( strlen( $packed ) === 4 ? $lookup['ipv4_ranges'] : $lookup['ipv6_ranges'], self::range_needle( $packed ) )
                : self::index_lookup( $packed );
        }

        return $this->results[ $ip ];
    }

    /**
     * @return array{entry_count: int, last_sync: int|null, last_attempt: int|null, connected: bool, errors: string[]}
     */
    public function get_stats(): array {
        $meta = self::get_meta();

        return [
            'entry_count'  => $this->count_entries(),
            'last_sync'    => $meta['last_sync'] ?? null,
            'last_attempt' => $meta['last_attempt'] ?? null,
            'connected'    => CommunityFeed::connected(),
            'errors'       => $meta['errors'] ?? [],
        ];
    }

    public function count_entries(): int {
        return (int) ( self::get_meta()['total_entries'] ?? 0 );
    }

    /**
     * @return bool Whether a background download was queued.
     */
    public function on_enabled(): bool {
        if ( $this->count_entries() === 0 ) {
            $this->queue_sync_now();
            return true;
        }

        $this->schedule_sync();
        $this->restore_waf_artifacts();
        return false;
    }

    public function restore_waf_artifacts(): bool {
        // A running sync publishes fresh artifacts itself.
        if ( ! $this->acquire_sync_lock() ) {
            return false;
        }

        try {
            return $this->ensure_artifacts_current() === [];
        } finally {
            $this->release_sync_lock();
        }
    }

    public function schedule_sync(): void {
        self::ensure_sync_schedule_registered();

        // Replace events on the 1.8.x schedule or a stale interval.
        $event = InstallationScope::wp_get_scheduled_event( self::CRON_HOOK );
        if ( is_object( $event ) && ( ( $event->schedule ?? false ) === self::LEGACY_CRON_SCHEDULE
            || ( ( $event->schedule ?? false ) === self::CRON_SCHEDULE && (int) ( $event->interval ?? 0 ) !== self::cron_interval() ) ) ) {
            InstallationScope::wp_clear_scheduled_hook( self::CRON_HOOK );
        }

        if ( ! InstallationScope::wp_next_scheduled( self::CRON_HOOK ) ) {
            // Keep the cadence from the last successful sync.
            $last_sync = (int) ( self::get_meta()['last_sync'] ?? 0 );
            $first_run = $last_sync > 0 ? max( time(), $last_sync + self::cron_interval() ) : time();
            $result = InstallationScope::wp_schedule_event( $first_run, self::CRON_SCHEDULE, self::CRON_HOOK, [], true );
            if ( is_wp_error( $result ) ) {
                sitefort_log( sprintf( 'SiteFort Firewall: failed to schedule blocklist sync: %s', $result->get_error_message() ) );
            }
        }
    }

    public function queue_sync_now(): void {
        // A newly created recurring event is already due.
        $this->schedule_sync();
        $now  = time();
        $next = InstallationScope::wp_next_scheduled( self::CRON_HOOK );
        if ( $next === false || $next > $now ) {
            $result = InstallationScope::wp_schedule_single_event( $now, self::CRON_HOOK, [], true );
            if ( is_wp_error( $result ) && $result->get_error_code() !== 'duplicate_event' ) {
                sitefort_log( sprintf( 'SiteFort Firewall: failed to queue blocklist sync: %s', $result->get_error_message() ) );
            }
        }

        if ( function_exists( 'spawn_cron' ) ) {
            spawn_cron();
        }
    }

    public function unschedule_sync(): void {
        InstallationScope::wp_clear_scheduled_hook( self::CRON_HOOK );
        self::clear_waf_artifact();
    }

    public static function get_waf_artifact_signature(): string {
        return sanitize_text_field( (string) ( self::get_meta()[ self::STATE_KEY_WAF_SIGNATURE ] ?? '' ) );
    }

    /** The stored copy stays, so re-enabling needs no download. */
    public static function clear_waf_artifact(): void {
        $meta = self::get_meta();
        if ( isset( $meta[ self::STATE_KEY_WAF_SIGNATURE ] ) ) {
            unset( $meta[ self::STATE_KEY_WAF_SIGNATURE ] );
            SettingsStore::set_field( SettingsStore::COL_STATE, self::STATE_KEY_META, $meta );
        }

        $runtime = WafRuntimeStore::get( WafRuntimeStore::KEY_BLOCKLIST_META );
        WafRuntimeStore::delete( WafRuntimeStore::KEY_BLOCKLIST_META );
        foreach ( array_keys( is_array( $runtime['buckets'] ?? null ) ? $runtime['buckets'] : [] ) as $key ) {
            WafRuntimeStore::delete( (string) $key );
        }

        $file = self::get_waf_blocklist_file_path();
        if ( is_file( $file ) ) {
            wp_delete_file( $file );
        }
    }

    public static function register_cron_schedule( array $schedules ): array {
        $schedules[ self::CRON_SCHEDULE ] = [
            'interval' => self::cron_interval(),
            'display'  => __( 'Network threat protection sync', 'sitefort' ),
        ];

        return $schedules;
    }

    private static function sync_interval(): int {
        $interval = (int) ( self::get_meta()['sync_interval'] ?? 0 );

        return $interval > 0 ? max( self::MIN_SYNC_INTERVAL, min( self::MAX_SYNC_INTERVAL, $interval ) ) : self::DEFAULT_SYNC_INTERVAL;
    }

    /** Reports go out at least hourly. */
    private static function cron_interval(): int {
        return min( self::sync_interval(), HOUR_IN_SECONDS );
    }

    private function apply_sync_interval( int $interval ): void {
        if ( $interval <= 0 || $interval === (int) ( self::get_meta()['sync_interval'] ?? 0 ) ) {
            return;
        }

        self::update_meta( [ 'sync_interval' => $interval ] );
        InstallationScope::wp_clear_scheduled_hook( self::CRON_HOOK );
        $this->schedule_sync();
    }

    /** Runs on every WAF config write, so it must stay cheap when current. */
    public static function ensure_index_current(): bool {
        $signature = (string) ( self::get_meta()[ self::STATE_KEY_WAF_SIGNATURE ] ?? '' );
        if ( $signature === '' || self::index_current( $signature ) ) {
            return true;
        }

        $service = new self( [] );
        // A running sync publishes the index itself.
        if ( ! $service->acquire_sync_lock() ) {
            return true;
        }

        try {
            $stored = self::stored_entries();
            if ( $stored === null ) {
                return false;
            }

            $ranges = self::merged_ranges( array_merge( $stored['cidrs'], self::host_ranges( $stored['ips'] ) ) );
            return self::write_index( $ranges, $stored['signature'], count( $stored['ips'] ), count( $stored['cidrs'] ) );
        } finally {
            $service->release_sync_lock();
        }
    }

    private function reset_lookups(): void {
        $this->file_lookup        = null;
        $this->file_lookup_loaded = false;
        $this->results            = [];
    }

    /**
     * @return array{ips: array<string,bool>, ipv4_ranges: array<int,array{0:int,1:int}>, ipv6_ranges: array<int,array{0:string,1:string}>}|null
     */
    private function file_lookup(): ?array {
        if ( $this->file_lookup_loaded ) {
            return $this->file_lookup;
        }
        $this->file_lookup_loaded = true;

        $signature = self::get_waf_artifact_signature();
        $data      = $signature !== '' && ! ExtendedProtectionManager::should_use_managed_runtime_storage() ? self::read_waf_blocklist_file() : null;
        if ( ! is_array( $data ) || (int) ( $data['format'] ?? 0 ) !== self::ARTIFACT_FORMAT
            || ! hash_equals( $signature, (string) ( $data['signature'] ?? '' ) )
            || ! is_array( $data['ipv4_ranges'] ?? null ) || ! is_array( $data['ipv6_ranges'] ?? null ) ) {
            return null;
        }

        $this->file_lookup = [
            'ips'         => is_array( $data['ips'] ?? null ) ? $data['ips'] : [],
            'ipv4_ranges' => $data['ipv4_ranges'],
            'ipv6_ranges' => $data['ipv6_ranges'],
        ];

        return $this->file_lookup;
    }

    /** Mirrored in BootstrapRuntimeStorage. */
    private static function index_lookup( string $packed ): bool {
        $signature = self::get_waf_artifact_signature();
        if ( $signature === '' ) {
            return false;
        }

        $key = self::bucket_key( $packed );
        $rows = WafRuntimeStore::get_many( [ WafRuntimeStore::KEY_BLOCKLIST_META, $key ] );
        $runtime = $rows[ WafRuntimeStore::KEY_BLOCKLIST_META ] ?? null;
        if ( ! is_array( $runtime ) || (int) ( $runtime['range_format'] ?? 0 ) !== self::INDEX_FORMAT || ! isset( $runtime['buckets'][ $key ] ) ) {
            return false;
        }

        $bucket = $rows[ $key ] ?? null;
        $ranges = is_array( $bucket ) ? base64_decode( (string) ( $bucket['r'] ?? '' ), true ) : false;
        if ( ! is_string( $ranges ) || ! hash_equals( (string) $runtime['buckets'][ $key ], md5( $ranges ) ) ) {
            return false;
        }

        $width = strlen( $packed ) * 2;
        $low   = 0;
        $high  = intdiv( strlen( $ranges ), $width ) - 1;
        while ( $low <= $high ) {
            $mid = ( $low + $high ) >> 1;
            if ( strcmp( $packed, substr( $ranges, $mid * $width, $width / 2 ) ) < 0 ) {
                $high = $mid - 1;
            } elseif ( strcmp( $packed, substr( $ranges, $mid * $width + $width / 2, $width / 2 ) ) > 0 ) {
                $low = $mid + 1;
            } else {
                return true;
            }
        }

        return false;
    }

    /**
     * @param string[] $cidrs
     * @return array<int,array{family:int,start:string,end:string,host:string}> Disjoint packed ranges ordered by family, then start.
     */
    private static function merged_ranges( array $cidrs ): array {
        $ranges = [];
        foreach ( $cidrs as $cidr ) {
            $range = self::cidr_to_packed_range( (string) $cidr );
            if ( $range !== null ) {
                $ranges[] = $range + [ 'host' => (string) $cidr ];
            }
        }

        usort( $ranges, static fn( array $a, array $b ): int => ( $a['family'] <=> $b['family'] ) ?: strcmp( $a['start'], $b['start'] ) );

        $merged = [];
        $last   = -1;
        foreach ( $ranges as $range ) {
            if ( $last >= 0 && $merged[ $last ]['family'] === $range['family'] && strcmp( $range['start'], $merged[ $last ]['end'] ) <= 0 ) {
                if ( strcmp( $range['end'], $merged[ $last ]['end'] ) > 0 ) {
                    $merged[ $last ]['end'] = $range['end'];
                }
                continue;
            }

            $merged[] = $range;
            $last++;
        }

        return $merged;
    }

    /**
     * @param array<int,array{family:int,start:string,end:string,host:string}> $ranges
     * @return array{ipv4: array<int,array{0:int,1:int}>, ipv6: array<int,array{0:string,1:string}>}
     */
    private static function lookup_ranges( array $ranges ): array {
        $lookup = [ 'ipv4' => [], 'ipv6' => [] ];
        foreach ( $ranges as $range ) {
            $lookup[ $range['family'] === 4 ? 'ipv4' : 'ipv6' ][] = [ self::range_needle( $range['start'] ), self::range_needle( $range['end'] ) ];
        }

        return $lookup;
    }

    /**
     * IPv4 as an unsigned int, IPv6 as hex; both sort like the packed bytes.
     *
     * @return int|string
     */
    private static function range_needle( string $packed ) {
        return strlen( $packed ) === 4 ? (int) unpack( 'N', $packed )[1] : bin2hex( $packed );
    }

    /**
     * @param array<int,array{0:int|string,1:int|string}> $ranges Sorted and disjoint.
     * @param int|string                                  $needle
     */
    private static function ranges_contain( array $ranges, $needle ): bool {
        $low  = 0;
        $high = count( $ranges ) - 1;

        while ( $low <= $high ) {
            $mid = ( $low + $high ) >> 1;
            [ $start, $end ] = $ranges[ $mid ];

            if ( is_int( $needle ) ? $needle < $start : strcmp( $needle, (string) $start ) < 0 ) {
                $high = $mid - 1;
            } elseif ( is_int( $needle ) ? $needle > $end : strcmp( $needle, (string) $end ) > 0 ) {
                $low = $mid + 1;
            } else {
                return true;
            }
        }

        return false;
    }

    /**
     * @param string[] $ips
     * @param string[] $cidrs
     * @param array<int,array{family:int,start:string,end:string,host:string}> $ranges Merged, including the exact IPs.
     */
    private function write_waf_blocklist_file( array $ips, array $cidrs, array $ranges, string $signature ): bool {
        if ( ! DataDirectoryProtection::ensure_runtime_root() ) {
            return false;
        }

        $lookup = self::lookup_ranges( $ranges );
        $config = [
            'format'      => self::ARTIFACT_FORMAT,
            'ips'         => array_fill_keys( $ips, true ),
            // Bootstraps generated before format 2 match against these.
            'cidrs'       => array_values( $cidrs ),
            'ipv4_ranges' => $lookup['ipv4'],
            'ipv6_ranges' => $lookup['ipv6'],
            'signature'   => $signature,
            'updated_at'  => time(),
        ];

        $content  = "<?php\n";
        $content .= "// Auto-generated by SiteFort blocklist sync. Do not edit.\n";
        $content .= '// Last updated: ' . gmdate( 'Y-m-d H:i:s' ) . " UTC\n";
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Pre-WordPress bootstrap consumes this generated PHP array directly.
        $content .= 'return ' . var_export( $config, true ) . ";\n";

        $file = self::get_waf_blocklist_file_path();
        $temp = $file . '.tmp.' . FilesystemMutation::temporary_suffix();
        $mode = DataDirectoryProtection::get_runtime_file_mode();

        if ( ! FilesystemMutation::write_bytes_to_file( $temp, $content, $mode ) ) {
            return false;
        }

        if ( ! FilesystemMutation::move_path( $temp, $file ) ) {
            FilesystemMutation::delete_path( $temp );
            return false;
        }

        return true;
    }

    private function refresh_waf_policy_config(): void {
        if ( is_file( ExtendedProtectionManager::get_bootstrap_path() ) ) {
            ConfigWriter::write();
        }
    }

    /**
     * @param string[] $ips
     * @param string[] $cidrs
     */
    private static function build_waf_artifact_signature( array $ips, array $cidrs ): string {
        $ips = array_values( array_unique( array_map( 'strval', $ips ) ) );
        $cidrs = array_values( array_unique( array_map( 'strval', $cidrs ) ) );
        sort( $ips, SORT_STRING );
        sort( $cidrs, SORT_STRING );

        return hash(
            'sha256',
            (string) wp_json_encode(
                [
                    'ips' => $ips,
                    'cidrs' => $cidrs,
                ]
            )
        );
    }

    private static function cidr_to_packed_range( string $cidr ): ?array {
        if ( ! str_contains( $cidr, '/' ) ) {
            return null;
        }

        [ $subnet, $bits_raw ] = explode( '/', $cidr, 2 );
        $subnet   = trim( $subnet );
        $bits_raw = trim( $bits_raw );

        if ( ! ctype_digit( $bits_raw ) || ! filter_var( $subnet, FILTER_VALIDATE_IP ) ) {
            return null;
        }

        $packed = @inet_pton( $subnet );
        if ( $packed === false ) {
            return null;
        }

        $length = strlen( $packed );
        if ( $length !== 4 && $length !== 16 ) {
            return null;
        }

        $family   = $length === 4 ? 4 : 6;
        $max_bits = $family === 4 ? 32 : 128;
        $bits     = (int) $bits_raw;
        if ( $bits < 0 || $bits > $max_bits ) {
            return null;
        }

        $start = '';
        $end   = '';
        $full_bytes = intdiv( $bits, 8 );
        $remaining_bits = $bits % 8;

        for ( $i = 0; $i < $length; $i++ ) {
            $byte = ord( $packed[ $i ] );
            if ( $i < $full_bytes ) {
                $mask = 0xFF;
            } elseif ( $i === $full_bytes && $remaining_bits > 0 ) {
                $mask = ( 0xFF << ( 8 - $remaining_bits ) ) & 0xFF;
            } else {
                $mask = 0;
            }

            $start .= chr( $byte & $mask );
            $end   .= chr( ( $byte & $mask ) | ( ~$mask & 0xFF ) );
        }

        return [
            'family' => $family,
            'start'  => $start,
            'end'    => $end,
        ];
    }

    private static function get_waf_blocklist_file_path(): string {
        return WP_CONTENT_DIR . '/sitefort-data/' . self::WAF_BLOCKLIST_FILE;
    }

    /**
     * @return array<string,mixed>|null
     */
    private static function read_waf_blocklist_file(): ?array {
        $file = self::get_waf_blocklist_file_path();
        if ( ! is_file( $file ) ) {
            return null;
        }

        // A file caught mid-copy reads as unusable.
        try {
            $data = @include $file;
        } catch ( \Throwable $e ) {
            return null;
        }

        return is_array( $data ) ? $data : null;
    }

    private static function ensure_sync_schedule_registered(): void {
        if ( ! has_filter( 'cron_schedules', [ self::class, 'register_cron_schedule' ] ) ) {
            add_filter( 'cron_schedules', [ self::class, 'register_cron_schedule' ] );
        }
    }

    private function acquire_sync_lock(): bool {
        $now = time();

        if ( InstallationScope::add_option( self::SYNC_LOCK_OPTION, $now, '', false ) ) {
            return true;
        }

        $existing = (int) InstallationScope::get_option( self::SYNC_LOCK_OPTION, 0 );
        if ( $existing > 0 && ( $now - $existing ) < self::SYNC_LOCK_TTL ) {
            return false;
        }

        InstallationScope::delete_option( self::SYNC_LOCK_OPTION );

        return InstallationScope::add_option( self::SYNC_LOCK_OPTION, $now, '', false );
    }

    private function release_sync_lock(): void {
        InstallationScope::delete_option( self::SYNC_LOCK_OPTION );
    }
}
