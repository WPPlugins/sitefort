<?php

declare(strict_types=1);

namespace SiteFort\Modules\Firewall\Blocklist;

use SiteFort\Includes\SettingsStore;
use SiteFort\Modules\Cloud\SecureApi;
use SiteFort\Modules\Cloud\Service\CloudSettings;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/** Site-signed threat feed. Intel decides entitlement and sync interval per site. */
final class CommunityFeed {

    public const STATUS_OK             = 'ok';
    public const STATUS_REQUEST_FAILED = 'request_failed';
    public const STATUS_RATE_LIMITED   = 'rate_limited';
    public const STATUS_UNCHANGED      = 'unchanged';
    public const STATUS_NOT_CONNECTED  = 'not_connected';
    public const STATUS_NOT_ENTITLED   = 'not_entitled';

    /** Highest accepted manifest revision, the replay floor. */
    private const REVISION_KEY = 'community_feed_revision';

    public static function connected(): bool {
        $cloud = CloudSettings::get_all();
        return ! empty( $cloud['site_token'] ) && ! empty( $cloud['site_secret'] );
    }

    /**
     * @return array{status: string, version: string, entries: string[], sync_interval: int}
     */
    public static function fetch( string $known_version ): array {
        $failed = [ 'status' => self::STATUS_REQUEST_FAILED, 'version' => '', 'entries' => [], 'sync_interval' => 0 ];
        if ( ! self::connected() ) {
            return [ 'status' => self::STATUS_NOT_CONNECTED ] + $failed;
        }

        try {
            $api      = SecureApi::from_settings();
            $response = $api->post( 'services/intelligence/threat-manifest' );
            if ( is_wp_error( $response ) ) {
                $data    = $response->get_error_data();
                // SecureApi's local backoff after a 429 has no HTTP status.
                $limited = $response->get_error_code() === 'rate_limited' || ( is_array( $data ) && (int) ( $data['status'] ?? 0 ) === 429 );
                return [ 'status' => $limited ? self::STATUS_RATE_LIMITED : self::STATUS_REQUEST_FAILED ] + $failed;
            }
            // Only an explicit "no" clears the list.
            if ( ( $response['entitled'] ?? null ) === false ) {
                return [ 'status' => self::STATUS_NOT_ENTITLED ] + $failed;
            }
            if ( ( $response['entitled'] ?? null ) !== true ) {
                return $failed;
            }

            $interval = (int) ( $response['sync_interval'] ?? 0 );
            $floor    = (int) SettingsStore::get_field( SettingsStore::COL_STATE, self::REVISION_KEY, 0 );
            $manifest = CommunityFeedVerifier::manifest( (string) ( $response['manifest'] ?? '' ), $floor );
            if ( $manifest['manifest_revision'] > $floor ) {
                SettingsStore::set_field( SettingsStore::COL_STATE, self::REVISION_KEY, $manifest['manifest_revision'] );
            }

            $version = $manifest['content_sha256'];
            if ( $known_version !== '' && hash_equals( $known_version, $version ) ) {
                return [ 'status' => self::STATUS_UNCHANGED, 'version' => $version, 'entries' => [], 'sync_interval' => $interval ];
            }

            $limit = wp_convert_hr_to_bytes( (string) ini_get( 'memory_limit' ) );
            if ( $limit > 0 && $limit - memory_get_usage( true ) < $manifest['decoded_bytes'] * 48 + 16777216 ) {
                sitefort_log( 'SiteFort Firewall: not enough PHP memory to load the community blocklist.' );
                return $failed;
            }

            $url      = SecureApi::public_cloud_url( substr( $manifest['snapshot_path'], 3 ) );
            $snapshot = self::download( $url, CommunityFeedVerifier::MAX_BYTES, $api->signed_headers( 'GET', $url ) );
            if ( $snapshot['code'] !== 200 ) {
                return [ 'status' => $snapshot['code'] === 429 ? self::STATUS_RATE_LIMITED : self::STATUS_REQUEST_FAILED ] + $failed;
            }

            return [ 'status' => self::STATUS_OK, 'version' => $version, 'entries' => CommunityFeedVerifier::snapshot( $snapshot['body'], $manifest ), 'sync_interval' => $interval ];
        } catch ( \Throwable $e ) {
            sitefort_log( 'SiteFort Firewall: community feed rejected: ' . $e->getMessage() );
            return $failed;
        }
    }

    /**
     * Streams to disk so the size limit applies before WordPress decompresses.
     * Exploit Protection downloads its rule shards the same way.
     *
     * @return array{code: int, body: string}
     */
    public static function download( string $url, int $limit, array $headers ): array {
        if ( ! function_exists( 'wp_tempnam' ) ) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }
        $temporary = wp_tempnam( 'sitefort-community' );
        if ( ! is_string( $temporary ) || $temporary === '' ) {
            throw new \RuntimeException( 'community_temporary_storage' );
        }

        try {
            $response = wp_safe_remote_get( $url, [
                'timeout'             => 15,
                'redirection'         => 0,
                'sslverify'           => true,
                'reject_unsafe_urls'  => true,
                'stream'              => true,
                'filename'            => $temporary,
                'limit_response_size' => $limit,
                'headers'             => $headers + [
                    'Accept'          => 'application/json',
                    'Accept-Encoding' => 'gzip, identity',
                ],
            ] );
            if ( is_wp_error( $response ) ) {
                throw new \RuntimeException( 'community_network_failed' );
            }

            $code = (int) wp_remote_retrieve_response_code( $response );
            if ( $code !== 200 ) {
                return [ 'code' => $code, 'body' => '' ];
            }

            // An HTTP filter may return the body instead of streaming it.
            $buffered = wp_remote_retrieve_body( $response );
            if ( $buffered !== '' && file_put_contents( $temporary, $buffered ) !== strlen( $buffered ) ) {
                throw new \RuntimeException( 'community_response_storage' );
            }

            $encoding = strtolower( trim( (string) wp_remote_retrieve_header( $response, 'content-encoding' ) ) );
            if ( $encoding === '' || $encoding === 'identity' ) {
                $body = file_get_contents( $temporary, false, null, 0, $limit + 1 );
            } elseif ( $encoding === 'gzip' && function_exists( 'gzopen' ) ) {
                $body = self::gunzip( $temporary, $limit );
            } else {
                throw new \RuntimeException( 'community_content_encoding' );
            }
            if ( ! is_string( $body ) || strlen( $body ) > $limit ) {
                throw new \RuntimeException( 'community_response_limit' );
            }

            return [ 'code' => 200, 'body' => $body ];
        } finally {
            wp_delete_file( $temporary );
        }
    }

    private static function gunzip( string $path, int $limit ): string {
        $handle = @gzopen( $path, 'rb' );
        if ( ! $handle ) {
            throw new \RuntimeException( 'community_compressed_response' );
        }

        $body = '';
        try {
            while ( ! gzeof( $handle ) ) {
                $chunk = @gzread( $handle, min( 65536, $limit - strlen( $body ) + 1 ) );
                if ( ! is_string( $chunk ) || ( $chunk === '' && ! gzeof( $handle ) ) ) {
                    throw new \RuntimeException( 'community_compressed_response' );
                }
                $body .= $chunk;
                if ( strlen( $body ) > $limit ) {
                    throw new \RuntimeException( 'community_response_limit' );
                }
            }
        } finally {
            gzclose( $handle );
        }

        return $body;
    }
}
