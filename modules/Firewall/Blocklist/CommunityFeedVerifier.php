<?php

declare(strict_types=1);

namespace SiteFort\Modules\Firewall\Blocklist;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class CommunityFeedVerifier {

    public const MAX_BYTES = 8388608;
    public const MAX_ENTRIES = 100000;

    private const KEYS = [ 'community-1' => '9aE1ZZpayt0ypx6VNJHptM89DbSmPxXaiJ4KbQau9bQ=' ];

    /**
     * @param int $floor Highest revision already accepted.
     * @return array<string,mixed>
     */
    public static function manifest( string $body, int $floor = 0, ?int $now = null ): array {
        $now = $now ?? time();
        if ( strlen( $body ) > 65536 || ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
            throw new \RuntimeException( 'community_signature_support_unavailable' );
        }

        $envelope = json_decode( $body, true );
        $raw      = is_array( $envelope ) && is_string( $envelope['payload_b64'] ?? null ) ? base64_decode( $envelope['payload_b64'], true ) : false;
        if ( ! is_string( $raw ) || strlen( $raw ) > 49152 ) {
            throw new \RuntimeException( 'community_manifest_invalid' );
        }

        $keys = self::KEYS;
        if ( defined( 'SITEFORT_COMMUNITY_FEED_PUBLIC_KEYS' ) && is_array( SITEFORT_COMMUNITY_FEED_PUBLIC_KEYS ) ) {
            $keys += SITEFORT_COMMUNITY_FEED_PUBLIC_KEYS;
        }
        $revoked  = defined( 'SITEFORT_COMMUNITY_FEED_REVOKED_KEYS' ) && is_array( SITEFORT_COMMUNITY_FEED_REVOKED_KEYS ) ? SITEFORT_COMMUNITY_FEED_REVOKED_KEYS : [];
        $verified = false;
        foreach ( array_slice( (array) ( $envelope['signatures'] ?? [] ), 0, 4 ) as $item ) {
            $id = is_array( $item ) && is_string( $item['key_id'] ?? null ) ? $item['key_id'] : '';
            if ( ! isset( $keys[ $id ] ) || in_array( $id, $revoked, true ) || ! is_string( $item['signature_b64'] ?? null ) ) {
                continue;
            }
            $key       = base64_decode( (string) $keys[ $id ], true );
            $signature = base64_decode( $item['signature_b64'], true );
            if ( is_string( $key ) && strlen( $key ) === 32 && is_string( $signature ) && strlen( $signature ) === 64
                && sodium_crypto_sign_verify_detached( $signature, "sitefort-community-manifest-v1\n" . $raw, $key ) ) {
                $verified = true;
                break;
            }
        }
        if ( ! $verified ) {
            throw new \RuntimeException( 'community_signature_invalid' );
        }

        $data = json_decode( $raw, true );
        if ( ! is_array( $data ) || ( $data['schema_version'] ?? 0 ) !== 1 || ( $data['channel'] ?? '' ) !== 'community-v1' ) {
            throw new \RuntimeException( 'community_schema_invalid' );
        }
        foreach ( [ 'manifest_revision', 'published_at', 'expires_at', 'decoded_bytes', 'entry_count' ] as $field ) {
            if ( ! is_int( $data[ $field ] ?? null ) || $data[ $field ] < 0 ) {
                throw new \RuntimeException( 'community_manifest_fields' );
            }
        }
        if ( $data['manifest_revision'] < $floor || $data['published_at'] > $now + 300 || $data['expires_at'] <= $now
            || $data['expires_at'] > $data['published_at'] + 900 ) {
            throw new \RuntimeException( 'community_manifest_expired_or_rollback' );
        }

        $digest = $data['content_sha256'] ?? '';
        if ( ! is_string( $digest ) || ! preg_match( '/^[a-f0-9]{64}$/D', $digest )
            || ( $data['snapshot_path'] ?? null ) !== '/v1/threats/intel/snapshots/' . $digest . '.json'
            || $data['decoded_bytes'] < 1 || $data['decoded_bytes'] > self::MAX_BYTES || $data['entry_count'] > self::MAX_ENTRIES
            || ! is_bool( $data['authoritative_empty'] ?? null ) ) {
            throw new \RuntimeException( 'community_target_invalid' );
        }

        return $data;
    }

    /**
     * @return string[] Canonical IPs and CIDRs.
     */
    public static function snapshot( string $body, array $manifest ): array {
        if ( strlen( $body ) !== $manifest['decoded_bytes'] || ! hash_equals( $manifest['content_sha256'], hash( 'sha256', $body ) ) ) {
            throw new \RuntimeException( 'community_content_digest' );
        }

        $data = json_decode( $body, true );
        if ( ! is_array( $data ) || ( $data['schema_version'] ?? 0 ) !== 1 || ( $data['channel'] ?? '' ) !== 'community-v1' || ! is_array( $data['entries'] ?? null ) ) {
            throw new \RuntimeException( 'community_content_schema' );
        }

        $seen  = [];
        $cidrs = 0;
        foreach ( $data['entries'] as $entry ) {
            if ( ! is_string( $entry ) || strlen( $entry ) > 64 || isset( $seen[ $entry ] ) ) {
                throw new \RuntimeException( 'community_indicator_invalid' );
            }
            $seen[ $entry ] = true;

            $parts  = explode( '/', $entry );
            $packed = @inet_pton( $parts[0] );
            if ( $packed === false || inet_ntop( $packed ) !== $parts[0] || ! filter_var( $parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
                throw new \RuntimeException( 'community_ip_invalid' );
            }
            if ( ( strlen( $packed ) === 4 && ord( $packed[0] ) >= 224 ) || ( strlen( $packed ) === 16 && ord( $packed[0] ) === 255 ) ) {
                throw new \RuntimeException( 'community_multicast' );
            }

            if ( count( $parts ) === 2 ) {
                $bits = strlen( $packed ) === 4 ? 32 : 128;
                // Nothing wider than /8 or IPv6 /16.
                if ( ! ctype_digit( $parts[1] ) || (int) $parts[1] < ( $bits === 32 ? 8 : 16 ) || (int) $parts[1] > $bits ) {
                    throw new \RuntimeException( 'community_cidr_invalid' );
                }
                for ( $i = (int) $parts[1]; $i < $bits; $i++ ) {
                    if ( ord( $packed[ intdiv( $i, 8 ) ] ) & ( 1 << ( 7 - $i % 8 ) ) ) {
                        throw new \RuntimeException( 'community_cidr_not_canonical' );
                    }
                }
                $cidrs++;
            } elseif ( count( $parts ) !== 1 ) {
                throw new \RuntimeException( 'community_cidr_invalid' );
            }
        }

        if ( count( $seen ) !== $manifest['entry_count'] || count( $seen ) > self::MAX_ENTRIES || $cidrs > 10000
            || ( count( $seen ) === 0 ) !== $manifest['authoritative_empty'] ) {
            throw new \RuntimeException( 'community_content_count' );
        }

        return array_keys( $seen );
    }
}
