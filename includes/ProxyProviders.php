<?php

declare(strict_types=1);

namespace SiteFort\Includes;

if ( ! defined( 'ABSPATH' ) && ! defined( 'SITEFORT_STANDALONE_BOOTSTRAP' ) ) { exit; }

/**
 * CDN and reverse-proxy providers as data. Resolution code looks these up
 * generically and never branches on a provider name.
 *
 * A provider counts as present only when its own header arrives from its own
 * network. Either half alone is forgeable or stale.
 */
final class ProxyProviders {

    public const CLOUDFLARE = 'cloudflare';

    // Only Cloudflare: its ranges ride an existing feed. Other CDNs go through
    // a Proxy Header, a Custom trusted proxy, or a probe.
    private const PROVIDERS = [
        self::CLOUDFLARE => [
            'label'         => 'Cloudflare',
            'headers'       => [ 'HTTP_CF_CONNECTING_IP' ],
            'corroborating' => [ 'HTTP_CF_RAY', 'HTTP_CF_IPCOUNTRY' ],
            'ranges'        => [],
        ],
    ];

    /** @var array<string,string[]>|null */
    private static ?array $range_cache = null;

    /** @return string[] */
    public static function ids(): array {
        return array_keys( self::PROVIDERS );
    }

    public static function label( string $provider ): string {
        return (string) ( self::PROVIDERS[ $provider ]['label'] ?? $provider );
    }

    /** @return array<string,string> header => provider id */
    public static function vendor_headers(): array {
        $map = [];

        foreach ( self::PROVIDERS as $id => $definition ) {
            foreach ( $definition['headers'] as $header ) {
                $map[ $header ] = $id;
            }
        }

        return $map;
    }

    public static function header_owner( string $header ): string {
        return self::vendor_headers()[ $header ] ?? '';
    }

    /** @return string[] */
    public static function get_ranges( string $provider ): array {
        if ( ! isset( self::PROVIDERS[ $provider ] ) ) {
            return [];
        }

        if ( null === self::$range_cache ) {
            self::$range_cache = [];
        }

        if ( isset( self::$range_cache[ $provider ] ) ) {
            return self::$range_cache[ $provider ];
        }

        $ranges = self::feed_ranges( $provider );
        if ( [] === $ranges ) {
            $ranges = self::PROVIDERS[ $provider ]['ranges'];
        }

        self::$range_cache[ $provider ] = $ranges;

        return $ranges;
    }

    /**
     * Feed data for a provider. Adding a provider happens here, not in a
     * hand-maintained constant.
     *
     * @return string[]
     */
    private static function feed_ranges( string $provider ): array {
        if ( self::CLOUDFLARE !== $provider ) {
            return [];
        }

        if ( ! class_exists( '\SiteFort\Modules\Firewall\SafeNetwork\SafeNetworkRanges' ) ) {
            return [];
        }

        return \SiteFort\Modules\Firewall\SafeNetwork\SafeNetworkRanges::get_cloudflare_ranges();
    }

    /** @return string[] */
    public static function all_ranges(): array {
        $ranges = [];

        foreach ( self::ids() as $id ) {
            foreach ( self::get_ranges( $id ) as $range ) {
                $ranges[] = $range;
            }
        }

        return array_values( array_unique( $ranges ) );
    }

    private static function identify_peer( string $ip ): string {
        if ( '' === $ip ) {
            return '';
        }

        foreach ( self::ids() as $id ) {
            foreach ( self::get_ranges( $id ) as $range ) {
                if ( IpUtils::ip_in_range( $ip, $range ) ) {
                    return $id;
                }
            }
        }

        return '';
    }

    /**
     * @param callable(string):string $reader Reads a raw $_SERVER value.
     * @return array{provider: string, header: string}|null
     */
    public static function identify_verified_peer( string $peer, callable $reader ): ?array {
        $provider = self::identify_peer( $peer );
        if ( '' === $provider ) {
            return null;
        }

        foreach ( self::PROVIDERS[ $provider ]['headers'] as $header ) {
            if ( '' !== (string) $reader( $header ) ) {
                return [
                    'provider' => $provider,
                    'header'   => $header,
                ];
            }
        }

        return null;
    }

    /**
     * Generic headers are always allowed. A vendor header needs its own
     * provider's network, unless we hold no ranges to judge by.
     */
    public static function header_allowed_from_peer( string $header, string $peer ): bool {
        $owner = self::header_owner( $header );
        if ( '' === $owner ) {
            return true;
        }

        $ranges = self::get_ranges( $owner );
        if ( [] === $ranges ) {
            return true;
        }

        foreach ( $ranges as $range ) {
            if ( IpUtils::ip_in_range( $peer, $range ) ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Providers with any signal in this request, for suggesting a preset.
     *
     * @param callable(string):string $reader
     * @return string[]
     */
    public static function suggest_from_request( callable $reader ): array {
        $found = [];

        foreach ( self::PROVIDERS as $id => $definition ) {
            foreach ( array_merge( $definition['headers'], $definition['corroborating'] ) as $header ) {
                if ( '' !== (string) $reader( $header ) ) {
                    $found[] = $id;
                    break;
                }
            }
        }

        return $found;
    }

    public static function reset_cache(): void {
        self::$range_cache = null;
    }
}
