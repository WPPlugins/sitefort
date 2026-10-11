<?php

declare(strict_types=1);

namespace SiteFort\Includes;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Trusted-proxy presets, presented from the ProxyProviders registry.
 *
 * This class is the settings-facing view. It holds no ranges of its own, so a
 * provider is added by editing the registry data and nothing else.
 */
class ProxyPresets {

    public const PRESET_NONE       = 'none';
    public const PRESET_CLOUDFLARE = ProxyProviders::CLOUDFLARE;
    public const PRESET_CUSTOM     = 'custom';

    public static function get_ranges( string $preset ): array {
        if ( self::PRESET_NONE === $preset || self::PRESET_CUSTOM === $preset ) {
            return [];
        }

        if ( ! class_exists( 'SiteFort\\Includes\\ProxyProviders' ) ) {
            require_once __DIR__ . '/ProxyProviders.php';
        }

        return ProxyProviders::get_ranges( $preset );
    }

    /**
     * @return array<string,array{label: string, range_count: int}>
     */
    public static function get_all(): array {
        $presets = [
            self::PRESET_NONE => [
                'label'       => __( 'None', 'sitefort' ),
                'range_count' => 0,
            ],
        ];

        foreach ( self::provider_ids() as $id ) {
            $presets[ $id ] = [
                'label'       => ProxyProviders::label( $id ),
                'range_count' => count( self::get_ranges( $id ) ),
            ];
        }

        $presets[ self::PRESET_CUSTOM ] = [
            'label'       => __( 'Custom', 'sitefort' ),
            'range_count' => 0,
        ];

        return $presets;
    }

    /**
     * @return string[]
     */
    private static function valid_presets(): array {
        return array_merge( [ self::PRESET_NONE ], self::provider_ids(), [ self::PRESET_CUSTOM ] );
    }

    public static function is_valid( string $preset ): bool {
        return in_array( $preset, self::valid_presets(), true );
    }

    /**
     * Providers that can be selected as a preset.
     *
     * A provider with no ranges cannot be trusted as a peer, so offering it
     * would be a setting that silently does nothing.
     *
     * @return string[]
     */
    private static function provider_ids(): array {
        if ( ! class_exists( 'SiteFort\\Includes\\ProxyProviders' ) ) {
            require_once __DIR__ . '/ProxyProviders.php';
        }

        return array_values(
            array_filter(
                ProxyProviders::ids(),
                static fn( string $id ): bool => [] !== ProxyProviders::get_ranges( $id )
            )
        );
    }
}
