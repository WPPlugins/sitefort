<?php

declare(strict_types=1);

namespace SiteFort\Modules\AuditLog;

use SiteFort\Includes\IpDetector;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class AuditContext {

    public const SYSTEM_CHANNELS = [ 'cli', 'cron', 'background' ];

    public static function channel(): string {
        if ( defined( 'WP_CLI' ) && WP_CLI ) {
            return 'cli';
        }
        if ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) {
            return 'cron';
        }
        if ( self::in_background_job() ) {
            return 'background';
        }
        if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
            return 'xmlrpc';
        }
        if ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) {
            return 'ajax';
        }
        if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
            return 'rest';
        }
        if ( is_admin() ) {
            return 'wp_admin';
        }

        return 'frontend';
    }

    public static function is_system_channel(): bool {
        return in_array( self::channel(), self::SYSTEM_CHANNELS, true );
    }

    public static function method(): string {
        return sanitize_key( (string) wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) );
    }

    public static function path(): string {
        $path = wp_parse_url( self::request_uri(), PHP_URL_PATH );
        return is_string( $path ) ? sanitize_text_field( substr( $path, 0, 160 ) ) : '';
    }

    /** @return string[] */
    public static function query_keys(): array {
        $query = wp_parse_url( self::request_uri(), PHP_URL_QUERY );
        if ( ! is_string( $query ) || '' === $query ) {
            return [];
        }

        parse_str( $query, $args );
        return array_slice(
            array_values(
                array_filter(
                    array_map( 'sanitize_key', array_keys( $args ) ),
                    static fn( string $key ): bool => '' !== $key
                )
            ),
            0,
            20
        );
    }

    /** @return array<string,mixed> */
    public static function capture( ?\WP_User $user, string $ip_confidence ): array {
        $channel = self::channel();
        $context = [
            'actor'   => $user ? 'user' : ( in_array( $channel, self::SYSTEM_CHANNELS, true ) ? 'system' : 'unauthenticated' ),
            'channel' => $channel,
        ];

        if ( $user ) {
            $context['user_login'] = $user->user_login;
            $context['roles']      = array_values( array_map( 'sanitize_key', (array) $user->roles ) );
        }

        $values = [
            'method'        => self::method(),
            'path'          => self::path(),
            'route'         => self::route( $channel ),
            'ip_confidence' => sanitize_key( $ip_confidence ),
        ];

        return $context + array_filter( $values, static fn( string $value ): bool => '' !== $value );
    }

    public static function ip_is_unverified( string $ip, array $context ): bool {
        $confidence = (string) ( $context['ip_confidence'] ?? '' );

        return '' !== $ip
            && '' !== $confidence
            && IpDetector::CONFIDENCE_UNKNOWN !== $confidence
            && ! in_array( $confidence, IpDetector::ENFORCEABLE_CONFIDENCE, true );
    }

    private static function route( string $channel ): string {
        if ( 'rest' === $channel ) {
            $route = $GLOBALS['wp']->query_vars['rest_route'] ?? '';
            return is_string( $route ) ? sanitize_text_field( substr( $route, 0, 160 ) ) : '';
        }

        if ( 'ajax' !== $channel ) {
            return '';
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Records the AJAX action name only.
        $action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';
        return substr( $action, 0, 64 );
    }

    private static function request_uri(): string {
        return sanitize_text_field( (string) wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ) );
    }

    private static function in_background_job(): bool {
        return did_action( 'action_scheduler_before_execute' )
            > did_action( 'action_scheduler_after_execute' ) + did_action( 'action_scheduler_failed_execution' );
    }
}
