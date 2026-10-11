<?php

declare(strict_types=1);
namespace SiteFort\Modules\Scanner\Service;
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Card text for the protected site's own domain and server IP reputation. */
final class SiteReputationPresenter {
    private const SOURCE_NAMES = [
        'zen.spamhaus.org'       => 'Spamhaus',
        'b.barracudacentral.org' => 'Barracuda',
        'Securewp'               => 'SiteFort',
    ];

    /** @return array{title:string,description:string,subject:string,sources:string,links:array<int,array{name:string,url:string}>} */
    public static function domain( array $data ): array {
        $domain = trim( (string) ( $data['domain'] ?? '' ) );
        $proof = is_array( $data['proof'] ?? null ) ? $data['proof'] : [];
        $sources = self::sources( array_keys( $proof ) );
        $sentences = [
            $sources
                ? sprintf( /* translators: 1: site domain, 2: list of blacklist names. */ __( 'This site\'s domain (%1$s) is blacklisted by %2$s.', 'sitefort' ), $domain, wp_sprintf_l( '%l', $sources ) )
                : sprintf( /* translators: %s: site domain. */ __( 'This site\'s domain (%s) is blacklisted.', 'sitefort' ), $domain ),
            __( 'Browsers may show security warnings to visitors, and search rankings can drop.', 'sitefort' ),
            __( 'Find and remove the cause, then request removal from each blacklist.', 'sitefort' ),
        ];
        return [
            'title'       => __( 'Site Domain Blacklisted', 'sitefort' ),
            'description' => implode( ' ', $sentences ),
            'subject'     => $domain,
            'sources'     => implode( ', ', $sources ),
            'links'       => self::links( $proof ),
        ];
    }

    /** @return array{title:string,description:string,subject:string,sources:string} */
    public static function ip( array $data ): array {
        $ip = trim( (string) ( $data['ip'] ?? '' ) );
        $sources = self::sources( is_array( $data['listed_on'] ?? null ) ? $data['listed_on'] : [] );
        $sentences = [
            $sources
                ? sprintf( /* translators: 1: server IP address, 2: list of blacklist names. */ __( 'This server\'s IP address (%1$s) is blacklisted by %2$s.', 'sitefort' ), $ip, wp_sprintf_l( '%l', $sources ) )
                : sprintf( /* translators: %s: server IP address. */ __( 'This server\'s IP address (%s) is blacklisted.', 'sitefort' ), $ip ),
            __( 'Email sent from this server may be rejected or marked as spam.', 'sitefort' ),
            __( 'On shared hosting, another site on the same server can cause this.', 'sitefort' ),
            __( 'Contact the hosting provider to find the cause and request removal.', 'sitefort' ),
        ];
        return [
            'title'       => __( 'Server IP Address Blacklisted', 'sitefort' ),
            'description' => implode( ' ', $sentences ),
            'subject'     => $ip,
            'sources'     => implode( ', ', $sources ),
        ];
    }

    /** @return array<int,array{name:string,url:string}> One lookup link per source. */
    private static function links( array $proof ): array {
        $links = [];
        foreach ( $proof as $source => $value ) {
            // Older responses nest provider => URL under a source.
            foreach ( is_array( $value ) ? $value : [ '' => $value ] as $provider => $url ) {
                $name = self::sources( [ (string) $source ] )[0] ?? '';
                $name = $provider === '' ? $name : sprintf( '%s (%s)', $name, (string) $provider );
                if ( $name !== '' && is_string( $url ) && $url !== '' && ! isset( $links[ $name ] ) ) {
                    $links[ $name ] = [ 'name' => $name, 'url' => $url ];
                }
            }
        }
        return array_values( $links );
    }

    /** @return string[] Readable, de-duplicated source names. */
    private static function sources( array $raw ): array {
        $names = [];
        foreach ( $raw as $source ) {
            $source = trim( (string) $source );
            if ( $source === '' ) {
                continue;
            }
            $name = self::SOURCE_NAMES[ $source ] ?? ( strncmp( $source, 'SURBL', 5 ) === 0 ? 'SURBL' : $source );
            $names[ $name ] = $name;
        }
        return array_values( $names );
    }
}
