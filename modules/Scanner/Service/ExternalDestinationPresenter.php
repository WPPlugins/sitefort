<?php

declare(strict_types=1);
namespace SiteFort\Modules\Scanner\Service;
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Card text for blacklisted external destinations found in posts and options. */
final class ExternalDestinationPresenter {
    private const HOST_SCOPES = [ 'exact_host', 'host_subtree' ];
    private const INJECTED = [ 'malware', 'malicious_redirect', 'command_and_control' ];

    /** @return array{title:string,description:string,subject:string,list_label:string,destinations:string[]} */
    public static function present( array $data ): array {
        $matches = array_values( array_filter( (array) ( $data['matches'] ?? [] ), 'is_array' ) );
        if ( ! $matches ) {
            // Findings from the hostname-only check carry domains without match details.
            foreach ( (array) ( $data['domains'] ?? [] ) as $domain ) {
                if ( is_string( $domain ) && $domain !== '' ) {
                    $matches[] = [ 'host' => $domain, 'match_scope' => 'exact_host' ];
                }
            }
        }
        $verified = [];
        $unverified = [];
        $destinations = [];
        $listed_urls = 0;
        foreach ( $matches as $match ) {
            if ( empty( $match['details_unknown'] ) && ( $match['verification'] ?? '' ) !== 'unverified' ) {
                $verified[] = $match;
            } else {
                $unverified[] = $match;
            }
            if ( ! empty( $match['details_unknown'] ) ) {
                continue;
            }
            $is_url = ! in_array( $match['match_scope'] ?? '', self::HOST_SCOPES, true );
            $url = is_string( $match['url'] ?? null ) ? $match['url'] : '';
            $host = (string) ( $match['host'] ?? '' );
            $listed_urls += $is_url ? 1 : 0;
            // A URL match whose exact URL could not be recovered still must not read as the whole domain.
            $destinations[] = $is_url ? ( $url !== '' ? $url : $host . '/…' ) : $host;
        }

        $basis = $verified ?: $unverified;
        $detailed = array_filter( $basis, static function ( array $match ): bool {
            return empty( $match['details_unknown'] );
        } );
        $count = max( 1, count( $detailed ) );
        if ( ! empty( $data['matches_truncated'] ) ) {
            $count = max( $count, (int) ( $data['domain_count'] ?? 0 ) );
        }
        $has_url = (bool) array_filter( $detailed, static function ( array $match ): bool {
            return ! in_array( $match['match_scope'] ?? '', self::HOST_SCOPES, true );
        } );
        $categories = array_values( array_unique( array_map( static function ( array $match ): string {
            return (string) ( $match['category'] ?? '' );
        }, $basis ) ) );
        $category = count( $categories ) === 1 ? (string) reset( $categories ) : '';
        $location = self::location( $data );

        $phrase = $verified ? self::phrase( $category, $has_url, $count ) : self::previous_phrase( $has_url, $count );
        $sentences = [];
        if ( $verified ) {
            $sentences[] = self::finding_sentence( $location['kind'], $has_url, $count );
            $sentences[] = self::category_sentence( $category );
            if ( $unverified ) {
                $sentences[] = __( 'Some links were blacklisted in an earlier scan and could not be rechecked.', 'sitefort' );
            }
            $sentences[] = self::action_sentence( $location['kind'], $categories, $count );
        } else {
            $sentences[] = _n( 'This link was blacklisted in an earlier scan, but its current status could not be verified.', 'These links were blacklisted in an earlier scan, but their current status could not be verified.', $count, 'sitefort' );
            $sentences[] = _n( 'Review the link, or run another scan to recheck it.', 'Review the links, or run another scan to recheck them.', $count, 'sitefort' );
        }

        return [
            'title'        => self::title( $phrase, $location ),
            'description'  => implode( ' ', $sentences ),
            'subject'      => self::subject( $location ),
            'list_label'   => self::list_label( count( $destinations ), $listed_urls ),
            'destinations' => $destinations,
        ];
    }

    /** @return array{kind:string,label:string} */
    private static function location( array $data ): array {
        if ( ( $data['entity_type'] ?? '' ) === 'option' ) {
            return [ 'kind' => 'option', 'label' => '' ];
        }
        $post_id = (int) ( $data['post_id'] ?? 0 );
        $post = $post_id > 0 && is_multisite() && ! empty( $data['blog_id'] ) ? get_blog_post( (int) $data['blog_id'], $post_id ) : null;
        $post_type = $post ? $post->post_type : ( $post_id > 0 ? get_post_type( $post_id ) : false );
        if ( ! is_string( $post_type ) || $post_type === '' ) {
            return [ 'kind' => 'content', 'label' => '' ];
        }
        if ( $post_type === 'post' || $post_type === 'page' ) {
            return [ 'kind' => $post_type, 'label' => '' ];
        }
        $object = get_post_type_object( $post_type );
        $label = $object && isset( $object->labels->singular_name ) ? trim( (string) $object->labels->singular_name ) : '';
        return $label !== '' ? [ 'kind' => 'type', 'label' => $label ] : [ 'kind' => 'content', 'label' => '' ];
    }

    private static function subject( array $location ): string {
        switch ( $location['kind'] ) {
            case 'post':
                return __( 'Post', 'sitefort' );
            case 'page':
                return __( 'Page', 'sitefort' );
            case 'type':
                return $location['label'];
            case 'option':
                return __( 'WordPress option', 'sitefort' );
            default:
                return __( 'Content', 'sitefort' );
        }
    }

    private static function title( string $phrase, array $location ): string {
        switch ( $location['kind'] ) {
            case 'post':
                return sprintf( /* translators: %s: blacklisted destination phrase, such as "Blacklisted Phishing Domain". */ __( '%s Detected in Post', 'sitefort' ), $phrase );
            case 'page':
                return sprintf( /* translators: %s: blacklisted destination phrase, such as "Blacklisted Phishing Domain". */ __( '%s Detected on Page', 'sitefort' ), $phrase );
            case 'type':
                return sprintf( /* translators: 1: blacklisted destination phrase, such as "Blacklisted Phishing Domain". 2: content type name, such as "Product". */ __( '%1$s Detected in %2$s', 'sitefort' ), $phrase, $location['label'] );
            case 'option':
                return sprintf( /* translators: %s: blacklisted destination phrase, such as "Blacklisted Phishing Domain". */ __( '%s Detected in WordPress Option', 'sitefort' ), $phrase );
            default:
                return sprintf( /* translators: %s: blacklisted destination phrase, such as "Blacklisted Phishing Domain". */ __( '%s Detected in Site Content', 'sitefort' ), $phrase );
        }
    }

    private static function phrase( string $category, bool $url, int $count ): string {
        switch ( $category ) {
            case 'malware':
                return $url ? _nx( 'Blacklisted Malicious URL', 'Blacklisted Malicious URLs', $count, 'finding title', 'sitefort' ) : _nx( 'Blacklisted Malicious Domain', 'Blacklisted Malicious Domains', $count, 'finding title', 'sitefort' );
            case 'malicious_redirect':
                return $url ? _nx( 'Blacklisted Malicious Redirect URL', 'Blacklisted Malicious Redirect URLs', $count, 'finding title', 'sitefort' ) : _nx( 'Blacklisted Malicious Redirect Domain', 'Blacklisted Malicious Redirect Domains', $count, 'finding title', 'sitefort' );
            case 'command_and_control':
                return $url ? _nx( 'Blacklisted Command-and-Control URL', 'Blacklisted Command-and-Control URLs', $count, 'finding title', 'sitefort' ) : _nx( 'Blacklisted Command-and-Control Domain', 'Blacklisted Command-and-Control Domains', $count, 'finding title', 'sitefort' );
            case 'compromised_site':
                return $url ? _nx( 'Blacklisted Compromised URL', 'Blacklisted Compromised URLs', $count, 'finding title', 'sitefort' ) : _nx( 'Blacklisted Compromised Domain', 'Blacklisted Compromised Domains', $count, 'finding title', 'sitefort' );
            case 'phishing':
                return $url ? _nx( 'Blacklisted Phishing URL', 'Blacklisted Phishing URLs', $count, 'finding title', 'sitefort' ) : _nx( 'Blacklisted Phishing Domain', 'Blacklisted Phishing Domains', $count, 'finding title', 'sitefort' );
            case 'scam':
                return $url ? _nx( 'Blacklisted Scam URL', 'Blacklisted Scam URLs', $count, 'finding title', 'sitefort' ) : _nx( 'Blacklisted Scam Domain', 'Blacklisted Scam Domains', $count, 'finding title', 'sitefort' );
            case 'spam':
                return $url ? _nx( 'Blacklisted Spam URL', 'Blacklisted Spam URLs', $count, 'finding title', 'sitefort' ) : _nx( 'Blacklisted Spam Domain', 'Blacklisted Spam Domains', $count, 'finding title', 'sitefort' );
            case 'potentially_unwanted':
                return $url ? _nx( 'Blacklisted Unwanted Software URL', 'Blacklisted Unwanted Software URLs', $count, 'finding title', 'sitefort' ) : _nx( 'Blacklisted Unwanted Software Domain', 'Blacklisted Unwanted Software Domains', $count, 'finding title', 'sitefort' );
            default:
                return $url ? _nx( 'Blacklisted URL', 'Blacklisted URLs', $count, 'finding title', 'sitefort' ) : _nx( 'Blacklisted Domain', 'Blacklisted Domains', $count, 'finding title', 'sitefort' );
        }
    }

    private static function previous_phrase( bool $url, int $count ): string {
        return $url ? _nx( 'Previously Blacklisted URL', 'Previously Blacklisted URLs', $count, 'finding title', 'sitefort' ) : _nx( 'Previously Blacklisted Domain', 'Previously Blacklisted Domains', $count, 'finding title', 'sitefort' );
    }

    private static function finding_sentence( string $kind, bool $url, int $count ): string {
        $kind = in_array( $kind, [ 'post', 'page', 'option' ], true ) ? $kind : 'content';
        switch ( $kind . ( $url ? ':url' : ':domain' ) ) {
            case 'post:url':
                return _n( 'This post links to a blacklisted URL.', 'This post links to blacklisted URLs.', $count, 'sitefort' );
            case 'post:domain':
                return _n( 'This post links to a blacklisted domain.', 'This post links to blacklisted domains.', $count, 'sitefort' );
            case 'page:url':
                return _n( 'This page links to a blacklisted URL.', 'This page links to blacklisted URLs.', $count, 'sitefort' );
            case 'page:domain':
                return _n( 'This page links to a blacklisted domain.', 'This page links to blacklisted domains.', $count, 'sitefort' );
            case 'option:url':
                return _n( 'This WordPress option contains a blacklisted URL.', 'This WordPress option contains blacklisted URLs.', $count, 'sitefort' );
            case 'option:domain':
                return _n( 'This WordPress option contains a blacklisted domain.', 'This WordPress option contains blacklisted domains.', $count, 'sitefort' );
            case 'content:url':
                return _n( 'This content links to a blacklisted URL.', 'This content links to blacklisted URLs.', $count, 'sitefort' );
            default:
                return _n( 'This content links to a blacklisted domain.', 'This content links to blacklisted domains.', $count, 'sitefort' );
        }
    }

    private static function category_sentence( string $category ): string {
        switch ( $category ) {
            case 'malware':
                return __( 'Malware sites deliver malicious software to visitors.', 'sitefort' );
            case 'malicious_redirect':
                return __( 'Malicious redirect domains send visitors to scams, malware, or other harmful pages.', 'sitefort' );
            case 'command_and_control':
                return __( 'Command-and-control servers direct malware and collect data stolen from infected systems.', 'sitefort' );
            case 'compromised_site':
                return __( 'Compromised sites are legitimate websites taken over by attackers and may serve malicious content.', 'sitefort' );
            case 'phishing':
                return __( 'Phishing sites imitate trusted services to collect sign-in credentials or payment details.', 'sitefort' );
            case 'scam':
                return __( 'Scam sites use deceptive offers or fake warnings to obtain money or personal information.', 'sitefort' );
            case 'spam':
                return __( 'Spam sites promote unwanted content, such as SEO spam and injected ads, and can harm search rankings and site reputation.', 'sitefort' );
            case 'potentially_unwanted':
                return __( 'Unwanted software sites distribute adware or bundled software that changes browser or device settings without clear consent.', 'sitefort' );
            default:
                return __( 'Links to blacklisted sites can expose visitors to harmful content and damage site reputation.', 'sitefort' );
        }
    }

    private static function action_sentence( string $kind, array $categories, int $count ): string {
        if ( $kind === 'option' ) {
            return _n( 'Review the option and the plugin or theme that uses it before removing the link.', 'Review the option and the plugin or theme that uses it before removing the links.', $count, 'sitefort' );
        }
        if ( array_intersect( $categories, self::INJECTED ) ) {
            return _n( 'Remove the link unless it was added intentionally. Unexpected links like this often indicate injected code.', 'Remove these links unless they were added intentionally. Unexpected links like these often indicate injected code.', $count, 'sitefort' );
        }
        if ( $categories === [ 'compromised_site' ] ) {
            return _n( 'Remove or disable the link until the site is cleaned and removed from the blacklist.', 'Remove or disable these links until the sites are cleaned and removed from the blacklist.', $count, 'sitefort' );
        }
        return _n( 'Remove or replace the link unless the linked site is known and trusted.', 'Remove or replace these links unless the linked sites are known and trusted.', $count, 'sitefort' );
    }

    private static function list_label( int $count, int $urls ): string {
        if ( $urls === 0 ) {
            return _n( 'Blacklisted Domain', 'Blacklisted Domains', $count, 'sitefort' );
        }
        return $urls === $count ? _n( 'Blacklisted URL', 'Blacklisted URLs', $count, 'sitefort' ) : __( 'Blacklisted Links', 'sitefort' );
    }
}
