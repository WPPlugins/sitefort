<?php

declare(strict_types=1);
namespace SiteFort\Modules\Scanner\Service;
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Canonical URLs and scoped hashes for the v2 lookup protocol.
 *
 * canonical_url(), digest() and candidates() must stay byte-identical to the Intel
 * canonicalizer (shared destinations-v2 vectors). Extraction first resolves each reference
 * the way a browser does, so the hashed destination is the one a visitor reaches.
 */
final class DestinationProtocol {
    public const VERSION = 2;
    public const MAX_URL_BYTES = 4096;
    public const MAX_CANDIDATES = 64;
    // Raw bytes read after a reference start; fits a maximum-length URL with escapes.
    public const SCAN_WINDOW = 2 * self::MAX_URL_BYTES + 128;
    // Chunked callers must re-read this much of the previous chunk.
    public const CHUNK_OVERLAP = self::SCAN_WINDOW + 256;
    // Suffix for destinations checked at origin level only. Canonical URLs never contain '#'.
    public const ORIGIN_ONLY = '#origin';
    // This PHP build cannot normalize a destination that Intel could list.
    public const E_UNAVAILABLE = 1;
    private const UNRESERVED = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';
    // A scheme (browsers drop tabs/newlines; the colon may be an entity) or a scheme-relative "//".
    private const START = '~(?<![a-z0-9+.\-])h[\t\n\r]*t[\t\n\r]*t[\t\n\r]*p[\t\n\r]*(?:s[\t\n\r]*)?(?::|&#0*58;|&#x0*3a;|&colon;)[\t\n\r]*[/\\\\][\t\n\r/\\\\]*|(?<![a-z0-9:/\\\\])[/\\\\][/\\\\]~i';
    private const ENTITY_QUOTES = [ '&quot;', '&#34;', '&#034;', '&#x22;', '&#39;', '&#039;', '&#x27;', '&apos;', '\\u0022', '\\u0027' ];

    private static function in_network( string $value, string $network ): bool {
        list( $address, $bits ) = explode( '/', $network );
        $raw = inet_pton( $value );
        $base = inet_pton( $address );
        if ( strlen( $raw ) !== strlen( $base ) ) { return false; }
        $bytes = intdiv( (int) $bits, 8 );
        $rest = (int) $bits % 8;
        return substr( $raw, 0, $bytes ) === substr( $base, 0, $bytes ) && ( $rest === 0 || ( ord( $raw[$bytes] ) & ( 255 << ( 8 - $rest ) ) ) === ( ord( $base[$bytes] ) & ( 255 << ( 8 - $rest ) ) ) );
    }

    public static function normalize_host( string $host ): string {
        $host = strtolower( substr( $host, -1 ) === '.' ? substr( $host, 0, -1 ) : $host );
        if ( function_exists( 'idn_to_ascii' ) ) {
            $info = [];
            $host = idn_to_ascii( $host, IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_USE_STD3_RULES, INTL_IDNA_VARIANT_UTS46, $info );
            if ( ! is_string( $host ) || ! empty( $info['errors'] ) ) { return ''; }
            $host = strtolower( substr( $host, -1 ) === '.' ? substr( $host, 0, -1 ) : $host );
        } elseif ( preg_match( '/[^\x00-\x7f]/', $host ) ) {
            return '';
        }
        if ( strlen( $host ) > 253 || strpos( $host, '.' ) === false || count( explode( '.', $host ) ) > 20 || filter_var( $host, FILTER_VALIDATE_IP ) ) {
            return '';
        }
        if ( ! preg_match( '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $host ) || ctype_digit( substr( $host, strrpos( $host, '.' ) + 1 ) ) ) {
            return '';
        }
        return $host;
    }

    public static function host( string $value ): string {
        $value = trim( $value, '[]' );
        if ( filter_var( $value, FILTER_VALIDATE_IP ) ) {
            $ipv6 = strpos( $value, ':' ) !== false;
            $excluded = $ipv6 ? [ '2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20' ] : [ '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3' ];
            if ( $ipv6 && ! self::in_network( $value, '2000::/3' ) ) { throw new \InvalidArgumentException( 'Non-public IP destination.' ); }
            foreach ( $excluded as $network ) { if ( self::in_network( $value, $network ) ) { throw new \InvalidArgumentException( 'Non-public IP destination.' ); } }
            return strtolower( inet_ntop( inet_pton( $value ) ) );
        }
        if ( preg_match( '/[^\x00-\x7f]/', $value ) && ! function_exists( 'idn_to_ascii' ) ) {
            // The Requests Punycode encoder does not implement UTS46.
            throw new \InvalidArgumentException( 'UTS46 normalization is unavailable.', self::E_UNAVAILABLE ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Internal error code; never rendered.
        }
        $host = self::normalize_host( $value );
        if ( $host === '' ) { throw new \InvalidArgumentException( 'Invalid hostname.' ); }
        return $host;
    }

    private static function escape( string $value, string $safe ): string {
        if ( preg_match( '/%(?![0-9a-fA-F]{2})/', $value ) ) { throw new \InvalidArgumentException( 'Malformed percent escape.' ); }
        $out = '';
        for ( $i = 0, $length = strlen( $value ); $i < $length; $i++ ) {
            $char = $value[$i];
            if ( $char === '%' ) {
                $code = hexdec( substr( $value, $i + 1, 2 ) );
                $out .= strpos( self::UNRESERVED, chr( $code ) ) !== false ? chr( $code ) : sprintf( '%%%02X', $code );
                $i += 2;
            } else {
                $out .= strpos( $safe, $char ) !== false ? $char : sprintf( '%%%02X', ord( $char ) );
            }
        }
        return $out;
    }

    public static function canonical_url( string $value ): string {
        if ( $value === '' || strlen( $value ) > self::MAX_URL_BYTES || preg_match( '/[\x00-\x1f\x7f\\\\]/', $value ) ) {
            throw new \InvalidArgumentException( 'Invalid or overlong HTTP(S) destination.' );
        }
        if ( substr( $value, 0, 2 ) === '//' ) { $value = 'https:' . $value; }
        $parts = wp_parse_url( $value );
        if ( ! is_array( $parts ) || empty( $parts['host'] ) || ! in_array( strtolower( $parts['scheme'] ?? '' ), [ 'http', 'https' ], true ) ) {
            throw new \InvalidArgumentException( 'HTTP(S) URL required.' );
        }
        $scheme = strtolower( $parts['scheme'] );
        $host = self::host( $parts['host'] );
        $authority = strpos( $host, ':' ) === false ? $host : '[' . $host . ']';
        if ( isset( $parts['port'] ) ) {
            $port = (int) $parts['port'];
            if ( $port < 1 || $port > 65535 ) { throw new \InvalidArgumentException( 'Invalid port.' ); }
            if ( $port !== ( $scheme === 'https' ? 443 : 80 ) ) { $authority .= ':' . $port; }
        }
        $path = self::escape( (string) ( $parts['path'] ?? '/' ) ?: '/', self::UNRESERVED . "/:@!$&'()*+,;=" );
        $segments = [];
        foreach ( explode( '/', $path ) as $part ) {
            if ( $part === '.' ) { continue; }
            if ( $part === '..' ) {
                if ( count( $segments ) > 1 ) { array_pop( $segments ); }
            } else { $segments[] = $part; }
        }
        if ( substr( $path, -2 ) === '/.' || substr( $path, -3 ) === '/..' ) { $segments[] = ''; }
        $path = implode( '/', $segments ) ?: '/';
        $has_query = strpos( explode( '#', $value, 2 )[0], '?' ) !== false;
        $query = self::escape( (string) ( $parts['query'] ?? '' ), self::UNRESERVED . "/?:@!$&'()*+,;=" );
        return $scheme . '://' . $authority . $path . ( $has_query ? '?' . $query : '' );
    }

    public static function digest( string $scope, string $expression ): string {
        return hash( 'sha256', "securewp-reputation\0v2\0" . $scope . "\0" . $expression );
    }

    /** @return array<string,string> Expression hash => match scope. Origin-only checks skip the URL scopes. */
    public static function candidates( string $value, bool $origin_only = false ): array {
        $canonical = self::canonical_url( $value );
        $parts = wp_parse_url( $canonical );
        $items = $origin_only ? [] : [ [ 'exact_url', $canonical ], [ 'exact_path', explode( '?', $canonical, 2 )[0] ] ];
        $host = trim( $parts['host'], '[]' );
        if ( ! filter_var( $host, FILTER_VALIDATE_IP ) ) {
            $items[] = [ 'exact_host', $host ];
            $labels = explode( '.', $host );
            for ( $i = 0, $last = count( $labels ) - 1; $i < $last; $i++ ) { $items[] = [ 'host_subtree', implode( '.', array_slice( $labels, $i ) ) ]; }
        }
        $authority = strpos( $host, ':' ) === false ? $host : '[' . $host . ']';
        if ( isset( $parts['port'] ) ) { $authority .= ':' . $parts['port']; }
        $base = $parts['scheme'] . '://' . $authority;
        $items[] = [ 'path_prefix', $base . '/' ];
        for ( $i = 1, $length = $origin_only ? 0 : strlen( $parts['path'] ); $i < $length; $i++ ) {
            if ( $parts['path'][$i] === '/' ) {
                $items[] = [ 'path_prefix', $base . substr( $parts['path'], 0, $i + 1 ) ];
                if ( count( $items ) > self::MAX_CANDIDATES ) { throw new \InvalidArgumentException( 'Destination expression budget exceeded.' ); }
            }
        }
        $result = [];
        foreach ( $items as $item ) { $result[ self::digest( $item[0], $item[1] ) ] = $item[0]; }
        if ( count( $result ) > self::MAX_CANDIDATES ) { throw new \InvalidArgumentException( 'Destination expression budget exceeded.' ); }
        return $result;
    }

    /**
     * Resolve an absolute or scheme-relative http(s) reference as the WHATWG URL parser does.
     *
     * @return array{origin:string,path:string}|null
     */
    public static function browser_url( string $value, string $base_scheme = 'https' ): ?array {
        $value = str_replace( [ "\t", "\n", "\r" ], '', trim( $value, "\x00..\x20" ) );
        if ( preg_match( '~^(https?):[/\\\\]+~i', $value, $prefix ) ) {
            $scheme = strtolower( $prefix[1] );
        } elseif ( preg_match( '~^[/\\\\]{2,}~', $value, $prefix ) ) {
            $scheme = $base_scheme === 'http' ? 'http' : 'https';
        } else {
            return null;
        }
        // Special schemes treat any run of slashes or backslashes as the authority separator.
        $rest = substr( $value, strlen( $prefix[0] ) );
        $authority_length = strcspn( $rest, '/\\?#' );
        $authority = substr( $rest, 0, $authority_length );
        $rest = substr( $rest, $authority_length );
        $at = strrpos( $authority, '@' );
        if ( $at !== false ) { $authority = substr( $authority, $at + 1 ); }
        if ( ! preg_match( '/^(\[[^\]]*\]|[^:\[\]]*)(?::([0-9]*))?$/D', $authority, $parts ) || $parts[1] === '' ) { return null; }
        $host = $parts[1];
        if ( $host[0] !== '[' ) {
            $host = rawurldecode( $host );
            if ( preg_match( '~[\x00-\x20#%/:<>?@\[\\\\\]^|]~', $host ) ) { return null; }
            $ipv4 = self::ipv4( $host );
            if ( $ipv4 === false ) { return null; }
            $host = $ipv4 ?? $host;
        }
        $port = $parts[2] ?? '';
        $rest = explode( '#', $rest, 2 )[0];
        $query_at = strpos( $rest, '?' );
        $path = str_replace( '\\', '/', $query_at === false ? $rest : substr( $rest, 0, $query_at ) );
        $query = $query_at === false ? '' : str_replace( '\\', '%5C', substr( $rest, $query_at ) );
        return [ 'origin' => $scheme . '://' . $host . ( $port !== '' ? ':' . $port : '' ), 'path' => ( $path === '' ? '/' : $path ) . $query ];
    }

    /**
     * WHATWG IPv4 parsing for hosts ending in a number (decimal, octal, hex or shortened forms).
     *
     * @return string|false|null Dotted address, false when the browser rejects the host, null for a hostname.
     */
    private static function ipv4( string $host ) {
        $parts = explode( '.', $host );
        if ( count( $parts ) > 1 && end( $parts ) === '' ) { array_pop( $parts ); }
        if ( ! preg_match( '/^(?:[0-9]+|0x[0-9a-f]*)$/Di', (string) end( $parts ) ) ) { return null; }
        if ( count( $parts ) > 4 ) { return false; }
        $numbers = [];
        foreach ( $parts as $part ) {
            if ( preg_match( '/^0x([0-9a-f]*)$/Di', $part, $hex ) ) {
                $digits = ltrim( $hex[1], '0' );
                $number = strlen( $digits ) > 8 ? -1 : (int) hexdec( $digits ?: '0' );
            } elseif ( preg_match( '/^0[0-7]+$/D', $part ) ) {
                $digits = ltrim( $part, '0' );
                $number = strlen( $digits ) > 11 ? -1 : (int) octdec( $digits );
            } elseif ( ctype_digit( $part ) ) {
                $digits = ltrim( $part, '0' );
                $number = strlen( $digits ) > 10 ? -1 : (int) $digits;
            } else {
                return false;
            }
            if ( $number < 0 || $number > 0xFFFFFFFF ) { return false; }
            $numbers[] = $number;
        }
        $last = array_pop( $numbers );
        if ( $last >= 256 ** ( 4 - count( $numbers ) ) ) { return false; }
        foreach ( $numbers as $index => $number ) {
            if ( $number > 255 ) { return false; }
            $last += $number * 256 ** ( 3 - $index );
        }
        return long2ip( $last );
    }

    /**
     * Destination identity and expression hashes for a reference, or null when it is not an
     * http(s) destination Intel can list. A reference whose path or query cannot be
     * canonicalized is still checked at origin level.
     *
     * @return array{0:string,1:array<string,string>}|null
     */
    public static function destination( string $value, string $base_scheme = 'https' ): ?array {
        $url = self::browser_url( $value, $base_scheme );
        if ( $url === null ) { return null; }
        try {
            $canonical = self::canonical_url( $url['origin'] . $url['path'] );
            return [ $canonical, self::candidates( $canonical ) ];
        } catch ( \InvalidArgumentException $error ) {
            if ( $error->getCode() === self::E_UNAVAILABLE ) { throw $error; }
        }
        try {
            $origin = self::canonical_url( $url['origin'] . '/' );
            return [ $origin . self::ORIGIN_ONLY, self::candidates( $origin, true ) ];
        } catch ( \InvalidArgumentException $error ) {
            if ( $error->getCode() === self::E_UNAVAILABLE ) { throw $error; }
            return null;
        }
    }

    /** JSON/JS string escapes (repeated per serialization level), then HTML entities. */
    private static function decode( string $value ): string {
        for ( $level = 0; $level < 4 && preg_match( '~\\\\(?:/|u[0-9a-f]{4})~i', $value ); $level++ ) {
            $value = (string) preg_replace_callback( '~\\\\(?:u([0-9a-fA-F]{4})|(.))~s', static function ( array $match ): string {
                if ( ( $match[1] ?? '' ) !== '' ) { return (string) json_decode( '"\\u' . $match[1] . '"' ); }
                return [ 'n' => "\n", 't' => "\t", 'r' => "\r", 'b' => "\x08", 'f' => "\f" ][ $match[2] ] ?? $match[2];
            }, $value );
        }
        return html_entity_decode( $value, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
    }

    /** @return array{0:string,1:string} Context kind and, for quotes, the closing token. */
    private static function context( string $text, int $start ): array {
        $i = $start;
        while ( $i > 0 && strpos( " \t\n\r\f", $text[ $i - 1 ] ) !== false ) { $i--; }
        $before = strtolower( substr( $text, max( 0, $i - 8 ), min( $i, 8 ) ) );
        foreach ( self::ENTITY_QUOTES as $token ) {
            if ( substr( $before, -strlen( $token ) ) === $token ) { return [ 'quote', $token ]; }
        }
        $last = substr( $before, -1 );
        if ( $last === '"' || $last === "'" || $last === '`' ) {
            // An escaped quote (\" in JSON) closes with the same escape sequence.
            $from = max( 0, $i - 65 );
            $escapes = strspn( strrev( substr( $text, $from, $i - 1 - $from ) ), '\\' );
            return [ 'quote', str_repeat( '\\', $escapes ) . $last ];
        }
        if ( substr( $before, -4 ) === 'url(' ) { return [ 'css', '' ]; }
        return [ $last === '=' ? 'attribute' : 'text', '' ];
    }

    /** Trailing punctuation ends a URL in prose, as when WordPress auto-links text. */
    private static function trim_prose( string $value ): string {
        $pairs = [ ')' => '(', ']' => '[', '}' => '{' ];
        while ( $value !== '' ) {
            $last = substr( $value, -1 );
            if ( strpos( ".,;:!?'*", $last ) === false && ! ( isset( $pairs[ $last ] ) && substr_count( $value, $last ) > substr_count( $value, $pairs[ $last ] ) ) ) {
                break;
            }
            $value = substr( $value, 0, -1 );
        }
        return $value;
    }

    /** @return array{0:int,1:string}|null Value end offset and raw value; null while it may continue in the next chunk. */
    private static function bounds( string $text, int $start, bool $final ): ?array {
        [ $kind, $token ] = self::context( $text, $start );
        $available = strlen( $text ) - $start;
        $window = min( $available, self::SCAN_WINDOW );
        $open = ! $final && $window === $available;
        if ( $kind === 'quote' ) {
            $length = strlen( $token ) === 1 ? strcspn( $text, $token, $start, $window ) : stripos( substr( $text, $start, $window ), $token );
            if ( $length !== false && $length < $window ) {
                $close = $start + $length;
                $value = substr( $text, $start, $close - $start );
                if ( strlen( $token ) === 1 ) { $value = rtrim( $value, '\\' ); }
                // Tabs and newlines are dropped by the URL parser; other whitespace separates list values such as srcset.
                return [ $close, substr( $value, 0, strcspn( $value, " \f\v" ) ) ];
            }
            if ( $open ) { return null; }
            $kind = 'text';
        }
        $stops = [ 'css' => ")\"' \t\n\r\f", 'attribute' => " \t\n\r\f>\"'`", 'text' => " \t\n\r\f<>\"`" ][ $kind ];
        $length = strcspn( $text, $stops, $start, $window );
        if ( $open && $length === $window ) { return null; }
        $value = substr( $text, $start, $length );
        return [ $start + $length, $kind === 'text' ? self::trim_prose( $value ) : $value ];
    }

    /**
     * Destinations referenced in stored content, found in one linear pass.
     *
     * For chunked input, $ignore_before is the re-read overlap (at least CHUNK_OVERLAP bytes):
     * values the previous chunk already reported are skipped. Unless $final, a value that may
     * continue past the chunk is left for the next chunk.
     *
     * @return array{urls:array<string,array<string,string>>,unsupported:int} Identity => candidates.
     */
    public static function extract( string $text, bool $final = true, int $ignore_before = 0, string $base_scheme = 'https' ): array {
        if ( false === preg_match_all( self::START, $text, $starts, PREG_OFFSET_CAPTURE ) ) {
            return [ 'urls' => [], 'unsupported' => 1 ];
        }
        $urls = [];
        $unsupported = 0;
        foreach ( $starts[0] as $match ) {
            $start = $match[1];
            $bounds = self::bounds( $text, $start, $final );
            if ( $bounds === null || $start < $ignore_before - self::SCAN_WINDOW || $bounds[0] < $ignore_before ) { continue; }
            try {
                $destination = self::destination( self::decode( $bounds[1] ), $base_scheme );
            } catch ( \InvalidArgumentException $error ) {
                $unsupported++;
                continue;
            }
            if ( $destination !== null ) { $urls[ $destination[0] ] = $destination[1]; }
        }
        return [ 'urls' => $urls, 'unsupported' => $unsupported ];
    }
}
