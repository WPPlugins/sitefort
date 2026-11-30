<?php
declare(strict_types=1);
namespace SiteFort\Modules\Scanner\Security;
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Strict SFVC v2 verifier. No keys, timestamps or decisions from database columns are trusted. */
final class VerdictReceipt {
    private static $verified_signatures = [];
    public static function has_native_verifier(): bool {
        static $native = null;
        if ( $native === null ) {
            $native = function_exists( 'sodium_crypto_sign_verify_detached' ) && ( new \ReflectionFunction( 'sodium_crypto_sign_verify_detached' ) )->isInternal();
        }
        return $native;
    }
    public const POLICY = 1;
    public const CONTENT = 2;
    public const CONTEXT = 3;
    private const POLICY_FIELDS = [ 'site', 'scan_id', 'nonce', 'epoch', 'signature_version', 'mode', 'key_ids' ];
    private const FIELDS = [ 'hash', 'profile', 'type', 'slug', 'version', 'path', 'locale', 'epoch', 'signature_version', 'verdict', 'baseline', 'expected_hash', 'authority', 'integrity' ];

    public static function capabilities(): array { return [ 'versions' => [ 2 ], 'key_ids' => array_keys( HashCacheProof::bundled_keys() ) ]; }

    public static function packed_fields( array $values ): string {
        $bytes = '';
        foreach ( $values as $value ) {
            if ( ! is_string( $value ) || strpos( $value, "\0" ) !== false || strlen( $value ) > 2048 || ! preg_match( '//u', $value ) ) {
                throw new \InvalidArgumentException( 'Invalid receipt field' );
            }
            $bytes .= pack( 'n', strlen( $value ) ) . $value;
        }
        return $bytes;
    }

    public static function context( array $file ): array {
        $path = str_replace( '\\', '/', (string) ( $file['path'] ?? $file['file_path'] ?? '' ) );
        if ( $path === '' || $path[0] === '/' || strpos( $path, "\0" ) !== false || array_intersect( explode( '/', $path ), [ '', '.', '..' ] ) ) { throw new \InvalidArgumentException( 'Invalid file path' ); }
        $type = (string) ( $file['type'] ?? $file['file_type'] ?? 'other' );
        if ( ! in_array( $type, [ 'core', 'plugin', 'theme', 'uploads', 'other' ], true ) ) { throw new \InvalidArgumentException( 'Invalid component type' ); }
        $slug = (string) ( $file['slug'] ?? $file['component_slug'] ?? '' );
        $version = (string) ( $file['version'] ?? $file['component_version'] ?? '' );
        $locale = (string) ( $file['locale'] ?? $file['component_locale'] ?? '' );
        if ( $type === 'core' ) {
            if ( strpos( $slug, 'wordpress-' ) === 0 ) {
                $slug_locale = substr( $slug, 10 );
                if ( $locale !== '' && $locale !== $slug_locale ) { throw new \InvalidArgumentException( 'Conflicting locale' ); }
                $locale = $slug_locale;
            }
            if ( ! preg_match( '/\A[A-Za-z][A-Za-z0-9_]{1,19}\z/', $locale ) || $version === '' ) { throw new \InvalidArgumentException( 'Unresolved core package' ); }
            $slug = 'wordpress';
        } elseif ( in_array( $type, [ 'plugin', 'theme' ], true ) && ( $slug === '' || $version === '' ) ) {
            throw new \InvalidArgumentException( 'Unresolved component' );
        } else { $locale = ''; }
        $hash = (string) ( $file['hash'] ?? $file['file_hash'] ?? '' );
        if ( ! preg_match( '/\A[a-f0-9]{64}\z/', $hash ) ) { throw new \InvalidArgumentException( 'Invalid file hash' ); }
        return [ 'hash' => $hash, 'profile' => basename( $path ) === 'wp-config.php' ? 'wp-config-redacted-v1' : 'raw-sha256', 'type' => $type, 'slug' => $slug, 'version' => $version, 'path' => $path, 'locale' => $locale ];
    }

    public static function cache_key( array $context, string $epoch, int $scope = self::CONTEXT ): string {
        $names = $scope === self::CONTENT ? [ 'hash', 'profile' ] : array_slice( self::FIELDS, 0, 7 );
        $values = [ (string) $scope ];
        foreach ( $names as $name ) { $values[] = $context[ $name ]; }
        $values[] = $epoch;
        return hash( 'sha256', self::packed_fields( $values ) );
    }

    /** Null means a cache miss. Pass $check_signature = false only for sealed cache rows. */
    public static function verify( string $encoded, ?int $now = null, ?array $keys = null, bool $check_time = true, bool $check_signature = true ): ?array {
        try {
            if ( strlen( $encoded ) > 5500 ) { return null; }
            $raw = base64_decode( $encoded, true );
            if ( ! is_string( $raw ) || strlen( $raw ) < 79 || strlen( $raw ) > 4096 || substr( $raw, 0, 5 ) !== "SFVC\x02" ) { return null; }
            $scope = ord( $raw[5] ); $key_id = ord( $raw[6] );
            $keys = $keys ?? HashCacheProof::bundled_keys();
            if ( ! in_array( $scope, [ 1, 2, 3 ], true ) || ! isset( $keys[ $key_id ] ) || ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) { return null; }
            $public = base64_decode( $keys[ $key_id ], true );
            if ( ! is_string( $public ) || strlen( $public ) !== 32 ) { return null; }
            $times = unpack( 'Nissued/Nexpires', substr( $raw, 7, 8 ) );
            $offset = 15; $values = [];
            foreach ( $scope === self::POLICY ? self::POLICY_FIELDS : self::FIELDS as $name ) {
                if ( $offset + 2 > strlen( $raw ) - 64 ) { return null; }
                $size = unpack( 'nsize', substr( $raw, $offset, 2 ) )['size']; $offset += 2;
                if ( $size > 2048 || $offset + $size > strlen( $raw ) - 64 ) { return null; }
                $value = substr( $raw, $offset, $size ); $offset += $size;
                self::packed_fields( [ $value ] );
                $values[ $name ] = $value;
            }
            if ( $offset !== strlen( $raw ) - 64 || $values['epoch'] === '' || strlen( $values['epoch'] ) > 192 ) { return null; }
            $ttl = 900;
            if ( $scope === self::POLICY ) {
                if ( ! preg_match( '/\A[a-f0-9]{64}\z/', $values['site'] ) || ! preg_match( '/\A[a-f0-9]{64}\z/', $values['nonce'] ) || ! preg_match( '/\A[A-Za-z0-9_-]{8,64}\z/', $values['scan_id'] ) || ! in_array( $values['mode'], [ 'off', 'shadow', 'enforce' ], true ) || ! preg_match( '/\A\d{1,3}(,\d{1,3}){0,7}\z/', $values['key_ids'] ) || in_array( $values['signature_version'], [ '', 'unknown', '0.0.0' ], true ) ) { return null; }
            } else {
                $context = self::context( $values );
                foreach ( $context as $name => $value ) { if ( $values[ $name ] !== $value ) { return null; } }
                if ( ! in_array( $values['verdict'], [ 'safe', 'verified' ], true ) || ! in_array( $values['baseline'], [ 'exact', 'absent', 'untrusted', 'none', 'unlisted', 'unavailable' ], true ) || ! in_array( $values['authority'], [ '', 'REPO', 'MANUAL', 'CROWD' ], true ) || ! in_array( $values['integrity'], [ 'matched', 'unassessed', 'not_applicable' ], true ) ) { return null; }
                if ( $values['expected_hash'] !== '' && ! preg_match( '/\A[a-f0-9]{64}\z/', $values['expected_hash'] ) ) { return null; }
                if ( $values['verdict'] === 'safe' && in_array( $values['signature_version'], [ '', 'unknown', '0.0.0' ], true ) ) { return null; }
                if ( $values['verdict'] === 'verified' && $values['signature_version'] !== '' ) { return null; }
                if ( $values['baseline'] === 'exact' && ( $values['hash'] !== $values['expected_hash'] || $values['integrity'] !== 'matched' || $values['authority'] === '' ) ) { return null; }
                if ( $values['integrity'] === 'matched' && $values['baseline'] !== 'exact' ) { return null; }
                // Unlisted and unavailable baselines apply only to uncompared package files.
                if ( in_array( $values['baseline'], [ 'unlisted', 'unavailable' ], true ) && ( ! in_array( $values['type'], [ 'core', 'plugin', 'theme' ], true ) || $values['integrity'] !== 'unassessed' || $values['expected_hash'] !== '' ) ) { return null; }
                // Signature version and epoch keep SAFE and VERIFIED fresh; the lifetime bounds a missed revocation.
                $ttl = 2592000;
                if ( $scope === self::CONTEXT && in_array( $values['baseline'], [ 'absent', 'untrusted' ], true ) ) { $ttl = min( $ttl, 86400 ); }
            }
            $now = $now ?? time();
            if ( $times['issued'] <= 0 || $times['expires'] <= $times['issued'] || $times['expires'] - $times['issued'] > $ttl || ( $check_time && ( $times['issued'] > $now + 300 || $times['expires'] <= $now ) ) ) { return null; }
            if ( $check_signature ) {
                $signature_key = hash( 'sha256', $public . $raw );
                if ( ! isset( self::$verified_signatures[ $signature_key ] ) ) {
                    if ( ! sodium_crypto_sign_verify_detached( substr( $raw, -64 ), substr( $raw, 0, -64 ), $public ) ) { return null; }
                    if ( count( self::$verified_signatures ) >= 1024 ) { self::$verified_signatures = []; }
                    self::$verified_signatures[ $signature_key ] = true;
                }
            }
            return $values + [ 'scope' => $scope, 'key_id' => $key_id, 'issued_at' => $times['issued'], 'expires_at' => $times['expires'] ];
        } catch ( \Throwable $error ) { return null; }
    }

    /** True when a hash-check result carries signed proof that this file is byte-identical to its official release copy. */
    public static function proves_official_copy( array $file, array $result ): bool {
        $receipt = is_string( $result['context_receipt'] ?? null ) ? self::verify( $result['context_receipt'] ) : null;
        // Crowd consensus can be reached by a widespread infection, so only WordPress.org or an operator vouches.
        if ( ! $receipt || $receipt['scope'] !== self::CONTEXT || $receipt['baseline'] !== 'exact' || ! in_array( $receipt['authority'], [ 'REPO', 'MANUAL' ], true ) ) { return false; }
        try { $context = self::context( $file ); } catch ( \Throwable $e ) { return false; }
        foreach ( $context as $name => $value ) { if ( $receipt[ $name ] !== $value ) { return false; } }
        return true;
    }
}
