<?php

declare(strict_types=1);

namespace SiteFort\Includes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Read the installed WordPress package version and locale. */
final class WordPressCorePackage {

	private const MAX_METADATA_BYTES = 65536;

	/** @var array<string, array|null> Parsed metadata keyed by file hash. */
	private static $cache = [];

	/**
	 * Read version.php without executing it. Return null if its metadata is invalid.
	 *
	 * @return array{version:string,locale:string}|null
	 */
	public static function read(): ?array {
		$path = ABSPATH . 'wp-includes/version.php';
		clearstatcache( true, $path );
		$size = @filesize( $path );
		if ( false === $size || $size <= 0 || $size > self::MAX_METADATA_BYTES ) {
			return null;
		}
		$content = @file_get_contents( $path, false, null, 0, self::MAX_METADATA_BYTES + 1 );
		if ( ! is_string( $content ) || strlen( $content ) > self::MAX_METADATA_BYTES ) {
			return null;
		}
		$key = hash( 'sha256', $content );
		if ( ! array_key_exists( $key, self::$cache ) ) {
			// Cache only the current file contents.
			self::$cache = [ $key => self::parse( $content ) ];
		}
		return self::$cache[ $key ];
	}

	/** @return array{version:string,locale:string}|null */
	public static function parse( string $content ): ?array {
		if ( ! function_exists( 'token_get_all' ) ) {
			return null;
		}
		try {
			$tokens = token_get_all( $content, TOKEN_PARSE );
		} catch ( \ParseError $error ) {
			return null;
		}
		$tokens = array_values( array_filter( $tokens, static function ( $token ): bool {
			return ! is_array( $token ) || ! in_array( $token[0], [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ], true );
		} ) );
		$values = [];
		foreach ( $tokens as $index => $token ) {
			if ( ! is_array( $token ) || T_VARIABLE !== $token[0] || ! in_array( $token[1], [ '$wp_version', '$wp_local_package' ], true ) ) {
				continue;
			}
			$literal = $tokens[ $index + 2 ] ?? null;
			if ( array_key_exists( $token[1], $values )
				|| ( $tokens[ $index + 1 ] ?? null ) !== '='
				|| ! is_array( $literal ) || T_CONSTANT_ENCAPSED_STRING !== $literal[0]
				|| ( $tokens[ $index + 3 ] ?? null ) !== ';'
				|| ! preg_match( '/\A([\'"])([A-Za-z0-9._-]+)\1\z/', $literal[1], $match )
			) {
				return null;
			}
			$values[ $token[1] ] = $match[2];
		}
		$version = $values['$wp_version'] ?? '';
		$locale  = $values['$wp_local_package'] ?? 'en_US';
		if ( ! preg_match( '/\A[A-Za-z0-9._-]{1,32}\z/', $version )
			|| ! preg_match( '/\A[A-Za-z][A-Za-z0-9_]{1,19}\z/', $locale )
		) {
			return null;
		}
		return [ 'version' => $version, 'locale' => $locale ];
	}

	/** Check a saved version and locale against the installed package. */
	public static function matches( string $version, string $locale, string $slug = '' ): bool {
		$package = self::read();
		return null !== $package
			&& $version === $package['version']
			&& $locale === $package['locale']
			&& ( '' === $slug || 'wordpress' === $slug || 'wordpress-' . $locale === $slug );
	}
}
