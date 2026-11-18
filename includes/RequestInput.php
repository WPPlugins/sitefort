<?php

declare(strict_types=1);

namespace SiteFort\Includes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Request readers backed by the superglobals.
 *
 * filter_input() reads the SAPI's own copy of the request, which several SAPIs
 * leave unpopulated. WordPress slashes $_GET, $_POST and $_COOKIE, so those are
 * unslashed here to match what filter_input() returned.
 */
final class RequestInput {

	// Pantheon forwards wp-[A-Za-z0-9_]+ cookies to PHP: no further hyphens.
	public const COOKIE_PREFIX = 'wp-sitefort_';

	/**
	 * Remove control bytes without altering URL, token or path characters.
	 *
	 * @param mixed $value
	 */
	public static function without_controls( $value ): string {
		if ( ! is_scalar( $value ) ) {
			return '';
		}
		return preg_replace( '/[\x00-\x1F\x7F]/', '', (string) $value ) ?? '';
	}

	/**
	 * Decode JSON without stripping paths, URLs or multiline setting values.
	 *
	 * @return array<mixed>|null
	 */
	public static function json_array( string $raw ): ?array {
		$decoded = json_decode( $raw, true );
		return is_array( $decoded ) ? self::sanitize_json_value( $decoded ) : null;
	}

	/**
	 * Accept a JSON array, scalar list or comma/newline-delimited text.
	 *
	 * @param mixed $input
	 * @return string[]
	 */
	public static function delimited_list( $input ): array {
		if ( is_string( $input ) ) {
			$decoded = json_decode( $input, true );
			if ( is_array( $decoded ) ) {
				$input = $decoded;
			}
		}

		$flat = [];
		if ( is_array( $input ) ) {
			foreach ( $input as $item ) {
				foreach ( is_array( $item ) ? $item : [ $item ] as $value ) {
					if ( is_scalar( $value ) ) {
						$flat[] = (string) $value;
					}
				}
			}
		} elseif ( is_scalar( $input ) ) {
			$flat[] = (string) $input;
		}

		$items = [];
		foreach ( $flat as $value ) {
			foreach ( preg_split( '/[\r\n,]+/', $value, -1, PREG_SPLIT_NO_EMPTY ) ?: [] as $part ) {
				$part = trim( $part );
				if ( $part !== '' ) {
					$items[] = $part;
				}
			}
		}
		return $items;
	}

	/**
	 * @param mixed $value
	 * @return mixed
	 */
	private static function sanitize_json_value( $value ) {
		if ( is_array( $value ) ) {
			$sanitized = [];
			foreach ( $value as $key => $item ) {
				$clean_key = is_int( $key ) ? $key : (string) preg_replace(
					'/[\x00-\x1F\x7F]/', '', sanitize_text_field( wp_check_invalid_utf8( (string) $key ) )
				);
				if ( ! is_int( $key ) && '' === $clean_key ) {
					continue;
				}
				$sanitized[ $clean_key ] = self::sanitize_json_value( $item );
			}
			return $sanitized;
		}
		if ( is_string( $value ) ) {
			return str_replace( "\0", '', wp_check_invalid_utf8( $value ) );
		}
		return is_scalar( $value ) || null === $value ? $value : null;
	}

	public static function has( int $type, string $key ): bool {
		$source = self::source( $type );

		return $source !== null && array_key_exists( $key, $source );
	}

	/**
	 * Unslashed scalar, or null when absent or not a scalar.
	 */
	public static function scalar( int $type, string $key ): ?string {
		$source = self::source( $type );
		if ( $source === null || ! isset( $source[ $key ] ) || ! is_scalar( $source[ $key ] ) ) {
			return null;
		}

		return (string) wp_unslash( $source[ $key ] );
	}

	/**
	 * Unslashed list of scalars, or null when absent or not an array.
	 *
	 * @return array<int|string,string>|null
	 */
	public static function scalar_list( int $type, string $key ): ?array {
		$source = self::source( $type );
		if ( $source === null || ! isset( $source[ $key ] ) || ! is_array( $source[ $key ] ) ) {
			return null;
		}

		$values = [];
		foreach ( wp_unslash( $source[ $key ] ) as $index => $entry ) {
			if ( is_scalar( $entry ) ) {
				$values[ $index ] = (string) $entry;
			}
		}

		return $values;
	}

	/**
	 * @return array<string,mixed>|null
	 */
	private static function source( int $type ): ?array {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
		switch ( $type ) {
			case INPUT_GET:
				return $_GET;
			case INPUT_POST:
				return $_POST;
			case INPUT_COOKIE:
				return $_COOKIE;
		}
		// phpcs:enable

		return null;
	}
}
