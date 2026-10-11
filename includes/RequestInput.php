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
