<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** RFC 6238 TOTP with RFC 4648 base32. */
class TOTPProvider {

	/** Associated-data context binding a stored TOTP secret to the 2FA slot. */
	public const SECRET_CONTEXT = 'sitefort_2fa:totp';

	private const TIME_STEP = 30;

	private const CODE_DIGITS = 6;

	private const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	public static function generate_secret(): string {
		$secret = random_bytes( 20 );
		return self::base32_encode( $secret );
	}

	public static function generate_otp_url( string $secret, \WP_User $user ): string {
		$site_name = \SiteFort\Includes\SiteIdentity::installation_name();
		$email     = $user->user_email;

		$label  = rawurlencode( $site_name ) . ':' . rawurlencode( $email );
		$params = http_build_query( [
			'secret'    => $secret,
			'issuer'    => $site_name,
			'algorithm' => 'SHA1',
			'digits'    => (string) self::CODE_DIGITS,
			'period'    => (string) self::TIME_STEP,
		], '', '&', PHP_QUERY_RFC3986 );

		return 'otpauth://totp/' . $label . '?' . $params;
	}

	/** Provisioning QR code as an SVG data URI, safe to use as an <img> source; empty when rendering fails. */
	public static function qr_data_uri( string $secret, \WP_User $user ): string {
		try {
			$options = new \SiteFort\Vendor\chillerlan\QRCode\QROptions( [
				'outputType'    => \SiteFort\Vendor\chillerlan\QRCode\QRCode::OUTPUT_MARKUP_SVG,
				'cssClass'      => '',
				'addQuietzone'  => true,
				'quietzoneSize' => 2,
				'svgDefs'       => '',
			] );

			return ( new \SiteFort\Vendor\chillerlan\QRCode\QRCode( $options ) )->render( self::generate_otp_url( $secret, $user ) );
		} catch ( \Throwable $e ) {
			return '';
		}
	}

	public static function verify_code( string $secret, string $code, int $window = 1 ): bool {
		return self::verify_code_with_step( $secret, $code, $window ) !== false;
	}

	/** @return int|false */
	public static function verify_code_with_step( string $secret, string $code, int $window = 1 ) {
		$code = trim( $code );
		if ( ! preg_match( '/^\d{' . self::CODE_DIGITS . '}$/', $code ) ) {
			return false;
		}

		$binary_secret  = self::base32_decode( $secret );
		if ( $binary_secret === '' ) {
			return false;
		}

		$current_step = self::get_current_time_step();

		for ( $offset = -$window; $offset <= $window; $offset++ ) {
			$test_step = $current_step + $offset;
			$expected  = self::generate_hotp( $binary_secret, $test_step );

			if ( hash_equals( $expected, $code ) ) {
				return $test_step;
			}
		}

		return false;
	}

	/**
	 * A time step at or below the last one used is rejected, so each code works once.
	 *
	 * @return bool|\WP_Error
	 */
	public static function verify_code_for_user( int $user_id, string $secret, string $code, int $window = 1 ) {
		$matched_step = self::verify_code_with_step( $secret, $code, $window );

		if ( $matched_step === false ) {
			return false;
		}

		return EnrollmentStore::with_lock( $user_id, static function () use ( $user_id, $matched_step ) {
			global $wpdb;

			$last_used_step = self::last_used_step( $user_id );
			if ( '' !== (string) $wpdb->last_error ) {
				return new \WP_Error( 'sitefort_2fa_storage_unavailable', __( 'Verification is temporarily unavailable. Try again shortly.', 'sitefort' ), [ 'status' => 503 ] );
			}

			if ( $last_used_step >= $matched_step ) {
				return false;
			}

			if ( false === update_user_meta( $user_id, self::last_step_meta_key(), $matched_step ) ) {
				return new \WP_Error( 'sitefort_2fa_storage_unavailable', __( 'Verification is temporarily unavailable. Try again shortly.', 'sitefort' ), [ 'status' => 503 ] );
			}

			return true;
		} );
	}

	/** Never lowers the stored floor. Callers hold EnrollmentStore::with_lock(). */
	public static function raise_replay_floor( int $user_id, int $step ): bool {
		return $step <= self::last_used_step( $user_id )
			|| false !== update_user_meta( $user_id, self::last_step_meta_key(), $step );
	}

	private static function last_step_meta_key(): string {
		return '_sitefort_2fa_last_step_' . InstallationScope::owner_blog_id();
	}

	private static function last_used_step( int $user_id ): int {
		// Metadata may have been cached before another request completed verification.
		wp_cache_delete( $user_id, 'user_meta' );
		$stored_step = get_user_meta( $user_id, self::last_step_meta_key(), true );

		// Each site keeps the old replay floor until its first successful verification.
		return '' !== $stored_step ? (int) $stored_step : (int) get_user_meta( $user_id, '_sitefort_2fa_last_step', true );
	}

	public static function base32_encode( string $data ): string {
		if ( $data === '' ) {
			return '';
		}

		$binary = '';
		$length = strlen( $data );
		for ( $i = 0; $i < $length; $i++ ) {
			$binary .= str_pad( decbin( ord( $data[ $i ] ) ), 8, '0', STR_PAD_LEFT );
		}

		$encoded   = '';
		$bit_len   = strlen( $binary );
		$position  = 0;

		while ( $position < $bit_len ) {
			$chunk = substr( $binary, $position, 5 );
			if ( strlen( $chunk ) < 5 ) {
				$chunk = str_pad( $chunk, 5, '0', STR_PAD_RIGHT );
			}
			$encoded .= self::BASE32_ALPHABET[ bindec( $chunk ) ];
			$position += 5;
		}

		return $encoded;
	}

	public static function base32_decode( string $base32 ): string {
		$base32 = rtrim( strtoupper( $base32 ), '=' );

		if ( $base32 === '' ) {
			return '';
		}

		if ( preg_match( '/[^A-Z2-7]/', $base32 ) ) {
			return '';
		}

		$binary = '';
		$length = strlen( $base32 );
		for ( $i = 0; $i < $length; $i++ ) {
			$index  = strpos( self::BASE32_ALPHABET, $base32[ $i ] );
			$binary .= str_pad( decbin( $index ), 5, '0', STR_PAD_LEFT );
		}

		$decoded   = '';
		$byte_len  = (int) floor( strlen( $binary ) / 8 );

		for ( $i = 0; $i < $byte_len; $i++ ) {
			$byte    = substr( $binary, $i * 8, 8 );
			$decoded .= chr( bindec( $byte ) );
		}

		return $decoded;
	}

	private static function generate_hotp( string $key, int $counter ): string {
		// 8-byte big-endian counter.
		$counter_bytes = pack( 'N*', 0, $counter );

		$hash = hash_hmac( 'sha1', $counter_bytes, $key, true );

		// Dynamic truncation per RFC 4226 section 5.4.
		$offset = ord( $hash[19] ) & 0x0F;

		$binary_code = (
			( ( ord( $hash[ $offset ] ) & 0x7F ) << 24 ) |
			( ( ord( $hash[ $offset + 1 ] ) & 0xFF ) << 16 ) |
			( ( ord( $hash[ $offset + 2 ] ) & 0xFF ) << 8 ) |
			( ord( $hash[ $offset + 3 ] ) & 0xFF )
		);

		$otp = $binary_code % ( 10 ** self::CODE_DIGITS );

		return str_pad( (string) $otp, self::CODE_DIGITS, '0', STR_PAD_LEFT );
	}

	public static function step_at( int $timestamp ): int {
		return intdiv( max( 0, $timestamp ), self::TIME_STEP );
	}

	private static function get_current_time_step(): int {
		return self::step_at( time() );
	}
}
