<?php

declare(strict_types=1);

namespace SiteFort\Modules\Hardening;

use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Health of the active CAPTCHA provider. */
final class CaptchaTelemetry {

	private const RUNTIME_STATUS_OPTION = 'sitefort_captcha_runtime_status';

	/** Clear provider health after credentials or scoring settings change. */
	public static function reset_runtime_status(): void {
		InstallationScope::delete_option( self::RUNTIME_STATUS_OPTION );
	}

	/**
	 * Return the status of the active provider without exposing credentials.
	 *
	 * @param array<string,mixed> $settings
	 * @return array{state:string,updated_at:int}
	 */
	public static function get_runtime_status( array $settings ): array {
		$provider = Hardening::normalize_captcha_provider_name( (string) ( $settings['captcha_provider'] ?? 'recaptcha_v3' ) );
		$fingerprint = Hardening::captcha_configuration_fingerprint( $settings, $provider );
		if ( '' === $fingerprint ) {
			return [ 'state' => 'not_configured', 'updated_at' => 0 ];
		}

		$stored = InstallationScope::get_option( self::RUNTIME_STATUS_OPTION, [] );
		if ( ! is_array( $stored )
			|| ! hash_equals( $fingerprint, (string) ( $stored['fingerprint'] ?? '' ) ) ) {
			return [ 'state' => 'configured', 'updated_at' => 0 ];
		}

		$state = (string) ( $stored['state'] ?? '' );
		if ( ! in_array( $state, [ 'working', 'needs_attention' ], true ) ) {
			$state = 'configured';
		}

		return [
			'state'      => $state,
			'updated_at' => max( 0, (int) ( $stored['updated_at'] ?? 0 ) ),
		];
	}

	public static function record( string $provider, string $outcome ): void {
		$provider = Hardening::normalize_captcha_provider_name( $provider );
		if ( in_array( $outcome, [ 'passed', 'test_passed' ], true ) ) {
			$state = 'working';
		} elseif ( 'provider_error' === $outcome ) {
			$state = 'needs_attention';
		} else {
			return;
		}

		$settings = \SiteFort\Includes\SettingsStore::get(
			\SiteFort\Includes\SettingsStore::COL_HARDENING,
			Hardening::get_default_settings()
		);
		if ( ! is_array( $settings ) ) {
			return;
		}
		$active_provider = Hardening::normalize_captcha_provider_name( (string) ( $settings['captcha_provider'] ?? 'recaptcha_v3' ) );
		if ( $provider !== $active_provider ) {
			return;
		}
		$fingerprint = Hardening::captcha_configuration_fingerprint( $settings, $provider );
		if ( '' === $fingerprint ) {
			return;
		}

		$current = InstallationScope::get_option( self::RUNTIME_STATUS_OPTION, [] );
		if ( is_array( $current )
			&& $state === (string) ( $current['state'] ?? '' )
			&& hash_equals( $fingerprint, (string) ( $current['fingerprint'] ?? '' ) ) ) {
			return;
		}

		InstallationScope::update_option(
			self::RUNTIME_STATUS_OPTION,
			[
				'state'       => $state,
				'provider'    => $provider,
				'fingerprint' => $fingerprint,
				'updated_at'  => time(),
			],
			false
		);
		do_action( 'sitefort_captcha_runtime_status_changed' );
	}
}
