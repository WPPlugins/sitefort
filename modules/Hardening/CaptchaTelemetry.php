<?php

declare(strict_types=1);

namespace SiteFort\Modules\Hardening;

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Privacy-preserving daily CAPTCHA outcome aggregates. */
final class CaptchaTelemetry {

	public const TABLE_NAME = 'sitefort_captcha_stats';
	private const RUNTIME_STATUS_OPTION = 'sitefort_captcha_runtime_status';
	private const RETENTION_DAYS = 90;
	private const SURFACES = [ 'core_login', 'core_registration', 'woo_login', 'woo_registration', 'woo_checkout', 'custom' ];
	private const OUTCOMES = [ 'passed', 'blocked', 'verification_required', 'email_verified', 'provider_error', 'test_passed', 'test_blocked' ];

	public static function record( string $provider, string $surface, string $outcome, ?float $score = null ): void {
		global $wpdb;

		$provider = Hardening::normalize_captcha_provider_name( $provider );
		$surface  = in_array( $surface, self::SURFACES, true ) ? $surface : 'custom';
		$outcome  = in_array( $outcome, self::OUTCOMES, true ) ? $outcome : 'blocked';
		self::update_runtime_status( $provider, $outcome );
		if ( ! self::is_schema_current() ) {
			return;
		}
		$bucket   = null === $score ? -1 : max( 0, min( 10, (int) floor( ( max( 0.0, min( 1.0, $score ) ) * 10 ) + 0.000001 ) ) );
		$table    = SchemaInspector::table_identifier( InstallationScope::table_prefix() . self::TABLE_NAME );
		$date     = gmdate( 'Y-m-d' );
		$now      = time();

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic increment avoids lost updates while storing no token, email, username, or IP address.
		$wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$table} (stat_date, provider, surface, outcome, score_bucket, event_count, updated_at)
				 VALUES (%s, %s, %s, %s, %d, 1, %d)
				 ON DUPLICATE KEY UPDATE event_count = event_count + 1, updated_at = VALUES(updated_at)",
				$date,
				$provider,
				$surface,
				$outcome,
				$bucket,
				$now
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
	}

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

	private static function update_runtime_status( string $provider, string $outcome ): void {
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

	public static function purge_old(): int {
		global $wpdb;
		if ( ! self::is_schema_current() ) {
			return 0;
		}
		$cutoff = gmdate( 'Y-m-d', time() - ( self::RETENTION_DAYS * DAY_IN_SECONDS ) );
		$table  = SchemaInspector::table_identifier( InstallationScope::table_prefix() . self::TABLE_NAME );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Scheduled retention cleanup on a plugin-owned aggregate table.
		$deleted = $wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE stat_date < %s", $cutoff ) );
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		return max( 0, (int) $deleted );
	}

	public static function is_schema_current(): bool {
		$table = InstallationScope::table_prefix() . self::TABLE_NAME;
		return SchemaInspector::table_exists( $table )
			&& SchemaInspector::has_columns( $table, [ 'id', 'stat_date', 'provider', 'surface', 'outcome', 'score_bucket', 'event_count', 'updated_at' ] )
			&& SchemaInspector::has_indexes( $table, [ 'uk_captcha_stat', 'idx_stat_date' ] );
	}
}
