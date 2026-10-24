<?php

declare(strict_types=1);

namespace SiteFort\Modules\Cloud\Services;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Modules\Cloud\SecureApi;
use SiteFort\Includes\InstallationScope;

/**
 * Local copies of the global Intel feeds (DB patterns, suspicious usernames, weak passwords).
 *
 * These feeds change rarely, so a copy is kept in a non-autoloaded option and only
 * downloaded again when the version Intel reports at scan start differs. Read paths
 * use peek() and never reach the network.
 */
final class IntelFeedStore {

	public const DB_PATTERNS      = 'db_patterns';
	public const SUSPICIOUS_USERS = 'suspicious_users';
	public const WEAK_PASSWORDS   = 'weak_passwords';

	private const FEEDS = [
		self::DB_PATTERNS      => [ 'endpoint' => 'services/intelligence/db-patterns', 'key' => 'signatures' ],
		self::SUSPICIOUS_USERS => [ 'endpoint' => 'services/intelligence/suspicious-usernames', 'key' => 'users' ],
		self::WEAK_PASSWORDS   => [ 'endpoint' => 'services/intelligence/dictionary', 'key' => 'passwords' ],
	];

	private const OPTION_PREFIX = 'sitefort_intel_feed_';

	// Freshness window when the scan has no pinned version (older Intel or manifest failure).
	private const MAX_AGE = DAY_IN_SECONDS;

	private const FAILURE_RETRY_SECONDS = 5 * MINUTE_IN_SECONDS;

	// How long a sync attempt satisfies a pin it couldn't match (Intel workers can lag briefly).
	private const PIN_ATTEMPT_WINDOW = 15 * MINUTE_IN_SECONDS;

	/** @var array<string,array<string,mixed>> */
	private static $records = [];

	/**
	 * @return array<int,string>
	 */
	public static function feeds(): array {
		return array_keys( self::FEEDS );
	}

	/**
	 * Local copy only. Safe for display, enrichment and state push.
	 *
	 * @return array{version:string,data:array,fetched_at:int,checked_at:int}|null
	 */
	public static function peek( string $feed ): ?array {
		$record = self::load( $feed );
		if ( ! is_array( $record['data'] ?? null ) ) {
			return null;
		}

		return [
			'version'    => (string) ( $record['version'] ?? '' ),
			'data'       => $record['data'],
			'fetched_at' => (int) ( $record['fetched_at'] ?? 0 ),
			'checked_at' => (int) ( $record['checked_at'] ?? 0 ),
		];
	}

	/**
	 * Local copy for a scan, synced first only when it doesn't match $expected_version
	 * (or is older than MAX_AGE when nothing was pinned). An attempt that can't match the
	 * pin counts for PIN_ATTEMPT_WINDOW, so resumable checks don't refetch every slice.
	 * Falls back to the last good copy when Intel is unreachable.
	 *
	 * @return array{version:string,data:array,fetched_at:int,checked_at:int}|\WP_Error
	 */
	public static function resolve( string $feed, ?string $expected_version = null ) {
		if ( ! isset( self::FEEDS[ $feed ] ) ) {
			return new \WP_Error( 'intel_feed_unknown', __( 'Unknown threat intelligence feed.', 'sitefort' ) );
		}

		$record   = self::load( $feed );
		$local    = self::peek( $feed );
		$expected = (string) $expected_version;
		$now      = time();

		if ( null !== $local ) {
			$current = '' !== $expected
				? $local['version'] === $expected
					|| ( (string) ( $record['synced_for'] ?? '' ) === $expected && $now - $local['checked_at'] < self::PIN_ATTEMPT_WINDOW )
				: $now - $local['checked_at'] < self::MAX_AGE;
			if ( $current ) {
				return $local;
			}
		}

		if ( (int) ( $record['retry_at'] ?? 0 ) > $now ) {
			return $local ?? new \WP_Error( 'intel_feed_unavailable', __( 'Threat intelligence data is temporarily unavailable.', 'sitefort' ) );
		}

		$synced = self::fetch( $feed, $record, null !== $local ? $local['version'] : '' );
		if ( is_wp_error( $synced ) ) {
			$record['retry_at'] = $now + self::FAILURE_RETRY_SECONDS;
			self::save( $feed, $record );
			return $local ?? $synced;
		}

		$synced['synced_for'] = $expected;
		self::save( $feed, $synced );

		return self::peek( $feed ) ?? new \WP_Error( 'intel_feed_unavailable', __( 'Threat intelligence data is temporarily unavailable.', 'sitefort' ) );
	}

	/**
	 * @param array<string,mixed> $record
	 * @return array<string,mixed>|\WP_Error New record to store.
	 */
	private static function fetch( string $feed, array $record, string $local_version ) {
		$config   = self::FEEDS[ $feed ];
		$params   = '' !== $local_version ? [ 'known_version' => $local_version ] : [];
		$response = SecureApi::from_settings()->get(
			$config['endpoint'],
			$params,
			SecureApi::SCANNER_WORKER_TIMEOUT_SECONDS,
			SecureApi::SCANNER_WORKER_MAX_ATTEMPTS
		);
		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$now = time();
		if ( '' !== $local_version && ! empty( $response['unchanged'] ) ) {
			$record['checked_at'] = $now;
			unset( $record['retry_at'] );
			return $record;
		}

		$items = $response[ $config['key'] ] ?? null;
		if ( ! is_array( $items ) ) {
			return new \WP_Error( 'intel_feed_invalid', __( 'Threat intelligence data returned an invalid response.', 'sitefort' ) );
		}

		// An empty list is valid data, not a miss.
		$items   = array_values( array_filter( $items, self::DB_PATTERNS === $feed ? 'is_array' : 'is_string' ) );
		$version = sanitize_text_field( (string) ( $response['version'] ?? '' ) );
		if ( '' === $version ) {
			// Older Intel sends no version; derive one so findings still record what they ran against.
			$version = substr( hash( 'sha256', (string) wp_json_encode( $items ) ), 0, 16 );
		}

		return [
			'version'    => $version,
			'data'       => $items,
			'fetched_at' => $now,
			'checked_at' => $now,
		];
	}

	/**
	 * @return array<string,mixed>
	 */
	private static function load( string $feed ): array {
		if ( ! isset( self::$records[ $feed ] ) ) {
			$stored = InstallationScope::get_option( self::OPTION_PREFIX . $feed, [] );
			self::$records[ $feed ] = is_array( $stored ) ? $stored : [];
		}

		return self::$records[ $feed ];
	}

	/**
	 * @param array<string,mixed> $record
	 */
	private static function save( string $feed, array $record ): void {
		self::$records[ $feed ] = $record;
		InstallationScope::update_option( self::OPTION_PREFIX . $feed, $record, false );
	}
}
