<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Service;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Compare-and-swap progress for the reputation check of one scan, stored as a non-autoloaded option. */
final class DomainScanState {

	public const SCHEMA_VERSION = 2;

	public static function key( string $scan_id ): string {
		return 'sitefort_domain_scan_' . hash( 'sha256', $scan_id );
	}

	/** State from any schema version (callers check 'schema'), or null when none exists. */
	public static function read( string $scan_id ): ?array {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Scan workers need the latest compare-and-swap state.
		$raw = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::key( $scan_id ) ) );
		if ( $wpdb->last_error !== '' ) {
			throw new \RuntimeException( 'Unable to read domain scan progress.' );
		}
		if ( $raw === null ) {
			return null;
		}

		$state = json_decode( $raw, true );
		$state = is_array( $state ) ? $state : [ 'schema' => 0 ];
		$state['_raw'] = $raw;
		return $state;
	}

	public static function save( string $scan_id, array $state ): bool {
		global $wpdb;

		$previous = $state['_raw'] ?? null;
		unset( $state['_raw'] );
		$raw = wp_json_encode( $state );
		if ( ! is_string( $raw ) || strlen( $raw ) > 65536 ) {
			throw new \RuntimeException( 'Domain scan state exceeded its storage budget.' );
		}

		if ( $previous === null ) {
			$added = add_option( self::key( $scan_id ), $raw, '', false );
			if ( ! $added && $wpdb->last_error !== '' ) {
				throw new \RuntimeException( 'Unable to initialize domain scan state.' );
			}
			return $added;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Prepared compare-and-swap update protects concurrent workers.
		$changed = $wpdb->query(
			$wpdb->prepare(
				"UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND BINARY option_value = BINARY %s",
				$raw,
				self::key( $scan_id ),
				$previous
			)
		);
		if ( $changed === false ) {
			throw new \RuntimeException( 'Unable to save domain scan progress.' );
		}
		wp_cache_delete( self::key( $scan_id ), 'options' );
		return $changed === 1;
	}

	/**
	 * Which earlier blocklist findings this scan may resolve.
	 *
	 * @return array{full:bool,external_complete:bool,verified_keys:string[]}
	 */
	public static function resolution_policy( array $state ): array {
		$done          = ( $state['phase'] ?? '' ) === 'done';
		$gaps          = (array) ( $state['gaps'] ?? [] );
		$external_gaps = array_diff_key( $gaps, [ 'site_reputation' => true, 'site_ip' => true ] );
		$ip_checked    = ! empty( $state['site_ip_checked'] );

		$keys = [];
		if ( $done && empty( $gaps['site_reputation'] ) ) {
			$keys[] = 'domain_blacklist';
		}
		if ( $done && $ip_checked && empty( $gaps['site_ip'] ) ) {
			$keys[] = 'ip_dnsbl';
		}

		return [
			'full'              => $done && empty( $gaps ) && $ip_checked && empty( $state['retention_failed'] ),
			'external_complete' => $done && empty( $state['retention_failed'] ) && ( empty( $external_gaps ) || ! empty( $state['external_reconciled'] ) ),
			'verified_keys'     => $keys,
		];
	}

	public static function clear( string $scan_id ): void {
		delete_option( self::key( $scan_id ) );
	}
}
