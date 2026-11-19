<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor\Migrations;

use SiteFort\Core\Database\Migration;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Core\Installer;
use SiteFort\Includes\InstallationScope;
use SiteFort\Modules\TwoFactor\EnrollmentStore;
use SiteFort\Modules\TwoFactor\RecoveryCodes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Moves unused backup code hashes onto the 2FA row; the per-code table goes once every copy is verified. */
final class TwoFactorSchemaV11 implements Migration {

	public function module_key(): string {
		return 'two_factor';
	}

	public function target_version(): int {
		return 11;
	}

	public function is_applied(): bool {
		return RecoveryCodes::is_schema_current();
	}

	public function apply(): bool {
		global $wpdb;

		Installer::ensure_two_factor_table_schema();
		SchemaInspector::flush_cache();
		$legacy = InstallationScope::table_prefix() . RecoveryCodes::LEGACY_TABLE;
		if ( null === SchemaInspector::get_column( InstallationScope::table_prefix() . 'sitefort_two_factor', RecoveryCodes::COLUMN ) ) {
			return false;
		}

		if ( SchemaInspector::table_exists( $legacy ) ) {
			$legacy_table = SchemaInspector::table_identifier( $legacy );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
			$user_ids = $wpdb->get_col( "SELECT DISTINCT user_id FROM {$legacy_table} WHERE used_at IS NULL" );
			if ( ! is_array( $user_ids ) || $wpdb->last_error !== '' ) {
				return false;
			}
			foreach ( array_map( 'intval', $user_ids ) as $user_id ) {
				if ( true !== EnrollmentStore::with_lock( $user_id, fn(): bool => $this->move( $user_id, $legacy_table ) ) ) {
					return false;
				}
			}
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Drops the retired per-code table after every copy was verified.
			if ( false === $wpdb->query( "DROP TABLE IF EXISTS {$legacy_table}" ) ) {
				return false;
			}
			SchemaInspector::flush_cache();
		}

		return $this->is_applied();
	}

	private function move( int $user_id, string $legacy_table ): bool {
		global $wpdb;

		$table = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_two_factor' );
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT recovery_hashes FROM {$table} WHERE user_id = %d", $user_id ), ARRAY_A );
		if ( ! is_array( $row ) ) {
			// Codes without a 2FA row cannot be used.
			return $wpdb->last_error === '';
		}
		if ( is_string( $row['recovery_hashes'] ) && $row['recovery_hashes'] !== '' ) {
			// Moved by an earlier, interrupted run.
			return true;
		}
		$hashes = $wpdb->get_col( $wpdb->prepare( "SELECT code_hash FROM {$legacy_table} WHERE user_id = %d AND used_at IS NULL ORDER BY id ASC", $user_id ) );
		if ( ! is_array( $hashes ) || $wpdb->last_error !== '' ) {
			return false;
		}
		$hashes = array_values( array_filter( $hashes, static fn( $hash ): bool => is_string( $hash ) && $hash !== '' ) );
		if ( $hashes === [] ) {
			return true;
		}
		$value = (string) wp_json_encode( $hashes );
		if ( false === $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET recovery_hashes = %s WHERE user_id = %d", $value, $user_id ) ) ) {
			return false;
		}
		$stored = $wpdb->get_var( $wpdb->prepare( "SELECT recovery_hashes FROM {$table} WHERE user_id = %d", $user_id ) );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		return $stored === $value;
	}
}
