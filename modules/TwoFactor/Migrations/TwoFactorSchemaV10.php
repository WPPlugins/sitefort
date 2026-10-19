<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor\Migrations;

use SiteFort\Core\Database\Migration;
use SiteFort\Modules\TwoFactor\EnrollmentStatus;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Store each account's setup deadline instead of a grace start, so policy changes no longer move existing deadlines. */
final class TwoFactorSchemaV10 implements Migration {

	public function module_key(): string {
		return 'two_factor';
	}

	public function target_version(): int {
		return 10;
	}

	public function is_applied(): bool {
		global $wpdb;

		$keys = EnrollmentStatus::legacy_start_meta_keys();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$remaining = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->usermeta} WHERE meta_key IN (" . implode( ',', array_fill( 0, count( $keys ), '%s' ) ) . ')', $keys ) );

		return null !== $remaining && 0 === (int) $remaining;
	}

	public function apply(): bool {
		global $wpdb;

		$grace = EnrollmentStatus::grace_seconds( EnrollmentStatus::settings() );
		foreach ( EnrollmentStatus::legacy_start_meta_keys() as $key ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT user_id, MAX(CAST(meta_value AS UNSIGNED)) AS started FROM {$wpdb->usermeta} WHERE meta_key = %s GROUP BY user_id", $key ) );
			foreach ( (array) $rows as $row ) {
				$user_id = (int) $row->user_id;
				if ( (int) $row->started > 0 && (int) get_user_meta( $user_id, EnrollmentStatus::deadline_meta_key(), true ) <= 0 ) {
					EnrollmentStatus::set_deadline( $user_id, (int) $row->started + $grace );
				}
			}
			delete_metadata( 'user', 0, $key, '', true );
		}

		return $this->is_applied();
	}
}
