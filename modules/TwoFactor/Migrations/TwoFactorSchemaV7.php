<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor\Migrations;

use SiteFort\Core\Database\Migration;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Core\Installer;
use SiteFort\Modules\TwoFactor\LoginSessionStore;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Upgrade pending 2FA rows into browser-bound, ordered auth sessions. */
final class TwoFactorSchemaV7 implements Migration {

	public function module_key(): string {
		return 'two_factor';
	}

	public function target_version(): int {
		return 7;
	}

	public function is_applied(): bool {
		return LoginSessionStore::is_auth_schema_current();
	}

	public function apply(): bool {
		global $wpdb;

		Installer::ensure_two_factor_sessions_table_schema();

		// Legacy rows were bearer-token challenges and have no browser binding or
		// ordered plan. They cannot be upgraded safely, so expire only those rows.
		$table_name = InstallationScope::table_prefix() . LoginSessionStore::TABLE_NAME;
		if ( SchemaInspector::table_exists( $table_name ) ) {
			$table = SchemaInspector::table_identifier( $table_name );
			// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$wpdb->query( "DELETE FROM {$table} WHERE browser_hash = '' OR current_step = ''" );
			// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		}

		return $this->is_applied();
	}
}
