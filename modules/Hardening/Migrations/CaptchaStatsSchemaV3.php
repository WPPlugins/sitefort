<?php

declare(strict_types=1);

namespace SiteFort\Modules\Hardening\Migrations;

use SiteFort\Core\Database\Migration;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Drops the unused CAPTCHA stats table and its cron. */
final class CaptchaStatsSchemaV3 implements Migration {

	private const CLEANUP_HOOK = 'sitefort_captcha_stats_cleanup';

	public function module_key(): string {
		return 'hardening';
	}

	public function target_version(): int {
		return 3;
	}

	public function is_applied(): bool {
		return ! SchemaInspector::table_exists( self::table() ) && ! InstallationScope::wp_next_scheduled( self::CLEANUP_HOOK );
	}

	public function apply(): bool {
		global $wpdb;
		InstallationScope::wp_clear_scheduled_hook( self::CLEANUP_HOOK );
		$identifier = SchemaInspector::table_identifier( self::table() );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Drops a retired plugin table.
		if ( $wpdb->query( "DROP TABLE IF EXISTS {$identifier}" ) === false ) {
			return false;
		}
		SchemaInspector::flush_cache();
		return $this->is_applied();
	}

	private static function table(): string {
		return InstallationScope::table_prefix() . 'sitefort_captcha_stats';
	}
}
