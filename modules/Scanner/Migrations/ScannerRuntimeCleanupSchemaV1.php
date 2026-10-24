<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Migrations;

use SiteFort\Core\Database\Migration;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Add indexes used by bounded scanner runtime cleanup. */
final class ScannerRuntimeCleanupSchemaV1 implements Migration {

	private const INDEX_NAME = 'idx_runtime_cleanup';

	public function module_key(): string {
		return 'scanner_runtime_cleanup';
	}

	public function target_version(): int {
		return 1;
	}

	public function is_applied(): bool {
		foreach ( array_keys( $this->tables() ) as $table ) {
			if ( ! SchemaInspector::table_exists( $table ) || ! SchemaInspector::has_indexes( $table, [ self::INDEX_NAME ] ) ) {
				return false;
			}
		}

		return true;
	}

	public function apply(): bool {
		global $wpdb;

		foreach ( $this->tables() as $table => $columns ) {
			if ( ! SchemaInspector::table_exists( $table ) ) {
				return false;
			}

			if ( SchemaInspector::has_indexes( $table, [ self::INDEX_NAME ] ) ) {
				continue;
			}

			try {
				$table_identifier = SchemaInspector::table_identifier( $table );
			} catch ( \InvalidArgumentException $e ) {
				return false;
			}

			$column_sql = implode(
				', ',
				array_map(
					static function ( string $column ): string {
						return '`' . $column . '`';
					},
					$columns
				)
			);

			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Plugin-owned identifiers are fixed or validated above.
			$result = $wpdb->query( "ALTER TABLE {$table_identifier} ADD INDEX `idx_runtime_cleanup` ({$column_sql})" );
			if ( false === $result ) {
				sitefort_log( 'SiteFort scanner cleanup index migration failed for ' . $table . ': ' . sanitize_text_field( $wpdb->last_error ) );
				return false;
			}

			SchemaInspector::flush_cache( $table );
		}

		return $this->is_applied();
	}

	/**
	 * @return array<string,array<int,string>>
	 */
	private function tables(): array {
		return [
			InstallationScope::table_prefix() . 'sitefort_scan_queue'  => [ 'status', 'updated_at', 'job_id' ],
			InstallationScope::table_prefix() . 'sitefort_file_states' => [ 'updated_at', 'scan_id' ],
			InstallationScope::table_prefix() . 'sitefort_task_queue'  => [ 'updated_at', 'scan_id' ],
			InstallationScope::table_prefix() . 'sitefort_cloud_jobs'  => [ 'created_at', 'scan_id' ],
		];
	}
}
