<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Schema;

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class IssueStoreSchema {

	/** @return array{issues:string,ignored:string,runs:string,instances:string} */
	public static function tables(): array {
		return [
			'issues'    => InstallationScope::table_prefix() . 'sitefort_issues',
			'ignored'   => InstallationScope::table_prefix() . 'sitefort_ignored_issues',
			'runs'      => InstallationScope::table_prefix() . 'sitefort_scan_runs',
			'instances' => InstallationScope::table_prefix() . 'sitefort_issue_instances',
		];
	}

	public static function ensure(): bool {
		global $wpdb;
		$tables  = self::tables();
		$charset = SchemaInspector::validated_charset_collate( $wpdb );

		$sql = [
			"CREATE TABLE {$tables['issues']} (
				id bigint(20) NOT NULL AUTO_INCREMENT,
				issue_hash varchar(64) NOT NULL,
				legacy_issue_hash varchar(64) DEFAULT NULL,
				identity_version smallint(5) UNSIGNED NOT NULL DEFAULT 1,
				scan_id varchar(64) DEFAULT NULL,
				type varchar(50) NOT NULL,
				severity varchar(20) DEFAULT 'medium',
				status varchar(50) NOT NULL,
				file_path text DEFAULT NULL,
				message text DEFAULT NULL,
				data longtext DEFAULT NULL,
				is_ignored tinyint(1) DEFAULT 0,
				resolved_at int(11) NOT NULL DEFAULT 0,
				first_seen_at int(11) NOT NULL DEFAULT 0,
				last_seen_at int(11) NOT NULL DEFAULT 0,
				created_at int(11) NOT NULL,
				updated_at int(11) NOT NULL,
				PRIMARY KEY  (id),
				UNIQUE KEY issue_hash (issue_hash),
				KEY legacy_issue_hash (legacy_issue_hash),
				KEY scan_id (scan_id),
				KEY type (type),
				KEY is_ignored (is_ignored),
				KEY idx_active (is_ignored, resolved_at)
			) {$charset};",
			"CREATE TABLE {$tables['ignored']} (
				id bigint(20) NOT NULL AUTO_INCREMENT,
				issue_hash varchar(64) NOT NULL,
				identity_version smallint(5) UNSIGNED NOT NULL DEFAULT 1,
				ignored_by bigint(20) UNSIGNED NOT NULL DEFAULT 0,
				ignored_at int(11) NOT NULL,
				PRIMARY KEY  (id),
				UNIQUE KEY issue_hash (issue_hash)
			) {$charset};",
			"CREATE TABLE {$tables['runs']} (
				id bigint(20) NOT NULL AUTO_INCREMENT,
				scan_id varchar(64) NOT NULL,
				config longtext DEFAULT NULL,
				component_status longtext DEFAULT NULL,
				started_at int(11) NOT NULL,
				finished_at int(11) DEFAULT 0,
				PRIMARY KEY  (id),
				UNIQUE KEY scan_id (scan_id)
			) {$charset};",
			"CREATE TABLE {$tables['instances']} (
				id bigint(20) NOT NULL AUTO_INCREMENT,
				issue_hash varchar(64) NOT NULL,
				legacy_issue_hash varchar(64) DEFAULT NULL,
				identity_version smallint(5) UNSIGNED NOT NULL DEFAULT 1,
				scan_run_id varchar(64) NOT NULL,
				type varchar(50) DEFAULT NULL,
				severity varchar(20) DEFAULT NULL,
				status varchar(50) DEFAULT NULL,
				file_path text DEFAULT NULL,
				message text DEFAULT NULL,
				evidence longtext DEFAULT NULL,
				created_at int(11) NOT NULL,
				PRIMARY KEY  (id),
				KEY scan_run_id (scan_run_id),
				KEY issue_ref (issue_hash, scan_run_id),
				KEY legacy_issue_ref (legacy_issue_hash, scan_run_id)
			) {$charset};",
		];

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		foreach ( $sql as $statement ) {
			dbDelta( $statement );
		}

		foreach ( $tables as $table ) {
			SchemaInspector::flush_cache( $table );
			SchemaInspector::ensure_table_uses_innodb( $table );
		}

		return self::is_current();
	}

	public static function is_current(): bool {
		$tables = self::tables();
		$required = [
			'issues'    => [ 'issue_hash', 'legacy_issue_hash', 'identity_version', 'resolved_at', 'first_seen_at', 'last_seen_at' ],
			'ignored'   => [ 'issue_hash', 'identity_version', 'ignored_by', 'ignored_at' ],
			'runs'      => [ 'scan_id', 'started_at' ],
			'instances' => [ 'issue_hash', 'legacy_issue_hash', 'identity_version', 'type', 'severity', 'status', 'file_path', 'message' ],
		];

		foreach ( $required as $key => $columns ) {
			if ( ! SchemaInspector::table_exists( $tables[ $key ] ) || ! SchemaInspector::has_columns( $tables[ $key ], $columns ) ) {
				return false;
			}
			if ( ! SchemaInspector::table_engine_ready( $tables[ $key ] ) ) {
				return false;
			}
		}

		return SchemaInspector::has_indexes( $tables['issues'], [ 'issue_hash', 'legacy_issue_hash' ] )
			&& SchemaInspector::has_indexes( $tables['ignored'], [ 'issue_hash' ] )
			&& SchemaInspector::has_indexes( $tables['instances'], [ 'scan_run_id', 'issue_ref', 'legacy_issue_ref' ] );
	}
}
