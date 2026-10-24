<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Migrations;

use SiteFort\Core\Database\Migration;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Modules\Scanner\Repository\IgnoredIssueRepository;
use SiteFort\Modules\Scanner\Schema\IssueStoreSchema;
use SiteFort\Modules\Scanner\Service\FindingFingerprint;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Dynamic table identifiers are validated and quoted by SchemaInspector; WordPress 6.0 does not support the %i placeholder.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
final class IssueStoreSchemaV2 implements Migration {

	private const BACKFILL_OPTION = 'sitefort_issue_identity_backfill_version';
	private const BACKFILL_REVISION = 3;

	public function module_key(): string {
		return 'scanner_issue_store';
	}

	public function target_version(): int {
		return 5;
	}

	public function is_applied(): bool {
		return IssueStoreSchema::is_current()
			&& (int) InstallationScope::get_option( self::BACKFILL_OPTION, 0 ) >= self::BACKFILL_REVISION;
	}

	public function apply(): bool {
		if ( ! IssueStoreSchema::ensure() ) {
			return false;
		}

		if ( (int) InstallationScope::get_option( self::BACKFILL_OPTION, 0 ) < self::BACKFILL_REVISION ) {
			if ( ! $this->backfill_suppression_aliases() ) {
				return false;
			}
			InstallationScope::update_option( self::BACKFILL_OPTION, self::BACKFILL_REVISION, false );
		}

		return IgnoredIssueRepository::reconcile_flags() && $this->is_applied();
	}

	private function backfill_suppression_aliases(): bool {
		global $wpdb;
		$tables  = IssueStoreSchema::tables();
		$issues  = SchemaInspector::table_identifier( $tables['issues'] );
		$ignored = SchemaInspector::table_identifier( $tables['ignored'] );
		$last_id = 0;

		do {
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Plugin-owned table identifiers are validated and quoted by SchemaInspector.
				$wpdb->prepare(
					"SELECT current_issue.*, marker.ignored_at AS marker_ignored_at
					 FROM {$issues} current_issue
					 LEFT JOIN {$ignored} marker ON marker.issue_hash = current_issue.issue_hash
					 WHERE current_issue.id > %d
					   AND (current_issue.is_ignored = 1 OR marker.issue_hash IS NOT NULL)
					 ORDER BY current_issue.id ASC LIMIT 250",
					$last_id
				),
				ARRAY_A
			);
			if ( ! is_array( $rows ) ) {
				return false;
			}

			foreach ( $rows as $row ) {
				$last_id    = max( $last_id, (int) ( $row['id'] ?? 0 ) );
				$issue      = FindingFingerprint::apply_to_row( $row );
				$new_hash   = (string) ( $issue['hash'] ?? '' );
				$old_hash   = (string) ( $row['issue_hash'] ?? '' );
				$ignored_at = max( 1, (int) ( $row['marker_ignored_at'] ?? $row['updated_at'] ?? time() ) );

				if ( ! IgnoredIssueRepository::add_migrated_alias( $old_hash, 1, $ignored_at ) ) {
					return false;
				}
				if ( $new_hash !== $old_hash ) {
					if ( ! IgnoredIssueRepository::add_migrated_alias( $new_hash, FindingFingerprint::VERSION, $ignored_at )
						|| ! IgnoredIssueRepository::mark_legacy_consumed( $old_hash ) ) {
						return false;
					}
				}
			}
		} while ( count( $rows ) === 250 );

		return true;
	}
}
// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
