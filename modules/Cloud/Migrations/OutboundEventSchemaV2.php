<?php

declare(strict_types=1);

namespace SiteFort\Modules\Cloud\Migrations;

use SiteFort\Core\Database\Migration;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Core\Installer;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Add indexed payload sizing for queue capacity checks. */
final class OutboundEventSchemaV2 implements Migration {

	public function module_key(): string {
		return 'cloud_outbound_events';
	}

	public function target_version(): int {
		return 2;
	}

	public function is_applied(): bool {
		$table = InstallationScope::table_prefix() . 'sitefort_outbound_events';
		return SchemaInspector::table_exists( $table )
			&& SchemaInspector::has_columns( $table, [ 'payload_bytes' ] )
			&& SchemaInspector::has_indexes( $table, [ 'idx_capacity' ] )
			&& SchemaInspector::table_engine_ready( $table );
	}

	public function apply(): bool {
		Installer::ensure_outbound_events_table_schema();
		return $this->is_applied();
	}
}
