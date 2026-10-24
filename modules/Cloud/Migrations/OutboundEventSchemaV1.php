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

final class OutboundEventSchemaV1 implements Migration {

	public function module_key(): string {
		return 'cloud_outbound_events';
	}

	public function target_version(): int {
		return 1;
	}

	public function is_applied(): bool {
		$table = InstallationScope::table_prefix() . 'sitefort_outbound_events';
		return SchemaInspector::table_exists( $table )
			&& SchemaInspector::has_columns(
				$table,
				[
					'id',
					'destination',
					'event_id',
					'event_type',
					'event_data',
					'status',
					'priority',
					'attempts',
					'max_attempts',
					'available_at',
					'lease_token',
					'lease_until',
					'last_error',
					'last_http_code',
					'created_at',
					'updated_at',
					'sent_at',
				]
			)
			&& SchemaInspector::has_indexes( $table, [ 'destination_event', 'idx_claim', 'idx_lease', 'idx_cleanup' ] )
			&& SchemaInspector::table_engine_ready( $table );
	}

	public function apply(): bool {
		Installer::ensure_outbound_events_table_schema();
		return $this->is_applied();
	}
}
