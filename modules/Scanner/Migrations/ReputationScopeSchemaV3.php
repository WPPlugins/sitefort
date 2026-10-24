<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Migrations;

use SiteFort\Core\Database\Migration;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\InstallationScope;
use SiteFort\Modules\Scanner\Repository\ReputationRepository;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Room for a blog identity alongside the original post/option identity. */
final class ReputationScopeSchemaV3 implements Migration {
	public function module_key(): string { return 'scanner_reputation'; }
	public function target_version(): int { return 3; }
	public function is_applied(): bool {
		if ( ! is_multisite() ) {
			return true;
		}
		$column = SchemaInspector::get_column( InstallationScope::table_prefix() . 'sitefort_reputation', 'entity_key' );
		return is_array( $column ) && strtolower( (string) ( $column['Type'] ?? '' ) ) === 'varchar(64)';
	}
	public function apply(): bool {
		return ! is_multisite() || ( ReputationRepository::ensure_schema() && $this->is_applied() );
	}
}
