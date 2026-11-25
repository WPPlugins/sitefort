<?php

declare(strict_types=1);

namespace SiteFort\Modules\AuditLog\Migrations;

use SiteFort\Core\Database\Migration;
use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Core\Installer;
use SiteFort\Includes\InstallationScope;
use SiteFort\Modules\AuditLog\AuditLog;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Index severity for the audit log page counts. */
final class AuditLogSchemaV2 implements Migration {

	public function module_key(): string {
		return 'audit_log';
	}

	public function target_version(): int {
		return 2;
	}

	public function is_applied(): bool {
		return AuditLog::is_schema_current()
			&& SchemaInspector::has_indexes( InstallationScope::table_prefix() . AuditLog::TABLE_NAME, [ 'level' ] );
	}

	public function apply(): bool {
		Installer::ensure_audit_table_schema();
		return $this->is_applied();
	}
}
