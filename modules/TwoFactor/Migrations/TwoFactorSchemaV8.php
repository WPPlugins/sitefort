<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor\Migrations;

use SiteFort\Core\Database\Migration;
use SiteFort\Core\Installer;
use SiteFort\Modules\TwoFactor\EnrollmentStore;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Pending enrollment columns so a method change never touches the active credential. */
final class TwoFactorSchemaV8 implements Migration {

	public function module_key(): string {
		return 'two_factor';
	}

	public function target_version(): int {
		return 8;
	}

	public function is_applied(): bool {
		return EnrollmentStore::is_pending_schema_current();
	}

	public function apply(): bool {
		Installer::ensure_two_factor_table_schema();

		return $this->is_applied();
	}
}
