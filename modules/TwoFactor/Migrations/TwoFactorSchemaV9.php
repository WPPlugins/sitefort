<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor\Migrations;

use SiteFort\Core\Database\Migration;
use SiteFort\Core\Installer;
use SiteFort\Modules\TwoFactor\EmailOTPProvider;
use SiteFort\Modules\TwoFactor\EnrollmentStore;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Bind authenticated email codes to their purpose and enrollment confirmations to one setup. */
final class TwoFactorSchemaV9 implements Migration {

	public function module_key(): string {
		return 'two_factor';
	}

	public function target_version(): int {
		return 9;
	}

	public function is_applied(): bool {
		return EnrollmentStore::is_confirmation_schema_current()
			&& EmailOTPProvider::is_authenticated_schema_current();
	}

	public function apply(): bool {
		Installer::ensure_two_factor_table_schema();

		return $this->is_applied();
	}
}
