<?php

declare(strict_types=1);

namespace SiteFort\Modules\Hardening\Migrations;

use SiteFort\Core\Database\Migration;
use SiteFort\Core\Installer;
use SiteFort\Modules\Hardening\CaptchaTelemetry;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class CaptchaStatsSchemaV2 implements Migration {
	public function module_key(): string {
		return 'hardening';
	}

	public function target_version(): int {
		return 2;
	}

	public function is_applied(): bool {
		return CaptchaTelemetry::is_schema_current();
	}

	public function apply(): bool {
		Installer::ensure_captcha_stats_table_schema();
		return $this->is_applied();
	}
}
