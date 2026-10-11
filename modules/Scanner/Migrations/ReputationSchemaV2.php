<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Migrations;

use SiteFort\Core\Database\Migration;
use SiteFort\Modules\Scanner\Repository\ReputationRepository;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class ReputationSchemaV2 implements Migration {

	public function module_key(): string {
		return 'scanner_reputation';
	}

	public function target_version(): int {
		return 2;
	}

	public function is_applied(): bool {
		return ReputationRepository::is_schema_current();
	}

	public function apply(): bool {
		return ReputationRepository::ensure_schema();
	}
}
