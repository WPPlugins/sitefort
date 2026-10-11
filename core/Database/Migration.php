<?php

declare(strict_types=1);

namespace SiteFort\Core\Database;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

interface Migration {

	public function module_key(): string;

	public function target_version(): int;

	public function is_applied(): bool;

	public function apply(): bool;
}
