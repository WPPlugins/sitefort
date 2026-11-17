<?php

declare(strict_types=1);

namespace SiteFort\Modules\Firewall\Migrations;

use SiteFort\Core\Database\Migration;
use SiteFort\Core\Installer;
use SiteFort\Modules\Firewall\FirewallLogger;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Exploit Protection's rule reference, flags and endpoint on firewall events. */
final class FirewallEventSchemaV2 implements Migration {

	public function module_key(): string {
		return 'firewall';
	}

	public function target_version(): int {
		return 2;
	}

	public function is_applied(): bool {
		return FirewallLogger::has_rule_ref();
	}

	public function apply(): bool {
		Installer::ensure_firewall_events_table_schema();
		FirewallLogger::reset_table_state();
		return FirewallLogger::has_rule_ref();
	}
}
