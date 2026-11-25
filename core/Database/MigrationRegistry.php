<?php

declare(strict_types=1);

namespace SiteFort\Core\Database;

use SiteFort\Modules\AuditLog\Migrations\AuditLogSchemaV1;
use SiteFort\Modules\AuditLog\Migrations\AuditLogSchemaV2;
use SiteFort\Modules\Cloud\Migrations\ConsoleGateMigration;
use SiteFort\Modules\Cloud\Migrations\OutboundEventSchemaV1;
use SiteFort\Modules\Cloud\Migrations\OutboundEventSchemaV2;
use SiteFort\Modules\Firewall\Migrations\ExploitCountsSchemaV3;
use SiteFort\Modules\Firewall\Migrations\ExploitProbeRuntimeV4;
use SiteFort\Modules\Firewall\Migrations\ExploitCountsSchemaV5;
use SiteFort\Modules\Firewall\Migrations\ExploitRequestOptionsV2;
use SiteFort\Modules\Firewall\Migrations\FirewallEventSchemaV1;
use SiteFort\Modules\Firewall\Migrations\FirewallEventSchemaV2;
use SiteFort\Modules\Scanner\Migrations\FileIndexSchemaV1;
use SiteFort\Modules\Scanner\Migrations\FileStateSchemaV1;
use SiteFort\Modules\Scanner\Migrations\IssueStoreSchemaV1;
use SiteFort\Modules\Scanner\Migrations\IssueStoreSchemaV2;
use SiteFort\Modules\Scanner\Migrations\QuarantineSchemaV1;
use SiteFort\Modules\Scanner\Migrations\ReputationSchemaV2;
use SiteFort\Modules\Scanner\Migrations\ScanQueueSchemaV1;
use SiteFort\Modules\Scanner\Migrations\ScannerRuntimeCleanupSchemaV1;
use SiteFort\Modules\Scanner\Migrations\HashCacheSchemaV3;
use SiteFort\Modules\Hardening\Migrations\LoginAttemptSchemaV1;
use SiteFort\Modules\Hardening\Migrations\CaptchaStatsSchemaV3;
use SiteFort\Modules\TwoFactor\Migrations\TwoFactorSchemaV6;
use SiteFort\Modules\TwoFactor\Migrations\TwoFactorSchemaV7;
use SiteFort\Modules\TwoFactor\Migrations\TwoFactorSchemaV8;
use SiteFort\Modules\TwoFactor\Migrations\TwoFactorSchemaV9;
use SiteFort\Modules\TwoFactor\Migrations\TwoFactorSchemaV10;
use SiteFort\Modules\TwoFactor\Migrations\TwoFactorSchemaV11;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class MigrationRegistry {

	public static function all(): array {
		$migrations = [
			new AuditLogSchemaV1(),
			new AuditLogSchemaV2(),
			new ConsoleGateMigration(),
			new OutboundEventSchemaV1(),
			new OutboundEventSchemaV2(),
			new FirewallEventSchemaV1(),
			new FirewallEventSchemaV2(),
			new ExploitRequestOptionsV2(),
			new ExploitCountsSchemaV3(),
			new ExploitProbeRuntimeV4(),
			new ExploitCountsSchemaV5(),
			new LoginAttemptSchemaV1(),
			new CaptchaStatsSchemaV3(),
			new FileIndexSchemaV1(),
			new FileStateSchemaV1(),
			new IssueStoreSchemaV1(),
			new IssueStoreSchemaV2(),
			new QuarantineSchemaV1(),
			new ReputationSchemaV2(),
			new \SiteFort\Modules\Scanner\Migrations\ReputationScopeSchemaV3(),
			new ScanQueueSchemaV1(),
			new ScannerRuntimeCleanupSchemaV1(),
			new HashCacheSchemaV3(),
			new TwoFactorSchemaV6(),
			new TwoFactorSchemaV7(),
			new TwoFactorSchemaV8(),
			new TwoFactorSchemaV9(),
			new TwoFactorSchemaV10(),
			new TwoFactorSchemaV11(),
			new \SiteFort\Modules\Firewall\Blocklist\BlocklistStorageMigration(),
		];

		usort(
			$migrations,
			static function ( Migration $left, Migration $right ): int {
				$module_compare = strcmp( $left->module_key(), $right->module_key() );
				if ( $module_compare !== 0 ) {
					return $module_compare;
				}

				return $left->target_version() <=> $right->target_version();
			}
		);

		return $migrations;
	}

	public static function target_schema_map(): array {
		$map = [];

		foreach ( self::all() as $migration ) {
			$module = $migration->module_key();
			$version = $migration->target_version();
			$map[ $module ] = max( (int) ( $map[ $module ] ?? 0 ), $version );
		}

		ksort( $map );

		return $map;
	}
}
