<?php
declare(strict_types=1);
namespace SiteFort\Modules\Scanner\Migrations;
use SiteFort\Core\Database\Migration;
use SiteFort\Modules\Scanner\Repository\VerdictCacheRepository;
if ( ! defined( 'ABSPATH' ) ) { exit; }
final class VerdictCacheSchemaV2 implements Migration {
    public function module_key(): string { return 'scanner_verdict_cache'; }
    public function target_version(): int { return 2; }
    public function is_applied(): bool { return VerdictCacheRepository::is_schema_current(); }
    public function apply(): bool {
        if ( ! VerdictCacheRepository::ensure_schema() ) { return false; }
        delete_option( 'sitefort_hash_cache_keys' );
        return true;
    }
}
