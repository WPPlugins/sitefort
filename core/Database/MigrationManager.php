<?php

declare(strict_types=1);

namespace SiteFort\Core\Database;

use SiteFort\Includes\InstallationScope;
use SiteFort\Modules\WhiteLabel\WhiteLabel;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class MigrationManager {

	public const CRON_HOOK = 'sitefort_db_migration_runner';

	private const SCHEMA_MAP_OPTION = 'sitefort_db_schema_map';
	private const LAST_ERROR_OPTION = 'sitefort_db_migration_last_error';
	private const LAST_RUN_OPTION = 'sitefort_db_migration_last_run';

	private static bool $bootstrapped = false;
	/** @var array<int,bool> */
	private static array $ran_blog_ids = [];

	/** @var array<string,bool> */
	private static array $verified_modules = [];

	public static function bootstrap(): void {
		if ( self::$bootstrapped ) {
			return;
		}

		self::$bootstrapped = true;

		add_action( self::CRON_HOOK, [ self::class, 'run_scheduled' ] );
		add_action( 'admin_notices', [ self::class, 'render_admin_notice' ] );

		// Migrations only run in privileged contexts (admin/cron/CLI/login), so skip
		// the pending-delta probe on anonymous front-end requests.
		if ( ! self::should_run_inline() ) {
			return;
		}

		if ( ! self::has_pending_version_delta() && ! self::has_last_error() ) {
			return;
		}

		add_action( 'init', [ self::class, 'maybe_schedule' ], 1 );
		add_action( 'admin_init', [ self::class, 'run_admin' ], 1 );

		if ( self::should_run_inline() ) {
			self::run_migrations( self::detect_runner() );
		}
	}

	public static function run_admin(): void {
		self::run_migrations( 'admin' );
	}

	public static function run_scheduled(): void {
		self::run_migrations( 'cron' );
	}

	public static function maybe_schedule(): void {
		if ( ! self::has_pending_version_delta() && ! self::has_last_error() ) {
			return;
		}

		if ( InstallationScope::wp_next_scheduled( self::CRON_HOOK ) ) {
			return;
		}

		InstallationScope::wp_schedule_single_event( time() + MINUTE_IN_SECONDS, self::CRON_HOOK );
	}

	public static function run_migrations( string $runner ): bool {
		$blog_id = function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 0;
		if ( ! empty( self::$ran_blog_ids[ $blog_id ] ) ) {
			return true;
		}

		$token = MigrationLock::acquire( $runner );
		if ( ! is_string( $token ) || $token === '' ) {
			return false;
		}

		self::$ran_blog_ids[ $blog_id ] = true;

		try {
			$schema_map = self::get_schema_map();

			foreach ( MigrationRegistry::all() as $migration ) {
				$module = $migration->module_key();
				$target_version = $migration->target_version();
				$stored_version = (int) ( $schema_map[ $module ] ?? 0 );
				$version_needs_apply = $stored_version < $target_version;
				$is_applied = $migration->is_applied();

				if ( ! $version_needs_apply && $is_applied ) {
					continue;
				}

				if ( $version_needs_apply || ! $is_applied ) {
					$result = $migration->apply();
					SchemaInspector::flush_cache();
					if ( ! $result || ! $migration->is_applied() ) {
						throw new \RuntimeException( sprintf( 'Migration %s did not complete successfully.', get_class( $migration ) ) );
					}
				}

				$schema_map[ $module ] = $target_version;
				self::persist_schema_map( $schema_map );
			}

			InstallationScope::delete_option( self::LAST_ERROR_OPTION );
			InstallationScope::update_option(
				self::LAST_RUN_OPTION,
				[
					'status'     => 'success',
					'runner'     => sanitize_key( $runner ),
					'completed'  => time(),
					'schema_map' => self::get_schema_map(),
				],
				false
			);
			InstallationScope::wp_clear_scheduled_hook( self::CRON_HOOK );

			return true;
		} catch ( \Throwable $throwable ) {
			$error = [
				'message'   => sanitize_text_field( $throwable->getMessage() ),
				'runner'    => sanitize_key( $runner ),
				'failed_at' => time(),
			];
			InstallationScope::update_option( self::LAST_ERROR_OPTION, $error, false );
			InstallationScope::update_option(
				self::LAST_RUN_OPTION,
				[
					'status'    => 'failed',
					'runner'    => sanitize_key( $runner ),
					'completed' => time(),
				],
				false
			);
			sitefort_log( '[SiteFort] DB migration failed: ' . $error['message'] );

			return false;
		} finally {
			MigrationLock::release( $token );
		}
	}

	public static function ensure_module_current( string $module_key, string $runner = 'runtime' ): bool {
		$module_key = sanitize_key( $module_key );
		if ( '' === $module_key ) {
			return false;
		}

		$blog_id   = function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 0;
		$cache_key = $blog_id . '|' . $module_key;
		if ( ! empty( self::$verified_modules[ $cache_key ] ) ) {
			return true;
		}

		$current = self::is_module_current( $module_key ) && self::module_migrations_are_applied( $module_key );
		if ( ! $current ) {
			self::run_migrations( $runner );
			$current = self::is_module_current( $module_key ) && self::module_migrations_are_applied( $module_key );
		}
		if ( $current ) {
			self::$verified_modules[ $cache_key ] = true;
		}
		return $current;
	}

	private static function module_migrations_are_applied( string $module_key ): bool {
		$found = false;
		foreach ( MigrationRegistry::all() as $migration ) {
			if ( $migration->module_key() !== $module_key ) {
				continue;
			}
			$found = true;
			if ( ! $migration->is_applied() ) {
				return false;
			}
		}
		return $found;
	}

	/**
	 * Determine whether a specific module has reached its registered schema target.
	 */
	public static function is_module_current( string $module_key ): bool {
		$module_key = sanitize_key( $module_key );
		if ( '' === $module_key ) {
			return false;
		}

		$target_map = MigrationRegistry::target_schema_map();
		$target     = (int) ( $target_map[ $module_key ] ?? 0 );
		if ( $target < 1 ) {
			return false;
		}

		$stored_map = self::get_schema_map();

		return (int) ( $stored_map[ $module_key ] ?? 0 ) >= $target;
	}

	/**
	 * Last recorded migration failure, or null when the last run succeeded.
	 *
	 * @return array{message:string,runner:string,failed_at:int}|null
	 */
	public static function last_error(): ?array {
		$error = InstallationScope::get_option( self::LAST_ERROR_OPTION, null );

		return ( is_array( $error ) && ! empty( $error['message'] ) ) ? $error : null;
	}

	public static function render_admin_notice(): void {
		if ( ! \SiteFort\Includes\Capabilities::can_manage_plugin() ) {
			return;
		}

		$error = self::last_error();
		if ( $error === null ) {
			return;
		}

		WhiteLabel::render_notice( [
			'title' => sprintf(
				/* translators: %s: plugin name. */
				__( '%s database migration failed', 'sitefort' ),
				WhiteLabel::plugin_display_name()
			),
			'copy'  => sanitize_text_field( (string) $error['message'] ),
			'tone'  => 'error',
		] );
	}

	private static function should_run_inline(): bool {
		return \SiteFort\Includes\RequestContext::allows_inline_migrations();
	}

	private static function detect_runner(): string {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return 'cli';
		}

		if ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) {
			return 'cron';
		}

		if ( \SiteFort\Includes\RequestContext::is_login_request() ) {
			return 'login';
		}

		if ( is_admin() ) {
			return 'admin';
		}

		return 'runtime';
	}

	private static function has_pending_version_delta(): bool {
		$stored = self::get_schema_map();
		$target = MigrationRegistry::target_schema_map();

		foreach ( $target as $module => $version ) {
			if ( (int) ( $stored[ $module ] ?? 0 ) < (int) $version ) {
				return true;
			}
		}

		return false;
	}

	private static function has_last_error(): bool {
		return is_array( InstallationScope::get_option( self::LAST_ERROR_OPTION, null ) );
	}

	private static function get_schema_map(): array {
		$value = InstallationScope::get_option( self::SCHEMA_MAP_OPTION, [] );
		return self::sanitize_schema_map( is_array( $value ) ? $value : [] );
	}

	private static function persist_schema_map( array $schema_map ): void {
		InstallationScope::update_option( self::SCHEMA_MAP_OPTION, self::sanitize_schema_map( $schema_map ), false );
	}

	private static function sanitize_schema_map( array $schema_map ): array {
		$clean = [];

		foreach ( $schema_map as $module => $version ) {
			$key = sanitize_key( (string) $module );
			if ( $key === '' ) {
				continue;
			}

			$clean[ $key ] = max( 0, (int) $version );
		}

		ksort( $clean );

		return $clean;
	}
}
