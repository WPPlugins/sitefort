<?php

declare(strict_types=1);

namespace SiteFort\Includes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Shared security storage belongs to the main site of the main network.
 * Content queries use each site's native WordPress tables.
 */
final class InstallationScope {
	private static bool $legacy_storage = false;

	/** Keep existing per-site protection active while adoption is blocked. */
	public static function use_legacy_storage(): void {
		self::$legacy_storage = true;
	}

	public static function use_shared_storage(): void {
		self::$legacy_storage = false;
	}

	public static function uses_shared_storage(): bool {
		return self::is_multisite() && ! self::$legacy_storage;
	}

	/** Provision the shared stores without changing the caller's fallback mode on failure. */
	public static function provision_shared( callable $callback ) {
		$previous = self::$legacy_storage;
		self::$legacy_storage = false;
		try {
			return self::on_owner( $callback );
		} finally {
			self::$legacy_storage = $previous;
		}
	}

	/** Run SiteFort scheduler and transient calls in the storage owner's context. */
	public static function __callStatic( string $method, array $args ) {
		$allowed = [
			'get_transient', 'set_transient', 'delete_transient',
			'wp_next_scheduled', 'wp_get_scheduled_event', 'wp_schedule_event',
			'wp_schedule_single_event', 'wp_reschedule_event', 'wp_unschedule_event',
			'wp_clear_scheduled_hook', 'wp_unschedule_hook',
			'as_schedule_recurring_action', 'as_schedule_single_action',
			'as_enqueue_async_action', 'as_has_scheduled_action', 'as_next_scheduled_action',
			'as_unschedule_all_actions', 'as_unschedule_action', 'as_get_scheduled_actions',
		];
		if ( ! in_array( $method, $allowed, true ) ) {
			throw new \BadMethodCallException( 'Unknown scoped WordPress function.' );
		}
		$transient = substr( $method, -9 ) === 'transient';
		if ( $transient && ! self::owns_option( (string) ( $args[0] ?? '' ) ) ) {
			return $method( ...$args );
		}
		return self::on_owner( $method, ...$args );
	}

	public static function is_multisite(): bool {
		return function_exists( 'is_multisite' ) && \is_multisite();
	}

	/** Read the adoption marker from the canonical owner, including during legacy fallback. */
	public static function is_network_installation(): bool {
		return self::is_multisite() && (int) get_blog_option( self::owner_blog_id(), 'sitefort_multisite_schema', 0 ) === 1;
	}

	public static function owner_blog_id(): int {
		if ( ! self::is_multisite() ) {
			return function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 1;
		}
		return (int) get_main_site_id( get_main_network_id() );
	}

	public static function storage_blog_id(): int {
		return self::uses_shared_storage() ? self::owner_blog_id() : (int) get_current_blog_id();
	}

	public static function table_prefix( $database = null ): string {
		global $wpdb;
		$database = $database ?? $wpdb;
		return (string) ( self::uses_shared_storage() ? $database->base_prefix : $database->prefix );
	}

	public static function options_table(): string {
		global $wpdb;
		return self::uses_shared_storage() ? $wpdb->get_blog_prefix( self::owner_blog_id() ) . 'options' : (string) $wpdb->options;
	}

	public static function is_owner(): bool {
		return ! self::uses_shared_storage() || (int) get_current_blog_id() === self::owner_blog_id();
	}

	/** Restore the caller's site even if the callback throws. */
	public static function on_owner( callable $callback, ...$args ) {
		if ( self::is_owner() ) {
			return $callback( ...$args );
		}
		switch_to_blog( self::owner_blog_id() );
		try {
			return $callback( ...$args );
		} finally {
			restore_current_blog();
		}
	}

	/** WordPress options remain local unless they belong to SiteFort. */
	private static function owns_option( string $name ): bool {
		return $name !== 'sitefort_woo_2fa_endpoint_v1'
			&& ( strpos( $name, 'sitefort_' ) === 0 || strpos( $name, '_sitefort_' ) === 0 );
	}

	public static function get_option( $name, $default = false ) {
		$name = (string) $name;
		if ( ! self::owns_option( $name ) ) {
			return \get_option( $name, $default );
		}
		return self::on_owner( 'get_option', $name, $default );
	}

	public static function update_option( $name, $value, $autoload = null ): bool {
		if ( ! self::owns_option( (string) $name ) ) {
			return \update_option( $name, $value, $autoload );
		}
		return (bool) self::on_owner( 'update_option', $name, $value, $autoload );
	}

	public static function add_option( $name, $value = '', $deprecated = '', $autoload = null ): bool {
		if ( ! self::owns_option( (string) $name ) ) {
			return \add_option( $name, $value, '', $autoload );
		}
		return (bool) self::on_owner( 'add_option', $name, $value, '', $autoload );
	}

	public static function delete_option( $name ): bool {
		if ( ! self::owns_option( (string) $name ) ) {
			return \delete_option( $name );
		}
		return (bool) self::on_owner( 'delete_option', $name );
	}

	public static function invalidate_option_cache( string $name ): void {
		self::on_owner( static function () use ( $name ): void {
			wp_cache_delete( $name, 'options' );
			wp_cache_delete( 'alloptions', 'options' );
			wp_cache_delete( 'notoptions', 'options' );
		} );
	}

	/** Network Settings owns the contact address on multisite. */
	public static function admin_email(): string {
		return (string) ( self::is_multisite() ? get_network_option( get_main_network_id(), 'admin_email' ) : \get_option( 'admin_email' ) );
	}

	public static function home_url( string $path = '', ?string $scheme = null ): string {
		static $owner_urls = [];
		if ( ! self::uses_shared_storage() ) {
			return \home_url( $path, $scheme );
		}
		$key = $path . '|' . $scheme;
		return $owner_urls[ $key ] ??= get_home_url( self::owner_blog_id(), $path, $scheme );
	}

	public static function admin_url( string $path = '' ): string {
		return self::is_multisite() ? network_admin_url( $path ) : \admin_url( $path );
	}

	/** Resolve the owner endpoint without borrowing another site's WP_Rewrite object. */
	public static function rest_url(): string {
		if ( ! self::uses_shared_storage() ) {
			return (string) get_rest_url();
		}
		$owner = self::owner_blog_id();
		$structure = (string) get_blog_option( $owner, 'permalink_structure', '' );
		if ( $structure !== '' ) {
			$index = strpos( $structure, '/index.php/' ) === 0 ? 'index.php/' : '';
			$url = trailingslashit( get_home_url( $owner, $index . rest_get_url_prefix(), 'rest' ) );
		} else {
			$url = add_query_arg( 'rest_route', '/', trailingslashit( get_home_url( $owner, '', 'rest' ) ) );
		}
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Applies core's rest_url filter, as get_rest_url() does.
		return (string) apply_filters( 'rest_url', $url, '/', $owner, 'rest' );
	}

	/** Scope identifiers for the UI and telemetry; these do not authorize requests. */
	public static function describe(): array {
		return [
			'installation_id' => self::is_multisite() ? (string) self::get_option( 'sitefort_installation_id', '' ) : null,
			'mode' => self::is_multisite() ? 'multisite' : 'single',
			'policy_scope' => self::is_multisite() && ! self::uses_shared_storage() ? 'site' : 'installation',
			'owner_blog_id' => self::storage_blog_id(),
			'owner_network_id' => self::is_multisite() ? (int) get_main_network_id() : null,
			'network_id' => self::is_multisite() ? (int) get_current_network_id() : null,
			'blog_id' => function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 1,
			'delegation_enabled' => false,
			'upgrade_state' => self::is_multisite() ? get_blog_option( self::owner_blog_id(), 'sitefort_multisite_upgrade_state', [] ) : [],
			'workers_available' => ! self::uses_shared_storage() || isset( get_network_option( get_main_network_id(), 'active_sitewide_plugins', [] )[ plugin_basename( SITEFORT_PLUGIN_FILE ) ] ),
		];
	}

	/** Registered, active sites whose network has opted into SiteFort. */
	public static function content_site_window( int $after = 0, int $through = PHP_INT_MAX, int $limit = 1 ): array {
		global $wpdb;
		$plugin = plugin_basename( SITEFORT_PLUGIN_FILE );
		$needle = '%' . $wpdb->esc_like( 's:' . strlen( $plugin ) . ':"' . $plugin . '";' ) . '%';
		$filter = "deleted = 0 AND archived = 0 AND spam = 0 AND site_id IN (SELECT site_id FROM {$wpdb->sitemeta} WHERE meta_key = 'active_sitewide_plugins' AND meta_value LIKE %s)";
		$stats = [ 'total' => 0, 'watermark' => $through ];
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- $filter is a fixed fragment whose one %s is prepared with each query; the network tables have no API for this window.
		if ( $through === PHP_INT_MAX ) {
			$stats = $wpdb->get_row( $wpdb->prepare( "SELECT COUNT(*) AS total, MAX(blog_id) AS watermark FROM {$wpdb->blogs} WHERE {$filter} AND blog_id <= %d", $needle, $through ), ARRAY_A );
			if ( $wpdb->last_error !== '' || ! is_array( $stats ) ) {
				throw new \RuntimeException( 'Unable to read the multisite content inventory.' );
			}
		}
		$ids = $wpdb->get_col( $wpdb->prepare( "SELECT blog_id FROM {$wpdb->blogs} WHERE {$filter} AND blog_id > %d AND blog_id <= %d ORDER BY blog_id LIMIT %d", $needle, $after, $through, min( 100, max( 1, $limit ) ) ) );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber
		if ( $wpdb->last_error !== '' || ! is_array( $ids ) ) {
			throw new \RuntimeException( 'Unable to read the multisite content inventory.' );
		}
		return [ 'total' => (int) $stats['total'], 'watermark' => (int) $stats['watermark'], 'ids' => array_map( 'intval', $ids ) ];
	}
}
