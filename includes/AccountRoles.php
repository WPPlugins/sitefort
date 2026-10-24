<?php

declare(strict_types=1);

namespace SiteFort\Includes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Roles used by shared account scanning and enrollment policy. */
final class AccountRoles {
	private static ?array $super_admins = null;
	private static bool $hooks_registered = false;

	public static function roles( \WP_User $user ): array {
		$roles = (array) $user->roles;
		if ( ! InstallationScope::uses_shared_storage() ) {
			return $roles;
		}
		foreach ( self::roles_by_site( $user ) as $site_roles ) {
			$roles = array_merge( $roles, $site_roles );
		}
		if ( is_super_admin( $user->ID ) || in_array( $user->user_login, self::super_admins(), true ) ) {
			$roles[] = 'administrator';
		}
		return array_values( array_unique( $roles ) );
	}

	/** @return array<int,string[]> Granted roles and capabilities per site ID, lowest site first. */
	public static function roles_by_site( \WP_User $user ): array {
		global $wpdb;
		$base  = preg_quote( (string) $wpdb->base_prefix, '/' );
		$sites = [];
		foreach ( get_user_meta( $user->ID ) as $key => $values ) {
			if ( ! preg_match( '/^' . $base . '(?:([0-9]+)_)?capabilities$/D', (string) $key, $match ) ) {
				continue;
			}
			// The main site's tables use the bare base prefix.
			$site_id = (int) ( $match[1] ?? 0 ) ?: 1;
			// Keys left behind by a removed site grant nothing.
			if ( function_exists( 'get_site' ) && ! get_site( $site_id ) ) {
				continue;
			}
			$caps = maybe_unserialize( $values[0] ?? [] );
			if ( is_array( $caps ) ) {
				$sites[ $site_id ] = array_keys( array_filter( $caps ) );
			}
		}
		ksort( $sites );
		return $sites;
	}

	/** WordPress stores a separate super-administrator list for each network. */
	public static function super_admins(): array {
		if ( ! self::$hooks_registered ) {
			foreach ( [ 'add_site_option_site_admins', 'update_site_option_site_admins', 'delete_site_option_site_admins' ] as $hook ) {
				add_action( $hook, [ self::class, 'reset_cache' ], 10, 0 );
			}
			self::$hooks_registered = true;
		}
		if ( null !== self::$super_admins ) {
			return self::$super_admins;
		}
		global $wpdb;
		$admins = get_super_admins();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- One request-local inventory across networks; network-option updates reset it.
		$rows = $wpdb->get_col( "SELECT meta_value FROM {$wpdb->sitemeta} WHERE meta_key = 'site_admins'" );
		foreach ( $rows as $row ) {
			$logins = maybe_unserialize( $row );
			if ( is_array( $logins ) ) {
				$admins = array_merge( $admins, array_filter( $logins, 'is_string' ) );
			}
		}
		return self::$super_admins = array_values( array_unique( $admins ) );
	}

	public static function reset_cache(): void {
		self::$super_admins = null;
	}
}
