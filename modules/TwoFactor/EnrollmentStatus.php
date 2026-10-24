<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

use SiteFort\Includes\AccountRoles;
use SiteFort\Includes\SettingsStore;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Shared enrollment and enforcement status. */
final class EnrollmentStatus {

	public const ENABLED  = 'enabled';
	public const PAUSED   = 'paused';
	public const GRACE    = 'grace';
	public const OVERDUE  = 'overdue';
	public const OPTIONAL = 'optional';

	private const DEADLINE_META     = 'sitefort_2fa_deadline';
	private const LEGACY_START_META = 'sitefort_2fa_enforce_since';

	public static function settings(): array {
		$defaults = TwoFactor::get_default_settings();
		$settings = SettingsStore::get( SettingsStore::COL_TWOFA, $defaults );

		return is_array( $settings ) ? wp_parse_args( $settings, $defaults ) : $defaults;
	}

	/** @return string[] */
	public static function enforced_roles( array $settings ): array {
		if ( empty( $settings['enabled'] ) || ! is_array( $settings['enforce_for_roles'] ?? null ) ) {
			return [];
		}

		return array_values( array_filter( array_map( 'sanitize_key', $settings['enforce_for_roles'] ) ) );
	}

	public static function is_role_enforced( \WP_User $user, array $settings ): bool {
		$enforced = self::enforced_roles( $settings );
		if ( empty( $settings['enabled'] ) ) {
			return false;
		}
		$roles = AccountRoles::roles( $user );
		return ! empty( array_intersect( $roles, $enforced ) );
	}

	public static function grace_seconds( array $settings ): int {
		return max( 0, (int) ( $settings['grace_period_days'] ?? 3 ) ) * DAY_IN_SECONDS;
	}

	/**
	 * A null deadline means the grace clock has not started; it starts at the next sign-in or protected page.
	 *
	 * @return array{status:string,required:bool,deadline:?int}
	 */
	public static function resolve( bool $enrolled, bool $enforced, ?int $deadline, array $settings ): array {
		if ( $enrolled ) {
			return [
				'status'   => empty( $settings['enabled'] ) ? self::PAUSED : self::ENABLED,
				'required' => $enforced,
				'deadline' => null,
			];
		}

		if ( ! $enforced ) {
			return [ 'status' => self::OPTIONAL, 'required' => false, 'deadline' => null ];
		}

		return [
			'status'   => null === $deadline || time() < $deadline ? self::GRACE : self::OVERDUE,
			'required' => true,
			'deadline' => $deadline,
		];
	}

	/** @return array{status:string,required:bool,deadline:?int} */
	public static function for_user( \WP_User $user, array $settings, ?object $row ): array {
		$enrolled = EnrollmentStore::is_enrolled( $row );
		$enforced = self::is_role_enforced( $user, $settings );
		$deadline = ( ! $enrolled && $enforced ) ? self::peek_deadline( $user->ID, $settings ) : null;

		return self::resolve( $enrolled, $enforced, $deadline, $settings );
	}

	public static function deadline_meta_key(): string {
		return self::DEADLINE_META . '_' . InstallationScope::storage_blog_id();
	}

	/**
	 * Grace start timestamps from before absolute deadlines; read until the V10 migration converts them.
	 *
	 * @return string[]
	 */
	public static function legacy_start_meta_keys(): array {
		$keys = [ self::LEGACY_START_META . '_' . InstallationScope::storage_blog_id() ];
		if ( ! is_multisite() || 1 === get_current_blog_id() ) {
			$keys[] = self::LEGACY_START_META;
		}

		return $keys;
	}

	public static function peek_deadline( int $user_id, array $settings ): ?int {
		$deadline = (int) get_user_meta( $user_id, self::deadline_meta_key(), true );
		if ( $deadline > 0 ) {
			return $deadline;
		}
		foreach ( self::legacy_start_meta_keys() as $key ) {
			$start = (int) get_user_meta( $user_id, $key, true );
			if ( $start > 0 ) {
				return $start + self::grace_seconds( $settings );
			}
		}

		return null;
	}

	/** Start the grace clock if it has not started yet. */
	public static function ensure_deadline( int $user_id, array $settings ): int {
		$deadline = self::peek_deadline( $user_id, $settings );
		if ( null === $deadline ) {
			$deadline = time() + self::grace_seconds( $settings );
			self::set_deadline( $user_id, $deadline );
		}

		return $deadline;
	}

	public static function set_deadline( int $user_id, int $deadline ): bool {
		$key = self::deadline_meta_key();

		return false !== update_user_meta( $user_id, $key, $deadline )
			|| (string) $deadline === (string) get_user_meta( $user_id, $key, true );
	}

	public static function clear_deadline( int $user_id ): void {
		foreach ( array_merge( [ self::deadline_meta_key() ], self::legacy_start_meta_keys() ) as $key ) {
			delete_user_meta( $user_id, $key );
		}
	}

	public static function clear_all_deadlines(): void {
		foreach ( array_merge( [ self::deadline_meta_key() ], self::legacy_start_meta_keys() ) as $key ) {
			delete_metadata( 'user', 0, $key, '', true );
		}
	}

	/** Drop the deadline once no role requires 2FA; a newly enforced account's clock starts at its next sign-in or protected page. */
	public static function sync_deadline( \WP_User $user, array $settings ): void {
		if ( ! empty( $settings['enabled'] ) && ! self::is_role_enforced( $user, $settings ) ) {
			self::clear_deadline( $user->ID );
		}
	}

	/** Whether sign-in must stop for 2FA setup; starts the grace clock if it has not started. */
	public static function setup_due( \WP_User $user, array $settings ): bool {
		return self::is_role_enforced( $user, $settings )
			&& ! LoginInterstitial::is_2fa_enabled_for_user( $user->ID )
			&& time() >= self::ensure_deadline( $user->ID, $settings );
	}

	/** Drop deadlines held by accounts the current policy no longer covers. */
	public static function prune_deadlines( array $settings ): void {
		$users = get_users( [ 'blog_id' => InstallationScope::uses_shared_storage() ? 0 : get_current_blog_id(), 'meta_key' => self::deadline_meta_key(), 'fields' => 'all' ] ); // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Only accounts that still owe setup carry this key.
		foreach ( $users as $user ) {
			if ( ! self::is_role_enforced( $user, $settings ) ) {
				self::clear_deadline( $user->ID );
			}
		}
	}
}
