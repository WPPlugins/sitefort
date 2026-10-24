<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\Capabilities;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Paginated 2FA roster and coverage counts for administrators. */
final class UserDirectory {

	public const STATUS_FILTERS = [ 'all', 'enabled', 'grace', 'overdue', 'optional' ];

	private const COVERAGE_TRANSIENT = 'sitefort_2fa_coverage';
	private const COVERAGE_TTL       = 5 * MINUTE_IN_SECONDS;
	private const MAX_PER_PAGE       = 100;

	/**
	 * @param array{status?:string,role?:string,search?:string,page?:int,per_page?:int,required_only?:bool} $args
	 * @return array{items:array<int,array<string,mixed>>,total:int,page:int,per_page:int}
	 */
	public static function list( array $args ): array {
		$settings = EnrollmentStatus::settings();
		$page     = max( 1, (int) ( $args['page'] ?? 1 ) );
		$per_page = max( 1, min( self::MAX_PER_PAGE, (int) ( $args['per_page'] ?? 20 ) ) );

		$query_args = self::query_args( (string) ( $args['status'] ?? 'all' ), (string) ( $args['role'] ?? '' ), $settings, ! empty( $args['required_only'] ), ! empty( $args['primary_role'] ) );
		if ( null === $query_args ) {
			return [ 'items' => [], 'total' => 0, 'page' => $page, 'per_page' => $per_page ];
		}

		$search = trim( (string) ( $args['search'] ?? '' ) );
		if ( '' !== $search ) {
			$query_args['search']         = '*' . $search . '*';
			$query_args['search_columns'] = [ 'user_login', 'user_email', 'display_name' ];
		}

		$query = self::run( $query_args + [
			'number'  => $per_page,
			'paged'   => $page,
			'orderby' => 'display_name',
			'order'   => 'ASC',
			'fields'  => 'all',
		] );

		$users = $query->get_results();
		$ids   = array_map( static fn( \WP_User $user ): int => (int) $user->ID, $users );
		if ( ! empty( $ids ) ) {
			update_meta_cache( 'user', $ids );
		}
		$rows   = self::rows_for( $ids );
		$counts = self::recovery_counts_for( $ids );

		$items = [];
		foreach ( $users as $user ) {
			$items[] = self::present( $user, $rows[ (int) $user->ID ] ?? null, $counts[ (int) $user->ID ] ?? 0, $settings );
		}

		return [
			'items'    => $items,
			'total'    => (int) $query->get_total(),
			'page'     => $page,
			'per_page' => $per_page,
		];
	}

	/** @return array<string,mixed> */
	public static function coverage(): array {
		$cached = InstallationScope::get_transient( self::COVERAGE_TRANSIENT );
		if ( is_array( $cached ) ) {
			return $cached;
		}

		$settings = EnrollmentStatus::settings();
		$required = ! empty( EnrollmentStatus::enforced_roles( $settings ) ) || ( InstallationScope::uses_shared_storage() && ! empty( $settings['enabled'] ) );
		$counts   = InstallationScope::uses_shared_storage() ? [ 'total_users' => self::count( 'all', '', $settings ), 'avail_roles' => [] ] : count_users();

		$coverage = [
			'total'             => (int) ( $counts['total_users'] ?? 0 ),
			'enrolled'          => self::count( 'enabled', '', $settings ),
			'required'          => $required ? self::count_required( $settings ) : 0,
			'required_enrolled' => $required ? self::count_required( $settings, true ) : 0,
			'grace'             => $required ? self::count( 'grace', '', $settings ) : 0,
			'overdue'           => $required ? self::count( 'overdue', '', $settings ) : 0,
			'by_method'         => self::enrolled_by_method(),
			'by_role'           => self::by_role( $settings, $counts ),
		];

		InstallationScope::set_transient( self::COVERAGE_TRANSIENT, $coverage, self::COVERAGE_TTL );

		return $coverage;
	}

	public static function manage_url( int $user_id ): string {
		$slug = defined( 'SITEFORT_PLUGIN_SLUG' ) ? SITEFORT_PLUGIN_SLUG : 'sitefort';

		return add_query_arg( [ 'page' => $slug . '-login-security', 'tab' => 'two-factor', 'view' => 'users', 'user' => $user_id ], InstallationScope::admin_url( 'admin.php' ) );
	}

	public static function flush_coverage(): void {
		InstallationScope::delete_transient( self::COVERAGE_TRANSIENT );
	}

	/** @return array<string,mixed> */
	public static function present( \WP_User $user, ?object $row, int $recovery_codes, array $settings ): array {
		$enrolled = EnrollmentStore::is_enrolled( $row );
		$status   = EnrollmentStatus::for_user( $user, $settings, $row );
		$trusted  = $enrolled ? (int) ( $row->remember_expires ?? 0 ) : 0;
		$roles    = \SiteFort\Includes\AccountRoles::roles( $user );

		return [
			'id'                       => (int) $user->ID,
			'login'                    => $user->user_login,
			'display_name'             => $user->display_name,
			'email'                    => $user->user_email,
			'role'                     => self::primary_role_label( $user, $roles, $settings ),
			'no_site_role'             => InstallationScope::uses_shared_storage() && [] === $roles,
			'status'                   => $status['status'],
			'required'                 => $status['required'],
			'deadline'                 => $status['deadline'],
			'method'                   => $enrolled ? EnrollmentStore::method_of( $row ) : null,
			'enrolled_at'              => $enrolled ? (int) $row->confirmed_at : null,
			'last_verified_at'         => $enrolled && ! empty( $row->last_used_at ) ? (int) $row->last_used_at : null,
			'recovery_codes_remaining' => $enrolled ? $recovery_codes : null,
			'trusted_until'            => $trusted > time() ? $trusted : null,
			'reminded_at'              => (int) get_user_meta( $user->ID, EnrollmentActions::reminder_meta_key(), true ) ?: null,
			'avatar'                   => (string) get_avatar_url( $user->ID, [ 'size' => 64 ] ),
			'edit_url'                 => (string) get_edit_user_link( $user->ID ),
			'is_self'                  => get_current_user_id() === (int) $user->ID,
			'can_manage'               => Capabilities::can_edit_user_account( (int) $user->ID ),
		];
	}

	/** The one role an account is listed and counted under (see role_order()). */
	private static function primary_role_label( \WP_User $user, array $roles, array $settings ): string {
		$names = wp_roles()->get_names();
		foreach ( self::role_order( $settings ) as $role ) {
			if ( in_array( $role, $roles, true ) ) {
				return translate_user_role( $names[ $role ] );
			}
		}

		if ( ! InstallationScope::uses_shared_storage() ) {
			return '';
		}

		// A role registered only on the subsite that grants it.
		foreach ( \SiteFort\Includes\AccountRoles::roles_by_site( $user ) as $site_id => $site_roles ) {
			$site_names = self::site_role_names( $site_id );
			foreach ( $site_roles as $role ) {
				if ( isset( $site_names[ $role ] ) ) {
					return translate_user_role( $site_names[ $role ] );
				}
			}
		}

		return '';
	}

	/** @return array<string,string> Role display names defined on one site. */
	private static function site_role_names( int $site_id ): array {
		static $names = [];
		if ( ! isset( $names[ $site_id ] ) ) {
			$names[ $site_id ] = [];
			if ( ! get_site( $site_id ) ) {
				return [];
			}

			// get_blog_option() would switch sites and load every autoloaded option.
			global $wpdb;
			$prefix  = $wpdb->get_blog_prefix( $site_id );
			$options = SchemaInspector::table_identifier( $prefix . 'options' );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Validated core options table of an existing site; memoized per request.
			$definitions = maybe_unserialize( (string) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$options} WHERE option_name = %s", $prefix . 'user_roles' ) ) );
			foreach ( is_array( $definitions ) ? $definitions : [] as $role => $definition ) {
				if ( is_array( $definition ) && (string) ( $definition['name'] ?? '' ) !== '' ) {
					$names[ $site_id ][ (string) $role ] = (string) $definition['name'];
				}
			}
		}

		return $names[ $site_id ];
	}

	/** Null when the filter cannot match anyone. With $primary_role, a multi-role account matches only its main role (see role_order()). */
	public static function query_args( string $status, string $role, array $settings, bool $required_only = false, bool $primary_role = false ): ?array {
		$status   = in_array( $status, self::STATUS_FILTERS, true ) ? $status : 'all';
		$role     = sanitize_key( $role );
		$enforced = EnrollmentStatus::enforced_roles( $settings );
		if ( InstallationScope::uses_shared_storage() && ! empty( $settings['enabled'] ) ) {
			$enforced[] = 'sitefort_super_admin';
		}
		$args     = [ 'sitefort_2fa_status' => $status ];

		if ( '' !== $role ) {
			$args['role__in'] = [ $role ];
			if ( $primary_role ) {
				$order    = self::role_order( $settings );
				$position = array_search( $role, $order, true );
				if ( false !== $position && $position > 0 ) {
					$args['role__not_in'] = array_slice( $order, 0, $position );
				}
			}
		}

		if ( 'grace' === $status || 'overdue' === $status ) {
			$roles = '' !== $role ? array_values( array_intersect( [ $role ], $enforced ) ) : $enforced;
			if ( empty( $roles ) ) {
				return null;
			}
			$args['role__in'] = $roles;
		}

		if ( 'optional' === $status && ! empty( $enforced ) ) {
			if ( '' !== $role && in_array( $role, $enforced, true ) ) {
				return null;
			}
			$args['role__not_in'] = array_values( array_unique( array_merge( $args['role__not_in'] ?? [], $enforced ) ) );
		}

		if ( $required_only ) {
			if ( empty( $enforced ) || 'optional' === $status ) {
				return null;
			}
			$args['role__in'] = $enforced;
			if ( '' !== $role ) {
				$args['role'] = $role;
			}
		}

		return $args;
	}

	/** @return int[] Accounts holding $role; on multisite, on any site, with super admins as administrators. */
	public static function user_ids_with_role( string $role ): array {
		if ( ! InstallationScope::uses_shared_storage() ) {
			return array_map( 'intval', get_users( [ 'role' => $role, 'fields' => 'ID' ] ) );
		}
		return array_map( 'intval', self::run( [ 'role' => $role, 'fields' => 'ID', 'sitefort_2fa_status' => 'all' ] )->get_results() );
	}

	private static function run( array $args ): \WP_User_Query {
		$status = (string) ( $args['sitefort_2fa_status'] ?? 'all' );
		$network_roles = null;
		if ( InstallationScope::uses_shared_storage() ) {
			$network_roles = [ 'any' => (array) ( $args['role__in'] ?? [] ), 'none' => (array) ( $args['role__not_in'] ?? [] ) ];
			if ( ! empty( $args['role'] ) ) {
				$network_roles['any'] = [ $args['role'] ];
			}
			unset( $args['role'], $args['role__in'], $args['role__not_in'] );
			$args['blog_id'] = 0;
		}
		$filter = static function ( \WP_User_Query $query ) use ( $status, $network_roles ): void {
			if ( ! isset( $query->query_vars['sitefort_2fa_status'] ) ) {
				return;
			}
			self::apply_status_sql( $query, $status );
			if ( $network_roles !== null ) {
				if ( $network_roles['any'] ) {
					$query->query_where .= ' AND (' . self::network_role_sql( $network_roles['any'] ) . ')';
				}
				if ( $network_roles['none'] ) {
					$query->query_where .= ' AND NOT (' . self::network_role_sql( $network_roles['none'] ) . ')';
				}
			}
		};

		add_action( 'pre_user_query', $filter );
		try {
			return new \WP_User_Query( $args );
		} finally {
			remove_action( 'pre_user_query', $filter );
		}
	}

	private static function network_role_sql( array $roles ): string {
		global $wpdb;
		$parts = [];
		foreach ( $roles as $role ) {
			if ( $role === 'sitefort_super_admin' || $role === 'administrator' ) {
				$admins = \SiteFort\Includes\AccountRoles::super_admins();
				if ( $admins ) {
					$slots = implode( ',', array_fill( 0, count( $admins ), '%s' ) );
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- $slots is one %s placeholder per login.
					$parts[] = $wpdb->prepare( "{$wpdb->users}.user_login IN ({$slots})", ...$admins );
				}
				if ( $role === 'sitefort_super_admin' ) {
					continue;
				}
			}
			$pattern = '^' . preg_quote( (string) $wpdb->base_prefix ) . '([0-9]+_)?capabilities$';
			$parts[] = $wpdb->prepare( "EXISTS (SELECT 1 FROM {$wpdb->usermeta} sf2fa_role WHERE sf2fa_role.user_id = {$wpdb->users}.ID AND sf2fa_role.meta_key REGEXP %s AND sf2fa_role.meta_value LIKE %s)", $pattern, '%' . $wpdb->esc_like( serialize( (string) $role ) . 'b:1;' ) . '%' );
		}
		return $parts ? implode( ' OR ', $parts ) : '1=0';
	}

	public static function apply_status_sql( \WP_User_Query $query, string $status ): void {
		global $wpdb;

		if ( 'all' === $status ) {
			return;
		}

		$table    = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_two_factor' );
		$enrolled = '(sf2fa.is_enabled = 1 AND sf2fa.confirmed_at IS NOT NULL)';

		$query->query_from .= " LEFT JOIN {$table} sf2fa ON sf2fa.user_id = {$wpdb->users}.ID";

		if ( 'enabled' === $status ) {
			$query->query_where .= " AND {$enrolled}";
			return;
		}

		$query->query_where .= ' AND (sf2fa.user_id IS NULL OR sf2fa.is_enabled = 0 OR sf2fa.confirmed_at IS NULL)';

		if ( 'grace' !== $status && 'overdue' !== $status ) {
			return;
		}

		$query->query_from .= $wpdb->prepare(
			" LEFT JOIN {$wpdb->usermeta} sf2fa_deadline ON sf2fa_deadline.user_id = {$wpdb->users}.ID AND sf2fa_deadline.meta_key = %s",
			EnrollmentStatus::deadline_meta_key()
		);
		$query->query_where .= 'grace' === $status
			? $wpdb->prepare( ' AND (sf2fa_deadline.meta_value IS NULL OR CAST(sf2fa_deadline.meta_value AS UNSIGNED) > %d)', time() )
			: $wpdb->prepare( ' AND CAST(sf2fa_deadline.meta_value AS UNSIGNED) <= %d', time() );
	}

	private static function count( string $status, string $role, array $settings, bool $primary_role = false ): int {
		$args = self::query_args( $status, $role, $settings, false, $primary_role );
		if ( null === $args ) {
			return 0;
		}

		return (int) self::run( $args + [ 'number' => 1, 'fields' => 'ID', 'count_total' => true ] )->get_total();
	}

	private static function count_required( array $settings, bool $enrolled_only = false ): int {
		$roles = EnrollmentStatus::enforced_roles( $settings );
		if ( InstallationScope::uses_shared_storage() && ! empty( $settings['enabled'] ) ) {
			$roles[] = 'sitefort_super_admin';
		}
		$args = [
			'sitefort_2fa_status' => $enrolled_only ? 'enabled' : 'all',
			'role__in'            => $roles,
			'number'              => 1,
			'fields'              => 'ID',
			'count_total'         => true,
		];

		return (int) self::run( $args )->get_total();
	}

	/** @return array<int,array{role:string,label:string,total:int,required:bool,enabled:int,grace:int,overdue:int}> */
	private static function by_role( array $settings, array $counts ): array {
		$names    = wp_roles()->get_names();
		$enforced = EnrollmentStatus::enforced_roles( $settings );
		$rows     = [];

		foreach ( self::role_order( $settings ) as $role ) {
			if ( ! InstallationScope::uses_shared_storage() && (int) ( $counts['avail_roles'][ $role ] ?? 0 ) < 1 ) {
				continue;
			}
			$total = self::count( 'all', $role, $settings, true );
			if ( $total < 1 ) {
				continue;
			}
			$required = in_array( $role, $enforced, true );
			$rows[]   = [
				'role'     => $role,
				'label'    => translate_user_role( $names[ $role ] ),
				'total'    => $total,
				'required' => $required,
				'enabled'  => self::count( 'enabled', $role, $settings, true ),
				'grace'    => $required ? self::count( 'grace', $role, $settings, true ) : 0,
				'overdue'  => $required ? self::count( 'overdue', $role, $settings, true ) : 0,
			];
		}

		usort( $rows, static fn( array $a, array $b ): int => [ $b['required'], $b['total'] ] <=> [ $a['required'], $a['total'] ] );

		return $rows;
	}

	/**
	 * Enforced roles first, then registration order, so a multi-role account counts under one role.
	 *
	 * @return string[]
	 */
	private static function role_order( array $settings ): array {
		$registered = array_map( 'strval', array_keys( wp_roles()->get_names() ) );
		$enforced   = EnrollmentStatus::enforced_roles( $settings );

		return array_merge( array_values( array_intersect( $registered, $enforced ) ), array_values( array_diff( $registered, $enforced ) ) );
	}

	/** @return array{totp:int,email:int} */
	private static function enrolled_by_method(): array {
		global $wpdb;

		$counts     = [ 'totp' => 0, 'email' => 0 ];
		$table_name = InstallationScope::table_prefix() . 'sitefort_two_factor';
		if ( ! SchemaInspector::table_exists( $table_name ) ) {
			return $counts;
		}

		$table = SchemaInspector::table_identifier( $table_name );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$rows = $wpdb->get_results( "SELECT method, COUNT(*) AS total FROM {$table} WHERE is_enabled = 1 AND confirmed_at IS NOT NULL GROUP BY method" );
		foreach ( (array) $rows as $row ) {
			if ( isset( $counts[ $row->method ] ) ) {
				$counts[ $row->method ] = (int) $row->total;
			}
		}

		return $counts;
	}

	/**
	 * @param int[] $ids
	 * @return array<int,object>
	 */
	public static function rows_for( array $ids ): array {
		global $wpdb;

		if ( empty( $ids ) ) {
			return [];
		}

		$table        = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_two_factor' );
		$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT user_id, method, is_enabled, confirmed_at, last_used_at, remember_expires FROM {$table} WHERE user_id IN ({$placeholders})", $ids ) );

		$indexed = [];
		foreach ( (array) $rows as $row ) {
			$indexed[ (int) $row->user_id ] = $row;
		}

		return $indexed;
	}

	/**
	 * @param int[] $ids
	 * @return array<int,int>
	 */
	private static function recovery_counts_for( array $ids ): array {
		global $wpdb;

		$table_name = InstallationScope::table_prefix() . RecoveryCodes::TABLE_NAME;
		if ( empty( $ids ) || ! SchemaInspector::table_exists( $table_name ) ) {
			return [];
		}

		$table        = SchemaInspector::table_identifier( $table_name );
		$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT user_id, COUNT(*) AS remaining FROM {$table} WHERE user_id IN ({$placeholders}) AND used_at IS NULL GROUP BY user_id", $ids ) );

		$counts = [];
		foreach ( (array) $rows as $row ) {
			$counts[ (int) $row->user_id ] = (int) $row->remaining;
		}

		return $counts;
	}
}
