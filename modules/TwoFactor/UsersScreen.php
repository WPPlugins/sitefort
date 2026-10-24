<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

use SiteFort\Includes\Capabilities;
use SiteFort\Includes\RequestInput;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** 2FA column, filter views, and row action on the WordPress Users screen. */
final class UsersScreen {

	private const COLUMN = 'sitefort_2fa';
	private const FILTER = 'sitefort_2fa';
	private const VIEWS  = [ 'overdue', 'grace', 'enabled' ];
	private const BULK   = 'sitefort_2fa_remind';
	private const NOTICE_ARGS = [
		'sitefort_2fa_reminded'     => 'sent',
		'sitefort_2fa_cooldown'     => 'cooldown',
		'sitefort_2fa_not_required' => 'not_required',
		'sitefort_2fa_not_allowed'  => 'not_allowed',
		'sitefort_2fa_failed'       => 'failed',
	];

	/** @var array<int,object>|null */
	private ?array $rows = null;

	private ?array $settings = null;

	public function register( \SiteFort\Includes\Module_Loader $loader ): void {
		$loader->add_filter( 'manage_users_columns', $this, 'add_column', 20, 1 );
		$loader->add_filter( 'manage_users_custom_column', $this, 'render_column', 10, 3 );
		$loader->add_filter( 'views_users', $this, 'add_views', 20, 1 );
		$loader->add_filter( 'users_list_table_query_args', $this, 'filter_query_args', 20, 1 );
		$loader->add_action( 'pre_user_query', $this, 'apply_filter_sql', 10, 1 );
		$loader->add_filter( 'user_row_actions', $this, 'add_row_action', 20, 2 );
		$loader->add_filter( 'bulk_actions-users', $this, 'add_bulk_action', 20, 1 );
		// users.php strips the nonce in a redirect before handle_bulk_actions runs.
		$loader->add_action( 'load-users.php', $this, 'handle_bulk_action', 10, 0 );
		$loader->add_action( 'admin_notices', $this, 'render_bulk_notice', 10, 0 );
		$loader->add_filter( 'removable_query_args', $this, 'removable_query_args', 10, 1 );
		if ( is_multisite() ) {
			$loader->add_filter( 'wpmu_users_columns', $this, 'add_column', 20, 1 );
			$loader->add_filter( 'views_users-network', $this, 'add_views', 20, 1 );
			$loader->add_filter( 'ms_user_row_actions', $this, 'add_row_action', 20, 2 );
			$loader->add_filter( 'bulk_actions-users-network', $this, 'add_bulk_action', 20, 1 );
			$loader->add_filter( 'handle_network_bulk_actions-users-network', $this, 'handle_network_bulk_action', 10, 3 );
			$loader->add_action( 'network_admin_notices', $this, 'render_bulk_notice', 10, 0 );
		}
	}

	private function active(): bool {
		return Capabilities::can_manage_plugin();
	}

	private function settings(): array {
		return $this->settings ??= EnrollmentStatus::settings();
	}

	private function current_filter(): string {
		$filter = sanitize_key( (string) RequestInput::scalar( INPUT_GET, self::FILTER ) );

		return in_array( $filter, self::VIEWS, true ) ? $filter : '';
	}

	public function add_column( array $columns ): array {
		if ( ! $this->active() ) {
			return $columns;
		}
		$columns[ self::COLUMN ] = esc_html__( '2FA', 'sitefort' );

		return $columns;
	}

	/**
	 * @param string $output
	 * @param string $column
	 * @param int $user_id
	 */
	public function render_column( $output, $column, $user_id ) {
		if ( self::COLUMN !== $column || ! $this->active() ) {
			return $output;
		}

		$user = get_userdata( (int) $user_id );
		if ( ! $user instanceof \WP_User ) {
			return $output;
		}

		return self::status_pill( $user, $this->settings(), $this->rows()[ $user->ID ] ?? null );
	}

	public static function status_pill( \WP_User $user, array $settings, ?object $row ): string {
		$status = EnrollmentStatus::for_user( $user, $settings, $row );
		$labels = [
			EnrollmentStatus::ENABLED  => __( 'Enabled', 'sitefort' ),
			EnrollmentStatus::PAUSED   => __( 'Paused', 'sitefort' ),
			EnrollmentStatus::OVERDUE  => __( 'Overdue', 'sitefort' ),
			EnrollmentStatus::OPTIONAL => __( 'Not set up', 'sitefort' ),
		];
		$label = EnrollmentStatus::GRACE === $status['status']
			? ( null !== $status['deadline']
				? sprintf( /* translators: %s: setup deadline date. */ __( 'Due %s', 'sitefort' ), wp_date( \get_option( 'date_format' ), $status['deadline'] ) )
				: __( 'Pending', 'sitefort' ) )
			: $labels[ $status['status'] ];

		return '<span class="sitefort-2fa-pill sitefort-2fa-pill--' . esc_attr( $status['status'] ) . '">' . esc_html( $label ) . '</span>';
	}

	/** @return array<int,object> */
	private function rows(): array {
		if ( null === $this->rows ) {
			global $wp_list_table;
			$items      = isset( $wp_list_table->items ) && is_array( $wp_list_table->items ) ? $wp_list_table->items : [];
			$ids        = array_map( static fn( $item ): int => (int) ( $item->ID ?? 0 ), array_values( $items ) );
			$this->rows = UserDirectory::rows_for( $ids );
		}

		return $this->rows;
	}

	public function add_views( array $views ): array {
		if ( ! $this->active() || empty( $this->settings()['enabled'] ) ) {
			return $views;
		}

		$coverage = UserDirectory::coverage();
		$current  = $this->current_filter();
		$counts   = [ 'overdue' => (int) $coverage['overdue'], 'grace' => (int) $coverage['grace'], 'enabled' => (int) $coverage['enrolled'] ];
		$labels   = [
			'overdue' => __( '2FA overdue', 'sitefort' ),
			'grace'   => __( '2FA due', 'sitefort' ),
			'enabled' => __( '2FA enabled', 'sitefort' ),
		];

		if ( '' !== $current && isset( $views['all'] ) ) {
			$views['all'] = str_replace( [ ' class="current"', ' aria-current="page"' ], '', $views['all'] );
		}

		foreach ( self::VIEWS as $view ) {
			if ( 0 === $counts[ $view ] && $current !== $view ) {
				continue;
			}
			$views[ 'sitefort-2fa-' . $view ] = sprintf(
				'<a href="%1$s"%2$s>%3$s <span class="count">(%4$s)</span></a>',
				esc_url( add_query_arg( self::FILTER, $view, is_network_admin() ? network_admin_url( 'users.php' ) : admin_url( 'users.php' ) ) ),
				$current === $view ? ' class="current" aria-current="page"' : '',
				esc_html( $labels[ $view ] ),
				esc_html( number_format_i18n( $counts[ $view ] ) )
			);
		}

		return $views;
	}

	public function filter_query_args( array $args ): array {
		$filter = $this->current_filter();
		if ( '' === $filter || ! $this->active() ) {
			return $args;
		}

		$role   = isset( $args['role'] ) && is_string( $args['role'] ) ? $args['role'] : '';
		$scoped = UserDirectory::query_args( $filter, $role, $this->settings() );
		if ( null === $scoped ) {
			$args['include'] = [ 0 ];
			return $args;
		}

		unset( $args['role'] );

		return array_merge( $args, $scoped, [ 'sitefort_2fa_list' => true ] );
	}

	public function apply_filter_sql( \WP_User_Query $query ): void {
		$status = $query->query_vars['sitefort_2fa_status'] ?? null;
		if ( empty( $query->query_vars['sitefort_2fa_list'] ) || ! is_string( $status ) ) {
			return;
		}

		UserDirectory::apply_status_sql( $query, $status );
	}

	public function add_row_action( array $actions, \WP_User $user ): array {
		if ( ! $this->active() || ! Capabilities::can_edit_user_account( $user->ID ) ) {
			return $actions;
		}

		$url = get_current_user_id() === $user->ID
			? admin_url( 'profile.php#sitefort-2fa-profile' )
			: UserDirectory::manage_url( $user->ID );

		$actions['sitefort_2fa'] = sprintf(
			'<a href="%1$s" aria-label="%2$s">%3$s</a>',
			esc_url( $url ),
			esc_attr( sprintf( /* translators: %s: username. */ __( 'Two-factor authentication for %s', 'sitefort' ), $user->user_login ) ),
			esc_html__( '2FA', 'sitefort' )
		);

		return $actions;
	}

	public function add_bulk_action( array $actions ): array {
		if ( $this->active() && ! empty( $this->settings()['enabled'] ) ) {
			$actions[ self::BULK ] = __( 'Send 2FA setup reminder', 'sitefort' );
		}

		return $actions;
	}

	public function handle_bulk_action(): void {
		$action = sanitize_key( (string) RequestInput::scalar( INPUT_GET, 'action' ) );
		if ( '' === $action || '-1' === $action ) {
			$action = sanitize_key( (string) RequestInput::scalar( INPUT_GET, 'action2' ) );
		}
		if ( self::BULK !== $action || ! $this->active() ) {
			return;
		}
		check_admin_referer( 'bulk-users' );

		$user_ids = isset( $_GET['users'] ) && is_array( $_GET['users'] ) ? wp_unslash( $_GET['users'] ) : []; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Cast to integers in remind().
		$back     = remove_query_arg( array_keys( self::NOTICE_ARGS ), wp_get_referer() ?: admin_url( 'users.php' ) );
		wp_safe_redirect( add_query_arg( $this->remind( $user_ids ), $back ) );
		exit;
	}

	/** Core verified the bulk-users-network nonce before this filter. */
	public function handle_network_bulk_action( $sendback, $action, $user_ids ) {
		if ( self::BULK !== $action || ! $this->active() ) {
			return $sendback;
		}
		return add_query_arg( $this->remind( (array) $user_ids ), remove_query_arg( array_keys( self::NOTICE_ARGS ), (string) $sendback ) );
	}

	/** @return array<string,int> Notice query args. */
	private function remind( array $user_ids ): array {
		$counts = EnrollmentActions::remind_many( array_slice( array_map( 'absint', $user_ids ), 0, 200 ), $this->settings() );
		$args   = [];
		foreach ( self::NOTICE_ARGS as $arg => $key ) {
			$args[ $arg ] = $counts[ $key ];
		}
		return $args;
	}

	public function removable_query_args( array $args ): array {
		return array_merge( $args, array_keys( self::NOTICE_ARGS ) );
	}

	public function render_bulk_notice(): void {
		global $pagenow;
		if ( 'users.php' !== $pagenow || ! $this->active() || ! RequestInput::has( INPUT_GET, 'sitefort_2fa_reminded' ) ) {
			return;
		}

		$counts = [];
		foreach ( self::NOTICE_ARGS as $arg => $key ) {
			$counts[ $key ] = absint( RequestInput::scalar( INPUT_GET, $arg ) );
		}
		$tone = $counts['sent'] > 0 ? 'notice-success' : ( $counts['failed'] > 0 ? 'notice-error' : 'notice-info' );
		printf(
			'<div class="notice %1$s is-dismissible"><p>%2$s</p></div>',
			esc_attr( $tone ),
			esc_html( EnrollmentActions::reminder_summary( $counts ) )
		);
	}
}
