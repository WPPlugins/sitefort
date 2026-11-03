<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\AdminAppBuild;
use SiteFort\Includes\Capabilities;
use SiteFort\Includes\Interfaces\Module;
use SiteFort\Includes\Module_Loader;
use SiteFort\Includes\RequestInput;
use SiteFort\Includes\InstallationScope;

/** Two-factor authentication module controller. */
class TwoFactor implements Module {

	private array $settings;

	private LoginInterstitial $login_interstitial;

	private const DEFAULT_ROLES_SEED_OPTION = 'sitefort_twofa_default_roles_seeded';

	public function __construct( string $plugin_name, string $version ) {
		$this->load_settings();
		$this->maybe_seed_default_enforce_roles();
	}

	public function initialize( Module_Loader $loader ): void {
		// Registered while disabled too, so deleted accounts never keep 2FA rows.
		$loader->add_action( 'delete_user', $this, 'on_delete_user' );
		// Removing membership must never delete a shared account's credentials.
		$loader->add_action( 'wpmu_delete_user', $this, 'on_delete_user' );
		foreach ( [ 'set_user_role', 'add_user_role', 'remove_user_role', 'granted_super_admin', 'revoked_super_admin' ] as $role_event ) {
			$loader->add_action( $role_event, $this, 'sync_enforcement_deadline', 20, 1 );
		}
		$loader->add_action( 'sitefort_password_changed', $this, 'revoke_user_trust', 10, 1 );

		// Settings and in-flight challenge routes remain available while disabled.
		$this->login_interstitial = new LoginInterstitial( $this->settings );
		$loader->add_action( 'rest_api_init', new TwoFactorApi(), 'register_routes' );
		$loader->add_action( 'rest_api_init', new TwoFactorUsersApi(), 'register_routes' );
		foreach ( [ 'sitefort_2fa_enrolled', 'sitefort_2fa_disabled', 'sitefort_2fa_reset_by_admin', 'sitefort_2fa_method_changed', 'sitefort_2fa_grace_extended', 'set_user_role', 'add_user_role', 'remove_user_role', 'granted_super_admin', 'revoked_super_admin', 'user_register', 'deleted_user', 'remove_user_from_blog', 'add_user_to_blog' ] as $coverage_event ) {
			$loader->add_action( $coverage_event, $this, 'flush_coverage', 10, 0 );
		}
		$loader->add_action( 'login_form_sitefort_2fa', $this->login_interstitial, 'render_2fa_form' );
		$loader->add_action( 'login_form_sitefort_2fa_setup', new SetupInterstitial(), 'render', 10, 0 );
		$loader->add_action( 'login_form_sitefort_2fa_reset', new ResetInterstitial(), 'render', 10, 0 );
		$loader->add_filter( 'login_message', $this->login_interstitial, 'render_login_notice', 10, 1 );
		$loader->add_action( 'woocommerce_before_customer_login_form', $this->login_interstitial, 'render_woocommerce_login_notice', 10, 0 );
		$loader->add_action( 'sitefort_auth_before_login_finalized', $this, 'finalize_remembered_device', 10, 2 );

		if ( empty( $this->settings['enabled'] ) ) {
			return;
		}

		( new UsersScreen() )->register( $loader );
		$loader->add_action( 'show_user_profile', $this, 'render_profile_section' );
		$loader->add_action( 'edit_user_profile', $this, 'render_user_edit_section' );
		$loader->add_action( 'admin_enqueue_scripts', $this, 'enqueue_profile_script' );
		$loader->add_action( 'admin_notices', $this, 'render_enforcement_notice' );
		$loader->add_action( 'network_admin_notices', $this, 'render_enforcement_notice' );
		$loader->add_action( 'admin_init', $this, 'enforce_2fa_setup' );

		$loader->add_action( 'init', $this, 'register_woocommerce_endpoint', 20, 0 );
		$loader->add_action( 'init', $this, 'register_shortcodes', 20, 0 );
		$loader->add_filter( 'woocommerce_account_menu_items', $this, 'add_woocommerce_account_menu_item', 20, 1 );
		$loader->add_action( 'woocommerce_account_sitefort-2fa_endpoint', $this, 'render_woocommerce_endpoint', 10, 0 );
		$loader->add_action( 'wp_enqueue_scripts', $this, 'enqueue_woocommerce_profile_assets', 30, 0 );
		$loader->add_action( 'wp_enqueue_scripts', $this, 'enqueue_shortcode_profile_assets', 30, 0 );
		$loader->add_action( 'init', $this, 'enforce_woocommerce_setup', 30, 0 );
	}

	public function register_shortcodes(): void {
		add_shortcode( 'sitefort_2fa', [ $this, 'render_management_shortcode' ] );
	}

	public function render_management_shortcode( array $_attributes = [] ): string {
		static $rendered = false;
		if ( ! is_user_logged_in() ) {
			return '<div class="sitefort-2fa-login-required">' . esc_html__( 'Sign in to your account to manage two-factor authentication.', 'sitefort' ) . '</div>';
		}
		if ( $rendered ) {
			return '<div class="sitefort-2fa-already-rendered">' . esc_html__( 'Two-factor authentication management is already shown on this page.', 'sitefort' ) . '</div>';
		}
		$rendered = true;
		$this->enqueue_profile_assets();
		return $this->get_frontend_management_markup( wp_get_current_user(), 'sitefort-2fa-management sitefort-2fa-frontend' );
	}

	private function get_frontend_management_markup( \WP_User $user, string $classes ): string {
		return '<div class="' . esc_attr( $classes ) . '">' . $this->host_markup( $user ) . '</div>';
	}

	/** 'profile' renders inside a wp-admin profile section, which supplies the heading, frame and admin colours. */
	private function host_markup( \WP_User $user, string $surface = 'frontend' ): string {
		$settings = EnrollmentStatus::settings();
		$config   = [
			'surface'         => $surface,
			'gracePeriodDays' => (int) ( $settings['grace_period_days'] ?? 3 ),
			'status'          => TwoFactorApi::status_payload( $user->ID, $settings ),
		];

		$classes = 'sitefort-2fa-host' . ( 'profile' === $surface ? ' sitefort-2fa-host--profile' : '' );

		return '<div id="sitefort-2fa-profile" class="' . esc_attr( $classes ) . '" data-config="' . esc_attr( (string) wp_json_encode( $config ) ) . '"></div>'
			. '<noscript><p>' . esc_html__( 'Managing two-factor authentication requires JavaScript.', 'sitefort' ) . '</p></noscript>';
	}

	public function enqueue_shortcode_profile_assets(): void {
		if ( ! is_user_logged_in() || ! is_singular() ) {
			return;
		}
		$post = get_post();
		if ( $post instanceof \WP_Post && has_shortcode( (string) $post->post_content, 'sitefort_2fa' ) ) {
			$this->enqueue_profile_assets();
		}
	}

	public function register_woocommerce_endpoint(): void {
		if ( ! function_exists( 'WC' ) ) {
			return;
		}
		add_rewrite_endpoint( 'sitefort-2fa', EP_ROOT | EP_PAGES );
		if ( '2' !== get_option( 'sitefort_woo_2fa_endpoint_v1', '' ) ) {
			if ( did_action( 'wp_loaded' ) ) {
				$this->flush_woocommerce_endpoint_rules();
			} else {
				add_action( 'wp_loaded', [ $this, 'flush_woocommerce_endpoint_rules' ], 20 );
			}
		}
	}

	public function flush_woocommerce_endpoint_rules(): void {
		flush_rewrite_rules( false );
		update_option( 'sitefort_woo_2fa_endpoint_v1', '2', false );
	}

	public function add_woocommerce_account_menu_item( array $items ): array {
		if ( ! is_user_logged_in() ) {
			return $items;
		}
		$logout = $items['customer-logout'] ?? null;
		unset( $items['customer-logout'] );
		$items['sitefort-2fa'] = __( 'Account security', 'sitefort' );
		if ( null !== $logout ) {
			$items['customer-logout'] = $logout;
		}
		return $items;
	}

	public function render_woocommerce_endpoint(): void {
		$user = wp_get_current_user();
		if ( $user instanceof \WP_User && $user->ID ) {
			echo $this->get_frontend_management_markup( $user, 'sitefort-2fa-frontend' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Markup is generated and escaped by host_markup().
		}
	}

	public function enqueue_woocommerce_profile_assets(): void {
		if ( ! function_exists( 'is_account_page' ) || ! is_account_page() || ! is_user_logged_in() ) {
			return;
		}
		global $wp;
		if ( ! isset( $wp->query_vars['sitefort-2fa'] ) ) {
			return;
		}
		$this->enqueue_profile_assets();
	}

	public function enforce_woocommerce_setup(): void {
		if ( ! function_exists( 'WC' ) || ! is_user_logged_in() || is_admin()
			|| ( defined( 'REST_REQUEST' ) && REST_REQUEST )
			|| ( defined( 'DOING_AJAX' ) && DOING_AJAX )
			|| ( defined( 'DOING_CRON' ) && DOING_CRON )
			|| ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		$user = wp_get_current_user();
		if ( ! $this->is_user_role_enforced( $user ) || LoginInterstitial::is_2fa_enabled_for_user( $user->ID ) ) {
			return;
		}
		if ( time() < EnrollmentStatus::ensure_deadline( $user->ID, $this->settings ) ) {
			return;
		}
		$target = wc_get_account_endpoint_url( 'sitefort-2fa' );
		$current_path = isset( $_SERVER['REQUEST_URI'] ) && is_scalar( $_SERVER['REQUEST_URI'] )
			? (string) wp_parse_url( sanitize_text_field( wp_unslash( (string) $_SERVER['REQUEST_URI'] ) ), PHP_URL_PATH )
			: '';
		$target_path = (string) wp_parse_url( $target, PHP_URL_PATH );
		$target_query = [];
		parse_str( (string) wp_parse_url( $target, PHP_URL_QUERY ), $target_query );
		$logout_url = wc_get_account_endpoint_url( 'customer-logout' );
		$logout_path = (string) wp_parse_url( $logout_url, PHP_URL_PATH );
		$logout_query = [];
		parse_str( (string) wp_parse_url( $logout_url, PHP_URL_QUERY ), $logout_query );
		$rest_path = trailingslashit( (string) wp_parse_url( home_url( rest_get_url_prefix() ), PHP_URL_PATH ) );
		$on_target = '' !== $target_path && untrailingslashit( $current_path ) === untrailingslashit( $target_path );
		if ( $on_target && ! empty( $target_query ) ) {
			$on_target = self::request_query_matches( $target_query );
		}
		$on_logout = '' !== $logout_path && untrailingslashit( $current_path ) === untrailingslashit( $logout_path );
		if ( $on_logout && ! empty( $logout_query ) ) {
			$on_logout = self::request_query_matches( $logout_query );
		}
		if ( $on_target
			|| $on_logout
			|| str_starts_with( trailingslashit( $current_path ), $rest_path )
			// An empty rest_route renders the normal page, so only a real route is exempt.
			|| '' !== (string) RequestInput::scalar( INPUT_GET, 'rest_route' )
			|| 'wp-login.php' === basename( $current_path ) ) {
			return;
		}
		wp_safe_redirect( $target . '#sitefort-2fa-setup', 303 );
		exit;
	}

	/**
	 * Plain permalinks put every account endpoint on one path, so all generated query args must match.
	 *
	 * @param array<string,mixed> $expected
	 */
	private static function request_query_matches( array $expected ): bool {
		foreach ( $expected as $key => $expected_value ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only endpoint routing comparison.
			if ( ! array_key_exists( $key, $_GET ) ) {
				return false;
			}
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Read-only routing input is unslashed and sanitized immediately below.
			$actual_value = $_GET[ $key ];
			if ( ! is_scalar( $actual_value ) || ! is_scalar( $expected_value ) ) {
				return false;
			}
			$actual = sanitize_text_field( wp_unslash( (string) $actual_value ) );
			if ( '' !== (string) $expected_value && ! hash_equals( (string) $expected_value, $actual ) ) {
				return false;
			}
		}
		return true;
	}

	public function sync_enforcement_deadline( int $user_id ): void {
		$user = get_userdata( $user_id );
		if ( $user instanceof \WP_User ) {
			EnrollmentStatus::sync_deadline( $user, $this->settings );
		}
	}

	private function is_user_role_enforced( \WP_User $user ): bool {
		return EnrollmentStatus::is_role_enforced( $user, $this->settings );
	}

	public function flush_coverage(): void {
		UserDirectory::flush_coverage();
	}

	public function on_delete_user( int $user_id ): void {
		global $wpdb;
		$table = InstallationScope::table_prefix() . 'sitefort_two_factor';

		RecoveryCodes::clear_codes( $user_id );
		LoginSessionStore::delete_for_user( $user_id );
		EnrollmentStatus::clear_deadline( $user_id );
		delete_user_meta( $user_id, EnrollmentActions::reminder_meta_key() );
		delete_user_meta( $user_id, '_sitefort_2fa_last_step_' . InstallationScope::owner_blog_id() );
		UserDirectory::flush_coverage();

		if ( SchemaInspector::table_exists( $table ) ) {
			$wpdb->delete( $table, [ 'user_id' => $user_id ], [ '%d' ] ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Plugin-owned row during user cleanup.
		}
	}

	/** Past the deadline, wp-admin is limited to the profile page (for setup) and SiteFort screens. */
	public function enforce_2fa_setup(): void {
		$user = wp_get_current_user();
		if ( ! $user || ! $user->ID ) {
			return;
		}

		if ( LoginInterstitial::is_2fa_enabled_for_user( $user->ID ) || ! $this->is_user_role_enforced( $user ) ) {
			return;
		}

		if ( time() < EnrollmentStatus::ensure_deadline( $user->ID, $this->settings ) ) {
			return;
		}

		global $pagenow;
		$allowed_pages = [ 'profile.php', 'admin-ajax.php' ];
		if ( in_array( $pagenow, $allowed_pages, true ) ) {
			return;
		}
		$plugin_page = sanitize_key( (string) RequestInput::scalar( INPUT_GET, 'page' ) );
		if ( $pagenow === 'admin.php' && str_starts_with( $plugin_page, 'sitefort' ) ) {
			return;
		}

		wp_safe_redirect( admin_url( 'profile.php#sitefort-2fa-setup' ) );
		exit;
	}

	public function enqueue_profile_script( string $hook_suffix ): void {
		if ( $hook_suffix !== 'profile.php' ) {
			return;
		}

		$this->enqueue_profile_assets();
	}

	private function enqueue_profile_assets(): void {
		if ( AdminAppBuild::enqueue_entry( 'sitefort-account-2fa', 'account-security' ) ) {
			wp_localize_script( 'sitefort-account-2fa', 'sitefortData', [
				'locale'   => get_user_locale(),
				'timezone' => wp_timezone_string(),
				'adminUrl' => admin_url(),
			] );
		}
	}

	public function render_enforcement_notice(): void {
		$user = wp_get_current_user();
		if ( ! $user || ! $user->ID ) {
			return;
		}

		if ( LoginInterstitial::is_2fa_enabled_for_user( $user->ID ) || ! $this->is_user_role_enforced( $user ) ) {
			return;
		}

		$deadline        = EnrollmentStatus::ensure_deadline( $user->ID, $this->settings );
		$remaining       = max( 0, (int) ceil( ( $deadline - time() ) / DAY_IN_SECONDS ) );
		$remaining_count = absint( $remaining );
		$profile_url     = get_edit_profile_url( $user->ID ) . '#sitefort-2fa-setup';

		if ( $remaining > 0 ) :
			?>
			<div class="notice notice-warning is-dismissible">
				<p>
					<strong><?php esc_html_e( 'SiteFort:', 'sitefort' ); ?></strong>
					<?php
						echo esc_html(
							sprintf(
								/* translators: %d: number of days remaining */
								_n(
									'Your account role requires two-factor authentication. You have %d day left to set it up.',
									'Your account role requires two-factor authentication. You have %d days left to set it up.',
									$remaining_count,
									'sitefort'
								),
								$remaining_count
							)
						);
					?>
					<a href="<?php echo esc_url( $profile_url ); ?>"><?php esc_html_e( 'Set up 2FA now', 'sitefort' ); ?></a>
				</p>
			</div>
		<?php else : ?>
			<div class="notice notice-error">
				<p>
					<strong><?php esc_html_e( 'SiteFort:', 'sitefort' ); ?></strong>
					<?php esc_html_e( 'Two-factor authentication is required for your account. Please set it up now to continue using the site.', 'sitefort' ); ?>
					<a href="<?php echo esc_url( $profile_url ); ?>"><?php esc_html_e( 'Set up 2FA', 'sitefort' ); ?></a>
				</p>
			</div>
			<?php
		endif;
	}

	public function render_profile_section( \WP_User $user ): void {
		echo '<h2>' . esc_html__( 'Two-Factor Authentication', 'sitefort' ) . '</h2>';
		echo $this->host_markup( $user, 'profile' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Attribute and text are escaped in host_markup().
	}

	public function render_user_edit_section( \WP_User $user ): void {
		$settings = EnrollmentStatus::settings();
		$row      = EnrollmentStore::get_row( $user->ID );
		$status   = EnrollmentStatus::for_user( $user, $settings, $row );
		if ( EnrollmentStatus::PAUSED === $status['status'] ) {
			$detail = 'email' === EnrollmentStore::method_of( $row )
				? __( '2FA is paused for this site. Saved method: Email code.', 'sitefort' )
				: __( '2FA is paused for this site. Saved method: Authenticator app.', 'sitefort' );
		} elseif ( EnrollmentStore::is_enrolled( $row ) ) {
			$detail = 'email' === EnrollmentStore::method_of( $row ) ? __( 'Signs in with an email code.', 'sitefort' ) : __( 'Signs in with an authenticator app.', 'sitefort' );
		} elseif ( $status['required'] ) {
			$detail = __( 'Required for this role and not set up yet.', 'sitefort' );
		} else {
			$detail = __( 'Optional for this role and not set up.', 'sitefort' );
		}
		?>
		<h2><?php esc_html_e( 'Two-Factor Authentication', 'sitefort' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr id="sitefort-2fa-profile">
				<th scope="row"><?php esc_html_e( 'Status', 'sitefort' ); ?></th>
				<td>
					<?php echo UsersScreen::status_pill( $user, $settings, $row ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in status_pill(). ?>
					<p class="description"><?php echo esc_html( $detail ); ?></p>
					<?php if ( Capabilities::can_manage_plugin() ) : ?>
						<p><a class="button" href="<?php echo esc_url( UserDirectory::manage_url( $user->ID ) ); ?>"><?php esc_html_e( 'Manage two-factor authentication', 'sitefort' ); ?></a></p>
					<?php endif; ?>
				</td>
			</tr>
		</table>
		<?php
	}

	public static function get_default_settings(): array {
		return [
			'enabled'              => false,
			'enforce_for_roles'    => [ 'administrator' ],
			'remember_device_days' => 30,
			'grace_period_days'    => 3,
			'allowed_methods'      => [ 'totp', 'email' ],
		];
	}

	/**
	 * Report other loaded 2FA coordinators without removing or reordering their hooks.
	 *
	 * @return array<int,array{code:string,label:string,severity:string}>
	 */
	public static function detect_conflicts(): array {
		$conflicts = [];
		if ( class_exists( '\\WordfenceLS\\Controller_WordfenceLS', false ) ) {
			$conflicts[] = [
				'code' => 'wordfence_2fa',
				'label' => __( 'Wordfence Login Security also provides 2FA. If both plugins require 2FA for the same users, turn it off in one plugin to avoid duplicate verification.', 'sitefort' ),
				'severity' => 'warning',
			];
		}
		if ( class_exists( 'ITSEC_Two_Factor', false ) ) {
			$conflicts[] = [
				'code' => 'solid_security_2fa',
				'label' => __( 'Solid Security also provides 2FA. If both plugins require 2FA for the same users, turn it off in one plugin to avoid duplicate verification.', 'sitefort' ),
				'severity' => 'warning',
			];
		}
		return $conflicts;
	}

	/**
	 * @param mixed $methods
	 * @return array<int,string>
	 */
	public static function sanitize_allowed_methods( $methods ): array {
		if ( ! is_array( $methods ) ) {
			return [];
		}

		$valid = array_map(
			'sanitize_key',
			array_values( array_intersect( array_map( 'sanitize_key', $methods ), [ 'totp', 'email' ] ) )
		);

		return array_values( array_unique( array_filter( $valid ) ) );
	}

	/** @return string[] Allowed methods from settings, or the defaults when none are valid. */
	public static function allowed_methods( array $settings ): array {
		return self::sanitize_allowed_methods( $settings['allowed_methods'] ?? [] ) ?: self::get_default_settings()['allowed_methods'];
	}

	/** Shared by the settings API, Console commands and configuration import. */
	public static function sanitize_settings_patch( array $current, array $params ): array {
		$current = array_replace( self::get_default_settings(), $current );
		$sanitized = $current;

		if ( array_key_exists( 'enabled', $params ) ) {
			$sanitized['enabled'] = rest_sanitize_boolean( $params['enabled'] );
		}

		if ( array_key_exists( 'enforce_for_roles', $params ) ) {
			if ( is_array( $params['enforce_for_roles'] ) ) {
				$raw_roles = array_map( 'sanitize_key', $params['enforce_for_roles'] );
				$wp_roles  = function_exists( 'wp_roles' ) ? wp_roles() : null;
				$valid_map = ( $wp_roles && is_array( $wp_roles->roles ) ) ? $wp_roles->roles : [];
				$sanitized['enforce_for_roles'] = array_values(
					array_unique(
						array_filter(
							$raw_roles,
							static function ( $role ) use ( $valid_map ) {
								return is_string( $role ) && $role !== '' && isset( $valid_map[ $role ] );
							}
						)
					)
				);
			}
		}

		if ( array_key_exists( 'remember_device_days', $params ) ) {
			$days = absint( $params['remember_device_days'] );
			$sanitized['remember_device_days'] = max( 1, min( 365, $days ) );
		}

		if ( array_key_exists( 'grace_period_days', $params ) ) {
			$days = absint( $params['grace_period_days'] );
			$sanitized['grace_period_days'] = max( 0, min( 30, $days ) );
		}

		if ( array_key_exists( 'allowed_methods', $params ) && is_array( $params['allowed_methods'] ) ) {
			$sanitized['allowed_methods'] = self::allowed_methods( $params );
		}

		return $sanitized;
	}

	/** Shared by plugin and Console saves so deadlines, trusted devices and pending sign-ins follow the new policy. */
	public static function apply_settings_side_effects( array $previous, array $current ): void {
		UserDirectory::flush_coverage();
		$defaults = self::get_default_settings();
		$previous = wp_parse_args( $previous, $defaults );
		$current  = wp_parse_args( $current, $defaults );

		$was_enabled = ! empty( $previous['enabled'] );
		$now_enabled = ! empty( $current['enabled'] );

		if ( $now_enabled && ! $was_enabled ) {
			EnrollmentStatus::clear_all_deadlines();
		} elseif ( $now_enabled && EnrollmentStatus::enforced_roles( $previous ) !== EnrollmentStatus::enforced_roles( $current ) ) {
			EnrollmentStatus::prune_deadlines( $current );
		}

		$previous_methods = self::allowed_methods( $previous );
		$current_methods  = self::allowed_methods( $current );
		sort( $previous_methods );
		sort( $current_methods );

		$remember_days_changed = (int) ( $previous['remember_device_days'] ?? $defaults['remember_device_days'] ) !== (int) ( $current['remember_device_days'] ?? $defaults['remember_device_days'] );
		$methods_changed       = $previous_methods !== $current_methods;

		if ( ! $now_enabled || $remember_days_changed || $methods_changed ) {
			self::clear_all_remembered_devices();
		}

		if ( ! $now_enabled ) {
			LoginSessionStore::delete_all();
			return;
		}

		LoginSessionStore::delete_disallowed_methods( $current_methods );
	}

	public static function clear_all_remembered_devices(): bool {
		global $wpdb;

		$table_name = InstallationScope::table_prefix() . 'sitefort_two_factor';
		if ( ! SchemaInspector::table_exists( $table_name ) ) {
			return false;
		}

		$table = SchemaInspector::table_identifier( $table_name );
		$now   = time();

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$result = $wpdb->query(
			$wpdb->prepare(
				"UPDATE {$table}
				 SET remember_token = NULL,
				     remember_expires = NULL,
				     updated_at = %d
				 WHERE remember_token IS NOT NULL
				    OR remember_expires IS NOT NULL",
				$now
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		return false !== $result;
	}

	public static function is_schema_current(): bool {
		$table = InstallationScope::table_prefix() . 'sitefort_two_factor';
		$method = SchemaInspector::get_column( $table, 'method' );
		if ( ! is_array( $method ) ) {
			return false;
		}

		$method_type = strtolower( (string) ( $method['Type'] ?? '' ) );
		$method_null = strtoupper( (string) ( $method['Null'] ?? '' ) );
		$method_default = SchemaInspector::normalize_default_value( $method['Default'] ?? '' );
		if ( $method_type !== 'varchar(10)' || $method_null !== 'NO' || $method_default !== 'totp' ) {
			return false;
		}

		$totp_secret = SchemaInspector::get_column( $table, 'totp_secret' );
		if ( ! is_array( $totp_secret ) ) {
			return false;
		}

		$totp_type = strtolower( (string) ( $totp_secret['Type'] ?? '' ) );
		$totp_null = strtoupper( (string) ( $totp_secret['Null'] ?? '' ) );

		return $totp_type === 'text' && $totp_null === 'YES';
	}

	public function get_settings(): array {
		return $this->settings;
	}

	public function get_login_interstitial(): LoginInterstitial {
		return $this->login_interstitial;
	}

	public function finalize_remembered_device( \WP_User $user, array $session ): void {
		$context = isset( $session['context'] ) && is_array( $session['context'] ) ? $session['context'] : [];
		if ( empty( $this->settings['enabled'] ) || empty( $context['remember_device'] ) || ! LoginInterstitial::is_2fa_enabled_for_user( $user->ID ) ) {
			return;
		}
		$this->login_interstitial->set_remember_cookie( $user->ID, (int) ( $this->settings['remember_device_days'] ?? 30 ) );
	}

	public function revoke_user_trust( int $user_id ): void {
		$this->login_interstitial->revoke_remembered_device( $user_id );
	}

	private function load_settings(): void {
		$defaults       = self::get_default_settings();
		$this->settings = \SiteFort\Includes\SettingsStore::get( \SiteFort\Includes\SettingsStore::COL_TWOFA, $defaults );
	}

	private function maybe_seed_default_enforce_roles(): void {
		if ( ! \SiteFort\Includes\RequestContext::is_privileged() ) {
			return;
		}
		if ( InstallationScope::get_option( self::DEFAULT_ROLES_SEED_OPTION ) ) {
			return;
		}
		InstallationScope::update_option( self::DEFAULT_ROLES_SEED_OPTION, '1', false );

		if ( empty( $this->settings['enforce_for_roles'] ) ) {
			$this->settings['enforce_for_roles'] = [ 'administrator' ];
			\SiteFort\Includes\SettingsStore::save( \SiteFort\Includes\SettingsStore::COL_TWOFA, $this->settings );
		}
	}
}
