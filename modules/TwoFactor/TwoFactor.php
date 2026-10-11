<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\Interfaces\Module;
use SiteFort\Includes\Module_Loader;
use SiteFort\Includes\RequestInput;

/** Two-factor authentication module controller. */
class TwoFactor implements Module {

	/**
	 * Module settings.
	 *
	 * @var array
	 */
	private array $settings;

	/**
	 * The REST API handler.
	 *
	 * @var TwoFactorApi
	 */
	private TwoFactorApi $api;

	/**
	 * The login interstitial handler.
	 *
	 * @var LoginInterstitial
	 */
	private LoginInterstitial $login_interstitial;

	private const DEFAULT_ROLES_SEED_OPTION = 'sitefort_twofa_default_roles_seeded';

	/**
	 * Constructor.
	 *
	 * @param string $plugin_name The name of the plugin.
	 * @param string $version     The version of this plugin.
	 */
	public function __construct( string $plugin_name, string $version ) {
		$this->load_settings();
		$this->maybe_seed_default_enforce_roles();
	}

	/**
	 * Initialize the module and register hooks via the loader.
	 *
	 * @param Module_Loader $loader The module loader instance.
	 */
	public function initialize( Module_Loader $loader ): void {
		// Always clean up 2FA data when a user is deleted (even if the module is disabled).
		$loader->add_action( 'delete_user', $this, 'on_delete_user' );
		$loader->add_action( 'user_register', $this, 'seed_enforcement_grace', 20, 1 );
		$loader->add_action( 'set_user_role', $this, 'seed_enforcement_grace', 20, 1 );
		$loader->add_action( 'add_user_role', $this, 'seed_enforcement_grace', 20, 1 );
		$loader->add_action( 'sitefort_password_changed', $this, 'revoke_user_trust', 10, 1 );

		// Settings and in-flight challenge routes remain available while disabled.
		$this->api                = new TwoFactorApi();
		$this->login_interstitial = new LoginInterstitial( $this->settings );
		$loader->add_action( 'rest_api_init', $this->api, 'register_routes' );
		$loader->add_action( 'login_form_sitefort_2fa', $this->login_interstitial, 'render_2fa_form' );
		$loader->add_action( 'sitefort_auth_before_login_finalized', $this, 'finalize_remembered_device', 10, 2 );

		if ( empty( $this->settings['enabled'] ) ) {
			return;
		}

		$loader->add_action( 'show_user_profile', $this, 'render_profile_section' );
		$loader->add_action( 'edit_user_profile', $this, 'render_profile_section' );
		$loader->add_action( 'admin_enqueue_scripts', $this, 'enqueue_profile_script' );
		$loader->add_action( 'admin_notices', $this, 'render_enforcement_notice' );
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
		add_shortcode( 'sitefort_2fa_management', [ $this, 'render_management_shortcode' ] );
	}

	public function render_management_shortcode( array $_attributes = [] ): string {
		static $rendered = false;
		if ( ! is_user_logged_in() ) {
			return '<div class="sitefort-2fa-login-required">' . esc_html__( 'Sign in through this site’s normal account entry point to manage two-factor authentication.', 'sitefort' ) . '</div>';
		}
		if ( $rendered ) {
			return '<div class="sitefort-2fa-already-rendered">' . esc_html__( 'Two-factor authentication management is already shown on this page.', 'sitefort' ) . '</div>';
		}
		$rendered = true;
		$this->enqueue_profile_assets();
		return $this->get_frontend_management_markup( wp_get_current_user(), 'sitefort-2fa-management sitefort-2fa-frontend' );
	}

	private function get_frontend_management_markup( \WP_User $user, string $classes ): string {
		ob_start();
		echo '<div class="' . esc_attr( $classes ) . '">';
		$this->render_profile_section( $user );
		echo '</div>';
		return (string) ob_get_clean();
	}

	public function enqueue_shortcode_profile_assets(): void {
		if ( ! is_user_logged_in() || ! is_singular() ) {
			return;
		}
		$post = get_post();
		if ( $post instanceof \WP_Post && has_shortcode( (string) $post->post_content, 'sitefort_2fa_management' ) ) {
			$this->enqueue_profile_assets();
		}
	}

	public function register_woocommerce_endpoint(): void {
		if ( ! function_exists( 'WC' ) ) {
			return;
		}
		add_rewrite_endpoint( 'sitefort-2fa', EP_ROOT | EP_PAGES );
		if ( '1' !== get_option( 'sitefort_woo_2fa_endpoint_v1', '' ) ) {
			flush_rewrite_rules( false );
			update_option( 'sitefort_woo_2fa_endpoint_v1', '1', false );
		}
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
			echo $this->get_frontend_management_markup( $user, 'sitefort-2fa-frontend' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Markup is generated and escaped by render_profile_section().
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
		$since = LoginInterstitial::get_enforcement_start( $user->ID );
		if ( ( time() - $since ) < ( (int) ( $this->settings['grace_period_days'] ?? 3 ) * DAY_IN_SECONDS ) ) {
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
		$rest_prefix = '/' . trim( (string) rest_get_url_prefix(), '/' ) . '/';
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
			|| false !== strpos( $current_path, $rest_prefix )
			|| isset( $_GET['rest_route'] ) // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- REST routing only.
			|| 'wp-login.php' === basename( $current_path ) ) {
			return;
		}
		wp_safe_redirect( $target, 303 );
		exit;
	}

	/**
	 * Require every query component in a generated endpoint URL to be present.
	 *
	 * WooCommerce endpoints share one physical path when plain permalinks are
	 * active. A partial-key comparison would therefore mistake the My Account
	 * base page (or another account endpoint) for the 2FA setup endpoint.
	 *
	 * @param array<string,mixed> $expected Generated endpoint query arguments.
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

	public function seed_enforcement_grace( int $user_id ): void {
		if ( empty( $this->settings['enabled'] ) ) {
			return;
		}
		$user = get_userdata( $user_id );
		if ( $user instanceof \WP_User && $this->is_user_role_enforced( $user ) ) {
			LoginInterstitial::get_enforcement_start( $user_id );
		}
	}

	private function is_user_role_enforced( \WP_User $user ): bool {
		$roles = is_array( $this->settings['enforce_for_roles'] ?? null ) ? $this->settings['enforce_for_roles'] : [];
		return ! empty( array_intersect( (array) $user->roles, $roles ) );
	}

	/**
	 * Remove 2FA data when a WordPress user is deleted.
	 *
	 * @param int $user_id The ID of the user being deleted.
	 */
	public function on_delete_user( int $user_id ): void {
		global $wpdb;
		$table = $wpdb->prefix . 'sitefort_two_factor';

		RecoveryCodes::clear_codes( $user_id );
		LoginSessionStore::delete_for_user( $user_id );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Deletes a single row from a plugin-owned table during user cleanup.
		$wpdb->delete( $table, [ 'user_id' => $user_id ], [ '%d' ] );
	}

	/**
	 * After the grace period expires, redirect enforced users to their profile page
	 * until they set up 2FA. Allows profile.php, admin-ajax.php, and REST API requests
	 * so the inline setup flow works.
	 */
	public function enforce_2fa_setup(): void {
		$user = wp_get_current_user();
		if ( ! $user || ! $user->ID ) {
			return;
		}

		if ( LoginInterstitial::is_2fa_enabled_for_user( $user->ID ) || ! $this->is_user_role_enforced( $user ) ) {
			return;
		}

		$grace_days = (int) ( $this->settings['grace_period_days'] ?? 3 );
		$since      = LoginInterstitial::get_enforcement_start( $user->ID );
		$elapsed    = ( time() - $since ) / DAY_IN_SECONDS;

		if ( $elapsed < $grace_days ) {
			return;
		}

		// Grace period expired. Allow profile page, AJAX/REST (needed for setup),
		// and the SiteFort plugin page so admins can manage enforcement or set up 2FA.
		global $pagenow;
		$allowed_pages = [ 'profile.php', 'admin-ajax.php' ];
		if ( in_array( $pagenow, $allowed_pages, true ) ) {
			return;
		}
		$plugin_page = sanitize_key( (string) RequestInput::scalar( INPUT_GET, 'page' ) );
		if ( $pagenow === 'admin.php' && str_starts_with( $plugin_page, 'sitefort' ) ) {
			return;
		}

		wp_safe_redirect( admin_url( 'profile.php#sitefort-2fa-profile' ) );
		exit;
	}

	/**
	 * Enqueue the profile page 2FA script on profile.php and user-edit.php.
	 *
	 * @param string $hook_suffix The current admin page hook.
	 */
	public function enqueue_profile_script( string $hook_suffix ): void {
		if ( $hook_suffix !== 'profile.php' && $hook_suffix !== 'user-edit.php' ) {
			return;
		}

		$this->enqueue_profile_assets();
	}

	private function enqueue_profile_assets(): void {
		$style_path = SITEFORT_PLUGIN_DIR . 'assets/profile-2fa.css';
		wp_enqueue_style(
			'sitefort-profile-2fa',
			SITEFORT_PLUGIN_URL . 'assets/profile-2fa.css',
			[],
			file_exists( $style_path ) ? (string) filemtime( $style_path ) : SITEFORT_VERSION
		);

		$path = SITEFORT_PLUGIN_DIR . 'assets/profile-2fa.js';
		if ( ! file_exists( $path ) ) {
			return;
		}

		wp_enqueue_script(
			'sitefort-profile-2fa',
			SITEFORT_PLUGIN_URL . 'assets/profile-2fa.js',
			[ 'wp-i18n' ],
			(string) filemtime( $path ),
			true
		);
		wp_set_script_translations( 'sitefort-profile-2fa', 'sitefort', SITEFORT_PLUGIN_DIR . 'languages' );
	}

	/**
	 * Show an admin notice when the current user's role requires 2FA but they haven't set it up.
	 *
	 * During the grace period: dismissible warning with days remaining.
	 * After the grace period: non-dismissible error notice.
	 */
	public function render_enforcement_notice(): void {
		$user = wp_get_current_user();
		if ( ! $user || ! $user->ID ) {
			return;
		}

		if ( LoginInterstitial::is_2fa_enabled_for_user( $user->ID ) || ! $this->is_user_role_enforced( $user ) ) {
			return;
		}

		$grace_days      = (int) ( $this->settings['grace_period_days'] ?? 3 );
		$since           = LoginInterstitial::get_enforcement_start( $user->ID );
		$elapsed         = ( time() - $since ) / DAY_IN_SECONDS;
		$remaining       = max( 0, (int) ceil( $grace_days - $elapsed ) );
		$remaining_count = absint( $remaining );
		$profile_url     = get_edit_profile_url( $user->ID ) . '#sitefort-2fa-profile';

		if ( $remaining > 0 ) :
			// Grace period active: dismissible warning with countdown.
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

	/**
	 * Render the 2FA section on the user profile page.
	 *
	 * For own profiles: shows inline setup, management, and disable controls.
	 * For admins viewing other users: shows read-only status.
	 *
	 * @param \WP_User $user The user whose profile is being displayed.
	 */
	public function render_profile_section( \WP_User $user ): void {
		$is_enabled = LoginInterstitial::is_2fa_enabled_for_user( $user->ID );
		$method     = LoginInterstitial::get_user_method( $user->ID );
		$is_own     = get_current_user_id() === $user->ID;
		$is_enforced = $this->is_user_role_enforced( $user );

		$method_label = $method === 'email' ? __( 'Email Code', 'sitefort' ) : __( 'Authenticator App', 'sitefort' );

		$allowed = self::sanitize_allowed_methods( $this->settings['allowed_methods'] ?? self::get_default_settings()['allowed_methods'] );
		if ( empty( $allowed ) ) {
			$allowed = self::get_default_settings()['allowed_methods'];
		}
		$allow_totp  = in_array( 'totp', $allowed, true );
		$allow_email = in_array( 'email', $allowed, true );

		$remaining = 0;
		if ( $is_enabled ) {
			$remaining = \SiteFort\Modules\TwoFactor\RecoveryCodes::get_remaining_count( $user->ID );
		}
		?>
		<h2><?php esc_html_e( 'Two-Factor Authentication', 'sitefort' ); ?></h2>
		<div id="sitefort-2fa-profile"
			data-nonce="<?php echo esc_attr( wp_create_nonce( 'wp_rest' ) ); ?>"
			data-api-root="<?php echo esc_attr( rest_url() ); ?>"
			data-user-id="<?php echo esc_attr( (string) $user->ID ); ?>"
			data-is-own="<?php echo $is_own ? '1' : '0'; ?>">
		<table class="form-table" role="presentation">
			<tr id="sp2fa-status-row">
				<th><label><?php esc_html_e( 'Status', 'sitefort' ); ?></label></th>
				<td>
					<?php if ( $is_enabled ) : ?>
						<span class="sp2fa-badge sp2fa-badge-on">
							<svg width="14" height="14" viewBox="0 0 16 16" fill="none"><path d="M4 8.5l3 3 5-5" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
							<?php esc_html_e( 'Enabled', 'sitefort' ); ?>
						</span>
						<span class="sp2fa-method-label"><?php echo esc_html( $method_label ); ?></span>
						<?php if ( $remaining > 0 ) : ?>
							<span class="sp2fa-recovery-count"><?php
								echo esc_html(
									sprintf(
										/* translators: %d: remaining recovery codes */
										_n( '%d recovery code remaining', '%d recovery codes remaining', absint( $remaining ), 'sitefort' ),
										absint( $remaining )
									)
								);
							?></span>
						<?php endif; ?>
					<?php else : ?>
						<span class="sp2fa-badge sp2fa-badge-off">
							<?php esc_html_e( 'Not enabled', 'sitefort' ); ?>
						</span>
						<span class="sp2fa-hint"><?php esc_html_e( 'Add an extra layer of security to your account.', 'sitefort' ); ?></span>
					<?php endif; ?>
				</td>
			</tr>

			<?php if ( $is_own ) : ?>

				<?php if ( $is_enabled ) : ?>
					<tr id="sp2fa-actions-row">
						<th><?php esc_html_e( 'Manage', 'sitefort' ); ?></th>
						<td>
							<div class="sp2fa-btn-group">
								<button type="button" class="button" id="sp2fa-btn-regen">
									<svg width="14" height="14" viewBox="0 0 16 16" fill="none" style="vertical-align:-2px;margin-right:4px;"><path d="M2 8a6 6 0 0110.89-3.48M14 8a6 6 0 01-10.89 3.48" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/><path d="M14 2v4h-4M2 14v-4h4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
									<?php esc_html_e( 'Regenerate Recovery Codes', 'sitefort' ); ?>
								</button>
								<?php if ( ! $is_enforced ) : ?>
									<button type="button" class="button sp2fa-btn-danger" id="sp2fa-btn-show-disable"><?php esc_html_e( 'Disable 2FA', 'sitefort' ); ?></button>
								<?php else : ?>
									<button type="button" class="button sp2fa-btn-danger" disabled aria-describedby="sp2fa-policy-note"><?php esc_html_e( 'Disable 2FA', 'sitefort' ); ?></button>
								<?php endif; ?>
							</div>
							<div id="sp2fa-new-codes" style="display:none;"></div>
							<?php if ( $is_enforced ) : ?>
								<div class="sp2fa-policy-note" id="sp2fa-policy-note">
									<svg viewBox="0 0 20 20" fill="none" aria-hidden="true" focusable="false"><path d="M10 2.5 1.75 17h16.5L10 2.5Z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M10 7.5v4M10 14v.25" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>
									<span><?php esc_html_e( 'Required by policy. Two-factor authentication cannot be disabled for your account role.', 'sitefort' ); ?></span>
								</div>
							<?php endif; ?>
						</td>
					</tr>

					<tr id="sp2fa-regen-row" style="display:none;">
						<th><label for="sp2fa-regen-pw"><?php esc_html_e( 'Confirm', 'sitefort' ); ?></label></th>
						<td>
							<div class="sp2fa-card sp2fa-card-warn" style="max-width:420px;">
								<p style="margin:0 0 10px;font-weight:500;"><?php esc_html_e( 'Generate a new set of recovery codes?', 'sitefort' ); ?></p>
								<p class="description" id="sp2fa-regen-desc" style="margin-bottom:10px;"><?php esc_html_e( 'Enter your current password to receive a verification code by email.', 'sitefort' ); ?></p>
								<div class="sp2fa-field">
									<label for="sp2fa-regen-pw"><?php esc_html_e( 'Current password', 'sitefort' ); ?></label>
									<input type="password" id="sp2fa-regen-pw" name="sitefort_2fa_current_password" class="regular-text" autocomplete="current-password" />
								</div>
								<div class="sp2fa-field" id="sp2fa-regen-code-field" style="display:none;">
									<label for="sp2fa-regen-code" id="sp2fa-regen-code-label"><?php esc_html_e( 'Email verification code', 'sitefort' ); ?></label>
									<input type="text" id="sp2fa-regen-code" name="sitefort_2fa_verification_code" class="regular-text" inputmode="numeric" maxlength="6" autocomplete="one-time-code" autocapitalize="none" spellcheck="false" placeholder="<?php esc_attr_e( 'Enter the 6-digit code', 'sitefort' ); ?>" />
								</div>
								<div id="sp2fa-regen-msg" class="sp2fa-msg" style="display:none;"></div>
								<div class="sp2fa-actions-bar">
									<button type="button" class="button button-primary" id="sp2fa-btn-send-regen-email"><?php esc_html_e( 'Send email code', 'sitefort' ); ?></button>
									<button type="button" class="button" id="sp2fa-btn-confirm-regen" style="display:none;"><?php esc_html_e( 'Generate New Recovery Codes', 'sitefort' ); ?></button>
									<button type="button" class="button" id="sp2fa-btn-cancel-regen"><?php esc_html_e( 'Cancel', 'sitefort' ); ?></button>
								</div>
							</div>
						</td>
					</tr>

					<tr id="sp2fa-disable-row" style="display:none;">
						<th><label for="sp2fa-disable-pw"><?php esc_html_e( 'Confirm', 'sitefort' ); ?></label></th>
						<td>
							<div class="sp2fa-card sp2fa-card-error" style="max-width:420px;">
								<p style="margin:0 0 10px;font-weight:500;"><?php esc_html_e( 'Are you sure you want to disable two-factor authentication?', 'sitefort' ); ?></p>
								<p class="description" style="margin-bottom:10px;"><?php esc_html_e( 'Enter your current password to confirm.', 'sitefort' ); ?></p>
								<input type="password" id="sp2fa-disable-pw" class="regular-text" autocomplete="current-password" placeholder="<?php esc_attr_e( 'Enter your password', 'sitefort' ); ?>" />
								<div id="sp2fa-disable-msg" class="sp2fa-msg" style="display:none;"></div>
								<div class="sp2fa-actions-bar">
									<button type="button" class="button sp2fa-btn-danger" id="sp2fa-btn-disable"><?php esc_html_e( 'Disable 2FA', 'sitefort' ); ?></button>
									<button type="button" class="button" id="sp2fa-btn-cancel-disable"><?php esc_html_e( 'Cancel', 'sitefort' ); ?></button>
								</div>
							</div>
						</td>
					</tr>
				<?php else : ?>
					<tr id="sp2fa-actions-row">
						<th></th>
						<td>
							<button type="button" class="button button-primary" id="sp2fa-btn-setup">
								<svg class="sp2fa-button-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
									<path d="M12 2.25 4.5 5.5v5.65c0 4.75 3.16 8.86 7.5 10.1 4.34-1.24 7.5-5.35 7.5-10.1V5.5L12 2.25Z" />
									<path d="m8.25 12.25 2.45 2.45 5.05-5.05" />
								</svg>
								<?php esc_html_e( 'Set Up Two-Factor Authentication', 'sitefort' ); ?>
							</button>
						</td>
					</tr>

					<tr id="sp2fa-setup-row" style="display:none;">
						<th><?php esc_html_e( 'Choose Method', 'sitefort' ); ?></th>
						<td>
							<p class="sp2fa-step-desc" style="margin-bottom:12px;"><?php esc_html_e( 'Select your preferred verification method:', 'sitefort' ); ?></p>
							<div class="sp2fa-method-cards">
								<?php if ( $allow_totp ) : ?>
								<button type="button" class="sp2fa-method-card" id="sp2fa-choose-totp" aria-pressed="false">
									<svg width="28" height="28" viewBox="0 0 28 28" fill="none">
										<rect x="4" y="2" width="20" height="24" rx="3" stroke="#2563eb" stroke-width="1.5" fill="#eff6ff"/>
										<circle cx="14" cy="14" r="5" stroke="#2563eb" stroke-width="1.5"/>
										<path d="M14 11v3l2 1.5" stroke="#2563eb" stroke-width="1.5" stroke-linecap="round"/>
									</svg>
									<strong><?php esc_html_e( 'Authenticator App', 'sitefort' ); ?></strong>
									<span><?php esc_html_e( 'Google Authenticator, Authy, 1Password, etc.', 'sitefort' ); ?></span>
									<em class="sp2fa-recommended"><?php esc_html_e( 'Recommended', 'sitefort' ); ?></em>
								</button>
								<?php endif; ?>
								<?php if ( $allow_email ) : ?>
								<button type="button" class="sp2fa-method-card" id="sp2fa-choose-email" aria-pressed="false">
									<svg width="28" height="28" viewBox="0 0 28 28" fill="none">
										<rect x="3" y="6" width="22" height="16" rx="2.5" stroke="#6b7280" stroke-width="1.5" fill="#f9fafb"/>
										<path d="M3 8l11 7 11-7" stroke="#6b7280" stroke-width="1.5"/>
									</svg>
									<strong><?php esc_html_e( 'Email Code', 'sitefort' ); ?></strong>
									<span><?php esc_html_e( 'Receive a code via email each time you log in.', 'sitefort' ); ?></span>
								</button>
								<?php endif; ?>
							</div>
							<div class="sp2fa-setup-password">
								<label for="sp2fa-setup-pw"><?php esc_html_e( 'Confirm your password', 'sitefort' ); ?></label>
								<input type="password" id="sp2fa-setup-pw" class="regular-text" autocomplete="current-password" placeholder="<?php esc_attr_e( 'Enter your password to continue', 'sitefort' ); ?>" />
								<p class="description"><?php esc_html_e( 'Password confirmation is required before a new verification method can be enrolled.', 'sitefort' ); ?></p>
								<div id="sp2fa-setup-msg" class="sp2fa-msg" style="display:none;"></div>
							</div>
							<div class="sp2fa-actions-bar">
								<button type="button" class="button button-primary" id="sp2fa-btn-continue" disabled><?php esc_html_e( 'Continue', 'sitefort' ); ?></button>
								<button type="button" class="button" id="sp2fa-btn-cancel"><?php esc_html_e( 'Cancel', 'sitefort' ); ?></button>
							</div>
						</td>
					</tr>

					<tr id="sp2fa-confirm-row" style="display:none;">
						<th><?php esc_html_e( 'Setup', 'sitefort' ); ?></th>
						<td id="sp2fa-confirm-content"></td>
					</tr>

					<tr id="sp2fa-codes-row" style="display:none;">
						<th></th>
						<td id="sp2fa-codes-content"></td>
					</tr>
				<?php endif; ?>

			<?php endif; ?>
			</table>
			</div>
			<?php
		}

	/**
	 * Get the default settings for the 2FA module.
	 *
	 * @return array Default settings.
	 */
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
				'label' => __( 'Wordfence Login Security is also loaded. If its 2FA applies to any of the same users, disable one provider for those users to avoid competing authentication challenges.', 'sitefort' ),
				'severity' => 'warning',
			];
		}
		if ( class_exists( 'ITSEC_Two_Factor', false ) ) {
			$conflicts[] = [
				'code' => 'solid_security_2fa',
				'label' => __( 'Solid Security two-factor authentication is also loaded. Use one 2FA provider per user population to avoid competing login interstitials.', 'sitefort' ),
				'severity' => 'warning',
			];
		}
		return $conflicts;
	}

	/**
	 * Normalize allowed-method settings to supported values only.
	 *
	 * @param mixed $methods Raw method configuration payload.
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

	/**
	 * Apply runtime side effects after 2FA policy changes.
	 *
	 * Keeps grace-period tracking and pending login sessions aligned whether the
	 * change originates from the plugin UI or a Console command.
	 *
	 * @param array $previous Previous persisted settings.
	 * @param array $current  Newly persisted settings.
	 */
	public static function apply_settings_side_effects( array $previous, array $current ): void {
		$defaults = self::get_default_settings();
		$previous = wp_parse_args( $previous, $defaults );
		$current  = wp_parse_args( $current, $defaults );

		$was_enabled = ! empty( $previous['enabled'] );
		$now_enabled = ! empty( $current['enabled'] );

		if ( $now_enabled && ! $was_enabled ) {
			LoginInterstitial::clear_all_enforcement_starts();
		}

		$previous_methods = self::sanitize_allowed_methods( $previous['allowed_methods'] ?? $defaults['allowed_methods'] );
		$current_methods  = self::sanitize_allowed_methods( $current['allowed_methods'] ?? $defaults['allowed_methods'] );
		if ( empty( $previous_methods ) ) {
			$previous_methods = $defaults['allowed_methods'];
		}
		if ( empty( $current_methods ) ) {
			$current_methods = $defaults['allowed_methods'];
		}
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

	public static function clear_all_remembered_devices(): void {
		global $wpdb;

		$table_name = $wpdb->prefix . 'sitefort_two_factor';
		if ( ! SchemaInspector::table_exists( $table_name ) ) {
			return;
		}

		$table = SchemaInspector::table_identifier( $table_name );
		$now   = time();

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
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
	}

	public static function is_schema_current(): bool {
		global $wpdb;

		$table = $wpdb->prefix . 'sitefort_two_factor';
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

	/**
	 * Get the current module settings.
	 *
	 * @return array Current settings merged with defaults.
	 */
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

	/**
	 * Load settings from the database with defaults.
	 */
	private function load_settings(): void {
		$defaults       = self::get_default_settings();
		$this->settings = \SiteFort\Includes\SettingsStore::get( \SiteFort\Includes\SettingsStore::COL_TWOFA, $defaults );
	}

	private function maybe_seed_default_enforce_roles(): void {
		if ( ! \SiteFort\Includes\RequestContext::is_privileged() ) {
			return;
		}
		if ( get_option( self::DEFAULT_ROLES_SEED_OPTION ) ) {
			return;
		}
		update_option( self::DEFAULT_ROLES_SEED_OPTION, '1', false );

		if ( empty( $this->settings['enforce_for_roles'] ) ) {
			$this->settings['enforce_for_roles'] = [ 'administrator' ];
			\SiteFort\Includes\SettingsStore::save( \SiteFort\Includes\SettingsStore::COL_TWOFA, $this->settings );
		}
	}
}
