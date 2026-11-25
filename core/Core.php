<?php

declare(strict_types=1);

namespace SiteFort\Core;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Core\Database\MigrationManager;
use SiteFort\Includes\Module_Loader;
use SiteFort\Includes\InstallationScope;
use SiteFort\Modules\WhiteLabel\WhiteLabel;

/**
 * Coordinates runtime bootstrap, schema readiness, admin hooks, and modules.
 */
class Core {

	/**
	 * Maintains and registers plugin hooks.
	 */
	protected Module_Loader $loader;

	/**
	 * Plugin slug used for handles and page IDs.
	 */
	protected string $plugin_name;

	/**
	 * Current plugin version.
	 */
	protected string $version;

	/**
	 * Prepare core services before hooks are registered with WordPress.
	 */
	public function __construct() {
		$this->plugin_name = defined( 'SITEFORT_PLUGIN_SLUG' ) ? SITEFORT_PLUGIN_SLUG : 'sitefort';
		$this->version     = defined( 'SITEFORT_VERSION' ) ? SITEFORT_VERSION : '';

		$this->load_dependencies();
		Installer::maybe_upgrade_network_installation();
		if ( is_multisite() && ! InstallationScope::is_network_installation() ) {
			InstallationScope::use_legacy_storage();
			add_action( 'network_admin_notices', static function (): void {
				if ( current_user_can( 'manage_network_plugins' ) ) {
					$state = get_blog_option( InstallationScope::owner_blog_id(), Installer::UPGRADE_STATE_OPTION, [] );
					$message = is_array( $state ) && ! empty( $state['message'] )
						? (string) $state['message']
						: __( 'Activate SiteFort on the primary network to complete the shared storage upgrade.', 'sitefort' );
					WhiteLabel::render_notice( [
						'title' => __( 'SiteFort is using existing per-site protection while its shared storage upgrade is pending.', 'sitefort' ),
						'copy'  => $message,
					] );
				}
			} );
		} elseif ( is_multisite() && (int) get_current_network_id() !== (int) get_main_network_id()
			&& ! isset( get_network_option( get_main_network_id(), 'active_sitewide_plugins', [] )[ plugin_basename( SITEFORT_PLUGIN_FILE ) ] ) ) {
			add_action( 'network_admin_notices', static function (): void {
				if ( current_user_can( 'manage_network_plugins' ) ) {
					WhiteLabel::render_notice( [
						'title' => __( 'SiteFort is not active on the primary network', 'sitefort' ),
						'copy'  => __( 'Scans, cloud sync and scheduled maintenance are paused until it is reactivated there.', 'sitefort' ),
					] );
				}
			} );
		}

		\SiteFort\Core\Installer::ensure_runtime_directories();
		MigrationManager::bootstrap();
		\SiteFort\Includes\SettingsStore::maybe_migrate();
		\SiteFort\Includes\SettingsStore::ensure_boot_flags_autoloaded();

		$this->define_admin_hooks();
		$this->load_modules();
	}

	/**
	 * Load runtime services needed before module initialization.
	 */
	private function load_dependencies(): void {
		$this->loader = new Module_Loader();
	}

	/**
	 * Register hooks for the admin shell and React app host.
	 */
	private function define_admin_hooks(): void {
		$plugin_admin = new \SiteFort\Admin\Admin( $this->get_plugin_name(), $this->get_version() );

		$this->loader->add_action( 'admin_enqueue_scripts', $plugin_admin, 'enqueue_global_admin_assets', 10, 1 );
		$this->loader->add_action( 'admin_enqueue_scripts', $plugin_admin, 'enqueue_styles', 10, 1 );
		$this->loader->add_action( 'admin_enqueue_scripts', $plugin_admin, 'enqueue_scripts', 10, 1 );
		$this->loader->add_filter( 'admin_body_class', $plugin_admin, 'add_admin_body_class', 10, 1 );
		$this->loader->add_action( is_multisite() ? 'network_admin_menu' : 'admin_menu', $plugin_admin, 'add_admin_menu', 10, 0 );
		$this->loader->add_action( 'admin_init', $plugin_admin, 'redirect_site_admin_link', 0, 0 );
		$this->loader->add_filter( 'parent_file', $plugin_admin, 'menu_parent', 100, 1 );
		$this->loader->add_filter( 'submenu_file', $plugin_admin, 'menu_submenu', 100, 1 );
		$this->loader->add_action( is_multisite() ? 'network_admin_notices' : 'admin_notices', $plugin_admin, 'render_setup_notice', 10, 0 );
		$this->loader->add_action( 'wp_ajax_sitefort_dismiss_setup_notice', $plugin_admin, 'dismiss_setup_notice_ajax', 10, 0 );
	}

	/**
	 * Load and initialize feature modules.
	 */
	private function load_modules(): void {
		$this->loader->load_modules( $this->get_plugin_name(), $this->get_version() );
	}

	/**
	 * Register queued hooks with WordPress.
	 */
	public function run(): void {
		$this->loader->run();
	}

	/**
	 * Get the plugin slug.
	 */
	public function get_plugin_name(): string {
		return $this->plugin_name;
	}

	/**
	 * Get the plugin version.
	 */
	public function get_version(): string {
		return $this->version;
	}

}
