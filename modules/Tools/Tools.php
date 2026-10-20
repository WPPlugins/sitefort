<?php

declare(strict_types=1);

namespace SiteFort\Modules\Tools;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Includes\Interfaces\Module;
use SiteFort\Includes\Module_Loader;

/**
 * Register the Security Tools module.
 */
class Tools implements Module {

	/**
	 * Constructor.
	 *
	 * @param string $plugin_name The name of the plugin.
	 * @param string $version     The version of this plugin.
	 */
	public function __construct( string $plugin_name, string $version ) {
	}

	/**
	 * Register module hooks.
	 *
	 * @param Module_Loader $loader The module loader instance.
	 * @return void
	 */
	public function initialize( Module_Loader $loader ): void {
		$api = new ToolsApi();
		$loader->add_action( 'rest_api_init', $api, 'register_routes' );
	}
}
