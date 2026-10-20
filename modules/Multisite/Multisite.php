<?php

declare(strict_types=1);

namespace SiteFort\Modules\Multisite;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

use SiteFort\Includes\Interfaces\Module;
use SiteFort\Includes\Module_Loader;

class Multisite implements Module {

    public function __construct( string $plugin_name, string $version ) {
    }

    public function initialize( Module_Loader $loader ): void {
        if ( ! is_multisite() ) return;

        $api = new MultisiteApi();
        $loader->add_action( 'rest_api_init', $api, 'register_routes' );
        $loader->add_action( 'network_admin_menu', $this, 'add_network_menu' );
    }

    public function add_network_menu(): void {
        add_menu_page(
            'SiteFort Network',
            'SiteFort',
            'manage_network_options',
            'sitefort-network',
            [ $this, 'render_network_page' ],
            'dashicons-shield-alt',
            81
        );
    }

    public function render_network_page(): void {
        echo '<div class="wrap"><div id="sitefort-admin-app"></div></div>';
    }
}
