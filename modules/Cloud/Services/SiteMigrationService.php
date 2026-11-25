<?php

declare(strict_types=1);

namespace SiteFort\Modules\Cloud\Services;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

use SiteFort\Includes\InstallationScope;
use SiteFort\Modules\Cloud\Service\CloudSettings;
use SiteFort\Modules\WhiteLabel\WhiteLabel;

class SiteMigrationService {
    public static function render_admin_notice(): void {
        if ( ! \SiteFort\Includes\Capabilities::can_manage_plugin() ) {
            return;
        }

        $current_page = isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if ( str_starts_with( $current_page, 'sitefort' ) ) {
            return;
        }

        $settings = CloudSettings::get_all();
        $status = (string) ( $settings['migration_status'] ?? 'none' );
        $pending_url = (string) ( $settings['migration_pending_url'] ?? '' );

        $plugin_page = InstallationScope::admin_url( 'admin.php?page=sitefort' );
        if ( $status === 'pending' ) {
            WhiteLabel::render_notice( [
                'title'  => __( 'This website may have been moved or copied', 'sitefort' ),
                'copy'   => __( 'Choose whether this site replaces the previous site or connects as a separate site.', 'sitefort' )
                    . ( $pending_url !== '' ? ' ' . sprintf( /* translators: %s: detected site URL. */ __( 'Detected URL: %s', 'sitefort' ), $pending_url ) : '' ),
                'action' => [ 'label' => __( 'Review site change', 'sitefort' ), 'url' => $plugin_page ],
            ] );
            return;
        }

        if ( $status === 'approved_replace' ) {
            WhiteLabel::render_notice( [
                'title'  => __( 'Finish site replacement', 'sitefort' ),
                'copy'   => __( 'Finish connecting this site as the replacement for your previous site.', 'sitefort' ),
                'action' => [ 'label' => __( 'Complete replacement', 'sitefort' ), 'url' => $plugin_page ],
            ] );
        }
    }
}
