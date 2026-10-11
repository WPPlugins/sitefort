<?php

declare(strict_types=1);

namespace SiteFort\Includes\CLI;

use SiteFort\Modules\Cloud\Service\CloudSettings;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * WP-CLI commands for SiteFort license management.
 *
 * ## EXAMPLES
 *
 *     wp sitefort activate --license-key=XXXX-XXXX-XXXX
 *     wp sitefort status
 *     wp sitefort deactivate
 */
class ActivateCommand {

    /**
     * Activate the site via license key.
     *
     * ## OPTIONS
     *
     * [--license-key=<key>]
     * : The license key. Falls back to SITEFORT_LICENSE_KEY constant if not provided.
     *
     * [--email=<email>]
     * : License owner email used for OTP verification.
     *
     * [--otp=<code>]
     * : One-time verification code sent to the owner email.
     *
     * ## EXAMPLES
     *
     *     wp sitefort activate --license-key=XXXX-XXXX-XXXX
     *     wp sitefort activate
     *
     * @param array $args       Positional arguments.
     * @param array $assoc_args Associative arguments.
     */
    public function activate( $args, $assoc_args ): void {
        $key = $assoc_args['license-key'] ?? '';
        $email = isset( $assoc_args['email'] ) ? sanitize_email( (string) $assoc_args['email'] ) : '';
        $otp = isset( $assoc_args['otp'] ) ? sanitize_text_field( (string) $assoc_args['otp'] ) : '';

        if ( empty( $key ) && defined( 'SITEFORT_LICENSE_KEY' ) ) {
            $key = constant( 'SITEFORT_LICENSE_KEY' );
            \WP_CLI::log( __( 'Using SITEFORT_LICENSE_KEY constant.', 'sitefort' ) );
        }

        if ( empty( $key ) || ! is_string( $key ) || trim( $key ) === '' ) {
            \WP_CLI::error( __('No license key provided. Use --license-key=XXX or define SITEFORT_LICENSE_KEY in wp-config.php.', 'sitefort') );
            return;
        }
        if ( $email === '' || $otp === '' ) {
            \WP_CLI::error( 'Email + OTP are required. Use --email=<owner-email> --otp=<code>.' );
            return;
        }

        $settings = CloudSettings::get_all();
        $manager  = new \SiteFort\Modules\Cloud\License\LicenseManager( $settings );

        if ( $manager->is_active() ) {
            \WP_CLI::warning( __( 'Site is already activated.', 'sitefort' ) );
            $this->print_status();
            return;
        }

        \WP_CLI::log( __( 'Activating license...', 'sitefort' ) );
        $result = $manager->verify_license( trim( $key ), $email, $otp );

        if ( is_wp_error( $result ) ) {
            \WP_CLI::error( sprintf( /* translators: %1$s: activation error message. */ __('Activation failed: %1$s', 'sitefort'), $result->get_error_message()) );
            return;
        }

        \WP_CLI::success( __('Site activated successfully.', 'sitefort') );
        $this->print_status();
    }

    /**
     * Show current license/connection status.
     *
     * ## EXAMPLES
     *
     *     wp sitefort status
     *
     * @param array $args       Positional arguments.
     * @param array $assoc_args Associative arguments.
     */
    public function status( $args, $assoc_args ): void {
        $this->print_status();
    }

    /**
     * Deactivate the current license.
     *
     * ## EXAMPLES
     *
     *     wp sitefort deactivate
     *
     * @param array $args       Positional arguments.
     * @param array $assoc_args Associative arguments.
     */
    public function deactivate( $args, $assoc_args ): void {
        $settings = CloudSettings::get_all();
        $manager  = new \SiteFort\Modules\Cloud\License\LicenseManager( $settings );

        if ( ! $manager->is_active() ) {
            \WP_CLI::warning( __( 'Site is not currently activated.', 'sitefort' ) );
            return;
        }

        $result = $manager->deactivate();

        if ( is_wp_error( $result ) ) {
            \WP_CLI::error( sprintf( /* translators: %1$s: deactivation error message. */ __('Deactivation failed: %1$s', 'sitefort'), $result->get_error_message()) );
            return;
        }

        \WP_CLI::success( __('License deactivated.', 'sitefort') );
    }

    /**
     * Print license status as a table.
     */
    private function print_status(): void {
        $settings  = CloudSettings::get_all();
        $has_creds = ! empty( $settings['site_token'] ) && ! empty( $settings['site_secret'] );
        $status    = (string) ( $settings['license_status'] ?? '' );
        // Don't show 'active' when credentials are missing - keeps CLI output accurate.
        if ( $status === 'active' && ! $has_creds ) {
            $status = '';
        }
        $plan    = (string) ( $settings['license_plan'] ?? 'free' );
        $expires = $settings['license_expires_at'] ?? 0;

        $rows = [
            [ 'Field' => __('Status', 'sitefort'),  'Value' => $status ?: '(not connected)' ],
            [ 'Field' => __('Plan', 'sitefort'),    'Value' => $plan ],
        ];

        if ( $expires && is_numeric( $expires ) ) {
            $rows[] = [ 'Field' => __('Expires', 'sitefort'), 'Value' => gmdate( 'Y-m-d H:i:s', (int) $expires ) . ' UTC' ];
        }

        $site_uuid = (string) ( $settings['site_uuid'] ?? '' );
        if ( $site_uuid ) {
            $rows[] = [ 'Field' => __('Site UUID', 'sitefort'), 'Value' => $site_uuid ];
        }

        \WP_CLI\Utils\format_items( 'table', $rows, [ 'Field', 'Value' ] );
    }
}
