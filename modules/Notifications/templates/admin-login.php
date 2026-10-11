<?php

/**
 * Administrator login notification template.
 *
 * Variables via $data array:
 * - $data['site_name'], $data['site_url'], $data['label']
 * - $data['username'] (string)
 * - $data['ip_address'] (string)
 * - $data['browser'] (string)
 * - $data['login_time'] (string)
 * - $data['details'] (array, optional fallback values)
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

$sitefort_username = isset( $data['username'] ) && is_scalar( $data['username'] )
    ? (string) $data['username']
    : (string) ( $data['details']['User'] ?? __( 'Unknown', 'sitefort' ) );
$sitefort_ip = isset( $data['ip_address'] ) && is_scalar( $data['ip_address'] )
    ? (string) $data['ip_address']
    : (string) ( $data['details']['IP Address'] ?? __( 'Unavailable', 'sitefort' ) );
$sitefort_browser = isset( $data['browser'] ) && is_scalar( $data['browser'] )
    ? (string) $data['browser']
    : (string) ( $data['details']['Browser'] ?? __( 'Unavailable', 'sitefort' ) );
$sitefort_login_time = isset( $data['login_time'] ) && is_scalar( $data['login_time'] )
    ? (string) $data['login_time']
    : (string) ( $data['details']['Time'] ?? __( 'Unavailable', 'sitefort' ) );
?>
<h1><?php esc_html_e( 'Administrator Login', 'sitefort' ); ?></h1>

<div class="alert-info">
    <?php
    printf(
        /* translators: %s: site name. */
        esc_html__( 'An administrator account signed in to %s.', 'sitefort' ),
        esc_html( $data['site_name'] ?? __( 'your site', 'sitefort' ) )
    );
    ?>
</div>

<p>
    <?php esc_html_e( 'If this activity was expected, no action is required. If you do not recognize it, review active sessions, reset the account password, and confirm no other privileged changes were made.', 'sitefort' ); ?>
</p>

<div class="detail-box">
    <strong><?php esc_html_e( 'Site:', 'sitefort' ); ?></strong> <?php echo esc_html( $data['site_url'] ?? '' ); ?><br>
    <strong><?php esc_html_e( 'Administrator:', 'sitefort' ); ?></strong> <?php echo esc_html( $sitefort_username ); ?><br>
    <strong><?php esc_html_e( 'IP Address:', 'sitefort' ); ?></strong> <?php echo esc_html( $sitefort_ip ); ?><br>
    <strong><?php esc_html_e( 'Browser:', 'sitefort' ); ?></strong> <?php echo esc_html( $sitefort_browser ); ?><br>
    <strong><?php esc_html_e( 'Time:', 'sitefort' ); ?></strong> <?php echo esc_html( $sitefort_login_time ); ?>
</div>
