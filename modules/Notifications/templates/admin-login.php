<?php

/**
 * Administrator sign-in notification template.
 *
 * Variables via $data array:
 * - $data['site_name'], $data['site_url'], $data['label']
 * - $data['username'], $data['role'], $data['ip_address'], $data['browser'] (full user agent), $data['login_time']
 * - $data['details'] (array, fallback for the fields above)
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

$sitefort_field = static function ( string $key, string $detail ) use ( $data ): string {
    if ( isset( $data[ $key ] ) && is_scalar( $data[ $key ] ) && '' !== (string) $data[ $key ] ) {
        return (string) $data[ $key ];
    }
    return isset( $data['details'][ $detail ] ) && is_scalar( $data['details'][ $detail ] ) ? (string) $data['details'][ $detail ] : '';
};

$sitefort_site_name  = (string) ( $data['site_name'] ?? '' );
$sitefort_username   = $sitefort_field( 'username', 'User' );
$sitefort_role       = $sitefort_field( 'role', 'Role' );
$sitefort_ip         = $sitefort_field( 'ip_address', 'IP Address' );
$sitefort_browser    = $sitefort_field( 'browser', 'Browser' );
$sitefort_login_time = $sitefort_field( 'login_time', 'Time' );

$sitefort_summary_format = /* translators: 1: administrator username, 2: site name. */ __( 'The account %1$s signed in to %2$s with administrator access.', 'sitefort' );
$sitefort_preheader      = sprintf( $sitefort_summary_format, $sitefort_username, $sitefort_site_name );
?>
<h1><?php esc_html_e( 'Administrator sign-in', 'sitefort' ); ?></h1>

<p class="intro-copy">
    <?php printf( esc_html( $sitefort_summary_format ), '<strong>' . esc_html( $sitefort_username ) . '</strong>', '<strong>' . esc_html( $sitefort_site_name ) . '</strong>' ); ?>
</p>

<table class="meta-table" role="presentation">
    <tr>
        <td class="meta-label"><?php esc_html_e( 'Account', 'sitefort' ); ?></td>
        <td class="meta-value"><?php echo esc_html( $sitefort_username ); ?></td>
    </tr>
    <?php if ( '' !== $sitefort_role ) : ?>
    <tr>
        <td class="meta-label"><?php esc_html_e( 'Role', 'sitefort' ); ?></td>
        <td class="meta-value"><?php echo esc_html( $sitefort_role ); ?></td>
    </tr>
    <?php endif; ?>
    <?php if ( '' !== $sitefort_ip ) : ?>
    <tr>
        <td class="meta-label"><?php esc_html_e( 'IP address', 'sitefort' ); ?></td>
        <td class="meta-value"><?php echo esc_html( $sitefort_ip ); ?></td>
    </tr>
    <?php endif; ?>
    <?php if ( '' !== $sitefort_login_time ) : ?>
    <tr>
        <td class="meta-label"><?php esc_html_e( 'Time', 'sitefort' ); ?></td>
        <td class="meta-value"><?php echo esc_html( \SiteFort\Modules\Notifications\NotificationService::display_time( $sitefort_login_time ) ); ?></td>
    </tr>
    <?php endif; ?>
    <?php if ( '' !== $sitefort_browser ) : ?>
    <?php $sitefort_browser_summary = \SiteFort\Modules\Notifications\NotificationService::describe_user_agent( $sitefort_browser ); ?>
    <?php if ( '' !== $sitefort_browser_summary ) : ?>
    <tr>
        <td class="meta-label"><?php esc_html_e( 'Browser', 'sitefort' ); ?></td>
        <td class="meta-value"><?php echo esc_html( $sitefort_browser_summary ); ?></td>
    </tr>
    <?php endif; ?>
    <tr>
        <?php // Preserve the full user agent for investigation. ?>
        <td class="meta-label" style="vertical-align: top;"><?php esc_html_e( 'User agent', 'sitefort' ); ?></td>
        <td class="meta-value mono-value"><?php echo esc_html( $sitefort_browser ); ?></td>
    </tr>
    <?php endif; ?>
</table>

<div class="alert-warn" style="margin-bottom: 0;">
    <?php
    printf(
        /* translators: %s: site name. */
        esc_html__( 'If this sign-in was expected, no action is needed. Otherwise, visit %s directly, change the account\'s password, and sign out of other sessions from its profile page.', 'sitefort' ),
        esc_html( $sitefort_site_name )
    );
    ?>
</div>
