<?php

/**
 * Scan failure email template.
 *
 * Variables via $data array:
 * - $data['site_name'], $data['site_url'], $data['label']
 * - $data['message'] (string - user-facing error description)
 * - $data['scan_id'] (string, optional)
 * - $data['type'] (string, optional) Failure code from the scanner.
 * - $data['support_url'] (string, optional, from white-label branding)
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

$sitefort_message     = isset( $data['message'] ) && is_scalar( $data['message'] ) ? (string) $data['message'] : '';
$sitefort_scan_id     = isset( $data['scan_id'] ) && is_scalar( $data['scan_id'] ) ? (string) $data['scan_id'] : '';
$sitefort_error_code  = isset( $data['type'] ) && is_scalar( $data['type'] ) ? sanitize_key( (string) $data['type'] ) : '';
$sitefort_support_url = isset( $data['support_url'] ) && is_scalar( $data['support_url'] ) ? (string) $data['support_url'] : '';
$sitefort_site_name   = (string) ( $data['site_name'] ?? '' );

$sitefort_summary_format = /* translators: %s: site name. */ __( 'The security scan of %s stopped before completion. Results may be incomplete.', 'sitefort' );
$sitefort_preheader      = sprintf( $sitefort_summary_format, $sitefort_site_name );
?>
<h1><?php esc_html_e( 'Security scan could not complete', 'sitefort' ); ?></h1>

<p class="intro-copy">
    <?php printf( esc_html( $sitefort_summary_format ), '<strong>' . esc_html( $sitefort_site_name ) . '</strong>' ); ?>
</p>

<table class="meta-table" role="presentation">
    <?php if ( '' !== $sitefort_message ) : ?>
    <tr>
        <td class="meta-label" style="vertical-align: top;"><?php esc_html_e( 'Reason', 'sitefort' ); ?></td>
        <td class="meta-value"><?php echo esc_html( $sitefort_message ); ?></td>
    </tr>
    <?php endif; ?>
    <?php if ( '' !== $sitefort_error_code ) : ?>
    <tr>
        <td class="meta-label"><?php esc_html_e( 'Error code', 'sitefort' ); ?></td>
        <td class="meta-value"><span class="mono-pill"><?php echo esc_html( $sitefort_error_code ); ?></span></td>
    </tr>
    <?php endif; ?>
    <?php if ( '' !== $sitefort_scan_id ) : ?>
    <tr>
        <td class="meta-label"><?php esc_html_e( 'Reference', 'sitefort' ); ?></td>
        <td class="meta-value"><span class="mono-pill"><?php echo esc_html( $sitefort_scan_id ); ?></span></td>
    </tr>
    <?php endif; ?>
    <tr>
        <td class="meta-label"><?php esc_html_e( 'Time', 'sitefort' ); ?></td>
        <td class="meta-value"><?php echo esc_html( \SiteFort\Modules\Notifications\NotificationService::display_time( time() ) ); ?></td>
    </tr>
</table>

<p>
    <?php
    esc_html_e( 'Open the scanner to review the error and try again.', 'sitefort' );
    if ( '' !== $sitefort_support_url ) {
        echo ' ';
        printf(
            /* translators: %s: support link. */
            esc_html__( 'If the problem continues, %s and include the scan reference and error code.', 'sitefort' ),
            '<a href="' . esc_url( $sitefort_support_url, [ 'https' ] ) . '">' . esc_html__( 'contact support', 'sitefort' ) . '</a>'
        );
    }
    ?>
</p>

<div class="btn-container">
    <a href="<?php echo esc_url( \SiteFort\Includes\InstallationScope::admin_url( 'admin.php?page=sitefort-scanner' ) ); ?>" class="btn"><?php esc_html_e( 'Open scanner', 'sitefort' ); ?></a>
</div>
