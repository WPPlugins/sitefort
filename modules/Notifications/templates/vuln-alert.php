<?php

/**
 * Vulnerability alert email template.
 *
 * $data keys:
 * - site_name, site_url, label
 * - count (int)              Number of new vulnerabilities.
 * - severity (string)        Highest severity across the batch.
 * - vulnerabilities (array)  Items with plugin_name, cve_id, severity.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

$sitefort_severity = $data['severity'] ?? 'medium';
$sitefort_alert_class = in_array( $sitefort_severity, [ 'high', 'critical' ], true ) ? 'alert' : 'alert-warn';
$sitefort_vulns = isset( $data['vulnerabilities'] ) && is_array( $data['vulnerabilities'] ) ? $data['vulnerabilities'] : [];
$sitefort_count = isset( $data['count'] ) ? (int) $data['count'] : count( $sitefort_vulns );
$sitefort_brand_name = isset( $data['brand_name'] ) && is_scalar( $data['brand_name'] )
    ? sanitize_text_field( (string) $data['brand_name'] )
    : 'SiteFort';
$sitefort_site_name = isset( $data['site_name'] ) && is_scalar( $data['site_name'] )
    ? sanitize_text_field( (string) $data['site_name'] )
    : __( 'your site', 'sitefort' );
?>
<h1><?php echo esc_html( sprintf( /* translators: %d: number of vulnerabilities. */ _n( '%d Vulnerability Found', '%d Vulnerabilities Found', $sitefort_count, 'sitefort' ), $sitefort_count ) ); ?></h1>

<p class="intro-copy">
    <?php printf( /* translators: 1: product name, 2: site name. */ esc_html__( '%1$s found software with known vulnerabilities on %2$s. Updating the affected components usually fixes this.', 'sitefort' ), esc_html( $sitefort_brand_name ), esc_html( $sitefort_site_name ) ); ?>
</p>

<div class="<?php echo esc_attr( $sitefort_alert_class ); ?>">
    <?php echo esc_html( sprintf( /* translators: 1: vulnerability count, 2: site name, 3: severity. */ _n( '%1$d known vulnerability affects a component on %2$s. Highest severity: %3$s.', '%1$d known vulnerabilities affect components on %2$s. Highest severity: %3$s.', $sitefort_count, 'sitefort' ), $sitefort_count, $sitefort_site_name, \SiteFort\Modules\Notifications\NotificationService::severity_label( $sitefort_severity ) ) ); ?>
</div>

<div class="detail-box">
    <strong><?php esc_html_e( 'Site:', 'sitefort' ); ?></strong> <?php echo esc_html( $data['site_url'] ?? '' ); ?>
</div>

<?php if ( ! empty( $sitefort_vulns ) ) : ?>
<table cellpadding="6" cellspacing="0" style="border-collapse:collapse;width:100%;margin-top:12px;">
    <thead>
        <tr style="background:#f3f4f6;text-align:left;">
            <th><?php esc_html_e( 'Component', 'sitefort' ); ?></th>
            <th>CVE</th>
            <th><?php esc_html_e( 'Severity', 'sitefort' ); ?></th>
        </tr>
    </thead>
    <tbody>
        <?php foreach ( $sitefort_vulns as $sitefort_vuln ) : ?>
        <tr style="border-top:1px solid #e5e7eb;">
            <td><?php echo esc_html( (string) ( $sitefort_vuln['plugin_name'] ?? __( 'Unknown', 'sitefort' ) ) ); ?></td>
            <td><?php echo esc_html( (string) ( $sitefort_vuln['cve_id'] ?? '' ) ); ?></td>
            <td><?php echo esc_html( \SiteFort\Modules\Notifications\NotificationService::severity_label( (string) ( $sitefort_vuln['severity'] ?? 'medium' ) ) ); ?></td>
        </tr>
        <?php endforeach; ?>
    </tbody>
</table>
<?php endif; ?>

<p>
    <?php esc_html_e( 'Check if updates are available for the affected components. If no patch exists yet, consider deactivating them until a fix is released.', 'sitefort' ); ?>
</p>
