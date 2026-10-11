<?php

/**
 * Scan completed email template.
 *
 * Variables via $data array:
 * - $data['site_name'], $data['site_url'], $data['label']
 * - $data['issues_count'] (int)
 * - $data['scan_id'] (string, optional)
 * - $data['duration'] (int seconds, optional)
 * - $data['severity'] (string - max severity: critical, high, medium, low, none)
 * - $data['by_type'] (array - issue counts keyed by type, e.g. malware => 3)
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

$sitefort_issues   = (int) ( $data['issues_count'] ?? 0 );
$sitefort_is_clean = $sitefort_issues === 0;
$sitefort_duration = isset( $data['duration'] ) ? (int) $data['duration'] : null;
$sitefort_severity = $data['severity'] ?? 'none';
$sitefort_by_type  = (array) ( $data['by_type'] ?? [] );
$sitefort_brand_name = isset( $data['brand_name'] ) && is_scalar( $data['brand_name'] )
    ? sanitize_text_field( (string) $data['brand_name'] )
    : 'SiteFort';
$sitefort_site_name = isset( $data['site_name'] ) && is_scalar( $data['site_name'] )
    ? sanitize_text_field( (string) $data['site_name'] )
    : '';

if ( '' === $sitefort_site_name ) {
    $sitefort_site_name = __( 'your site', 'sitefort' );
}

$sitefort_malware_count = (int) ( $sitefort_by_type['malware'] ?? 0 );
$sitefort_vuln_count    = (int) ( $sitefort_by_type['vulnerability'] ?? 0 );
$sitefort_other_count   = $sitefort_issues - $sitefort_malware_count - $sitefort_vuln_count;
?>

<?php
$sitefort_severity_alert_class = 'alert';
if ( in_array( $sitefort_severity, [ 'low', 'medium' ], true ) ) {
    $sitefort_severity_alert_class = 'alert-warn';
}

$sitefort_duration_label = '';
if ( $sitefort_duration !== null ) {
    $sitefort_mins = (int) floor( $sitefort_duration / 60 );
    $sitefort_secs = $sitefort_duration % 60;
    if ( $sitefort_mins > 0 ) {

        $sitefort_duration_label = sprintf( /* translators: 1: minutes, 2: seconds. */ __( '%1$d min %2$ds', 'sitefort' ), $sitefort_mins, $sitefort_secs );
    } else {
        $sitefort_duration_label = sprintf(
            /* translators: %d: number of seconds. */
            _n( '%d second', '%d seconds', $sitefort_secs, 'sitefort' ),
            $sitefort_secs
        );
    }
}
?>

<?php if ( $sitefort_is_clean ) : ?>
<h1><?php esc_html_e( 'All Clear', 'sitefort' ); ?></h1>
<p class="intro-copy">
    <?php printf( /* translators: 1: product name, 2: site name. */ esc_html__( '%1$s finished scanning %2$s. Nothing needs your attention.', 'sitefort' ), esc_html( $sitefort_brand_name ), esc_html( $sitefort_site_name ) ); ?>
</p>
<div class="alert-info">
    <?php printf( /* translators: %s: site name. */ esc_html__( 'No issues found on %s. Your site passed the security scan.', 'sitefort' ), esc_html( $sitefort_site_name ) ); ?>
</div>
<?php else : ?>
<h1><?php esc_html_e( 'Security Scan Completed', 'sitefort' ); ?></h1>
<p class="intro-copy">
    <?php printf( /* translators: 1: product name, 2: site name. */ esc_html__( '%1$s finished scanning %2$s and found issues that need your attention. The breakdown is below; start with the highest severity.', 'sitefort' ), esc_html( $sitefort_brand_name ), esc_html( $sitefort_site_name ) ); ?>
</p>
<div class="<?php echo esc_attr( $sitefort_severity_alert_class ); ?>">
    <?php
    echo esc_html( sprintf(
        /* translators: 1: number of issues, 2: site name, 3: highest severity. */ _n( '%1$d issue found on %2$s (highest severity: %3$s).', '%1$d issues found on %2$s (highest severity: %3$s).', $sitefort_issues, 'sitefort' ),
        $sitefort_issues,
        $sitefort_site_name,
        \SiteFort\Modules\Notifications\NotificationService::severity_label( $sitefort_severity )
    ) );
    ?>
</div>

<?php if ( $sitefort_malware_count > 0 || $sitefort_vuln_count > 0 || $sitefort_other_count > 0 ) : ?>
<div style="margin-bottom: 20px;">
    <?php if ( $sitefort_malware_count > 0 ) : ?>
    <div class="issue-row issue-malware">
        <?php echo esc_html( sprintf( /* translators: %d: number of malware detections. */ _n( '%d malware detection', '%d malware detections', $sitefort_malware_count, 'sitefort' ), $sitefort_malware_count ) ); ?>
    </div>
    <?php endif; ?>
    <?php if ( $sitefort_vuln_count > 0 ) : ?>
    <div class="issue-row issue-vuln">
        <?php echo esc_html( sprintf( /* translators: %d: number of known vulnerabilities. */ _n( '%d known vulnerability', '%d known vulnerabilities', $sitefort_vuln_count, 'sitefort' ), $sitefort_vuln_count ) ); ?>
    </div>
    <?php endif; ?>
    <?php if ( $sitefort_other_count > 0 ) : ?>
    <div class="issue-row issue-other">
        <?php echo esc_html( sprintf( /* translators: %d: number of other findings. */ _n( '%d other finding', '%d other findings', $sitefort_other_count, 'sitefort' ), $sitefort_other_count ) ); ?>
    </div>
    <?php endif; ?>
</div>
<?php endif; ?>

<?php endif; ?>

<table class="meta-table">
    <tr>
        <td class="meta-label"><?php esc_html_e( 'Site', 'sitefort' ); ?></td>
        <td class="meta-value">
            <a href="<?php echo esc_url( $data['site_url'] ?? '' ); ?>"><?php echo esc_html( $data['site_url'] ?? '' ); ?></a>
        </td>
    </tr>
    <?php if ( $sitefort_duration_label ) : ?>
    <tr>
        <td class="meta-label"><?php esc_html_e( 'Duration', 'sitefort' ); ?></td>
        <td class="meta-value"><?php echo esc_html( $sitefort_duration_label ); ?></td>
    </tr>
    <?php endif; ?>
    <?php if ( ! empty( $data['scan_id'] ) ) : ?>
    <tr>
        <td class="meta-label"><?php esc_html_e( 'Scan ID', 'sitefort' ); ?></td>
        <td class="meta-value"><span class="mono-pill"><?php echo esc_html( $data['scan_id'] ); ?></span></td>
    </tr>
    <?php endif; ?>
</table>

<?php if ( ! $sitefort_is_clean ) : ?>
<div class="btn-container">
    <a href="<?php echo esc_url( admin_url( 'admin.php?page=sitefort-scanner' ) ); ?>" class="btn"><?php esc_html_e( 'Review Findings', 'sitefort' ); ?></a>
</div>
<?php else : ?>
<p style="text-align: center; color: #6b7280; font-size: 14px;"><?php esc_html_e( 'No action needed. Your next scheduled scan will run automatically.', 'sitefort' ); ?></p>
<?php endif; ?>
