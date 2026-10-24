<?php

/**
 * Scan completed email template. Only sent when the scan found issues;
 * clean scans don't notify.
 *
 * Variables via $data array:
 * - $data['site_name'], $data['site_url'], $data['label']
 * - $data['issues_count'] (int)
 * - $data['scan_id'] (string, optional)
 * - $data['duration'] (int seconds, optional)
 * - $data['severity'] (string - max severity: critical, high, medium, low)
 * - $data['by_type'] (array - issue counts keyed by type, e.g. malware => 3)
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

$sitefort_issues    = (int) ( $data['issues_count'] ?? 0 );
$sitefort_duration  = isset( $data['duration'] ) ? (int) $data['duration'] : null;
$sitefort_severity  = \SiteFort\Modules\Notifications\NotificationService::severity_label( (string) ( $data['severity'] ?? 'none' ) );
$sitefort_by_type   = (array) ( $data['by_type'] ?? [] );
$sitefort_site_name = (string) ( $data['site_name'] ?? '' );

$sitefort_malware_count = (int) ( $sitefort_by_type['malware'] ?? 0 );
$sitefort_vuln_count    = (int) ( $sitefort_by_type['vulnerability'] ?? 0 );
$sitefort_other_count   = $sitefort_issues - $sitefort_malware_count - $sitefort_vuln_count;

$sitefort_duration_label = '';
if ( null !== $sitefort_duration ) {
    $sitefort_mins = (int) floor( $sitefort_duration / 60 );
    $sitefort_secs = $sitefort_duration % 60;
    $sitefort_duration_label = $sitefort_mins > 0
        ? sprintf( /* translators: 1: minutes, 2: seconds. */ __( '%1$d min %2$ds', 'sitefort' ), $sitefort_mins, $sitefort_secs )
        : sprintf( /* translators: %d: number of seconds. */ _n( '%d second', '%d seconds', $sitefort_secs, 'sitefort' ), $sitefort_secs );
}

$sitefort_summary_format = /* translators: 1: site name, 2: number of issues, 3: highest severity. */ _n( 'The security scan of %1$s found %2$s issue. The highest severity is %3$s.', 'The security scan of %1$s found %2$s issues. The highest severity is %3$s.', $sitefort_issues, 'sitefort' );
$sitefort_preheader      = sprintf( $sitefort_summary_format, $sitefort_site_name, number_format_i18n( $sitefort_issues ), $sitefort_severity );
?>
<h1><?php echo esc_html( sprintf( /* translators: %d: number of scan issues. */ _n( 'Security scan found %d issue', 'Security scan found %d issues', $sitefort_issues, 'sitefort' ), $sitefort_issues ) ); ?></h1>

<p class="intro-copy">
    <?php printf( esc_html( $sitefort_summary_format ), '<strong>' . esc_html( $sitefort_site_name ) . '</strong>', esc_html( number_format_i18n( $sitefort_issues ) ), '<strong>' . esc_html( $sitefort_severity ) . '</strong>' ); ?>
</p>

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

<table class="meta-table" role="presentation">
    <tr>
        <td class="meta-label"><?php esc_html_e( 'Completed', 'sitefort' ); ?></td>
        <?php // This notification is rendered when the scan completes. ?>
        <td class="meta-value"><?php echo esc_html( \SiteFort\Modules\Notifications\NotificationService::display_time( time() ) ); ?></td>
    </tr>
    <?php if ( '' !== $sitefort_duration_label ) : ?>
    <tr>
        <td class="meta-label"><?php esc_html_e( 'Duration', 'sitefort' ); ?></td>
        <td class="meta-value"><?php echo esc_html( $sitefort_duration_label ); ?></td>
    </tr>
    <?php endif; ?>
    <?php if ( ! empty( $data['scan_id'] ) ) : ?>
    <tr>
        <td class="meta-label"><?php esc_html_e( 'Reference', 'sitefort' ); ?></td>
        <td class="meta-value"><span class="mono-pill"><?php echo esc_html( (string) $data['scan_id'] ); ?></span></td>
    </tr>
    <?php endif; ?>
</table>

<p><?php esc_html_e( 'Review the findings, starting with those marked Critical or High, and follow the available recommendations.', 'sitefort' ); ?></p>

<div class="btn-container">
    <a href="<?php echo esc_url( \SiteFort\Includes\InstallationScope::admin_url( 'admin.php?page=sitefort-scanner' ) ); ?>" class="btn"><?php esc_html_e( 'Review findings', 'sitefort' ); ?></a>
</div>
