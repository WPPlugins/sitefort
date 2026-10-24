<?php

/**
 * Vulnerability alert email template.
 *
 * $data keys:
 * - site_name, site_url, label
 * - count (int)              Number of new vulnerabilities.
 * - severity (string)        Highest severity across the batch.
 * - vulnerabilities (array)  Items with plugin_name, component_type, installed_version,
 *                            cve_id, cvss, severity, fixed_in, update_version.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

$sitefort_vulns     = isset( $data['vulnerabilities'] ) && is_array( $data['vulnerabilities'] ) ? $data['vulnerabilities'] : [];
$sitefort_count     = isset( $data['count'] ) ? (int) $data['count'] : count( $sitefort_vulns );
$sitefort_severity  = \SiteFort\Modules\Notifications\NotificationService::severity_label( (string) ( $data['severity'] ?? 'medium' ) );
$sitefort_site_name = (string) ( $data['site_name'] ?? '' );
$sitefort_types     = [
    'plugin' => __( 'Plugin', 'sitefort' ),
    'theme'  => __( 'Theme', 'sitefort' ),
    'core'   => __( 'WordPress core', 'sitefort' ),
];
$sitefort_rank = [ 'critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3 ];
usort(
    $sitefort_vulns,
    static fn( $a, $b ) => ( $sitefort_rank[ strtolower( (string) ( $a['severity'] ?? '' ) ) ] ?? 4 ) <=> ( $sitefort_rank[ strtolower( (string) ( $b['severity'] ?? '' ) ) ] ?? 4 )
);
$sitefort_shown = array_slice( $sitefort_vulns, 0, 10 );

$sitefort_summary_format = /* translators: 1: number of vulnerabilities, 2: site name, 3: highest severity. */ _n( '%1$s vulnerability was detected in software installed on %2$s. The highest severity is %3$s.', '%1$s vulnerabilities were detected in software installed on %2$s. The highest severity is %3$s.', $sitefort_count, 'sitefort' );
$sitefort_preheader      = sprintf( $sitefort_summary_format, number_format_i18n( $sitefort_count ), $sitefort_site_name, $sitefort_severity );
?>
<h1><?php echo esc_html( sprintf( /* translators: %d: number of vulnerabilities. */ _n( '%d vulnerability detected', '%d vulnerabilities detected', $sitefort_count, 'sitefort' ), $sitefort_count ) ); ?></h1>

<p class="intro-copy">
    <?php printf( esc_html( $sitefort_summary_format ), esc_html( number_format_i18n( $sitefort_count ) ), '<strong>' . esc_html( $sitefort_site_name ) . '</strong>', '<strong>' . esc_html( $sitefort_severity ) . '</strong>' ); ?>
</p>

<?php if ( ! empty( $sitefort_shown ) ) : ?>
<table class="meta-table" role="presentation">
    <?php foreach ( $sitefort_shown as $sitefort_vuln ) : ?>
    <?php
    $sitefort_name     = (string) ( $sitefort_vuln['plugin_name'] ?? __( 'Unknown component', 'sitefort' ) );
    $sitefort_type     = $sitefort_types[ (string) ( $sitefort_vuln['component_type'] ?? '' ) ] ?? '';
    $sitefort_version  = (string) ( $sitefort_vuln['installed_version'] ?? '' );
    $sitefort_cve      = trim( (string) ( $sitefort_vuln['cve_id'] ?? '' ) );
    $sitefort_cvss     = isset( $sitefort_vuln['cvss'] ) && is_numeric( $sitefort_vuln['cvss'] ) ? number_format_i18n( (float) $sitefort_vuln['cvss'], 1 ) : '';
    $sitefort_level    = \SiteFort\Modules\Notifications\NotificationService::severity_label( (string) ( $sitefort_vuln['severity'] ?? 'medium' ) );
    $sitefort_update   = (string) ( $sitefort_vuln['update_version'] ?? '' );
    $sitefort_fixed_in = (string) ( $sitefort_vuln['fixed_in'] ?? '' );

    if ( '' !== $sitefort_update ) {
        $sitefort_fix = '' !== $sitefort_version
            ? sprintf( /* translators: 1: installed version, 2: version that fixes the vulnerability. */ __( 'Update available: %1$s to %2$s', 'sitefort' ), $sitefort_version, $sitefort_update )
            : sprintf( /* translators: %s: version that fixes the vulnerability. */ __( 'Update available: %s', 'sitefort' ), $sitefort_update );
    } elseif ( '' !== $sitefort_fixed_in ) {
        $sitefort_fix = '' !== $sitefort_version
            ? sprintf( /* translators: 1: installed version, 2: version that fixes the vulnerability. */ __( 'Installed %1$s, fixed in %2$s', 'sitefort' ), $sitefort_version, $sitefort_fixed_in )
            : sprintf( /* translators: %s: version that fixes the vulnerability. */ __( 'Fixed in %s', 'sitefort' ), $sitefort_fixed_in );
    } else {
        $sitefort_fix = '' !== $sitefort_version
            ? sprintf( /* translators: %s: installed version. */ __( 'Installed %s, no fixed version listed', 'sitefort' ), $sitefort_version )
            : __( 'No fixed version listed', 'sitefort' );
    }

    $sitefort_meta = array_filter( [ $sitefort_type, $sitefort_cve ] );
    $sitefort_cvss_html = '' !== $sitefort_cvss
        ? '<br /><span style="color: #6b7280; font-size: 12px; font-weight: 400;">' . esc_html( sprintf( /* translators: %s: CVSS score. */ __( 'CVSS %s', 'sitefort' ), $sitefort_cvss ) ) . '</span>'
        : '';
    ?>
    <?php // Adjacent cells preserve label/value separation in the plain-text version. ?>
    <tr>
        <td style="vertical-align: top;"><strong style="color: #111827;"><?php echo esc_html( $sitefort_name ); ?></strong><?php if ( ! empty( $sitefort_meta ) ) : ?><span style="color: #6b7280; font-size: 13px;"> · <?php echo esc_html( implode( ' · ', $sitefort_meta ) ); ?></span><?php endif; ?><br /><span style="color: #4b5563; font-size: 13px;"><?php echo esc_html( $sitefort_fix ); ?></span></td>
        <td class="meta-value" style="vertical-align: top; white-space: nowrap;"><?php echo esc_html( $sitefort_level ) . $sitefort_cvss_html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- CVSS markup is escaped above. ?></td>
    </tr>
    <?php endforeach; ?>
</table>
<?php endif; ?>

<?php if ( count( $sitefort_vulns ) > count( $sitefort_shown ) ) : ?>
<p style="text-align: center; color: #6b7280; font-size: 14px;">
    <?php
    $sitefort_more = count( $sitefort_vulns ) - count( $sitefort_shown );
    echo esc_html( sprintf( /* translators: %d: number of vulnerabilities not listed in the email. */ _n( '%d more vulnerability is listed in the scanner.', '%d more vulnerabilities are listed in the scanner.', $sitefort_more, 'sitefort' ), $sitefort_more ) );
    ?>
</p>
<?php endif; ?>

<p><?php esc_html_e( 'Review the affected components and available updates, starting with Critical and High severity vulnerabilities. If no fix is available, review mitigation options with your site administrator before disabling an affected component.', 'sitefort' ); ?></p>

<div class="btn-container">
    <a href="<?php echo esc_url( \SiteFort\Includes\InstallationScope::admin_url( 'admin.php?page=sitefort-scanner' ) ); ?>" class="btn"><?php esc_html_e( 'Review vulnerabilities', 'sitefort' ); ?></a>
</div>
