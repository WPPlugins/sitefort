<?php

/**
 * Periodic security digest email body.
 *
 * Variables via $data array:
 * - $data['site_name'], $data['site_url'], $data['label']
 * - $data['period_label'] (string, e.g. "Weekly security summary")
 * - $data['stats'] (array) Counts plus 'since' and 'until' Unix timestamps.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$sitefort_stats = isset( $data['stats'] ) && is_array( $data['stats'] ) ? $data['stats'] : [];
$sitefort_period_label = isset( $data['period_label'] ) && is_scalar( $data['period_label'] )
	? (string) $data['period_label']
	: __( 'Security summary', 'sitefort' );
$sitefort_site_name = (string) ( $data['site_name'] ?? '' );
$sitefort_utc       = new \DateTimeZone( 'UTC' );
/* translators: short date format for the start of a reporting period, see https://www.php.net/manual/datetime.format.php */
$sitefort_since     = wp_date( __( 'M j', 'sitefort' ), (int) ( $sitefort_stats['since'] ?? 0 ), $sitefort_utc );
/* translators: date format for the end of a reporting period, see https://www.php.net/manual/datetime.format.php */
$sitefort_until     = wp_date( __( 'M j, Y', 'sitefort' ), (int) ( $sitefort_stats['until'] ?? time() ), $sitefort_utc );

$sitefort_rows = [
	[ 'label' => __( 'Recorded events', 'sitefort' ), 'value' => (int) ( $sitefort_stats['total_events'] ?? 0 ) ],
	[ 'label' => __( 'Requests blocked by the firewall', 'sitefort' ), 'value' => (int) ( $sitefort_stats['firewall_blocks'] ?? 0 ) ],
	[ 'label' => __( 'Failed sign-in attempts', 'sitefort' ), 'value' => (int) ( $sitefort_stats['login_failures'] ?? 0 ) ],
	[ 'label' => __( 'Open findings from the latest scan', 'sitefort' ), 'value' => (int) ( $sitefort_stats['scan_findings'] ?? 0 ) ],
];

$sitefort_summary_format = /* translators: 1: site name, 2: start date, 3: end date. */ __( 'Here is the recorded security activity for %1$s from %2$s to %3$s (UTC).', 'sitefort' );
$sitefort_preheader      = sprintf( $sitefort_summary_format, $sitefort_site_name, $sitefort_since, $sitefort_until );
?>
<h1><?php echo esc_html( $sitefort_period_label ); ?></h1>

<p class="intro-copy">
	<?php printf( esc_html( $sitefort_summary_format ), '<strong>' . esc_html( $sitefort_site_name ) . '</strong>', esc_html( $sitefort_since ), esc_html( $sitefort_until ) ); ?>
</p>

<table class="meta-table" role="presentation">
	<?php foreach ( $sitefort_rows as $sitefort_row ) : ?>
	<tr>
		<td class="meta-label"><?php echo esc_html( $sitefort_row['label'] ); ?></td>
		<td class="meta-value"><?php echo esc_html( number_format_i18n( $sitefort_row['value'] ) ); ?></td>
	</tr>
	<?php endforeach; ?>
</table>

<div class="btn-container">
	<a href="<?php echo esc_url( \SiteFort\Includes\InstallationScope::admin_url( 'admin.php?page=sitefort' ) ); ?>" class="btn"><?php esc_html_e( 'View security dashboard', 'sitefort' ); ?></a>
</div>
