<?php

/**
 * Periodic security digest email body.
 *
 * Variables via $data array:
 * - $data['site_name'], $data['site_url'], $data['label']
 * - $data['period_label'] (string)
 * - $data['date_range'] (string)
 * - $data['stats'] (array)
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$sitefort_stats = isset( $data['stats'] ) && is_array( $data['stats'] ) ? $data['stats'] : [];
$sitefort_period_label = isset( $data['period_label'] ) && is_scalar( $data['period_label'] )
	? (string) $data['period_label']
	: __( 'Weekly', 'sitefort' );
$sitefort_date_range = isset( $data['date_range'] ) && is_scalar( $data['date_range'] )
	? (string) $data['date_range']
	: '';
$sitefort_site_name = isset( $data['site_name'] ) && is_scalar( $data['site_name'] )
	? sanitize_text_field( (string) $data['site_name'] )
	: __( 'your site', 'sitefort' );

$sitefort_rows = [
	[ 'label' => __( 'Total Events', 'sitefort' ), 'value' => (int) ( $sitefort_stats['total_events'] ?? 0 ) ],
	[ 'label' => __( 'Firewall Blocks', 'sitefort' ), 'value' => (int) ( $sitefort_stats['firewall_blocks'] ?? 0 ) ],
	[ 'label' => __( 'Failed Logins', 'sitefort' ), 'value' => (int) ( $sitefort_stats['login_failures'] ?? 0 ) ],
	[ 'label' => __( 'Active Scan Findings', 'sitefort' ), 'value' => (int) ( $sitefort_stats['scan_findings'] ?? 0 ) ],
];
?>
<h1><?php echo esc_html( $data['label'] ?? __( 'Security Digest', 'sitefort' ) ); ?></h1>

<p class="intro-copy">
	<?php printf( /* translators: %s: site name. */ esc_html__( 'Security activity on %s, at a glance.', 'sitefort' ), esc_html( $sitefort_site_name ) ); ?>
</p>

<?php if ( '' !== $sitefort_date_range ) : ?>
<p style="text-align:center;color:#6b7280;font-size:14px;margin-top:-8px;">
	<?php echo esc_html( $sitefort_date_range ); ?>
</p>
<?php endif; ?>

<table class="meta-table" role="presentation">
	<?php foreach ( $sitefort_rows as $sitefort_row ) : ?>
	<tr>
		<td class="meta-label"><?php echo esc_html( $sitefort_row['label'] ); ?></td>
		<td class="meta-value"><?php echo esc_html( (string) $sitefort_row['value'] ); ?></td>
	</tr>
	<?php endforeach; ?>
</table>

<div class="btn-container">
	<a href="<?php echo esc_url( admin_url( 'admin.php?page=sitefort' ) ); ?>" class="btn"><?php esc_html_e( 'Review Dashboard', 'sitefort' ); ?></a>
</div>
