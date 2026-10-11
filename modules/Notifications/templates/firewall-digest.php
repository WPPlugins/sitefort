<?php

/**
 * Firewall block digest email body.
 *
 * Variables via $data array:
 * - $data['site_name'], $data['site_url'], $data['label']
 * - $data['blocked_count'] (int)
 * - $data['digest_period'] (string)
 * - $data['digest_schedule'] (string)
 * - $data['by_type'] (array<string,int>)
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$sitefort_count = (int) ( $data['blocked_count'] ?? 0 );
$sitefort_period = isset( $data['digest_period'] ) && is_scalar( $data['digest_period'] )
	? (string) $data['digest_period']
	: __( 'configured period', 'sitefort' );
$sitefort_schedule = isset( $data['digest_schedule'] ) && is_scalar( $data['digest_schedule'] )
	? (string) $data['digest_schedule']
	: '';
$sitefort_by_type = isset( $data['by_type'] ) && is_array( $data['by_type'] ) ? $data['by_type'] : [];
$sitefort_manage_url = admin_url( 'admin.php?page=sitefort-settings&tab=notifications' );
$sitefort_site_name = isset( $data['site_name'] ) && is_scalar( $data['site_name'] )
	? sanitize_text_field( (string) $data['site_name'] )
	: __( 'your site', 'sitefort' );
?>
<h1><?php esc_html_e( 'Firewall Block Digest', 'sitefort' ); ?></h1>

<div class="alert-warn">
	<?php
	echo esc_html( sprintf(
		/* translators: 1: number of requests, 2: site name, 3: period label. */ _n( 'The firewall blocked %1$d request on %2$s during the %3$s.', 'The firewall blocked %1$d requests on %2$s during the %3$s.', $sitefort_count, 'sitefort' ),
		$sitefort_count,
		$sitefort_site_name,
		$sitefort_period
	) );
	?>
</div>

<?php if ( ! empty( $sitefort_by_type ) ) : ?>
<table class="meta-table" role="presentation">
	<tr>
		<td class="meta-label"><?php esc_html_e( 'Attack Type', 'sitefort' ); ?></td>
		<td class="meta-value"><?php esc_html_e( 'Blocks', 'sitefort' ); ?></td>
	</tr>
	<?php foreach ( $sitefort_by_type as $sitefort_type => $sitefort_type_count ) : ?>
	<tr>
		<td class="meta-label"><?php echo esc_html( \SiteFort\Modules\Notifications\NotificationService::firewall_type_label( (string) $sitefort_type ) ); ?></td>
		<td class="meta-value"><?php echo esc_html( (string) (int) $sitefort_type_count ); ?></td>
	</tr>
	<?php endforeach; ?>
</table>
<?php endif; ?>

<?php if ( '' !== $sitefort_schedule ) : ?>
<p style="text-align:center;color:#6b7280;font-size:14px;">
	<?php printf( /* translators: %s: digest schedule. */ esc_html__( 'Next digest: %s', 'sitefort' ), esc_html( \SiteFort\Modules\Notifications\NotificationService::schedule_label( $sitefort_schedule ) ) ); ?>
</p>
<?php endif; ?>

<div class="btn-container">
	<a href="<?php echo esc_url( $sitefort_manage_url ); ?>" class="btn"><?php esc_html_e( 'Manage Notifications', 'sitefort' ); ?></a>
</div>
