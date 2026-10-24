<?php

/**
 * Firewall block digest email body.
 *
 * Variables via $data array:
 * - $data['site_name'], $data['site_url'], $data['label']
 * - $data['blocked_count'] (int)
 * - $data['digest_period'] (string, e.g. "past 24 hours")
 * - $data['digest_schedule'] (string: hourly|daily|weekly|monthly)
 * - $data['by_type'] (array<string,int>)
 * - $data['top_ips'], $data['top_paths'] (array<string,int>) Top sources and targeted paths.
 * - $data['window_start'], $data['window_end'] (int) Reporting window, Unix timestamps.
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
$sitefort_by_type   = isset( $data['by_type'] ) && is_array( $data['by_type'] ) ? $data['by_type'] : [];
$sitefort_top_ips   = isset( $data['top_ips'] ) && is_array( $data['top_ips'] ) ? $data['top_ips'] : [];
$sitefort_top_paths = isset( $data['top_paths'] ) && is_array( $data['top_paths'] ) ? $data['top_paths'] : [];
$sitefort_window    = '';
if ( ! empty( $data['window_start'] ) && ! empty( $data['window_end'] ) ) {
	$sitefort_window = sprintf(
		/* translators: 1: start time, 2: end time. */
		__( '%1$s to %2$s', 'sitefort' ),
		\SiteFort\Modules\Notifications\NotificationService::display_time( (int) $data['window_start'] ),
		\SiteFort\Modules\Notifications\NotificationService::display_time( (int) $data['window_end'] )
	);
}
$sitefort_site_name = (string) ( $data['site_name'] ?? '' );
$sitefort_frequency = [
	'hourly'  => __( 'This summary is sent hourly.', 'sitefort' ),
	'daily'   => __( 'This summary is sent daily.', 'sitefort' ),
	'weekly'  => __( 'This summary is sent weekly.', 'sitefort' ),
	'monthly' => __( 'This summary is sent monthly.', 'sitefort' ),
][ $sitefort_schedule ] ?? '';

$sitefort_summary_format = /* translators: 1: number of requests, 2: site name, 3: period, e.g. "past 24 hours". */ _n( 'The firewall blocked %1$s request to %2$s during the %3$s.', 'The firewall blocked %1$s requests to %2$s during the %3$s.', $sitefort_count, 'sitefort' );
$sitefort_preheader      = sprintf( $sitefort_summary_format, number_format_i18n( $sitefort_count ), $sitefort_site_name, $sitefort_period );
?>
<h1><?php esc_html_e( 'Firewall activity summary', 'sitefort' ); ?></h1>

<p class="intro-copy">
	<?php printf( esc_html( $sitefort_summary_format ), '<strong>' . esc_html( number_format_i18n( $sitefort_count ) ) . '</strong>', '<strong>' . esc_html( $sitefort_site_name ) . '</strong>', esc_html( $sitefort_period ) ); ?>
</p>

<?php if ( '' !== $sitefort_window ) : ?>
<p style="text-align: center; color: #6b7280; font-size: 13px; margin-top: -8px;"><?php echo esc_html( $sitefort_window ); ?></p>
<?php endif; ?>

<?php if ( ! empty( $sitefort_by_type ) ) : ?>
<table class="meta-table" role="presentation">
	<tr>
		<th><?php esc_html_e( 'Block reason', 'sitefort' ); ?></th>
		<th class="meta-value"><?php esc_html_e( 'Blocked', 'sitefort' ); ?></th>
	</tr>
	<?php foreach ( $sitefort_by_type as $sitefort_type => $sitefort_type_count ) : ?>
	<tr>
		<td class="meta-label"><?php echo esc_html( \SiteFort\Modules\Notifications\NotificationService::firewall_type_label( (string) $sitefort_type ) ); ?></td>
		<td class="meta-value"><?php echo esc_html( number_format_i18n( (int) $sitefort_type_count ) ); ?></td>
	</tr>
	<?php endforeach; ?>
</table>
<?php endif; ?>

<?php if ( ! empty( $sitefort_top_ips ) ) : ?>
<table class="meta-table" role="presentation">
	<tr>
		<th><?php esc_html_e( 'Top source IPs', 'sitefort' ); ?></th>
		<th class="meta-value"><?php esc_html_e( 'Blocked', 'sitefort' ); ?></th>
	</tr>
	<?php foreach ( $sitefort_top_ips as $sitefort_ip => $sitefort_ip_count ) : ?>
	<tr>
		<td class="meta-label mono-value"><?php echo esc_html( (string) $sitefort_ip ); ?></td>
		<td class="meta-value"><?php echo esc_html( number_format_i18n( (int) $sitefort_ip_count ) ); ?></td>
	</tr>
	<?php endforeach; ?>
</table>
<?php endif; ?>

<?php if ( ! empty( $sitefort_top_paths ) ) : ?>
<table class="meta-table" role="presentation">
	<tr>
		<th><?php esc_html_e( 'Paths with the most blocked requests', 'sitefort' ); ?></th>
		<th class="meta-value"><?php esc_html_e( 'Blocked', 'sitefort' ); ?></th>
	</tr>
	<?php foreach ( $sitefort_top_paths as $sitefort_path => $sitefort_path_count ) : ?>
	<tr>
		<td class="meta-label mono-value" style="white-space: normal;"><?php echo esc_html( (string) $sitefort_path ); ?></td>
		<td class="meta-value"><?php echo esc_html( number_format_i18n( (int) $sitefort_path_count ) ); ?></td>
	</tr>
	<?php endforeach; ?>
</table>
<?php endif; ?>

<p><?php esc_html_e( 'These requests were blocked by the firewall. Review the activity if users report access problems or you notice unusual patterns.', 'sitefort' ); ?></p>

<div class="btn-container">
	<a href="<?php echo esc_url( \SiteFort\Includes\InstallationScope::admin_url( 'admin.php?page=sitefort-firewall' ) ); ?>" class="btn"><?php esc_html_e( 'View firewall activity', 'sitefort' ); ?></a>
</div>

<p style="text-align: center; color: #6b7280; font-size: 13px; margin-bottom: 0;">
	<?php echo esc_html( $sitefort_frequency ); ?>
	<a href="<?php echo esc_url( \SiteFort\Includes\InstallationScope::admin_url( 'admin.php?page=sitefort-settings&tab=notifications' ) ); ?>"><?php esc_html_e( 'Change notification settings', 'sitefort' ); ?></a>
</p>
