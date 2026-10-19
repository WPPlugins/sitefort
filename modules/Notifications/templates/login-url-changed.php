<?php

/**
 * Login URL changed notification template. The new URL is an access secret,
 * so it is never included.
 *
 * Variables via $data array:
 * - $data['site_name'], $data['site_url'], $data['label'], $data['brand_name']
 * - $data['details'] (array) Time, Changed by, IP Address, User agent.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$sitefort_brand_name = (string) ( $data['brand_name'] ?? 'SiteFort' );
$sitefort_site_name = (string) ( $data['site_name'] ?? '' );
$sitefort_detail    = static function ( string $key ) use ( $data ): string {
	return isset( $data['details'][ $key ] ) && is_scalar( $data['details'][ $key ] ) ? (string) $data['details'][ $key ] : '';
};
$sitefort_time       = $sitefort_detail( 'Time' );
$sitefort_actor      = $sitefort_detail( 'Changed by' );
$sitefort_ip         = $sitefort_detail( 'IP Address' );
$sitefort_user_agent = $sitefort_detail( 'User agent' );

$sitefort_summary_format = /* translators: %s: site name. */ __( 'The private login URL for %s has changed.', 'sitefort' );
$sitefort_preheader      = sprintf( $sitefort_summary_format, $sitefort_site_name );
?>
<h1><?php esc_html_e( 'Private login URL changed', 'sitefort' ); ?></h1>

<p class="intro-copy">
	<?php printf( esc_html( $sitefort_summary_format ), '<strong>' . esc_html( $sitefort_site_name ) . '</strong>' ); ?>
	<?php esc_html_e( 'For security, the new URL is not included in this email.', 'sitefort' ); ?>
</p>

<table class="meta-table" role="presentation">
	<?php if ( '' !== $sitefort_actor ) : ?>
	<tr>
		<td class="meta-label"><?php esc_html_e( 'Changed by', 'sitefort' ); ?></td>
		<td class="meta-value"><?php echo esc_html( $sitefort_actor ); ?></td>
	</tr>
	<?php endif; ?>
	<?php if ( '' !== $sitefort_ip ) : ?>
	<tr>
		<td class="meta-label"><?php esc_html_e( 'IP address', 'sitefort' ); ?></td>
		<td class="meta-value"><?php echo esc_html( $sitefort_ip ); ?></td>
	</tr>
	<?php endif; ?>
	<?php if ( '' !== $sitefort_time ) : ?>
	<tr>
		<td class="meta-label"><?php esc_html_e( 'Time', 'sitefort' ); ?></td>
		<td class="meta-value"><?php echo esc_html( \SiteFort\Modules\Notifications\NotificationService::display_time( $sitefort_time ) ); ?></td>
	</tr>
	<?php endif; ?>
	<?php if ( '' !== $sitefort_user_agent ) : ?>
	<tr>
		<td class="meta-label" style="vertical-align: top;"><?php esc_html_e( 'User agent', 'sitefort' ); ?></td>
		<td class="meta-value mono-value"><?php echo esc_html( $sitefort_user_agent ); ?></td>
	</tr>
	<?php endif; ?>
</table>

<p>
	<?php
	printf( /* translators: %s: product name. */ esc_html__( 'If you are already signed in as an administrator, open %s settings to view the current URL.', 'sitefort' ), esc_html( $sitefort_brand_name ) );
	?>
</p>

<div class="alert-warn" style="margin-bottom: 0;">
	<?php
	printf( /* translators: %s: site name. */ esc_html__( 'If this change was unexpected, contact your site administrator for %s and review administrator accounts and recent activity.', 'sitefort' ), esc_html( $sitefort_site_name ) );
	?>
</div>
