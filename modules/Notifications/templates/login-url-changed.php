<?php

/**
 * Login URL changed notification email body.
 *
 * Variables via $data array:
 * - $data['site_name'], $data['site_url'], $data['label']
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$sitefort_site_name = isset( $data['site_name'] ) && is_scalar( $data['site_name'] )
	? sanitize_text_field( (string) $data['site_name'] )
	: __( 'your site', 'sitefort' );
?>
<h1><?php esc_html_e( 'Login URL Changed', 'sitefort' ); ?></h1>

<p class="intro-copy">
	<?php printf( /* translators: %s: site name. */ esc_html__( 'The private WordPress login route for %s was changed. For security, the route is not copied into email or webhook payloads.', 'sitefort' ), esc_html( $sitefort_site_name ) ); ?>
</p>

<table class="meta-table" role="presentation">
	<tr>
		<td class="meta-label"><?php esc_html_e( 'Site', 'sitefort' ); ?></td>
		<td class="meta-value"><a href="<?php echo esc_url( $data['site_url'] ?? '' ); ?>"><?php echo esc_html( $data['site_url'] ?? '' ); ?></a></td>
	</tr>
	<tr>
		<td class="meta-label"><?php esc_html_e( 'Private login route', 'sitefort' ); ?></td>
		<td class="meta-value"><?php esc_html_e( 'Updated (view in SiteFort settings)', 'sitefort' ); ?></td>
	</tr>
</table>

<div class="alert-warn">
	<?php esc_html_e( 'Open SiteFort settings from a trusted administrator session to view the current route.', 'sitefort' ); ?>
</div>

<p>
	<?php esc_html_e( 'If you did not make this change, review administrator accounts and recent activity immediately.', 'sitefort' ); ?>
</p>
