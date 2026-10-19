<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$sitefort_preheader = (string) $data['setup_timing'];
?>
<h1 style="text-align: start;"><?php echo esc_html( $data['label'] ); ?></h1>

<p class="intro-copy" style="text-align: start;"><?php echo esc_html( $data['message'] ); ?></p>

<p><?php esc_html_e( 'Account', 'sitefort' ); ?>: <strong style="color: #111827; overflow-wrap: anywhere;"><?php echo esc_html( $data['details']['Account'] ); ?></strong></p>

<p style="margin-bottom: 8px; color: #111827; font-weight: 600;"><?php esc_html_e( 'When to complete setup', 'sitefort' ); ?></p>
<p style="margin-top: 0;"><?php echo esc_html( $data['setup_timing'] ); ?></p>

<div class="btn-container" style="text-align: start; margin-bottom: 0;">
	<a href="<?php echo esc_url( $data['cta_url'] ); ?>" class="btn"><?php echo esc_html( $data['cta_label'] ); ?></a>
</div>
