<?php

/**
 * Generic notification template (2FA changes, tool actions, deactivation).
 *
 * Variables via $data array:
 * - $data['label'] (string)          Heading.
 * - $data['message'] (string)        One-line summary.
 * - $data['details'] (array)         Label => value rows.
 * - $data['security_note'] (string)  Optional "if this wasn't you" guidance.
 * - $data['cta_url'], $data['cta_label'] (string) Optional action button.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

$sitefort_site_name = (string) ( $data['site_name'] ?? '' );
$sitefort_details   = isset( $data['details'] ) && is_array( $data['details'] ) ? $data['details'] : [];
$sitefort_note      = isset( $data['security_note'] ) && is_scalar( $data['security_note'] ) ? (string) $data['security_note'] : '';
$sitefort_preheader = isset( $data['message'] ) && is_scalar( $data['message'] ) && '' !== (string) $data['message']
    ? (string) $data['message']
    : sprintf( /* translators: %s: site name. */ __( 'A security event was recorded on %s. Review the details below.', 'sitefort' ), $sitefort_site_name );
?>
<h1><?php echo esc_html( $data['label'] ?? __( 'Security notification', 'sitefort' ) ); ?></h1>

<p class="intro-copy"><?php echo esc_html( $sitefort_preheader ); ?></p>

<?php if ( ! empty( $sitefort_details ) ) : ?>
<table class="meta-table" role="presentation">
    <?php foreach ( $sitefort_details as $sitefort_key => $sitefort_value ) : ?>
    <?php
    $sitefort_label = \SiteFort\Modules\Notifications\NotificationService::detail_label( (string) $sitefort_key );
    $sitefort_value = is_scalar( $sitefort_value ) ? (string) $sitefort_value : (string) wp_json_encode( $sitefort_value );
    $sitefort_key   = strtolower( str_replace( ' ', '_', (string) $sitefort_key ) );
    if ( 'time' === $sitefort_key ) {
        $sitefort_value = \SiteFort\Modules\Notifications\NotificationService::display_time( $sitefort_value );
    }
    if ( '' === $sitefort_value ) {
        continue;
    }
    ?>
    <tr>
        <td class="meta-label" style="vertical-align: top;"><?php echo esc_html( $sitefort_label ); ?></td>
        <td class="meta-value<?php echo 'user_agent' === $sitefort_key ? ' mono-value' : ''; ?>"><?php echo esc_html( $sitefort_value ); ?></td>
    </tr>
    <?php endforeach; ?>
</table>
<?php endif; ?>

<?php if ( ! empty( $data['cta_url'] ) && ! empty( $data['cta_label'] ) ) : ?>
<div class="btn-container">
    <a href="<?php echo esc_url( (string) $data['cta_url'] ); ?>" class="btn"><?php echo esc_html( (string) $data['cta_label'] ); ?></a>
</div>
<?php endif; ?>

<?php if ( '' !== $sitefort_note ) : ?>
<div class="alert-warn" style="margin-bottom: 0;"><?php echo esc_html( $sitefort_note ); ?></div>
<?php endif; ?>
