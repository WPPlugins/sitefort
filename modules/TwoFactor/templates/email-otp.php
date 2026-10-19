<?php

/**
 * Email template for 2FA verification code.
 *
 * Variables via $data array:
 * - $data['code']            (string)               The 6-digit OTP code.
 * - $data['heading']         (string)               Email heading (context-aware).
 * - $data['intro_html']      (string)               Instruction, escaped, may contain <strong>.
 * - $data['expiry_html']     (string)               Code lifetime, escaped, may contain <strong>.
 * - $data['no_share']        (string)               Do-not-share reminder.
 * - $data['details_heading'] (string)               Heading for the request details.
 * - $data['requested']       (array[])              Request details: label, value, optional mono.
 * - $data['warning']         (string)               What to do if the recipient didn't ask for the code.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

$sitefort_code      = (string) $data['code'];
$sitefort_requested = array_filter( (array) ( $data['requested'] ?? [] ), static fn( $row ) => is_array( $row ) && isset( $row['label'], $row['value'] ) );
?>
<h1><?php echo esc_html( $data['heading'] ); ?></h1>

<p class="intro-copy"><?php echo wp_kses( (string) $data['intro_html'], [ 'strong' => [] ] ); ?></p>

<?php /* Keep the code spans adjacent: CSS adds the visual gap without adding whitespace to the code text. */ ?>
<div style="text-align: center; margin: 28px 0 12px;">
    <div style="display: inline-block; padding: 16px 28px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px;
                font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Courier New', monospace;
                font-size: 32px; font-weight: 700; letter-spacing: 6px; color: #071C2C;"><span><?php echo esc_html( substr( $sitefort_code, 0, 3 ) ); ?></span><span style="margin-left: 14px;"><?php echo esc_html( substr( $sitefort_code, 3 ) ); ?></span></div>
</div>

<p style="text-align: center; color: #6b7280; font-size: 14px; margin: 0;">
    <?php echo wp_kses( (string) $data['expiry_html'], [ 'strong' => [] ] ); ?>
    <br />
    <?php echo esc_html( $data['no_share'] ); ?>
</p>

<?php if ( ! empty( $sitefort_requested ) ) : ?>
<p class="section-label"><?php echo esc_html( $data['details_heading'] ); ?></p>
<table class="meta-table" role="presentation">
    <?php foreach ( $sitefort_requested as $sitefort_row ) : ?>
    <tr>
        <td class="meta-label" style="vertical-align: top;"><?php echo esc_html( (string) $sitefort_row['label'] ); ?></td>
        <?php if ( ! empty( $sitefort_row['mono'] ) ) : ?>
        <td class="meta-value mono-value"><?php echo esc_html( (string) $sitefort_row['value'] ); ?></td>
        <?php else : ?>
        <td class="meta-value"><?php echo esc_html( (string) $sitefort_row['value'] ); ?></td>
        <?php endif; ?>
    </tr>
    <?php endforeach; ?>
</table>
<?php endif; ?>

<div class="alert-warn" style="margin-bottom: 0;">
    <?php echo esc_html( $data['warning'] ); ?>
</div>
