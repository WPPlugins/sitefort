<?php

/**
 * Base email template for SiteFort notifications.
 *
 * Variables available:
 * - $content (string) - inner HTML content from event-specific template
 * - $data['site_name'] (string) - WordPress site name
 * - $data['site_url'] (string) - WordPress site URL
 * - $data['label'] (string) - Human-readable event label
 * - $data['email_branding'] (string) - 'plugin' for lockout/firewall alerts; otherwise 'site'.
 * - $data['audience'] (string) - 'user' for account codes; otherwise administrator mail.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

$sitefort_year = gmdate( 'Y' );
$sitefort_site_host = wp_parse_url( $data['site_url'] ?? home_url(), PHP_URL_HOST ) ?: __( 'your site', 'sitefort' );
$sitefort_brand_name = isset( $data['brand_name'] ) && is_scalar( $data['brand_name'] ) ? sanitize_text_field( (string) $data['brand_name'] ) : 'SiteFort';
$sitefort_company_name = isset( $data['company_name'] ) && is_scalar( $data['company_name'] ) ? sanitize_text_field( (string) $data['company_name'] ) : $sitefort_brand_name;
$sitefort_hide_attribution = ! empty( $data['hide_attribution'] );
$sitefort_use_site_branding = 'plugin' !== ( $data['email_branding'] ?? 'site' );
$sitefort_has_custom_brand = strcasecmp( $sitefort_brand_name, 'SiteFort' ) !== 0;
$sitefort_brand_logo_url = ! empty( $data['logo_url'] ) ? esc_url( $data['logo_url'], [ 'https' ] ) : '';
$sitefort_has_custom_logo = '' !== $sitefort_brand_logo_url;
if ( ! $sitefort_use_site_branding && ! $sitefort_has_custom_logo && ! $sitefort_hide_attribution && ! $sitefort_has_custom_brand && defined( 'SITEFORT_PLUGIN_URL' ) ) {
    // Use PNG for email compatibility and HTTPS for cron-generated URLs.
    $sitefort_brand_logo_url = set_url_scheme( SITEFORT_PLUGIN_URL . 'assets/images/icon-128x128.png', 'https' );
}
$sitefort_brand_initial = strtoupper( substr( $sitefort_brand_name, 0, 1 ) );
$sitefort_site_name = (string) ( $data['site_name'] ?? $sitefort_site_host );
$sitefort_site_logo = $sitefort_use_site_branding ? \SiteFort\Includes\SiteIdentity::logo( 200, 48 ) : null;
$sitefort_site_icon = $sitefort_use_site_branding && null === $sitefort_site_logo ? \SiteFort\Includes\SiteIdentity::icon( 96 ) : '';
$sitefort_preheader = isset( $data['preheader'] ) && is_scalar( $data['preheader'] ) ? (string) $data['preheader'] : '';
$sitefort_support_url = ! empty( $data['support_url'] ) ? esc_url( $data['support_url'], [ 'https' ] ) : '';
$sitefort_default_companies = [ 'sitefort', 'sitefort security' ];
$sitefort_show_company = $sitefort_company_name !== '' && ( ! $sitefort_hide_attribution || ! in_array( strtolower( $sitefort_company_name ), $sitefort_default_companies, true ) );
?>
<!DOCTYPE html>
<html lang="<?php echo esc_attr( str_replace( '_', '-', get_locale() ) ); ?>" dir="<?php echo is_rtl() ? 'rtl' : 'ltr'; ?>">
<head>
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
    <title><?php echo esc_html( $data['label'] ?? sprintf( /* translators: %s: product name. */ __( '%s Notification', 'sitefort' ), $sitefort_brand_name ) ); ?></title>
    <style>
        body {
            margin: 0; padding: 0; min-width: 100%;
            font-family: 'Segoe UI', 'Helvetica Neue', Helvetica, Roboto, Arial, sans-serif;
            font-size: 16px; line-height: 1.6;
            background-color: #f0f2f5; color: #333333;
            -webkit-font-smoothing: antialiased;
        }
        a { color: #2563eb; text-decoration: none; font-weight: 500; }
        a:hover { text-decoration: underline; }
        .wrapper { width: 100%; table-layout: fixed; background-color: #f0f2f5; padding: 40px 0; }
        .card {
            background-color: #ffffff; margin: 0 auto; max-width: 580px;
            border-radius: 12px; box-shadow: 0 5px 15px rgba(0,0,0,0.05);
            overflow: hidden; border: 1px solid #e5e7eb;
        }
        .header { background-color: #ffffff; padding: 32px 40px 24px; text-align: center; border-bottom: 1px solid #f1f5f9; }
        .header-logo {
            display: block; width: 58px; height: 58px; margin: 0 auto;
        }
        .header-mark {
            width: 58px; height: 58px; margin: 0 auto;
            border-radius: 16px; background: linear-gradient(135deg, #071c2c 0%, #0b2a43 100%);
            color: #ffffff; font-size: 24px; font-weight: 700; line-height: 58px; text-align: center;
            font-family: 'Segoe UI', 'Helvetica Neue', Helvetica, Roboto, Arial, sans-serif;
        }
        .header-brand { margin: 12px 0 0; font-size: 13px; letter-spacing: 0.02em; color: #0f172a; font-weight: 700; }
        .inner { padding: 40px; }
        h1 {
            margin-top: 0; font-size: 22px; font-weight: 600; color: #111827;
            margin-bottom: 20px; text-align: center; letter-spacing: -0.3px;
        }
        p { margin-bottom: 20px; color: #4b5563; font-size: 15px; }
        .intro-copy {
            margin: -4px 0 22px; color: #4b5563; font-size: 15px;
            line-height: 1.65; text-align: center;
        }
        .btn {
            display: inline-block; background-color: #2563eb; color: #ffffff !important;
            padding: 14px 32px; border-radius: 8px; font-weight: 600;
            text-align: center; text-decoration: none; font-size: 15px;
            box-shadow: 0 4px 6px -1px rgba(37,99,235,0.2);
        }
        .btn:hover { background-color: #1d4ed8; text-decoration: none; }
        .btn-container { text-align: center; margin: 30px 0; }
        .alert-warn {
            background-color: #fffbeb; border-left: 4px solid #f59e0b;
            padding: 14px 16px; border-radius: 4px; font-size: 14px;
            color: #92400e; margin-bottom: 20px;
        }
        .issue-row { padding: 10px 16px; border-radius: 4px; font-size: 14px; margin-bottom: 6px; }
        .issue-row:last-child { margin-bottom: 0; }
        .issue-malware { background: #fef2f2; border-left: 3px solid #ef4444; color: #991b1b; }
        .issue-vuln { background: #fffbeb; border-left: 3px solid #f59e0b; color: #92400e; }
        .issue-other { background: #f9fafb; border-left: 3px solid #9ca3af; color: #374151; }
        .meta-table { width: 100%; background: #f9fafb; border-radius: 8px; margin-bottom: 24px; border-collapse: collapse; }
        .meta-table td { padding: 12px 16px; font-size: 14px; border-bottom: 1px solid #f3f4f6; }
        .meta-table tr:last-child td { border-bottom: none; }
        .meta-table th { padding: 10px 16px; font-size: 12px; font-weight: 600; color: #374151; text-align: left; border-bottom: 1px solid #e5e7eb; }
        .meta-table th.meta-value { text-align: right; }
        .meta-table td.mono-value { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; font-weight: 400; word-break: break-word; }
        .section-label { margin: 28px 0 8px; font-size: 13px; font-weight: 600; color: #374151; }
        .meta-label { color: #6b7280; white-space: nowrap; padding-right: 24px; }
        .meta-value { color: #111827; font-weight: 500; text-align: right; }
        .mono-pill { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; background: #e5e7eb; padding: 2px 8px; border-radius: 4px; }
        .footer {
            padding: 24px; text-align: center; font-size: 13px;
            color: #9ca3af; background-color: #f9fafb; border-top: 1px solid #e5e7eb;
        }
        .footer p { margin-bottom: 4px; font-size: 13px; color: #9ca3af; }
        @media only screen and (max-width: 600px) {
            .wrapper { padding: 0; }
            .card { border-radius: 0; width: 100% !important; border: none; }
            .inner { padding: 28px 20px; }
            .header { padding: 20px; }
        }
    </style>
</head>
<body>
    <?php if ( '' !== $sitefort_preheader ) : ?>
        <?php // Inbox preview text. The markers let the plain-text version drop it. ?>
        <!--preheader--><div style="display:none;font-size:1px;line-height:1px;max-height:0;max-width:0;opacity:0;overflow:hidden;mso-hide:all;"><?php echo esc_html( $sitefort_preheader ); ?><?php echo str_repeat( '&#847;&zwnj;&nbsp;', 40 ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static entities that stop clients pulling body text into the preview. ?></div><!--/preheader-->
    <?php endif; ?>
    <div class="wrapper">
        <div class="card">
            <div class="header">
                <?php // Keep image dimensions inline for mail clients that ignore stylesheet rules. ?>
                <?php if ( $sitefort_use_site_branding ) : ?>
                    <?php if ( null !== $sitefort_site_logo ) : ?>
                        <img src="<?php echo esc_url( $sitefort_site_logo['url'], [ 'https' ] ); ?>" width="<?php echo esc_attr( (string) $sitefort_site_logo['width'] ); ?>" height="<?php echo esc_attr( (string) $sitefort_site_logo['height'] ); ?>" style="display:block;width:<?php echo esc_attr( (string) $sitefort_site_logo['width'] ); ?>px;height:<?php echo esc_attr( (string) $sitefort_site_logo['height'] ); ?>px;margin:0 auto;border:0;" alt="<?php echo esc_attr( $sitefort_site_name ); ?>" />
                    <?php else : ?>
                        <?php if ( '' !== $sitefort_site_icon ) : ?>
                            <img src="<?php echo esc_url( $sitefort_site_icon, [ 'https' ] ); ?>" width="48" height="48" style="display:block;width:48px;height:48px;margin:0 auto 12px;border:0;border-radius:10px;" alt="" />
                        <?php endif; ?>
                        <p style="margin:0;font-size:18px;font-weight:700;letter-spacing:-0.01em;color:#0f172a;"><?php echo esc_html( $sitefort_site_name ); ?></p>
                    <?php endif; ?>
                <?php elseif ( $sitefort_has_custom_logo ) : ?>
                    <?php // Outlook ignores max-width and max-height, so it sizes from the height attribute. ?>
                    <img src="<?php echo esc_url( $sitefort_brand_logo_url, [ 'https' ] ); ?>" height="58" style="display:block;width:auto;height:auto;max-width:200px;max-height:58px;margin:0 auto;border:0;" alt="<?php echo esc_attr( $sitefort_brand_name ); ?>" />
                <?php elseif ( $sitefort_brand_logo_url !== '' ) : ?>
                    <img class="header-logo" src="<?php echo esc_url( $sitefort_brand_logo_url, [ 'https' ] ); ?>" width="58" height="58" style="display:block;width:58px;height:58px;max-width:58px;max-height:58px;margin:0 auto;" alt="<?php echo esc_attr( $sitefort_brand_name ); ?>" />
                <?php else : ?>
                    <div class="header-mark" aria-hidden="true"><?php echo esc_html( $sitefort_brand_initial ); ?></div>
                <?php endif; ?>
                <?php if ( ! $sitefort_use_site_branding ) : ?>
                    <p class="header-brand"><?php echo esc_html( $sitefort_brand_name ); ?></p>
                <?php endif; ?>
            </div>
            <div class="inner">
                <?php echo wp_kses_post( $content ); ?>
            </div>
            <div class="footer">
                <?php if ( $sitefort_use_site_branding ) : ?>
                    <p><?php printf( /* translators: 1: site name, 2: site host. */ esc_html__( 'Sent by %1$s · %2$s', 'sitefort' ), '<strong>' . esc_html( $sitefort_site_name ) . '</strong>', esc_html( $sitefort_site_host ) ); ?></p>
                    <?php if ( ! $sitefort_hide_attribution ) : ?>
                        <p><?php echo esc_html( sprintf( /* translators: %s: white-label plugin name. */ __( 'Protected by %s', 'sitefort' ), $sitefort_brand_name ) ); ?></p>
                    <?php endif; ?>
                <?php else : ?>
                    <?php if ( $sitefort_show_company ) : ?>
                        <p>&copy; <?php echo esc_html( $sitefort_year ); ?> <?php echo esc_html( $sitefort_company_name ); ?>. <?php esc_html_e( 'All rights reserved.', 'sitefort' ); ?></p>
                    <?php endif; ?>
                    <?php if ( ! $sitefort_hide_attribution ) : ?>
                        <p><?php printf( /* translators: 1: site name, 2: site host. */ esc_html__( 'Security notification for %1$s · %2$s', 'sitefort' ), esc_html( $sitefort_site_name ), esc_html( $sitefort_site_host ) ); ?></p>
                    <?php endif; ?>
                <?php endif; ?>
                <?php if ( 'user' !== ( $data['audience'] ?? '' ) && '' !== $sitefort_support_url ) : ?>
                    <p><a href="<?php echo esc_url( $sitefort_support_url, [ 'https' ] ); ?>"><?php esc_html_e( 'Support', 'sitefort' ); ?></a></p>
                <?php endif; ?>
            </div>
        </div>
    </div>
</body>
</html>
