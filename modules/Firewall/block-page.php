<?php
// Standalone block page renderer used before WordPress is available.

if ( ! function_exists( 'sitefort_block_page_copy' ) ) {
    /** Use English until WordPress has initialized translations. */
    function sitefort_block_page_copy(): array {
        $copy = [
            'denied' => 'Access restricted', 'missing' => 'Page not found', 'limited' => 'Too many requests', 'unavailable' => 'Access temporarily unavailable',
            'denied_detail' => 'This request was blocked by this site\'s security settings. If you believe this is an error, contact the site administrator and share the details below.',
            'missing_detail' => 'The page you requested is unavailable. Check the address or go to the home page.',
            'limited_detail' => 'This site received too many requests from your connection. Wait at least one minute before trying again. If the problem continues, contact the site administrator and share the details below.',
            'unavailable_detail' => 'Access to this site is temporarily restricted. Try again later. If the problem continues, contact the site administrator and share the details below.',
            'details' => 'Request details', 'reason' => 'Reason', 'detail_ip' => 'IP address', 'detail_time' => 'Time', 'home' => 'Go to home page',
            'ip' => 'IP address:', 'time' => 'Time:', 'protected' => 'Protected by SiteFort',
        ];
        if ( function_exists( '__' ) && function_exists( 'did_action' ) && did_action( 'init' ) ) {
            $copy = [
                'denied' => __( 'Access restricted', 'sitefort' ), 'missing' => __( 'Page not found', 'sitefort' ),
                'limited' => __( 'Too many requests', 'sitefort' ), 'unavailable' => __( 'Access temporarily unavailable', 'sitefort' ),
                'denied_detail' => __( 'This request was blocked by this site\'s security settings. If you believe this is an error, contact the site administrator and share the details below.', 'sitefort' ),
                'missing_detail' => __( 'The page you requested is unavailable. Check the address or go to the home page.', 'sitefort' ),
                'limited_detail' => __( 'This site received too many requests from your connection. Wait at least one minute before trying again. If the problem continues, contact the site administrator and share the details below.', 'sitefort' ),
                'unavailable_detail' => __( 'Access to this site is temporarily restricted. Try again later. If the problem continues, contact the site administrator and share the details below.', 'sitefort' ),
                'details' => __( 'Request details', 'sitefort' ), 'reason' => __( 'Reason', 'sitefort' ),
                'detail_ip' => __( 'IP address', 'sitefort' ), 'detail_time' => __( 'Time', 'sitefort' ), 'home' => __( 'Go to home page', 'sitefort' ),
                'ip' => __( 'IP address:', 'sitefort' ), 'time' => __( 'Time:', 'sitefort' ), 'protected' => __( 'Protected by SiteFort', 'sitefort' ),
            ];
        }
        return array_map( static function ( $value ) { return htmlspecialchars( $value, ENT_QUOTES, 'UTF-8' ); }, $copy );
    }
}

if ( ! function_exists( 'sitefort_block_page_sanitize_server_scalar' ) ) {
    function sitefort_block_page_sanitize_server_scalar( $value ): string {
        if ( ! is_scalar( $value ) ) {
            return '';
        }

        $value = str_replace( "\0", '', (string) $value );
        $value = preg_replace( '/[\x00-\x1F\x7F]/', '', $value );

        return is_string( $value ) ? $value : '';
    }
}

if ( ! defined( 'ABSPATH' ) ) {
    // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- runs before WordPress loads.
    $sitefort_block_page_script = sitefort_block_page_sanitize_server_scalar( $_SERVER['SCRIPT_FILENAME'] ?? '' );
    $sitefort_block_page_path = realpath( __FILE__ );
    if (
        $sitefort_block_page_script !== ''
        && $sitefort_block_page_path !== false
        && realpath( $sitefort_block_page_script ) === $sitefort_block_page_path
    ) {
        http_response_code( 404 );
        exit;
    }
    unset( $sitefort_block_page_script, $sitefort_block_page_path );
}

if ( ! function_exists( 'sitefort_render_block_page' ) ) {

    function sitefort_render_block_page( int $code, string $message, string $ip = '' ): void {
        $code = in_array( $code, [ 403, 404, 429, 503 ], true ) ? $code : 403;

        // Set the status and disable caching even when the caller does not.
        if ( ! defined( 'DONOTCACHEPAGE' ) ) {
            // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- Shared page-cache opt-out read by cache plugins.
            define( 'DONOTCACHEPAGE', true );
        }
        if ( ! headers_sent() ) {
            header( 'Content-Type: text/html; charset=UTF-8', true, $code );
            header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0' );
            header( 'Pragma: no-cache' );
            header( 'Expires: 0' );
            if ( $code === 429 ) {
                header( 'Retry-After: 60' );
            }
        }

        $copy = sitefort_block_page_copy();
        $keys = [ 403 => 'denied', 404 => 'missing', 429 => 'limited', 503 => 'unavailable' ];
        $key = $keys[ $code ];
        // Decode here because the shared shell escapes the heading.
        $title = html_entity_decode( $copy[ $key ], ENT_QUOTES, 'UTF-8' );
        $rows = [];
        if ( trim( $message ) !== '' ) {
            $rows[] = [ $copy['reason'], htmlspecialchars( $message, ENT_QUOTES, 'UTF-8' ) ];
        }
        if ( $ip !== '' ) {
            $rows[] = [ $copy['detail_ip'], '<span class="diagnostic-value">' . htmlspecialchars( $ip, ENT_QUOTES, 'UTF-8' ) . '</span>' ];
        }
        // Seconds kept so the site owner can match the firewall log entry.
        $rows[] = [ $copy['detail_time'], '<span class="diagnostic-value">' . htmlspecialchars( gmdate( 'M j, Y g:i:s A' ) . ' UTC', ENT_QUOTES, 'UTF-8' ) . '</span>' ];

        $rows_html = '';
        foreach ( $rows as $row ) {
            $rows_html .= '<tr><th>' . $row[0] . '</th><td>' . $row[1] . '</td></tr>';
        }

        $home      = function_exists( 'home_url' ) ? home_url( '/' ) : '/';
        $home_link = in_array( $code, [ 403, 404 ], true )
            ? '<p class="home-link"><a href="' . htmlspecialchars( $home, ENT_QUOTES, 'UTF-8' ) . '">' . $copy['home'] . '</a></p>'
            : '';

        $body_html = '<p class="subtitle">' . $copy[ $key . '_detail' ] . '</p>' . $home_link . '
    <div class="details-heading"><h2 class="details-label">' . $copy['details'] . '</h2><span class="status-code">HTTP ' . $code . '</span></div>
    <table class="details-table">' . $rows_html . '</table>';

        // The details table already carries the IP and time, so skip the reference bar.
        sitefort_render_branded_page( $code . ' ' . $title, $title, 'HTTP ' . $code, $body_html, $ip, false );
    }
}

if ( ! function_exists( 'sitefort_block_page_site_name' ) ) {
    /**
     * Site name, or request host before WordPress is available.
     */
    function sitefort_block_page_site_name(): string {
        if ( function_exists( 'get_bloginfo' ) ) {
            $name = html_entity_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES, 'UTF-8' );
            if ( $name !== '' ) {
                return $name;
            }
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- reduced to host characters below.
        $host = strtolower( sitefort_block_page_sanitize_server_scalar( $_SERVER['HTTP_HOST'] ?? '' ) );

        return (string) preg_replace( '/[^a-z0-9.\-]/', '', (string) preg_replace( '/:\d+$/', '', $host ) );
    }
}

if ( ! function_exists( 'sitefort_render_branded_page' ) ) {

    /**
     * Branded page shell shared by block and unlock pages.
     *
     * Works before WordPress loads; WordPress helpers are optional.
     *
     * @param string $body_html Pre-escaped HTML for the body section.
     */
    function sitefort_render_branded_page( string $doc_title, string $title, string $badge, string $body_html, string $ip = '', bool $reference_bar = true ): void {
        $copy = sitefort_block_page_copy();
        $safe_site = htmlspecialchars( sitefort_block_page_site_name(), ENT_QUOTES, 'UTF-8' );
        $language = function_exists( 'get_locale' ) ? str_replace( '_', '-', get_locale() ) : 'en';
        $direction = function_exists( 'is_rtl' ) && is_rtl() ? 'rtl' : 'ltr';
        $safe_doc_title    = htmlspecialchars( $doc_title, ENT_QUOTES, 'UTF-8' );
        $safe_title        = htmlspecialchars( $title, ENT_QUOTES, 'UTF-8' );
        $safe_badge        = htmlspecialchars( $badge, ENT_QUOTES, 'UTF-8' );
        $safe_ip           = htmlspecialchars( $ip, ENT_QUOTES, 'UTF-8' );
        $safe_time         = htmlspecialchars( gmdate( 'Y-m-d H:i:s' ) . ' UTC', ENT_QUOTES, 'UTF-8' );
        $icon_path         = dirname( __DIR__, 2 ) . '/assets/images/icon.svg';
        $brand_icon        = '';
        $status            = (int) preg_replace( '/\D/', '', $badge );
        $accent            = [ 403 => '#dc4d4d', 429 => '#f59e0b', 503 => '#3b82f6' ][ $status ] ?? '#071C2C';

        if ( is_readable( $icon_path ) ) {
            $brand_icon = trim( (string) file_get_contents( $icon_path ) );
        }

        if ( $brand_icon === '' ) {
            $brand_icon = '<svg width="32" height="32" viewBox="0 0 256 256" fill="none" xmlns="http://www.w3.org/2000/svg">
<path d="M34 0H74.96V32.1829H107.143V0H148.103V32.1829H180.286V0H221.246V133.12C221.246 186.758 190.038 227.718 127.623 256C65.2079 227.718 34 186.758 34 133.12V0Z" fill="#071C2C"/>
<path d="M61.4375 121.895L110.054 170.512L193.84 86.725L171.084 63.9688L110.054 124.998L84.1944 99.138L61.4375 121.895Z" fill="white"/>
</svg>';
        }

        // This document can render from the extended firewall bootstrap before WordPress loads.
        // wp_enqueue_style() is unavailable in that execution path.
        // phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped
        echo '<!DOCTYPE html>
<html lang="' . htmlspecialchars( $language, ENT_QUOTES, 'UTF-8' ) . '" dir="' . $direction . '">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<title>' . $safe_doc_title . '</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;background:#f4f6f8;color:#0f2435;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:32px;line-height:1.5;-webkit-font-smoothing:antialiased}
.block-container{max-width:600px;width:100%;background:#fff;border:1px solid #e2e8f0;border-top:3px solid ' . $accent . ';border-radius:8px;box-shadow:0 2px 8px rgba(7,28,44,.05);overflow:hidden}
.block-header{padding:30px 32px 0;text-align:center}
.brand-row{display:flex;flex-direction:column;align-items:center;gap:8px;margin-bottom:16px}
.brand-icon{width:36px;height:36px;flex-shrink:0}
.brand-icon svg{width:100%;height:100%;display:block}
.site-label{font-size:14px;font-weight:600;color:#475569;overflow-wrap:anywhere;max-width:100%}
.block-header h1{font-size:24px;line-height:1.3;letter-spacing:-.45px;font-weight:600;color:#071c2c;overflow-wrap:anywhere}
.block-body{padding:14px 32px 0}
.subtitle{font-size:15px;line-height:1.7;color:#475569}
.home-link{margin:15px 0 21px;font-size:14px}
a{color:#1d4ed8;text-decoration:none;font-weight:500}
a:hover{text-decoration:underline}
a:focus-visible,.action-btn:focus-visible{outline:2px solid #1d4ed8;outline-offset:4px;border-radius:2px}
.details-heading{display:flex;align-items:baseline;justify-content:space-between;gap:16px;padding-bottom:11px}
.details-label{font-size:13px;line-height:1.5;font-weight:600;color:#334155}
.status-code{font-size:12px;color:#64748b;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:nowrap;direction:ltr;unicode-bidi:isolate}
.details-table{width:100%;border-collapse:collapse;font-size:14px;border-top:1px solid #e2e8f0;table-layout:fixed}
.details-table th,.details-table td{padding:12px 0;border-bottom:1px solid #edf1f5;text-align:start;vertical-align:baseline}
.details-table tr:last-child th,.details-table tr:last-child td{border-bottom:0}
.details-table th{width:112px;padding-inline-end:20px;color:#64748b;font-size:13px;font-weight:400}
.details-table td{color:#24384a;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
.diagnostic-value{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;direction:ltr;unicode-bidi:isolate}
.reason-box{margin-top:16px;padding-top:16px;border-top:1px solid #e2e8f0}
.reason-box p,.unlock-details .note{font-size:15px;line-height:1.7;color:#475569}
.unlock-details{padding-top:4px;text-align:start}
.subject-label{font-size:13px;font-weight:600;color:#64748b;margin-bottom:6px}
.subject-chip{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:14px;color:#24384a;overflow-wrap:anywhere;margin-bottom:18px}
.unlock-details .note{margin-bottom:22px}
.action-btn{background:#071c2c;color:#fff;border:0;border-radius:6px;padding:12px 22px;font:600 14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;cursor:pointer;display:inline-block;max-width:100%;min-height:44px;text-align:center}
.action-btn:hover{background:#123047}
.micro{font-size:12px;color:#64748b;line-height:1.5;margin-top:12px}
.ref-bar{border-top:1px solid #e2e8f0;margin:22px 32px 0;padding-top:16px;display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px 16px;font-size:12px;color:#64748b;overflow-wrap:anywhere}
.ref-bar .label{color:#475569;font-weight:500}
.powered-by{display:flex;align-items:center;justify-content:center;gap:6px;padding:15px 32px 25px;font-size:12px;color:#64748b}
.brand-mark{width:14px;height:14px;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0}
.brand-mark svg{width:100%;height:100%;display:block}
.powered-by span{font-weight:400}
@media(max-width:480px){body{padding:16px}.block-header{padding:24px 22px 0}.block-header h1{font-size:23px}.block-body{padding:14px 22px 0}.details-table th{width:91px;padding-inline-end:13px}.details-table td{font-size:13px}.powered-by{padding:14px 22px 22px}.ref-bar{margin-inline:22px}.action-btn{width:100%}}
</style>
</head>
<body>
<div class="block-container">
  <div class="block-header">
    <div class="brand-row">
      <div class="brand-icon">' . $brand_icon . '</div>
      ' . ( $safe_site !== '' ? '<p class="site-label">' . $safe_site . '</p>' : '' ) . '
    </div>
    <h1>' . $safe_title . '</h1>
  </div>
  <div class="block-body">
    ' . $body_html . '
  </div>
  ' . ( $reference_bar ? '<div class="ref-bar">
    ' . ( $safe_ip !== '' ? '<span><span class="label">' . $copy['ip'] . '</span> <span class="diagnostic-value">' . $safe_ip . '</span></span>' : '' ) . '
    <span><span class="label">' . $copy['time'] . '</span> <span class="diagnostic-value">' . $safe_time . '</span></span>
    ' . ( $safe_badge !== '' ? '<span class="status-code">' . $safe_badge . '</span>' : '' ) . '
  </div>' : '' ) . '
  <div class="powered-by">
    <div class="brand-mark">' . $brand_icon . '</div>
    <span>' . $copy['protected'] . '</span>
  </div>
</div>
</body>
</html>';
        // phpcs:enable WordPress.Security.EscapeOutput.OutputNotEscaped
    }
}
