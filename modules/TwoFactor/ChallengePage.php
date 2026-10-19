<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

use SiteFort\Includes\SiteIdentity;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Standalone page frame shared by the sign-in 2FA screens. */
final class ChallengePage {

	/** Print the document head and card header; $lede_html must be escaped (only <strong> survives). Callers print the card body, then call close(). */
	public static function open( string $document_title, string $heading, string $lede_html ): void {
		nocache_headers();
		self::enqueue_assets();

		$site_name = SiteIdentity::name();
		// Site identity in the header, like wp-login.php; the plugin is credited in the footer only.
		$site_logo = SiteIdentity::logo( 200, 48, true );
		$site_icon = null === $site_logo ? SiteIdentity::icon( 96 ) : '';
		?>
		<!DOCTYPE html>
		<html <?php language_attributes(); ?>>
		<head>
			<meta charset="<?php bloginfo( 'charset' ); ?>" />
			<meta name="viewport" content="width=device-width, initial-scale=1.0" />
			<meta name="robots" content="noindex, nofollow" />
			<title><?php echo esc_html( $document_title ); ?></title>
			<?php wp_print_styles(); ?>
			<?php wp_print_head_scripts(); ?>
		</head>
		<body class="sitefort-2fa-body">
			<main class="sitefort-2fa-wrap">
				<div class="sitefort-2fa-card">
					<div class="sitefort-2fa-head">
						<?php if ( null !== $site_logo ) : ?>
							<img src="<?php echo esc_url( $site_logo['url'] ); ?>" alt="<?php echo esc_attr( $site_name ); ?>" class="sitefort-2fa-logo"<?php echo $site_logo['width'] > 0 ? ' width="' . esc_attr( (string) $site_logo['width'] ) . '" height="' . esc_attr( (string) $site_logo['height'] ) . '"' : ''; ?> />
						<?php else : ?>
							<?php if ( '' !== $site_icon ) : ?>
								<img src="<?php echo esc_url( $site_icon ); ?>" alt="" class="sitefort-2fa-icon" width="48" height="48" />
							<?php endif; ?>
							<p class="sitefort-2fa-site"><?php echo esc_html( $site_name ); ?></p>
						<?php endif; ?>
						<h1 class="sitefort-2fa-title"><?php echo esc_html( $heading ); ?></h1>
						<p class="sitefort-2fa-lede"><?php echo wp_kses( $lede_html, [ 'strong' => [] ] ); ?></p>
					</div>
		<?php
	}

	public static function close(): void {
		$branding = class_exists( '\\SiteFort\\Modules\\WhiteLabel\\WhiteLabel' )
			? \SiteFort\Modules\WhiteLabel\WhiteLabel::get_active_branding()
			: [];
		$brand_name = sanitize_text_field( (string) ( $branding['plugin_name'] ?? 'SiteFort' ) );
		$brand_name = '' !== $brand_name ? $brand_name : 'SiteFort';
		?>
				</div>

				<?php if ( empty( $branding['hide_attribution'] ) ) : ?>
					<p class="sitefort-2fa-branding">
						<?php echo esc_html( sprintf( /* translators: %s: white-label plugin name. */ __( 'Protected by %s', 'sitefort' ), $brand_name ) ); ?>
					</p>
				<?php endif; ?>
			</main>

			<?php wp_print_footer_scripts(); ?>
		</body>
		</html>
		<?php
	}

	/** Mask an address as "tu•••@example.com" so the user can recognise the inbox. */
	public static function mask_email( string $email ): string {
		$at = strrpos( $email, '@' );
		if ( false === $at || $at < 1 ) {
			return '';
		}

		$local = substr( $email, 0, $at );
		$keep  = mb_strlen( $local ) > 4 ? 2 : 1;

		// Fixed-width mask so the local part's length isn't revealed.
		return mb_substr( $local, 0, $keep ) . '•••' . substr( $email, $at );
	}

	private static function enqueue_assets(): void {
		$style_path = SITEFORT_PLUGIN_DIR . 'assets/2fa-interstitial.css';
		wp_enqueue_style(
			'sitefort-2fa-interstitial',
			SITEFORT_PLUGIN_URL . 'assets/2fa-interstitial.css',
			[],
			file_exists( $style_path ) ? (string) filemtime( $style_path ) : SITEFORT_VERSION
		);

		$script_path = SITEFORT_PLUGIN_DIR . 'assets/2fa-interstitial.js';
		wp_enqueue_script(
			'sitefort-2fa-interstitial',
			SITEFORT_PLUGIN_URL . 'assets/2fa-interstitial.js',
			[],
			file_exists( $script_path ) ? (string) filemtime( $script_path ) : SITEFORT_VERSION,
			true
		);
	}
}
