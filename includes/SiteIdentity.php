<?php

declare(strict_types=1);

namespace SiteFort\Includes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Site identity shared by sign-in screens and emails.
 */
final class SiteIdentity {

	/**
	 * Decoded site name, falling back to the host.
	 */
	public static function name(): string {
		$name = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );

		return '' !== $name ? $name : (string) wp_parse_url( home_url(), PHP_URL_HOST );
	}

	/** The network name on multisite, where one enrollment or alert covers every site. */
	public static function installation_name(): string {
		if ( is_multisite() ) {
			$network = get_network( get_main_network_id() );
			$name    = $network ? wp_specialchars_decode( (string) $network->site_name, ENT_QUOTES ) : '';
			if ( '' !== $name ) {
				return $name;
			}
		}
		return self::name();
	}

	/**
	 * Custom logo scaled to fit the requested bounds, or null.
	 * SVG is allowed only on web screens and may have no intrinsic dimensions.
	 *
	 * @return array{url:string,width:int,height:int}|null
	 */
	public static function logo( int $max_width, int $max_height, bool $allow_svg = false ): ?array {
		$id = (int) get_theme_mod( 'custom_logo' );
		if ( $id <= 0 ) {
			return null;
		}

		$is_svg = 'image/svg+xml' === get_post_mime_type( $id );
		if ( $is_svg && ! $allow_svg ) {
			return null;
		}

		$src = wp_get_attachment_image_src( $id, 'medium_large' );
		if ( ! is_array( $src ) || empty( $src[0] ) ) {
			return null;
		}

		$width  = (int) ( $src[1] ?? 0 );
		$height = (int) ( $src[2] ?? 0 );
		if ( $width > 0 && $height > 0 ) {
			// Explicit dimensions: several mail clients ignore max-width/max-height on images.
			$scale  = min( $max_width / $width, $max_height / $height, 1 );
			$width  = (int) round( $width * $scale );
			$height = (int) round( $height * $scale );
		} elseif ( ! $is_svg ) {
			return null;
		}

		return [
			// Plugin and upload URLs come out as http:// in cron and CLI.
			'url'    => set_url_scheme( (string) $src[0], 'https' ),
			'width'  => $width,
			'height' => $height,
		];
	}

	/**
	 * Site Icon URL at the given size, or an empty string when none is set.
	 */
	public static function icon( int $size ): string {
		$url = (string) get_site_icon_url( $size );

		return '' !== $url ? set_url_scheme( $url, 'https' ) : '';
	}
}
