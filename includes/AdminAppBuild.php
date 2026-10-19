<?php

declare(strict_types=1);

namespace SiteFort\Includes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Reads the Vite build manifest and loads its ES module entries with their translations. */
final class AdminAppBuild {

	private static ?array $meta = null;

	/** @var array<string,true> */
	private static array $module_handles = [];

	public static function meta(): array {
		if ( null !== self::$meta ) {
			return self::$meta;
		}

		$path = SITEFORT_PLUGIN_DIR . 'assets/admin-app/build-meta.json';
		$raw  = file_exists( $path ) ? file_get_contents( $path ) : false; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- trusted local build artifact
		$meta = is_string( $raw ) && '' !== $raw ? json_decode( $raw, true ) : null;

		self::$meta = is_array( $meta ) ? $meta : [];

		return self::$meta;
	}

	public static function version(): string {
		$meta    = self::meta();

		return isset( $meta['buildVersion'] ) && is_scalar( $meta['buildVersion'] ) ? (string) $meta['buildVersion'] : SITEFORT_VERSION;
	}

	public static function entry_file( string $entry ): ?string {
		$entries = self::meta()['entries'] ?? [];
		$file    = is_array( $entries ) ? ( $entries[ $entry ] ?? null ) : null;

		return is_string( $file ) && '' !== $file && file_exists( SITEFORT_PLUGIN_DIR . 'assets/admin-app/' . ltrim( $file, '/' ) ) ? $file : null;
	}

	/**
	 * Register and enqueue a build entry as an ES module with its chunk catalogs.
	 */
	public static function enqueue_entry( string $handle, string $entry ): bool {
		$file = self::entry_file( $entry );
		if ( null === $file ) {
			return false;
		}

		wp_register_script( $handle, SITEFORT_PLUGIN_URL . 'assets/admin-app/' . ltrim( $file, '/' ), [ 'wp-i18n', 'wp-api-fetch' ], self::version(), true );
		wp_enqueue_script( $handle );
		self::mark_module( $handle );
		wp_set_script_translations( $handle, 'sitefort', SITEFORT_PLUGIN_DIR . 'languages' );
		self::add_chunk_translations( $file, $handle );

		return true;
	}

	/** Load imported and lazy chunk catalogs before any module-level gettext runs. */
	public static function add_chunk_translations( string $entry_file, string $handle ): void {
		$chunks = self::meta()['translationChunks'][ $entry_file ] ?? [];
		if ( ! is_array( $chunks ) ) {
			return;
		}
		foreach ( $chunks as $chunk ) {
			if ( ! is_string( $chunk ) || ! preg_match( '~^(?:chunks|pages)/[A-Za-z0-9_.-]+\.js$~D', $chunk ) ) {
				continue;
			}
			$chunk_handle = 'sitefort-i18n-' . md5( $chunk );
			// Registration is for WP's catalog resolution only. Do not enqueue or
			// execute the chunk twice; the browser imports it as an ES module.
			wp_register_script( $chunk_handle, SITEFORT_PLUGIN_URL . 'assets/admin-app/' . $chunk, [ 'wp-i18n' ], SITEFORT_VERSION, true );
			wp_set_script_translations( $chunk_handle, 'sitefort', SITEFORT_PLUGIN_DIR . 'languages' );
			$translations = wp_scripts()->print_translations( $chunk_handle, false );
			if ( $translations ) {
				wp_add_inline_script( $handle, $translations, 'before' );
			}
		}
	}

	public static function mark_module( string $handle ): void {
		if ( empty( self::$module_handles ) ) {
			add_filter( 'script_loader_tag', [ self::class, 'module_tag' ], 10, 2 );
		}
		self::$module_handles[ $handle ] = true;
	}

	public static function module_tag( string $tag, string $handle ): string {
		if ( ! isset( self::$module_handles[ $handle ] ) || false !== strpos( $tag, ' type=' ) ) {
			return $tag;
		}

		return str_replace( '<' . 'script ', '<' . 'script type="module" ', $tag );
	}
}
