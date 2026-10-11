<?php

declare(strict_types=1);

namespace SiteFort\Modules\Firewall\SafeNetwork;

use SiteFort\Includes\RemoteUrlValidator;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class SafeNetworkRangeDownloader {
	private const CLOUD_API_URL      = 'https://intel.securewp.net/v1';
	private const FEED_PATH          = '/safe-network-ranges';
	private const TIMEOUT            = 20;
	private const MAX_RESPONSE_BYTES = 1048576;
	private const MAX_HOME_URL_BYTES = 400;

	private const TRUSTED_EXACT_HOSTS = [
		'intel.securewp.net',
	];

	private const TRUSTED_HOST_SUFFIXES = [
		'.intel.securewp.net',
	];

	public function needs_update(): bool {
		return SafeNetworkRanges::needs_update();
	}

	public function download() {
		$url = self::feed_url();
		if ( ! RemoteUrlValidator::is_trusted_https_url( $url, self::TRUSTED_EXACT_HOSTS, self::TRUSTED_HOST_SUFFIXES ) ) {
			return new \WP_Error( 'sitefort_safe_network_ranges_untrusted_url', __( 'Untrusted safe network range feed URL.', 'sitefort' ) );
		}

		$user_agent = self::build_user_agent();
		if ( is_wp_error( $user_agent ) ) {
			return $user_agent;
		}

		$args = [
			'timeout'             => self::TIMEOUT,
			'redirection'         => 0,
			'reject_unsafe_urls'  => true,
			'limit_response_size' => self::MAX_RESPONSE_BYTES,
			'sslverify'           => true,
			'headers'             => [
				'Accept'     => 'application/json',
				'User-Agent' => $user_agent,
			],
		];

		$etag = SafeNetworkRanges::get_conditional_etag();
		if ( $etag !== '' ) {
			$args['headers']['If-None-Match'] = $etag;
		}

		$response = function_exists( 'wp_safe_remote_get' )
			? wp_safe_remote_get( $url, $args )
			: wp_remote_get( $url, $args );

		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code === 304 ) {
			if ( $etag === '' ) {
				return new \WP_Error(
					'sitefort_safe_network_ranges_stale_not_modified',
					__( 'The safe network range feed must be refreshed with a signed response.', 'sitefort' )
				);
			}

			return SafeNetworkRanges::mark_checked()
				? true
				: new \WP_Error( 'sitefort_safe_network_ranges_bad_cache_state', __( 'Safe network range cache could not be refreshed.', 'sitefort' ) );
		}

		if ( $code !== 200 ) {
			return new \WP_Error(
				'sitefort_safe_network_ranges_http_error',
				'HTTP ' . $code
			);
		}

		$body = wp_remote_retrieve_body( $response );
		if ( ! is_string( $body ) || strlen( $body ) > self::MAX_RESPONSE_BYTES ) {
			return new \WP_Error( 'sitefort_safe_network_ranges_response_too_large', __( 'Safe network range feed response is too large.', 'sitefort' ) );
		}

		$signature = wp_remote_retrieve_header( $response, 'x-securewp-signature' );
		$key_id    = wp_remote_retrieve_header( $response, 'x-securewp-key-id' );
		if (
			! SafeNetworkFeedVerifier::verify_response_body(
				$body,
				is_string( $signature ) ? $signature : '',
				is_string( $key_id ) ? $key_id : ''
			)
		) {
			return new \WP_Error( 'sitefort_safe_network_ranges_bad_signature', __( 'Safe network range feed signature could not be verified.', 'sitefort' ) );
		}

		$data = json_decode( $body, true );
		if ( ! is_array( $data ) ) {
			return new \WP_Error( 'sitefort_safe_network_ranges_bad_payload', __( 'Unexpected safe network range feed payload.', 'sitefort' ) );
		}

		$incoming_generated_at = SafeNetworkRanges::normalize_feed_generated_at( $data['generated_at'] ?? null );
		if ( $incoming_generated_at <= 0 ) {
			return new \WP_Error( 'sitefort_safe_network_ranges_bad_timestamp', __( 'Safe network range feed timestamp is invalid.', 'sitefort' ) );
		}
		if ( ! SafeNetworkRanges::is_acceptable_incoming_feed_age( $incoming_generated_at ) ) {
			return new \WP_Error(
				'sitefort_safe_network_ranges_expired_feed',
				__( 'The safe network range feed is too old to trust.', 'sitefort' )
			);
		}

		if ( $incoming_generated_at < SafeNetworkRanges::get_rollback_floor() ) {
			return new \WP_Error(
				'sitefort_safe_network_ranges_stale_feed',
				__( 'Safe network range feed is older than the locally trusted feed; rejected as a possible replay.', 'sitefort' )
			);
		}

		$response_etag = wp_remote_retrieve_header( $response, 'etag' );
		$response_etag = is_string( $response_etag ) ? trim( $response_etag ) : '';

		$meta = [
			'etag'          => $response_etag,
			'source_body'    => $body,
			'signature_b64'  => is_string( $signature ) ? $signature : '',
			'key_id'         => is_string( $key_id ) ? $key_id : '',
		];

		if ( ! SafeNetworkRanges::store_feed( $data, $meta ) ) {
			return new \WP_Error( 'sitefort_safe_network_ranges_bad_payload', __( 'Unexpected safe network range feed payload.', 'sitefort' ) );
		}

		return true;
	}

	public static function feed_url(): string {
		return self::cloud_base_url() . self::FEED_PATH;
	}

	private static function cloud_base_url(): string {
		$base = self::CLOUD_API_URL;
		if ( defined( 'SITEFORT_CLOUD_API_URL' ) ) {
			$candidate = rtrim( (string) SITEFORT_CLOUD_API_URL, '/' );
			$test_url  = $candidate . self::FEED_PATH;
			if ( RemoteUrlValidator::is_trusted_https_url( $test_url, self::TRUSTED_EXACT_HOSTS, self::TRUSTED_HOST_SUFFIXES ) ) {
				$base = $candidate;
			}
		}

		return rtrim( $base, '/' );
	}

	private static function build_user_agent() {
		$plugin_version = defined( 'SITEFORT_VERSION' ) ? (string) SITEFORT_VERSION : 'unknown';
		$plugin_version = preg_replace( '/[^A-Za-z0-9._+-]/', '', $plugin_version );
		$plugin_version = is_string( $plugin_version ) && $plugin_version !== '' ? $plugin_version : 'unknown';

		$site_url = trim( (string) home_url() );
		if (
			$site_url === ''
			|| strlen( $site_url ) > self::MAX_HOME_URL_BYTES
			|| preg_match( '/[\x00-\x1F\x7F]/', $site_url ) === 1
		) {
			return new \WP_Error(
				'sitefort_safe_network_ranges_invalid_site_url',
				__( 'The WordPress home URL cannot be used as the SiteFort request identity.', 'sitefort' )
			);
		}

		$scheme   = strtolower( (string) wp_parse_url( $site_url, PHP_URL_SCHEME ) );
		$host     = (string) wp_parse_url( $site_url, PHP_URL_HOST );
		$user     = (string) wp_parse_url( $site_url, PHP_URL_USER );
		$pass     = (string) wp_parse_url( $site_url, PHP_URL_PASS );
		$query    = (string) wp_parse_url( $site_url, PHP_URL_QUERY );
		$fragment = (string) wp_parse_url( $site_url, PHP_URL_FRAGMENT );
		if (
			! in_array( $scheme, [ 'http', 'https' ], true )
			|| $host === ''
			|| preg_match( '/[\s\/@]/', $host ) === 1
			|| $user !== ''
			|| $pass !== ''
			|| $query !== ''
			|| $fragment !== ''
		) {
			return new \WP_Error(
				'sitefort_safe_network_ranges_invalid_site_url',
				__( 'The WordPress home URL cannot be used as the SiteFort request identity.', 'sitefort' )
			);
		}

		return 'SiteFort/' . $plugin_version . '; ' . $site_url;
	}
}
