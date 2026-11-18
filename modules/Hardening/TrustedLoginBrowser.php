<?php

declare(strict_types=1);

namespace SiteFort\Modules\Hardening;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Includes\RequestInput;

/**
 * Completed logins grant a revocable cookie for bypassing password-attempt lockouts.
 */
final class TrustedLoginBrowser {
	private const COOKIE_PREFIX = RequestInput::COOKIE_PREFIX . 'trusted_login_';
	private const MAC_PREFIX    = 'sitefort-trusted-login.v2.';
	private const TTL           = 2592000; // 30 days.
	// Bound cookie size when a browser signs in to multiple accounts.
	private const MAX_ACCOUNTS  = 5;

	private const TRUST_KEY_META = '_sitefort_login_trust_key';
	/** @var array<int,string> Sessions whose auth cookies were permitted this request. */
	private static array $pending_sessions = [];

	/** Save the permitted session token until login completes. */
	public static function observe_auth_cookies( $send, $expire = 0, $expiration = 0, $user_id = 0, $scheme = '', $token = '' ) {
		if ( $user_id > 0 ) {
			unset( self::$pending_sessions[ (int) $user_id ] );
			if ( $send && $expiration > time() && is_string( $token ) && '' !== $token ) {
				self::$pending_sessions[ (int) $user_id ] = $token;
			}
		}
		return $send;
	}

	/** Cancel pending trust when authentication cookies are cleared. */
	public static function cancel_pending(): void {
		self::$pending_sessions = [];
	}

	/** Auth's earlier WooCommerce handler exits to a challenge when verification is required. */
	public static function mark_after_password_reset( $user ): void {
		if ( $user instanceof \WP_User ) {
			self::mark( $user->user_login, $user );
		}
	}

	/** wp_login runs after the full interactive login, including SiteFort challenges. */
	public static function mark( $login, $user ): void {
		if ( ! ( $user instanceof \WP_User ) ) {
			return;
		}
		$user_id = (int) $user->ID;
		$token = self::$pending_sessions[ $user_id ] ?? '';
		unset( self::$pending_sessions[ $user_id ] );
		if ( '' === $token || ! \WP_Session_Tokens::get_instance( $user_id )->verify( $token ) ) {
			return;
		}

		if ( headers_sent() || ! self::enabled() ) {
			return;
		}

		$user = get_userdata( $user_id ); // Reload after any password change during authentication.
		if ( ! ( $user instanceof \WP_User ) ) {
			return;
		}

		$key = self::trust_key( $user_id, true );
		if ( '' === $key ) {
			return;
		}

		$expires = time() + self::TTL;
		$entries = [ (int) $user->ID => $expires . '.' . self::mac( $user, $expires, $key ) ];
		foreach ( self::read_entries() as $id => $entry ) {
			if ( $id !== (int) $user->ID && self::is_trusted_for( $id ) ) {
				$entries[ $id ] = $entry['expires'] . '.' . $entry['mac'];
			}
		}
		$entries = array_slice( $entries, 0, self::MAX_ACCOUNTS, true );

		$value = implode( '~', array_map(
			static fn( int $id, string $entry ): string => $id . '.' . $entry,
			array_keys( $entries ),
			$entries
		) );

		foreach ( self::cookie_paths() as $path ) {
			setcookie( self::cookie_name(), $value, [
				'expires'  => $expires,
				'path'     => $path,
				'domain'   => self::cookie_domain(),
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			] );
		}
	}

	public static function is_trusted_for( int $user_id ): bool {
		if ( $user_id <= 0 || ! self::enabled() ) {
			return false;
		}

		$entry = self::read_entries()[ $user_id ] ?? null;
		if ( null === $entry || (int) $entry['expires'] <= time() ) {
			return false;
		}

		$user = get_userdata( $user_id );
		if ( ! ( $user instanceof \WP_User ) ) {
			return false;
		}

		$key = self::trust_key( $user_id );
		return '' !== $key && hash_equals( self::mac( $user, (int) $entry['expires'], $key ), $entry['mac'] );
	}

	/** @return array<int, array{expires: string, mac: string}> Well-formed entries; signatures are not checked here. */
	private static function read_entries(): array {
		$raw = (string) RequestInput::scalar( INPUT_COOKIE, self::cookie_name() );
		if ( '' === $raw || strlen( $raw ) > 2048 ) {
			return [];
		}

		$entries = [];
		foreach ( explode( '~', $raw ) as $item ) {
			if ( ! preg_match( '/^([1-9][0-9]{0,19})\.([0-9]{10,11})\.([0-9a-f]{64})$/', $item, $match ) ) {
				continue;
			}
			$id = (int) $match[1];
			if ( ! isset( $entries[ $id ] ) && count( $entries ) < self::MAX_ACCOUNTS ) {
				$entries[ $id ] = [ 'expires' => $match[2], 'mac' => $match[3] ];
			}
		}

		return $entries;
	}

	/** Bind trust to the full password hash so password changes invalidate it. */
	private static function mac( \WP_User $user, int $expires, string $key ): string {
		return hash_hmac( 'sha256', self::MAC_PREFIX . $user->ID . '|' . $expires . '|' . $user->user_pass . '|' . $key, wp_salt( 'auth' ) );
	}

	/** Validation must never recreate a revoked or missing key. */
	private static function trust_key( int $user_id, bool $create = false ): string {
		$key = get_user_meta( $user_id, self::TRUST_KEY_META, true );
		if ( '' === $key && $create ) {
			add_user_meta( $user_id, self::TRUST_KEY_META, bin2hex( random_bytes( 32 ) ), true );
			$key = get_user_meta( $user_id, self::TRUST_KEY_META, true );
		}
		return is_string( $key ) && preg_match( '/^[0-9a-f]{64}$/D', $key ) ? $key : '';
	}

	/** Revoke this account's trust on all browsers. */
	public static function revoke( int $user_id ): bool {
		unset( self::$pending_sessions[ $user_id ] );
		if ( $user_id <= 0 ) {
			return false;
		}
		delete_user_meta( $user_id, self::TRUST_KEY_META );
		return ! metadata_exists( 'user', $user_id, self::TRUST_KEY_META );
	}

	public static function revoke_all(): void {
		self::cancel_pending();
		delete_metadata( 'user', 0, self::TRUST_KEY_META, '', true );
	}

	/** Preserve custom session stores; the default manager distinguishes logout from bulk revocation. */
	public static function session_manager( $manager ) {
		return 'WP_User_Meta_Session_Tokens' === $manager ? TrustedLoginSessionTokens::class : $manager;
	}

	private static function enabled(): bool {
		// Custom session stores need their own bulk-revocation integration.
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Resolves core's session store the way WP_Session_Tokens::get_instance() does.
		$manager = apply_filters( 'session_token_manager', 'WP_User_Meta_Session_Tokens' );
		if ( ! is_a( $manager, TrustedLoginSessionTokens::class, true ) ) {
			return false;
		}

		/**
		 * Filter whether trusted browsers skip account lockouts.
		 *
		 * @param bool $enabled Default true.
		 */
		return (bool) apply_filters( 'sitefort_trusted_login_browser_enabled', true );
	}

	private static function cookie_name(): string {
		return self::COOKIE_PREFIX . COOKIEHASH;
	}

	private static function cookie_domain(): string {
		if ( is_multisite() && defined( 'SUBDOMAIN_INSTALL' ) && SUBDOMAIN_INSTALL ) {
			$network = get_network();
			if ( $network ) {
				return '.' . ltrim( $network->domain, '.' );
			}
		}

		return (string) COOKIE_DOMAIN;
	}

	/** @return string[] wp-login.php sits under the site path, which can differ from the home path. */
	private static function cookie_paths(): array {
		$paths = [ COOKIEPATH ?: '/' ];
		if ( defined( 'SITECOOKIEPATH' ) && SITECOOKIEPATH && SITECOOKIEPATH !== COOKIEPATH ) {
			$paths[] = SITECOOKIEPATH;
		}

		return $paths;
	}
}
