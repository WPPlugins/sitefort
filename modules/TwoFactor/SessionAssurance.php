<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

use SiteFort\Includes\SecretManager;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Bind multisite account verification to the actual WordPress login session. */
final class SessionAssurance {
	private const KEY = 'sitefort_two_factor';
	private static array $verified = [];

	public static function verified( int $user_id ): void {
		self::$verified[ $user_id ] = true;
	}

	/** Keyed on the plaintext factor so re-encryption keeps sessions and a new authenticator ends them. */
	private static function credential( int $user_id, object $row ): ?string {
		$method = EnrollmentStore::method_of( $row );
		$secret = '';
		if ( 'totp' === $method ) {
			$secret = SecretManager::decrypt( (string) ( $row->totp_secret ?? '' ), TOTPProvider::SECRET_CONTEXT );
			if ( false === $secret ) {
				return null;
			}
		}
		return wp_hash( wp_json_encode( [ $user_id, $method, (string) ( $row->confirmed_at ?? '' ), $secret ] ), 'auth' );
	}

	private static function store( int $user_id, string $token ): bool {
		$row = EnrollmentStore::get_row( $user_id );
		if ( ! EnrollmentStore::is_enrolled( $row ) ) {
			return true;
		}
		$credential = self::credential( $user_id, $row );
		$manager = \WP_Session_Tokens::get_instance( $user_id );
		$session = $manager->get( $token );
		if ( null === $credential || ! is_array( $session ) ) {
			return false;
		}
		$session[ self::KEY ] = [ 'credential' => $credential, 'verified_at' => time() ];
		$manager->update( $token, $session );
		$stored = $manager->get( $token );
		return ( $stored[ self::KEY ] ?? null ) === $session[ self::KEY ];
	}

	public static function capture( string $cookie, int $expire, int $expiration, int $user_id, string $scheme, string $token ): void {
		if ( ! InstallationScope::uses_shared_storage() || empty( self::$verified[ $user_id ] ) ) {
			return;
		}
		if ( ! self::store( $user_id, $token ) ) {
			\WP_Session_Tokens::get_instance( $user_id )->destroy( $token );
			wp_die( esc_html__( 'Your verified session could not be saved. Sign in again.', 'sitefort' ), '', [ 'response' => 503 ] );
		}
	}

	/** Refresh assurance after the current user verifies a new factor. */
	public static function mark_current_session( int $user_id ): void {
		if ( ! InstallationScope::uses_shared_storage() || get_current_user_id() !== $user_id ) {
			return;
		}
		$token = wp_get_session_token();
		if ( '' !== $token && ! self::store( $user_id, $token ) ) {
			sitefort_log( '[SiteFort] Two-factor session assurance could not be refreshed for user ' . $user_id . '.' );
		}
	}

	/** Cookie sessions require assurance everywhere; application passwords stay separate. */
	public static function check() {
		if ( ! InstallationScope::uses_shared_storage() || ! is_user_logged_in() || empty( EnrollmentStatus::settings()['enabled'] ) ) {
			return null;
		}
		$token = wp_get_session_token();
		if ( $token === '' ) {
			return null;
		}
		$user_id = get_current_user_id();
		$enrolled = LoginInterstitial::read_enrollment( $user_id );
		if ( is_wp_error( $enrolled ) ) {
			return $enrolled;
		}
		if ( ! $enrolled ) {
			return null;
		}
		$row = EnrollmentStore::get_row( $user_id );
		$credential = $row ? self::credential( $user_id, $row ) : null;
		$session = \WP_Session_Tokens::get_instance( $user_id )->get( $token );
		$assurance = $session[ self::KEY ] ?? [];
		if ( null !== $credential && isset( $assurance['credential'] ) && hash_equals( $credential, (string) $assurance['credential'] ) && (int) ( $assurance['verified_at'] ?? 0 ) > 0 ) {
			return null;
		}
		return new \WP_Error( 'sitefort_two_factor_required', __( 'Sign in again to verify two-factor authentication for this account.', 'sitefort' ), [ 'status' => 401 ] );
	}

	public static function enforce(): void {
		$error = self::check();
		if ( ! is_wp_error( $error ) ) {
			return;
		}
		if ( wp_doing_ajax() ) {
			wp_send_json_error( [ 'message' => $error->get_error_message() ], 401 );
		}
		wp_clear_auth_cookie();
		wp_safe_redirect( add_query_arg( 'reauth', '1', wp_login_url() ) );
		exit;
	}

	public static function rest_authentication( $result ) {
		return is_wp_error( $result ) ? $result : ( self::check() ?? $result );
	}
}
