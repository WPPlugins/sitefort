<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\InstallationScope;
use SiteFort\Includes\RequestInput;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Browser-bound pre-auth challenge sessions, kept in a table so object caches cannot drop them. */
final class LoginSessionStore {

	public const TABLE_NAME = 'sitefort_two_factor_sessions';
	// Matches the email code lifetime so a delivered code never outlives its session.
	private const SESSION_TTL = 600;
	private const BROWSER_COOKIE_PREFIX = RequestInput::COOKIE_PREFIX . 'auth_';
	private const AUTH_STEPS = [ 'captcha_email', 'two_factor', 'two_factor_setup', 'two_factor_reset', 'password_change' ];

	private static function session_lock_name( string $token_hash ): string {
		return 'sitefort_auth_' . substr( $token_hash, 0, 48 );
	}

	private static function verification_unavailable(): \WP_Error {
		return new \WP_Error( 'sitefort_auth_storage_unavailable', __( 'Verification is temporarily unavailable. Try again shortly.', 'sitefort' ), [ 'status' => 503 ] );
	}

	/**
	 * @param array<int,string> $steps
	 * @param array<string,mixed> $context
	 */
	public static function create_auth(
		int $user_id,
		string $redirect_to,
		bool $remember,
		string $method,
		array $steps,
		string $source = 'core',
		array $context = [],
		string $password_reason = '',
		bool $secure_cookie = false,
		string $notice_code = ''
	): string {
		global $wpdb;

		if ( ! self::ensure_storage_ready() ) {
			return '';
		}

		$steps = self::normalize_steps( $steps );
		if ( $user_id <= 0 || empty( $steps ) ) {
			return '';
		}

		$token      = bin2hex( random_bytes( 32 ) );
		$token_hash = self::hash_token( $token );
		$browser_secret = bin2hex( random_bytes( 32 ) );
		$now        = time();
		$table      = SchemaInspector::table_identifier( InstallationScope::table_prefix() . self::TABLE_NAME );

		self::purge_expired( $now );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$inserted = $wpdb->insert(
			trim( $table, '`' ),
			[
				'token_hash'   => $token_hash,
				'user_id'      => $user_id,
				'method'       => self::normalize_method( $method ),
				'notice_code'  => self::normalize_notice_code( $notice_code ),
				'redirect_to'  => $redirect_to,
				'remember'     => $remember ? 1 : 0,
				'fail_count'   => 0,
				'steps_json'   => wp_json_encode( $steps ),
				'completed_json' => '[]',
				'current_step' => (string) reset( $steps ),
				'source'       => self::normalize_source( $source ),
				'context_json' => wp_json_encode( self::sanitize_context( $context ) ),
				'browser_hash' => hash( 'sha256', $browser_secret ),
				'status'       => 'pending',
				'password_reason' => sanitize_key( $password_reason ),
				'secure_cookie' => $secure_cookie ? 1 : 0,
				'interim'      => ! empty( $context['interim'] ) ? 1 : 0,
				'reauth'       => ! empty( $context['reauth'] ) ? 1 : 0,
				'expires_at'   => $now + self::SESSION_TTL,
				'created_at'   => $now,
				'updated_at'   => $now,
			],
			[ '%s', '%d', '%s', '%s', '%s', '%d', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%d', '%d', '%d', '%d', '%d' ]
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		if ( false === $inserted ) {
			return '';
		}

		self::set_browser_cookie( $token_hash, $browser_secret, $now + self::SESSION_TTL, $secure_cookie );

		return $token;
	}

	/** @return array<string,mixed>|null */
	public static function get( string $token ): ?array {
		global $wpdb;

		if ( ! self::ensure_storage_ready() ) {
			return null;
		}

		$token_hash = self::hash_token( $token );
		$table      = SchemaInspector::table_identifier( InstallationScope::table_prefix() . self::TABLE_NAME );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$row = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT * FROM {$table} WHERE token_hash = %s LIMIT 1",
				$token_hash
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		if ( ! is_array( $row ) ) {
			return null;
		}

		if ( ! self::browser_binding_matches( $token_hash, (string) ( $row['browser_hash'] ?? '' ) ) ) {
			return null;
		}

		$expires_at = (int) ( $row['expires_at'] ?? 0 );
		if ( $expires_at > 0 && $expires_at <= time() ) {
			self::delete_by_hash( $token_hash );
			return null;
		}

		$row['user_id']         = (int) ( $row['user_id'] ?? 0 );
		$row['remember']        = ! empty( $row['remember'] );
		$row['fail_count']      = (int) ( $row['fail_count'] ?? 0 );
		$row['email_attempts']  = (int) ( $row['email_attempts'] ?? 0 );
		$row['email_delivered'] = ! empty( $row['email_delivered'] );
		$row['method']          = self::normalize_method( (string) ( $row['method'] ?? 'totp' ) );
		$row['notice_code']     = self::normalize_notice_code( (string) ( $row['notice_code'] ?? '' ) );
		$row['steps']           = self::decode_steps( (string) ( $row['steps_json'] ?? '' ) );
		$row['completed']       = self::decode_steps( (string) ( $row['completed_json'] ?? '' ) );
		$row['current_step']    = in_array( (string) ( $row['current_step'] ?? '' ), self::AUTH_STEPS, true ) ? (string) $row['current_step'] : '';
		$row['source']          = self::normalize_source( (string) ( $row['source'] ?? 'core' ) );
		$row['context']         = self::decode_context( (string) ( $row['context_json'] ?? '' ) );
		$row['status']          = in_array( (string) ( $row['status'] ?? '' ), [ 'pending', 'completing', 'consumed' ], true ) ? (string) $row['status'] : 'pending';
		$row['secure_cookie']   = ! empty( $row['secure_cookie'] );
		$row['interim']         = ! empty( $row['interim'] );
		$row['reauth']          = ! empty( $row['reauth'] );

		return $row;
	}

	public static function delete( string $token ): void {
		$token_hash = self::hash_token( $token );
		self::delete_by_hash( $token_hash );
		self::clear_browser_cookie( $token_hash );
	}

	/** Atomically finish the current step and select the next one. */
	public static function complete_step( string $token, string $step ): ?array {
		global $wpdb;

		$session = self::get( $token );
		if ( ! is_array( $session ) || 'pending' !== $session['status'] || $step !== $session['current_step'] || in_array( 'two_factor_reset', $session['steps'], true ) ) {
			return null;
		}

		$completed  = array_values( array_unique( array_merge( $session['completed'], [ $step ] ) ) );
		$remaining  = array_values( array_diff( $session['steps'], $completed ) );
		$next_step  = (string) ( $remaining[0] ?? '' );
		$table      = self::get_table_identifier();
		$token_hash = self::hash_token( $token );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic transition on a plugin-owned session row.
		$updated = $wpdb->query(
			$wpdb->prepare(
				"UPDATE {$table} SET completed_json = %s, current_step = %s, updated_at = %d WHERE token_hash = %s AND status = 'pending' AND current_step = %s",
				wp_json_encode( $completed ),
				$next_step,
				time(),
				$token_hash,
				$step
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		return 1 === (int) $updated ? self::get( $token ) : null;
	}

	/** Atomically claim a verified session for finalization. */
	public static function claim_finalization( string $token ): ?array {
		global $wpdb;

		$session = self::get( $token );
		if ( ! is_array( $session ) || 'pending' !== $session['status'] || '' !== $session['current_step'] || in_array( 'two_factor_reset', $session['steps'], true ) ) {
			return null;
		}

		$table      = self::get_table_identifier();
		$token_hash = self::hash_token( $token );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Compare-and-swap prevents duplicate cookies and login events.
		$updated = $wpdb->query(
			$wpdb->prepare(
				"UPDATE {$table} SET status = 'completing', updated_at = %d WHERE token_hash = %s AND status = 'pending' AND current_step = ''",
				time(),
				$token_hash
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		if ( 1 !== (int) $updated ) {
			return null;
		}

		$session['status'] = 'completing';
		return $session;
	}

	public static function is_valid_challenge( string $token, string $step = '' ): bool {
		$session = self::get( $token );
		return is_array( $session )
			&& 'pending' === $session['status']
			&& ( '' === $step || $step === $session['current_step'] );
	}

	public static function set_context_flag( string $token, string $key, bool $value ): bool {
		global $wpdb;

		if ( ! in_array( $key, [ 'remember_device', 'setup_complete' ], true ) ) {
			return false;
		}
		$session = self::get( $token );
		if ( ! is_array( $session ) || 'pending' !== $session['status'] ) {
			return false;
		}
		$context = $session['context'];
		$context[ $key ] = $value;
		$table = self::get_table_identifier();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Updates finalization context on one browser-bound row.
		$updated = $wpdb->query(
			$wpdb->prepare(
				"UPDATE {$table} SET context_json = %s, updated_at = %d WHERE token_hash = %s AND status = 'pending'",
				wp_json_encode( self::sanitize_context( $context ) ),
				time(),
				self::hash_token( $token )
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		return false !== $updated;
	}

	public static function delete_for_user( int $user_id ): bool {
		global $wpdb;

		if ( ! self::ensure_storage_ready() ) {
			return false;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Deletes pending sessions for one user through wpdb's structured delete helper.
		return false !== $wpdb->delete(
			InstallationScope::table_prefix() . self::TABLE_NAME,
			[ 'user_id' => $user_id ],
			[ '%d' ]
		);
	}

	/** Delete sibling pre-auth sessions after a password change. */
	public static function delete_for_user_except( int $user_id, string $token ): void {
		global $wpdb;
		if ( ! self::ensure_storage_ready() ) {
			return;
		}
		$table = self::get_table_identifier();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Invalidates sibling pre-auth sessions after a password change.
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE user_id = %d AND token_hash <> %s", $user_id, self::hash_token( $token ) ) );
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
	}

	public static function increment_fail_count( string $token ): int {
		global $wpdb;

		if ( ! self::ensure_storage_ready() ) {
			return 0;
		}

		$token_hash = self::hash_token( $token );
		$table      = SchemaInspector::table_identifier( InstallationScope::table_prefix() . self::TABLE_NAME );
		$now        = time();

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				"UPDATE {$table}
				 SET fail_count = fail_count + 1,
				     updated_at = %d
				 WHERE token_hash = %s",
				$now,
				$token_hash
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		$session = self::get( $token );
		return (int) ( $session['fail_count'] ?? 0 );
	}

	/**
	 * Claim one verification attempt before checking a code, so parallel submits cannot exceed the limit.
	 *
	 * @return int|null|\WP_Error Attempts used including this one, null once the limit is reached.
	 */
	public static function reserve_attempt( string $token, int $limit ) {
		global $wpdb;

		if ( ! self::ensure_storage_ready() ) {
			return self::verification_unavailable();
		}

		$table = self::get_table_identifier();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic attempt counter on one session row.
		$updated = $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET fail_count = fail_count + 1, updated_at = %d WHERE token_hash = %s AND fail_count < %d", time(), self::hash_token( $token ), $limit ) );
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		if ( false === $updated ) {
			return self::verification_unavailable();
		}
		if ( 1 !== (int) $updated ) {
			return null;
		}

		return (int) ( self::get( $token )['fail_count'] ?? $limit );
	}

	/** Return an attempt claimed by reserve_attempt() when the code could not be checked. */
	public static function release_attempt( string $token ): void {
		global $wpdb;

		$table = self::get_table_identifier();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic attempt counter on one session row.
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET fail_count = fail_count - 1 WHERE token_hash = %s AND fail_count > 0", self::hash_token( $token ) ) );
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
	}

	public static function send_email_code( string $token, int $user_id ): bool {
		global $wpdb;

		if ( ! self::ensure_storage_ready() ) {
			return false;
		}

		$token_hash = self::hash_token( $token );
		$lock_name  = self::session_lock_name( $token_hash );
		$table      = SchemaInspector::table_identifier( InstallationScope::table_prefix() . self::TABLE_NAME );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$lock = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 2)', $lock_name ) );
		if ( '1' !== (string) $lock ) {
			return false;
		}

		try {
			$session = self::get( $token );
			if ( ! is_array( $session ) || (int) ( $session['user_id'] ?? 0 ) !== $user_id ) {
				return false;
			}

			$sent_at = (int) ( $session['email_sent_at'] ?? 0 );
			if ( ! empty( $session['email_delivered'] ) && $sent_at > 0 && ( time() - $sent_at ) < EmailOTPProvider::cooldown_seconds() ) {
				return true;
			}

			$code = EmailOTPProvider::generate_plaintext_code();
			$purpose = 'two_factor_reset' === $session['current_step'] ? 'reset' : 'login';
			$sent = EmailOTPProvider::send_challenge_code( $user_id, $code, $purpose );
			if ( ! $sent ) {
				return false;
			}

			$now = time();
			$code_hash = EmailOTPProvider::hash_code_for_storage( $code );
			if ( '' === $code_hash ) {
				return false;
			}

			// Each new code gets a full session window; fail_count still caps attempts.
			$expires_at = $now + self::SESSION_TTL;

			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			$updated = $wpdb->query(
				$wpdb->prepare(
					"UPDATE {$table}
					 SET email_code_hash = %s,
					     email_attempts = 0,
					     email_sent_at = %d,
					     email_delivered = 1,
					     expires_at = %d,
					     updated_at = %d
					 WHERE token_hash = %s",
					$code_hash,
					$now,
					$expires_at,
					$now,
					$token_hash
				)
			);
			// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

			if ( false === $updated ) {
				return false;
			}

			// get() already proved this browser holds the binding secret.
			$browser_secret = self::browser_cookie_value( $token_hash );
			if ( '' !== $browser_secret ) {
				self::set_browser_cookie( $token_hash, $browser_secret, $expires_at, ! empty( $session['secure_cookie'] ) );
			}

			return true;
		} finally {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock_name ) );
		}
	}

	/** @return bool|\WP_Error */
	public static function verify_email_code( string $token, string $code ) {
		global $wpdb;

		if ( ! self::ensure_storage_ready() ) {
			return self::verification_unavailable();
		}

		$token_hash = self::hash_token( $token );
		$lock_name  = self::session_lock_name( $token_hash );
		$table      = SchemaInspector::table_identifier( InstallationScope::table_prefix() . self::TABLE_NAME );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$lock = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 2)', $lock_name ) );
		if ( '1' !== (string) $lock ) {
			return self::verification_unavailable();
		}

		try {
			$session = self::get( $token );
			if ( ! is_array( $session ) ) {
				return self::verification_unavailable();
			}

			$stored_hash = (string) ( $session['email_code_hash'] ?? '' );
			if ( '' === $stored_hash ) {
				return self::verification_unavailable();
			}

			$attempts = (int) ( $session['email_attempts'] ?? 0 );
			if ( $attempts >= EmailOTPProvider::max_attempts() ) {
				return false;
			}

			if ( EmailOTPProvider::verify_stored_code( $code, $stored_hash ) ) {
				$now = time();
				// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
				$consumed = $wpdb->query(
					$wpdb->prepare(
						"UPDATE {$table}
						 SET email_code_hash = NULL,
						     email_attempts = 0,
						     updated_at = %d
						 WHERE token_hash = %s AND email_code_hash = %s",
						$now,
						$token_hash,
						$stored_hash
					)
				);
				// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
				return 1 === (int) $consumed ? true : self::verification_unavailable();
			}

			$now = time();
			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			$recorded = $wpdb->query(
				$wpdb->prepare(
					"UPDATE {$table}
					 SET email_attempts = email_attempts + 1,
					     updated_at = %d
					 WHERE token_hash = %s",
					$now,
					$token_hash
				)
			);
			// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

			return 1 === (int) $recorded ? false : self::verification_unavailable();
		} finally {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock_name ) );
		}
	}

	public static function purge_expired( ?int $now = null ): int {
		global $wpdb;

		if ( ! self::ensure_storage_ready() ) {
			return 0;
		}

		$cutoff = max( 0, (int) ( $now ?? time() ) );
		$table  = SchemaInspector::table_identifier( InstallationScope::table_prefix() . self::TABLE_NAME );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$deleted = $wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$table} WHERE expires_at <= %d",
				$cutoff
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		return max( 0, (int) $deleted );
	}

	public static function is_schema_current(): bool {
		$table = InstallationScope::table_prefix() . self::TABLE_NAME;
		if ( ! SchemaInspector::table_exists( $table ) ) {
			return false;
		}

		return SchemaInspector::has_columns(
			$table,
			[
				'id',
				'token_hash',
				'user_id',
				'method',
				'notice_code',
				'redirect_to',
				'remember',
				'fail_count',
				'email_code_hash',
				'email_attempts',
				'email_sent_at',
				'email_delivered',
				'expires_at',
				'created_at',
				'updated_at',
			]
		) && SchemaInspector::has_indexes( $table, [ 'uk_token_hash', 'idx_expires_at', 'idx_user_id' ] );
	}

	public static function is_hash_schema_current(): bool {
		$table = InstallationScope::table_prefix() . self::TABLE_NAME;

		return self::is_schema_current()
			&& EmailOTPProvider::column_supports_password_hash_storage( $table, 'email_code_hash' );
	}

	public static function is_auth_schema_current(): bool {
		$table = InstallationScope::table_prefix() . self::TABLE_NAME;
		return self::is_hash_schema_current()
			&& SchemaInspector::has_columns(
				$table,
				[ 'steps_json', 'completed_json', 'current_step', 'source', 'context_json', 'browser_hash', 'status', 'password_reason', 'secure_cookie', 'interim', 'reauth' ]
			)
			&& SchemaInspector::has_indexes( $table, [ 'idx_status_expires' ] );
	}

	public static function delete_all(): void {
		if ( ! self::ensure_storage_ready() ) {
			return;
		}

		self::delete_rows_by_ids( self::list_ids() );
	}

	/**
	 * Recovery-code sessions stay: recovery codes are not part of the allowed-methods policy.
	 *
	 * @param array<int,string> $allowed_methods
	 */
	public static function delete_disallowed_methods( array $allowed_methods ): void {
		if ( ! self::ensure_storage_ready() ) {
			return;
		}

		$allowed = array_values(
			array_intersect(
				array_map(
					static fn( $method ): string => strtolower( trim( (string) $method ) ),
					$allowed_methods
				),
				[ 'totp', 'email' ]
			)
		);

		if ( count( $allowed ) >= 2 ) {
			return;
		}

		if ( empty( $allowed ) ) {
			self::delete_rows_by_ids( self::list_ids_by_methods( [ 'totp', 'email' ] ) );
			return;
		}

		self::delete_rows_by_ids( self::list_ids_by_methods( [ 'totp', 'email' ], (string) reset( $allowed ) ) );
	}

	private static function delete_by_hash( string $token_hash ): void {
		if ( ! self::ensure_storage_ready() ) {
			return;
		}

		$session_id = self::get_id_by_hash( $token_hash );
		if ( $session_id <= 0 ) {
			return;
		}

		self::delete_rows_by_ids( [ $session_id ] );
	}

	private static function hash_token( string $token ): string {
		return hash( 'sha256', $token );
	}

	private static function normalize_method( string $method ): string {
		return in_array( $method, [ 'totp', 'email', 'recovery', 'none' ], true ) ? $method : 'totp';
	}

	private static function normalize_source( string $source ): string {
		return in_array( $source, [ 'core', 'woocommerce', 'woo_reset' ], true ) ? $source : 'core';
	}

	/** @param array<int,mixed> $steps */
	private static function normalize_steps( array $steps ): array {
		return array_values( array_unique( array_intersect( array_map( 'strval', $steps ), self::AUTH_STEPS ) ) );
	}

	private static function decode_steps( string $json ): array {
		$decoded = json_decode( $json, true );
		return is_array( $decoded ) ? self::normalize_steps( $decoded ) : [];
	}

	/** @param array<string,mixed> $context */
	private static function sanitize_context( array $context ): array {
		$allowed = [];
		if ( isset( $context['reset_identity'] ) && is_string( $context['reset_identity'] ) && preg_match( '/^[a-f0-9]{64}$/D', $context['reset_identity'] ) ) {
			$allowed['reset_identity'] = $context['reset_identity'];
		}
		foreach ( [ 'interim', 'reauth', 'customize', 'remember_device', 'setup_complete' ] as $boolean_key ) {
			if ( isset( $context[ $boolean_key ] ) ) {
				$allowed[ $boolean_key ] = (bool) $context[ $boolean_key ];
			}
		}
		return $allowed;
	}

	private static function decode_context( string $json ): array {
		$decoded = json_decode( $json, true );
		return is_array( $decoded ) ? self::sanitize_context( $decoded ) : [];
	}

	private static function browser_binding_matches( string $token_hash, string $stored_hash ): bool {
		if ( '' === $stored_hash ) {
			return false;
		}
		$value = self::browser_cookie_value( $token_hash );
		return '' !== $value && hash_equals( $stored_hash, hash( 'sha256', $value ) );
	}

	private static function browser_cookie_value( string $token_hash ): string {
		$name = self::browser_cookie_name( $token_hash );
		return isset( $_COOKIE[ $name ] ) && is_scalar( $_COOKIE[ $name ] ) ? sanitize_text_field( wp_unslash( (string) $_COOKIE[ $name ] ) ) : '';
	}

	private static function set_browser_cookie( string $token_hash, string $secret, int $expires, bool $secure ): void {
		$name   = self::browser_cookie_name( $token_hash );
		$secure = $secure || is_ssl() || 'https' === wp_parse_url( home_url( '/' ), PHP_URL_SCHEME );
		setcookie( $name, $secret, [
			'expires' => $expires,
			'path' => COOKIEPATH ?: '/',
			'domain' => '',
			'secure' => $secure,
			'httponly' => true,
			'samesite' => 'Lax',
		] );
		$_COOKIE[ $name ] = $secret;
	}

	private static function clear_browser_cookie( string $token_hash ): void {
		$name = self::browser_cookie_name( $token_hash );
		setcookie( $name, '', [
			'expires' => time() - HOUR_IN_SECONDS,
			'path' => COOKIEPATH ?: '/',
			'domain' => '',
			'secure' => is_ssl() || 'https' === wp_parse_url( home_url( '/' ), PHP_URL_SCHEME ),
			'httponly' => true,
			'samesite' => 'Lax',
		] );
		unset( $_COOKIE[ $name ] );
	}

	private static function browser_cookie_name( string $token_hash ): string {
		return self::BROWSER_COOKIE_PREFIX . substr( $token_hash, 0, 20 );
	}

	private static function normalize_notice_code( string $notice_code ): string {
		$allowed = [
			'',
			'totp_unavailable_email',
			'totp_disabled_email',
			'totp_unavailable_recovery',
			'totp_disabled_recovery',
			'email_unavailable_recovery',
			'email_disabled_recovery',
			'reset_required',
		];

		return in_array( $notice_code, $allowed, true ) ? $notice_code : '';
	}

	private static function ensure_storage_ready(): bool {
		return self::is_auth_schema_current();
	}

	private static function get_raw_table_name(): string {
		return InstallationScope::table_prefix() . self::TABLE_NAME;
	}

	private static function get_table_identifier(): string {
		return SchemaInspector::table_identifier( self::get_raw_table_name() );
	}

	private static function get_id_by_hash( string $token_hash ): int {
		global $wpdb;
		$table = self::get_table_identifier();

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Resolves the primary key for a validated plugin-owned session table before structured deletion.
		$session_id = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT id FROM {$table} WHERE token_hash = %s LIMIT 1",
				$token_hash
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		return max( 0, (int) $session_id );
	}

	/**
	 * @param array<int,string> $methods
	 * @return array<int,int>
	 */
	private static function list_ids_by_methods( array $methods, string $exclude_method = '' ): array {
		global $wpdb;

		$normalized_methods = array_values(
			array_filter(
				array_map(
					static fn( $method ): string => self::normalize_method( (string) $method ),
					$methods
				),
				static fn( string $method ): bool => $method !== 'recovery'
			)
		);

		if ( empty( $normalized_methods ) ) {
			return [];
		}

		$placeholders = implode( ',', array_fill( 0, count( $normalized_methods ), '%s' ) );
		$sql          = "SELECT id FROM " . self::get_table_identifier() . " WHERE method IN ({$placeholders})";
		$args         = $normalized_methods;

		if ( $exclude_method !== '' ) {
			$sql    .= ' AND method <> %s';
			$args[] = self::normalize_method( $exclude_method );
		}

		$sql .= ' ORDER BY id ASC';

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Reads primary keys from a validated plugin-owned session table before structured deletion.
		$ids = $wpdb->get_col( $wpdb->prepare( $sql, ...$args ) );
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		return self::normalize_ids( $ids );
	}

	/** @return array<int,int> */
	private static function list_ids(): array {
		global $wpdb;
		$table = self::get_table_identifier();

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Reads primary keys from a validated plugin-owned session table before structured deletion.
		$ids = $wpdb->get_col( "SELECT id FROM {$table} ORDER BY id ASC" );
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		return self::normalize_ids( $ids );
	}

	/** @param array<int,int|string>|null $ids */
	private static function normalize_ids( ?array $ids ): array {
		if ( ! is_array( $ids ) ) {
			return [];
		}

		return array_values(
			array_filter(
				array_map( 'intval', $ids ),
				static fn( int $id ): bool => $id > 0
			)
		);
	}

	/** @param array<int,int> $ids */
	private static function delete_rows_by_ids( array $ids ): void {
		global $wpdb;

		$table_name = self::get_raw_table_name();

		foreach ( $ids as $id ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Deletes a single plugin-owned session row by primary key after selecting matching ids.
			$wpdb->delete(
				$table_name,
				[ 'id' => $id ],
				[ '%d' ]
			);
		}
	}
}
