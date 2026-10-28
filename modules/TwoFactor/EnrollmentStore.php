<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Row-level reads and writes for a user's 2FA enrollment. */
final class EnrollmentStore {

	public const PENDING_TTL = 30 * MINUTE_IN_SECONDS;

	/** @var array<string,true> */
	private static array $locks = [];

	/** Serialize account mutations, including recovery-code writes, across requests. */
	public static function with_lock( int $user_id, callable $action ) {
		global $wpdb;

		$database = defined( 'DB_NAME' ) ? (string) DB_NAME : '';
		$name = 'sitefort_2fa_' . substr( hash( 'sha256', $database . '|' . InstallationScope::table_prefix() . '|' . $user_id ), 0, 48 );
		if ( isset( self::$locks[ $name ] ) ) {
			return $action();
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Serialize credential mutations for this site's account.
		$locked = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 2)', $name ) );
		if ( '1' !== (string) $locked ) {
			return new \WP_Error( 'sitefort_2fa_account_busy', __( 'Two-factor storage is not ready yet. Please try again in a moment.', 'sitefort' ), [ 'status' => 503 ] );
		}

		self::$locks[ $name ] = true;
		try {
			return $action();
		} finally {
			unset( self::$locks[ $name ] );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Release the account mutation lock.
			$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $name ) );
		}
	}

	private static function table_name(): string {
		return InstallationScope::table_prefix() . 'sitefort_two_factor';
	}

	public static function is_pending_schema_current(): bool {
		$table = self::table_name();

		return is_array( SchemaInspector::get_column( $table, 'pending_method' ) )
			&& is_array( SchemaInspector::get_column( $table, 'pending_totp_secret' ) )
			&& is_array( SchemaInspector::get_column( $table, 'pending_started_at' ) );
	}

	public static function is_confirmation_schema_current(): bool {
		return self::is_pending_schema_current()
			&& is_array( SchemaInspector::get_column( self::table_name(), 'pending_id' ) );
	}

	public static function get_row( int $user_id ): ?object {
		global $wpdb;

		$table = SchemaInspector::table_identifier( self::table_name() );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE user_id = %d", $user_id ) );

		return $row ?: null;
	}

	public static function is_enrolled( ?object $row ): bool {
		return $row !== null && ! empty( $row->is_enabled ) && ! empty( $row->confirmed_at );
	}

	public static function method_of( ?object $row ): string {
		$method = (string) ( $row->method ?? '' );

		return in_array( $method, [ 'totp', 'email' ], true ) ? $method : 'totp';
	}

	/** Save an unconfirmed setup without overwriting an active enrollment. */
	public static function start_setup( int $user_id, string $method, ?string $encrypted_secret ): bool {
		global $wpdb;

		$existing = self::get_row( $user_id );
		if ( self::is_enrolled( $existing ) ) {
			return false;
		}
		$data = [
			'totp_secret'           => $encrypted_secret,
			'method'                => $method,
			'is_enabled'            => 0,
			'confirmed_at'          => null,
			'last_used_at'          => null,
			'remember_token'        => null,
			'remember_expires'      => null,
			'setup_email_code_hash' => null,
			'setup_email_context'   => null,
			'setup_email_attempts'  => 0,
			'setup_email_sent_at'   => null,
			'setup_email_delivered' => 0,
			'pending_id'            => bin2hex( random_bytes( 32 ) ),
			'pending_method'        => null,
			'pending_totp_secret'   => null,
			'pending_started_at'    => null,
			'updated_at'            => time(),
		];
		$format = [ '%s', '%s', '%d', null, null, null, null, null, null, '%d', null, '%d', '%s', null, null, null, '%d' ];
		if ( null !== $existing ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- A confirmed enrollment must never be replaced by setup.
			$stored = $wpdb->update( self::table_name(), $data, [ 'user_id' => $user_id, 'is_enabled' => 0 ], $format, [ '%d', '%d' ] );
		} else {
			$data['user_id']    = $user_id;
			$data['created_at'] = time();
			array_push( $format, '%d', '%d' );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			$stored = $wpdb->insert( self::table_name(), $data, $format );
		}

		return 1 === (int) $stored;
	}

	/** Activate only the setup whose credential was just verified. */
	public static function confirm_setup( int $user_id, object $verified ): bool {
		global $wpdb;

		$now = time();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$updated = $wpdb->update(
			self::table_name(),
			[ 'is_enabled' => 1, 'confirmed_at' => $now, 'pending_id' => null, 'updated_at' => $now ],
			[ 'user_id' => $user_id, 'is_enabled' => 0, 'pending_id' => $verified->pending_id ?? null, 'method' => $verified->method, 'totp_secret' => $verified->totp_secret ?? null ],
			[ '%d', '%d', null, '%d' ],
			[ '%d', '%d', '%s', '%s', '%s' ]
		);

		return 1 === (int) $updated;
	}

	/**
	 * Enable an authenticator verified by another plugin, with its unused recovery codes, in one transaction.
	 *
	 * @param string[] $codes
	 */
	public static function import_confirmed( int $user_id, string $encrypted_secret, int $confirmed_at, ?int $last_used_at, array $codes ): bool {
		if ( ! self::import_storage_ready() ) {
			return false;
		}
		return true === self::with_lock( $user_id, static function () use ( $user_id, $encrypted_secret, $confirmed_at, $last_used_at, $codes ): bool {
			global $wpdb;

			$existing = self::get_row( $user_id );
			if ( self::is_enrolled( $existing ) ) {
				return false;
			}

			$created = false;
			if ( null === $existing ) {
				$now = time();
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
				$created = 1 === (int) $wpdb->insert(
					self::table_name(),
					[ 'user_id' => $user_id, 'method' => 'totp', 'is_enabled' => 0, 'created_at' => $now, 'updated_at' => $now ],
					[ '%d', '%s', '%d', '%d', '%d' ]
				);
				if ( ! $created ) {
					return false;
				}
			}

			$row = [
				'totp_secret'           => $encrypted_secret,
				'method'                => 'totp',
				'is_enabled'            => 1,
				'confirmed_at'          => $confirmed_at,
				'last_used_at'          => $last_used_at,
				'remember_token'        => null,
				'remember_expires'      => null,
				'setup_email_code_hash' => null,
				'setup_email_context'   => null,
				'setup_email_attempts'  => 0,
				'setup_email_sent_at'   => null,
				'setup_email_delivered' => 0,
				'pending_id'            => null,
				'pending_method'        => null,
				'pending_totp_secret'   => null,
				'pending_started_at'    => null,
			];
			$format = [ '%s', '%s', '%d', '%d', null === $last_used_at ? null : '%d', null, null, null, null, '%d', null, '%d', null, null, null, null ];
			if ( RecoveryCodes::replace_codes_with_row( $user_id, $codes, $row, $format ) ) {
				return true;
			}

			if ( $created ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
				$wpdb->delete( self::table_name(), [ 'user_id' => $user_id, 'is_enabled' => 0 ], [ '%d', '%d' ] );
			}

			return false;
		} );
	}

	/** Enrollment, recovery codes, and pending sessions must support rollback. */
	public static function import_storage_ready(): bool {
		return RecoveryCodes::transactional_storage_ready()
			&& SchemaInspector::table_uses_innodb( InstallationScope::table_prefix() . 'sitefort_two_factor_sessions' );
	}

	/** Remove the credential, recovery codes, trusted device, and in-flight challenges. */
	public static function clear( int $user_id ): bool {
		return true === self::with_lock( $user_id, static fn() => self::clear_locked( $user_id ) );
	}

	private static function clear_locked( int $user_id ): bool {
		if ( ! LoginSessionStore::delete_for_user( $user_id ) ) {
			return false;
		}
		$data = [
			'is_enabled'       => 0,
			'totp_secret'      => null,
			'method'           => 'totp',
			'confirmed_at'     => null,
			'last_used_at'     => null,
			'remember_token'   => null,
			'remember_expires' => null,
		];
		$format = [ '%d', null, '%s', null, null, null, null ];

		if ( EmailOTPProvider::is_setup_schema_current() ) {
			$data['setup_email_code_hash'] = null;
			$data['setup_email_attempts']  = 0;
			$data['setup_email_sent_at']   = null;
			$data['setup_email_delivered'] = 0;
			array_push( $format, null, '%d', null, '%d' );
		}

		if ( self::is_pending_schema_current() ) {
			$data['pending_method']      = null;
			$data['pending_totp_secret'] = null;
			$data['pending_started_at']  = null;
			array_push( $format, null, null, null );
		}
		if ( self::is_confirmation_schema_current() ) {
			$data['pending_id'] = null;
			$format[] = null;
		}
		if ( EmailOTPProvider::is_authenticated_schema_current() ) {
			$data['setup_email_context'] = null;
			$format[] = null;
		}

		// One transaction, so a failed write cannot leave 2FA on without recovery codes.
		return RecoveryCodes::clear_codes( $user_id, $data, $format );
	}

	public static function start_pending( int $user_id, string $method, ?string $encrypted_secret ): bool {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$updated = $wpdb->update(
			self::table_name(),
			[
				'pending_method'      => $method,
				'pending_id'          => bin2hex( random_bytes( 32 ) ),
				'pending_totp_secret' => $encrypted_secret,
				'pending_started_at'  => time(),
				'updated_at'          => time(),
			],
			[ 'user_id' => $user_id, 'is_enabled' => 1 ],
			[ '%s', '%s', null === $encrypted_secret ? null : '%s', '%d', '%d' ],
			[ '%d', '%d' ]
		);

		return 1 === (int) $updated;
	}

	/** @return array{method:string,secret:?string,id:string}|null */
	public static function pending( ?object $row ): ?array {
		if ( null === $row || empty( $row->pending_id ) || ! in_array( $row->pending_method ?? '', [ 'totp', 'email' ], true ) ) {
			return null;
		}
		$age = time() - (int) ( $row->pending_started_at ?? 0 );
		if ( $age < 0 || $age >= self::PENDING_TTL ) {
			return null;
		}

		return [
			'method' => (string) $row->pending_method,
			'secret' => isset( $row->pending_totp_secret ) ? (string) $row->pending_totp_secret : null,
			'id'     => (string) $row->pending_id,
		];
	}

	/** Swap the verified pending method in. Trusted devices and in-flight challenges are revoked. */
	public static function promote_pending( int $user_id, string $pending_id ): bool {
		global $wpdb;

		$current = self::pending( self::get_row( $user_id ) );
		if ( null === $current || ! hash_equals( $current['id'], $pending_id ) ) {
			return false;
		}
		if ( ! LoginSessionStore::delete_for_user( $user_id ) ) {
			return false;
		}
		$table = SchemaInspector::table_identifier( self::table_name() );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$updated = $wpdb->query(
			$wpdb->prepare(
				"UPDATE {$table}
				 SET method = pending_method,
				     totp_secret = pending_totp_secret,
				     pending_method = NULL,
				     pending_id = NULL,
				     pending_totp_secret = NULL,
				     pending_started_at = NULL,
				     remember_token = NULL,
				     remember_expires = NULL,
				     updated_at = %d
				 WHERE user_id = %d
				   AND is_enabled = 1
				   AND confirmed_at IS NOT NULL
				   AND pending_id = %s
				   AND pending_started_at > %d",
				time(),
				$user_id,
				$pending_id,
				time() - self::PENDING_TTL
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		if ( 1 !== (int) $updated ) {
			return false;
		}

		return true;
	}

	public static function clear_pending( int $user_id ): bool {
		global $wpdb;

		if ( ! self::is_confirmation_schema_current() ) {
			return false;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		return false !== $wpdb->update(
			self::table_name(),
			[ 'pending_method' => null, 'pending_id' => null, 'pending_totp_secret' => null, 'pending_started_at' => null ],
			[ 'user_id' => $user_id ],
			[ null, null, null, null ],
			[ '%d' ]
		);
	}
}
