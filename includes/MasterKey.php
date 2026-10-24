<?php

declare(strict_types=1);
/**
 * Loads and stores the SiteFort master key.
 */

namespace SiteFort\Includes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class MasterKey {

	private const KEY_BYTES      = 32;
	private const KEY_FILE_NAME  = 'sitefort-key.php';
	private const DATA_DIR_NAME  = 'sitefort-data';
	private const KEY_FILE_MODES = [ 0600, 0640 ];

	/** @var string|null Cached master key for the current request. */
	private static ?string $cache = null;

	/** @var array|null Last error from get() for downstream diagnostics. */
	private static ?array $last_error = null;

	public const ROTATION_COMMIT_OPTION = 'sitefort_key_rotation_commit';
	/** @var string|null Database-session lock serializing encryption with persistence. */
	private static ?string $write_lock = null;
	private static bool $rotation_writer = false;
	private static int $scope_depth = 0;
	private static bool $hold_until_shutdown = false;
	private static bool $shutdown_registered = false;

	/**
	 * Load the 32-byte master key or create it on first use.
	 *
	 * @return string Raw 32-byte key.
	 * @throws \RuntimeException If the key cannot be loaded or created.
	 */
	public static function get(): string {
		if ( ! self::$rotation_writer && file_exists( self::rotation_journal_path() ) ) {
			return self::get_rotation_recovery_key();
		}

		if ( null !== self::$cache ) {
			return self::$cache;
		}

		self::$last_error = null;

		$constant_key = self::get_configured_constant_key();
		if ( null !== $constant_key ) {
			$key = base64_decode( $constant_key['value'], true );
			if ( false === $key || strlen( $key ) !== self::KEY_BYTES ) {
				self::$last_error = [
					'code'    => 'key_constant_invalid',

					'message' => sprintf( /* translators: 1: Configuration constant name. 2: Required key size in bytes. */ __( '%1$s is not a valid base64-encoded %2$d-byte key.', 'sitefort' ), $constant_key['name'], self::KEY_BYTES ),
				];
				// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Internal exception message.
				throw new \RuntimeException( self::$last_error['message'] );
			}
			self::$cache = $key;
			return $key;
		}

		$path = self::get_key_file_path();
		if ( file_exists( $path ) ) {
			if ( RequestContext::is_privileged() ) {
				DataDirectoryProtection::ensure_runtime_root();
			}

			// Do not gate on is_readable() - it can return false on some Apache/PHP-FPM
			// setups (open_basedir, suPHP ownership mismatches) even when the file is
			// accessible. Attempt the read directly via @file_get_contents instead.
			return self::load_from_file( $path );
		}

		try {
			$key = self::create_key_with_host_fallback( $path );
		} catch ( \RuntimeException $e ) {
			if ( null === self::$last_error ) {
				self::$last_error = [
					'code'    => 'key_write_failed',
					'path'    => $path,
					'message' => $e->getMessage(),
				];
			}
			throw $e;
		}
		self::$cache = $key;
		return $key;
	}

	/**
	 * Last error set by get() before throwing.
	 *
	 * Returns null when get() succeeded or hasn't been called yet.
	 * Array keys: 'code' (string), 'path' (string|absent), 'message' (string).
	 *
	 * @return array<string, string>|null
	 */
	public static function get_last_error(): ?array {
		return self::$last_error;
	}

	/**
	 * @return array{name:string,value:string}|null
	 */
	private static function get_configured_constant_key(): ?array {
		if ( defined( 'SITEFORT_MASTER_KEY' ) ) {
			return [
				'name'  => 'SITEFORT_MASTER_KEY',
				'value' => (string) constant( 'SITEFORT_MASTER_KEY' ),
			];
		}

		return null;
	}

	/**
	 * Clear the in-memory cache so the next get() reads fresh from disk.
	 */
	public static function clear_cache(): void {
		self::$cache      = null;
		self::$last_error = null;
	}

	/**
	 * Override the in-memory key for the remainder of this request.
	 *
	 * Used by the key rotation tool to switch SecretManager to the new key
	 * for re-encryption before the request ends. The override takes effect
	 * because get() returns the cache before checking the constant or file.
	 *
	 * @param string $key Raw 32-byte key.
	 * @throws \InvalidArgumentException If key length is wrong.
	 */
		public static function set_override( string $key ): void {
			if ( strlen( $key ) !== self::KEY_BYTES ) {
				throw new \InvalidArgumentException( 'Override key must be exactly 32 bytes.' );
			}
			self::$cache = $key;
		}

	/**
	 * Absolute path to the key file.
	 *
	 * @return string
	 */
	public static function get_key_file_path(): string {
		return WP_CONTENT_DIR . '/' . self::DATA_DIR_NAME . '/' . self::KEY_FILE_NAME;
	}

	public static function rotation_journal_path(): string {
		return self::get_key_file_path() . '.rotation.php';
	}

	public static function rotation_backup_path(): string {
		// A PHP response returns without exposing the recovery key as static text.
		return self::get_key_file_path() . '.rotation-backup.php';
	}

	/**
	 * Serialize encryption through persistence, not just the cipher call. An old
	 * request must not save old-key ciphertext after rotation has committed.
	 * MySQL releases this session lock if the connection/process dies.
	 *
	 * @throws \RuntimeException When rotation or database failure prevents a safe write.
	 */
	public static function prepare_for_encryption( bool $refresh = true ): void {
		$already_locked = self::$write_lock !== null;
		self::acquire_write_lock();
		if ( 0 === self::$scope_depth ) {
			// The caller persists outside a scope, so keep the lock until shutdown.
			self::$hold_until_shutdown = true;
		}
		if ( ! self::$rotation_writer && file_exists( self::rotation_journal_path() ) ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain-text message returned through REST; escaped where it is rendered.
			throw new \RuntimeException( __( 'Encryption key rotation needs recovery. Retry the rotation before changing encrypted data.', 'sitefort' ) );
		}
		if ( $refresh && ! $already_locked && ( file_exists( self::get_key_file_path() ) || null !== self::get_configured_constant_key() ) ) {
			// An older request may have waited while another process rotated.
			self::$cache = self::read_persisted_key();
		}
	}

	/**
	 * Hold the write lock only while $callback encrypts and persists.
	 *
	 * @throws \RuntimeException When the lock is unavailable or rotation needs recovery.
	 */
	public static function encryption_scope( callable $callback ) {
		self::$scope_depth++;
		try {
			self::prepare_for_encryption();
			return $callback();
		} finally {
			self::$scope_depth--;
			if ( 0 === self::$scope_depth && ! self::$hold_until_shutdown && ! self::$rotation_writer ) {
				self::release_write_lock();
			}
		}
	}

	public static function acquire_write_lock(): void {
		global $wpdb;
		if ( self::$write_lock !== null ) {
			self::assert_write_lock();
			return;
		}
		// Replica-routing drop-ins (HyperDB, LudicrousDB) must keep the lock and its checks on one connection.
		if ( method_exists( $wpdb, 'send_reads_to_masters' ) ) {
			$wpdb->send_reads_to_masters();
		}

		$name = 'sitefort_key_' . substr( hash( 'sha256', ( defined( 'DB_NAME' ) ? DB_NAME : '' ) . '|' . $wpdb->base_prefix ), 0, 48 );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Installation-wide connection-owned lock; never reclaimed by expiry.
		$locked = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 2)', $name ) );
		if ( (string) $locked !== '1' ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain-text message returned through REST; escaped where it is rendered.
			throw new \RuntimeException( __( 'Encrypted data is being updated. Please try again in a moment.', 'sitefort' ) );
		}
		self::$write_lock = $name;
		if ( ! self::$shutdown_registered ) {
			self::$shutdown_registered = true;
			register_shutdown_function( [ self::class, 'release_write_lock' ] );
		}
	}

	public static function assert_write_lock(): void {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Detect reconnects before another key/data write.
		$owned = self::$write_lock !== null ? $wpdb->get_var( $wpdb->prepare( 'SELECT IS_USED_LOCK(%s) = CONNECTION_ID()', self::$write_lock ) ) : null;
		if ( (string) $owned !== '1' ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain-text message returned through REST; escaped where it is rendered.
			throw new \RuntimeException( __( 'The encryption write lock was lost. Please retry after checking database connectivity.', 'sitefort' ) );
		}
	}

	public static function release_write_lock(): void {
		if ( self::$write_lock === null ) {
			return;
		}
		global $wpdb;
		$name = self::$write_lock;
		self::$write_lock = null;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- RELEASE_LOCK cannot delete another connection's lock.
		$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $name ) );
	}

	public static function begin_rotation(): void {
		if ( self::$rotation_writer ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain-text message returned through REST; escaped where it is rendered.
			throw new \RuntimeException( __( 'A key rotation is already in progress.', 'sitefort' ) );
		}
		self::acquire_write_lock();
		self::$hold_until_shutdown = true;
		if ( ! file_exists( self::rotation_journal_path() ) ) {
			self::$cache = self::read_persisted_key();
		}
		self::$rotation_writer = true;
	}

	public static function end_rotation(): void {
		self::$rotation_writer = false;
		// Keep the session lock through shutdown: later hooks may still persist
		// ciphertext generated by this request.
	}

	/** Read the on-disk key, including a constant changed after this request booted. */
	public static function read_persisted_key(): string {
		if ( null === self::get_configured_constant_key() ) {
			return self::load_from_file( self::get_key_file_path() );
		}
		$path = self::resolve_wp_config_path();
		$content = is_string( $path ) ? self::read_file_contents( $path ) : false;
		if ( is_string( $content ) && preg_match( '/define\s*\(\s*[\'\"]SITEFORT_MASTER_KEY[\'\"]\s*,\s*[\'\"]([A-Za-z0-9+\/=]+)[\'\"]\s*\)/', $content, $matches ) ) {
			$key = base64_decode( $matches[1], true );
			if ( is_string( $key ) && strlen( $key ) === self::KEY_BYTES ) {
				return $key;
			}
		}
		// Constants supplied by a host/environment are valid for encryption even
		// when wp-config.php has no literal define that the rotation tool can edit.
		$configured = self::get_configured_constant_key();
		$key = base64_decode( $configured['value'], true );
		if ( is_string( $key ) && strlen( $key ) === self::KEY_BYTES ) {
			return $key;
		}
		// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain-text message returned through REST; escaped where it is rendered.
		throw new \RuntimeException( __( 'The persisted encryption key could not be verified.', 'sitefort' ) );
	}

	/** @return true|\WP_Error */
	public static function write_rotation_backup( string $key ) {
		self::assert_write_lock();
		return self::write_key_file_payload( self::rotation_backup_path(), $key, 'Rotation recovery', true );
	}

	/** @return array<string,string>|null */
	public static function read_rotation_journal(): ?array {
		$path = self::rotation_journal_path();
		if ( ! file_exists( $path ) ) {
			return null;
		}
		$raw = self::read_file_contents( $path );
		$data = is_string( $raw ) && GuardedDataFile::has_guard_prefix( $raw ) ? json_decode( GuardedDataFile::strip_guard( $raw ), true ) : null;
		if ( ! is_array( $data ) || ! isset( $data['old_hash'], $data['new_hash'], $data['commit'], $data['source'] )
			|| ! is_string( $data['old_hash'] ) || ! is_string( $data['new_hash'] ) || ! is_string( $data['commit'] ) || ! is_string( $data['source'] )
			|| ! preg_match( '/^[a-f0-9]{64}$/D', $data['old_hash'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $data['new_hash'] )
			|| ! preg_match( '/^[a-f0-9]{64}$/D', $data['commit'] ) || ! in_array( $data['source'], [ 'file', 'constant' ], true ) ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain-text message returned through REST; escaped where it is rendered.
			throw new \RuntimeException( __( 'The encryption rotation recovery record is invalid. Preserve its backup files for recovery.', 'sitefort' ) );
		}
		return $data;
	}

	/** Fresh read bypasses WordPress/persistent caches and sees only committed state. */
	public static function rotation_was_committed( array $journal ): bool {
		global $wpdb;
		$table = (string) InstallationScope::options_table();
		if ( ! preg_match( '/^[A-Za-z0-9_]{1,64}$/D', $table ) ) {
			throw new \RuntimeException( 'Invalid encryption recovery table.' );
		}
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Identifier validated above; value bound; recovery must bypass caches.
		$value = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM `{$table}` WHERE option_name = %s", self::ROTATION_COMMIT_OPTION ) );
		if ( $wpdb->last_error !== '' ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain-text message returned through REST; escaped where it is rendered.
			throw new \RuntimeException( __( 'The database could not verify encryption rotation. Retry after restoring database connectivity.', 'sitefort' ) );
		}
		return is_string( $value ) && hash_equals( $journal['commit'], $value );
	}

	/**
	 * While a journal exists, database commit state selects the matching key.
	 * A crash between filesystem replacement and COMMIT must not lock users out.
	 */
	public static function get_rotation_recovery_key(): string {
		$journal = self::read_rotation_journal();
		$expected = self::rotation_was_committed( $journal ) ? $journal['new_hash'] : $journal['old_hash'];
		try {
			$key = self::read_persisted_key();
			if ( hash_equals( $expected, hash( 'sha256', $key ) ) ) {
				return $key;
			}
		} catch ( \RuntimeException $exception ) {
			// A verified recovery backup may still match the committed database.
		}
		$key = self::load_from_file( self::rotation_backup_path() );
		if ( ! hash_equals( $expected, hash( 'sha256', $key ) ) ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain-text message returned through REST; escaped where it is rendered.
			throw new \RuntimeException( __( 'No encryption key matches the rotation recovery record. Preserve the backups and restore the matching key.', 'sitefort' ) );
		}
		return $key;
	}

	/**
	 * Key source identifier for diagnostics.
	 *
	 * @return string 'constant' or 'file'.
	 */
	public static function get_source(): string {
		return null !== self::get_configured_constant_key() ? 'constant' : 'file';
	}

	/**
	 * Whether activation can persist its initial key material without prompting
	 * for filesystem credentials.
	 */
	public static function can_complete_activation_without_credentials(): bool {
		if ( null !== self::get_configured_constant_key() || file_exists( self::get_key_file_path() ) ) {
			return true;
		}

		return self::can_directly_write_key_directory()
			|| self::can_directly_write_wp_config();
	}

	/**
	 * Whether the active key store can be rewritten without prompting for
	 * filesystem credentials.
	 */
	public static function can_mutate_key_store_without_credentials(): bool {
		if ( null !== self::get_configured_constant_key() ) {
			return self::can_directly_write_wp_config();
		}

		return self::can_directly_write_key_directory();
	}

	/**
	 * Whether a destructive "generate fresh key" operation can run without
	 * prompting for filesystem credentials.
	 */
	public static function can_generate_fresh_key_without_credentials(): bool {
		if ( null !== self::get_configured_constant_key() ) {
			return self::can_directly_write_wp_config();
		}

		$key_path = self::get_key_file_path();
		if ( file_exists( $key_path ) ) {
			return self::can_directly_write_key_directory();
		}

		return self::can_directly_write_key_directory()
			|| self::can_directly_write_wp_config();
	}

	/**
	 * Delete a path through the shared verified filesystem mutation layer.
	 */
	public static function delete_path( string $path ): bool {
		return FilesystemMutation::delete_path( $path );
	}

	/**
	 * Copy a file through the shared verified filesystem mutation layer.
	 */
	public static function copy_path( string $source, string $destination, ?int $mode = null ): bool {
		return FilesystemMutation::copy_path( $source, $destination, $mode );
	}

	/**
	 * Load the master key from the key file using file_get_contents + regex.
	 *
	 * @param string $path Absolute file path.
	 * @return string Raw 32-byte key.
	 * @throws \RuntimeException If the file is corrupt or unreadable.
	 */
	private static function load_from_file( string $path ): string {
		$content = self::read_file_contents( $path );
		if ( $content !== false && preg_match( "/return\s+'([A-Za-z0-9+\/=]+)'/", $content, $matches ) ) {
			$key = base64_decode( $matches[1], true );
			if ( false !== $key && strlen( $key ) === self::KEY_BYTES ) {
				self::$cache = $key;
				return $key;
			}
		}
		// Two possible causes: the file is not readable by the PHP process (ownership /
		// open_basedir mismatch), or the content is genuinely corrupt.
		$readable = ( $content !== false );
		self::$last_error = [
			'code'    => $readable ? 'key_corrupt' : 'key_unreadable',
			'path'    => $path,
				'message' => $readable
					? sprintf( /* translators: %1$s: encryption key file path. */ __('Key file is corrupt or contains invalid data: %1$s', 'sitefort'), $path)
					: sprintf( /* translators: %1$s: encryption key file path. */ __('Key file exists but could not be read: %1$s', 'sitefort'), $path)
					. '. Check file ownership/permissions, or set define( \'SITEFORT_MASTER_KEY\', \'<base64-key>\' ) in wp-config.php.',
		];
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal control flow, not rendered HTML output.
		throw new \RuntimeException( self::$last_error['message'] );
	}

	/**
	 * Create the master key using the local key file first, then fall back to
	 * persisting SITEFORT_MASTER_KEY in wp-config.php on hosts where file-backed
	 * secret storage is incompatible with the PHP worker model.
	 *
	 * @throws \RuntimeException When neither persistence strategy succeeds.
	 */
	private static function create_key_with_host_fallback( string $path ): string {
		$key         = random_bytes( self::KEY_BYTES );
		$file_result = self::write_key_file_payload( $path, $key, 'Generated', true );

		if ( true === $file_result ) {
			return $key;
		}

		if ( is_wp_error( $file_result ) && $file_result->get_error_code() === 'key_file_exists' && file_exists( $path ) ) {
			return self::load_from_file( $path );
		}

		$config_result = self::persist_key_to_wp_config( $key, false, false );
		if ( ! is_wp_error( $config_result ) ) {
			return $key;
		}

		$file_message   = $file_result instanceof \WP_Error ? $file_result->get_error_message() : __( 'Unknown key-file write failure.', 'sitefort' );
		$config_message = $config_result->get_error_message();
		self::$last_error = [
			'code'    => 'key_write_failed',
			'path'    => $path,
			'message' => sprintf(
				/* translators: 1: key file error, 2: wp-config.php error. */ __('Cannot persist the SiteFort encryption key locally. File mode failed: %1$s Fallback to wp-config.php also failed: %2$s', 'sitefort'),
				sanitize_text_field( $file_message ),
				sanitize_text_field( $config_message )
			),
		];

		// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain-text exception, not HTML output.
		// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Plain-text message returned through REST; escaped where it is rendered.
		throw new \RuntimeException( __( 'Cannot persist the SiteFort encryption key locally.', 'sitefort' ) );
	}

	/**
	 * Persist key bytes to the local key file.
	 *
	 * @param string $path             Absolute key-file path.
	 * @param string $key              Raw key bytes.
	 * @param string $action           Header label: Generated or Restored.
	 * @param bool   $exclusive_create Whether the target must not already exist.
	 * @return true|\WP_Error
	 */
	private static function write_key_file_payload( string $path, string $key, string $action, bool $exclusive_create ) {
		$dir = dirname( $path );
		if ( ! DataDirectoryProtection::ensure_runtime_root() ) {
			return new \WP_Error( 'key_dir_create_failed', sprintf( /* translators: %s: key directory path. */ __( 'Cannot create directory for key file: %s', 'sitefort' ), $dir ) );
		}

		$modes         = self::KEY_FILE_MODES;
		$b64           = base64_encode( $key );
		$content       = self::build_key_file_content( $b64, $action );
		$filesystem    = FilesystemMutation::get_filesystem();
		$can_write_raw = self::can_directly_write_key_directory();

		if ( $filesystem && ! $can_write_raw ) {
			return self::write_key_file_via_filesystem( $filesystem, $path, $content, $modes, $exclusive_create );
		}

		$applied_mode = null;

		if ( $exclusive_create ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive-create mode preserves atomic first-write semantics for the master key file.
			$handle = @fopen( $path, 'x' );
			if ( $handle === false ) {
				if ( file_exists( $path ) ) {
					return new \WP_Error( 'key_file_exists', __( 'Key file already exists.', 'sitefort' ) );
				}

				return new \WP_Error(
					'key_file_create_failed',
					sprintf(
						/* translators: 1: key file path, 2: parent directory path. Keep SITEFORT_MASTER_KEY and wp-config.php unchanged. */ __('Cannot create key file at %1$s. Check that the web server user has write permission on %2$s, or use SITEFORT_MASTER_KEY in wp-config.php.', 'sitefort'),
						$path,
						$dir
					)
				);
			}

			$file_modes = self::key_file_modes_for_path( $path, $dir );

			foreach ( $file_modes as $candidate_mode ) {
				if ( self::harden_key_file_permissions( $path, $candidate_mode )
					&& false !== self::read_file_contents( $path ) ) {
					$applied_mode = $candidate_mode;
					break;
				}
			}

			if ( ! is_int( $applied_mode ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
				fclose( $handle );
				wp_delete_file( $path );

				return new \WP_Error(
					'key_permissions_failed',
					sprintf(
						/* translators: %s: encryption key file path. */ __('Cannot apply a readable secure permission profile to key file at %s before writing secret data.', 'sitefort'),
						$path
					)
				);
			}

			$written = FilesystemMutation::write_all( $handle, $content );
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closes the exclusive-create handle after master-key write.
			fclose( $handle );

			if ( ! $written ) {
				wp_delete_file( $path );

				return new \WP_Error(
					'key_write_failed',
					sprintf( /* translators: %s: encryption key file path. */ __('Failed to write the key file at %s.', 'sitefort'), $path )
				);
			}
		} else {
			$tmp_path = $path . '.tmp.' . self::random_suffix();
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive-create temp file prevents clobbering concurrent key restoration writes.
			$handle = @fopen( $tmp_path, 'x' );
			if ( false === $handle ) {
				return new \WP_Error( 'key_temp_create_failed', __( 'Could not create temporary key file. Check directory permissions.', 'sitefort' ) );
			}

			$file_modes = self::key_file_modes_for_path( $tmp_path, $dir );

			foreach ( $file_modes as $candidate_mode ) {
				if ( self::harden_key_file_permissions( $tmp_path, $candidate_mode )
					&& false !== self::read_file_contents( $tmp_path ) ) {
					$applied_mode = $candidate_mode;
					break;
				}
			}

			if ( ! is_int( $applied_mode ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
				fclose( $handle );
				wp_delete_file( $tmp_path );

				return new \WP_Error( 'key_permissions_failed', __( 'Could not apply a readable secure permission profile before writing key file.', 'sitefort' ) );
			}

			$written = FilesystemMutation::write_all( $handle, $content );
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closes the temporary key-file handle after write.
			fclose( $handle );
			if ( ! $written ) {
				wp_delete_file( $tmp_path );

				return new \WP_Error( 'key_write_failed', __( 'Could not write key file. Check available disk space.', 'sitefort' ) );
			}

			if ( ! self::move_file( $tmp_path, $path ) ) {
				wp_delete_file( $tmp_path );

				return new \WP_Error( 'key_finalize_failed', __( 'Could not finalize key file. Check directory permissions.', 'sitefort' ) );
			}
		}

		if ( ! self::verify_written_contents( $path, $content ) ) {
			wp_delete_file( $path );

			return new \WP_Error( 'key_verify_failed', __( 'Key file write verification failed.', 'sitefort' ) );
		}

		if ( is_int( $applied_mode ) ) {
			self::set_file_permissions( $path, $applied_mode );
		}

		return true;
	}

	/**
	 * Harden a key-file placeholder before writing key material.
	 */
	private static function harden_key_file_permissions( string $path, int $mode ): bool {
		self::set_file_permissions( $path, $mode );
		clearstatcache( true, $path );

		$perms = @fileperms( $path );
		if ( false === $perms ) {
			return false;
		}

		$effective = $perms & 0777;

		return ( $effective & 0600 ) === 0600
			&& ( $effective & 0111 ) === 0
			&& ( $effective & 0002 ) === 0
			&& ( ( $effective | $mode ) === $mode );
	}

	/**
	 * Build the PHP key file content string.
	 *
	 * @param string $b64    Base64-encoded key.
	 * @param string $action 'Generated' or 'Restored' (appears in the file header comment).
	 * @return string
	 */
	private static function build_key_file_content( string $b64, string $action ): string {
			return implode(
				"\n",
				[
					'<?php',
					'/**',
					' * SiteFort Encryption Key',
					' *',
					' * WARNING: DO NOT MODIFY OR DELETE THIS FILE.',
					' *',
					' * This file contains the master encryption key used by the SiteFort security',
					' * plugin. All cloud credentials and sensitive data stored by the plugin are',
					' * encrypted with a key derived from this value.',
					' *',
					' * If this file is deleted or modified:',
					' *  - Stored credentials will become unreadable and must be recovered.',
					' *  - Scheduled scans will stop working until the issue is resolved.',
					' *  - You will be prompted to recover or regenerate via the SiteFort admin panel.',
					' *',
					' * If you need to migrate this site, copy this file along with your WordPress files.',
					' * For container or managed-hosting deployments, you may set the',
					' * SITEFORT_MASTER_KEY constant in wp-config.php instead.',
					' *',
					' * ' . $action . ' by SiteFort. Do not edit.',
					' */',
					"if ( ! defined( 'ABSPATH' ) ) { exit; }",
					"return '{$b64}';",
					'',
				]
			);
		}

	/** @return int[] */
	private static function key_file_modes_for_path( string $path, string $dir ): array {
		$identity = self::runtime_owner_identity( $dir );
		if ( ! self::cli_identity_differs( $identity ) || ! is_array( $identity ) ) {
			return self::KEY_FILE_MODES;
		}

		self::align_path_with_runtime( $path, $identity );
		$stat = @stat( $path );
		if ( is_array( $stat ) && (int) $stat['uid'] === $identity['uid'] ) {
			return self::KEY_FILE_MODES;
		}

		if ( ! is_array( $stat ) || (int) $stat['gid'] !== $identity['gid'] ) {
			return [];
		}

		return [ 0640, 0600 ];
	}

	/** @param array{uid:int,gid:int}|null $identity */
	private static function cli_identity_differs( ?array $identity ): bool {
		if ( ! is_array( $identity ) || ! defined( 'WP_CLI' ) || ! WP_CLI ) {
			return false;
		}

		return ! function_exists( 'posix_geteuid' ) || $identity['uid'] !== (int) posix_geteuid();
	}

	/** @param array{uid:int,gid:int} $identity */
	private static function align_path_with_runtime( string $path, array $identity ): void {
		if ( function_exists( 'chown' ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chown -- Keeps CLI-created files readable by PHP-FPM.
			@chown( $path, $identity['uid'] );
		}
		if ( function_exists( 'chgrp' ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chgrp -- Keeps CLI-created files readable by PHP-FPM.
			@chgrp( $path, $identity['gid'] );
		}
		clearstatcache( true, $path );
	}

	/**
	 * @return array{uid:int,gid:int}|null
	 */
	private static function runtime_owner_identity( string $dir ): ?array {
		$paths = [
			rtrim( $dir, '/' ) . '/waf-config.php',
			rtrim( $dir, '/' ) . '/bootstrap.php',
			rtrim( $dir, '/' ) . '/index.php',
			rtrim( $dir, '/' ),
			dirname( rtrim( $dir, '/' ) ),
		];

		$fallback = null;
		$current_uid = defined( 'WP_CLI' ) && WP_CLI && function_exists( 'posix_geteuid' )
			? (int) posix_geteuid()
			: null;

		foreach ( $paths as $path ) {
			$stat = @stat( $path );
			if ( ! is_array( $stat ) || ! isset( $stat['uid'], $stat['gid'] ) ) {
				continue;
			}

			$identity = [
				'uid' => (int) $stat['uid'],
				'gid' => (int) $stat['gid'],
			];
			$fallback = $fallback ?? $identity;

			if ( null !== $current_uid && $identity['uid'] !== $current_uid ) {
				return $identity;
			}
		}

		return $fallback;
	}

	/**
	 * Whether the key directory can be written directly by PHP.
	 */
	private static function can_directly_write_key_directory(): bool {
		return self::can_directly_write_directory( dirname( self::get_key_file_path() ) );
	}

	/**
	 * Whether a directory can be created or updated directly by PHP.
	 */
	private static function can_directly_write_directory( string $dir ): bool {
		$current = $dir;
		while ( $current !== '' && $current !== '.' && $current !== dirname( $current ) ) {
			if ( is_dir( $current ) ) {
				return wp_is_writable( $current );
			}

			$current = dirname( $current );
		}

		return is_dir( $current ) && wp_is_writable( $current );
	}

	/**
	 * Write the key file using an initialized WP_Filesystem adapter.
	 *
	 * This path is used when direct local writes are not available but the site
	 * admin supplied WordPress filesystem credentials.
	 *
	 * @param \WP_Filesystem_Base $filesystem       Initialized filesystem adapter.
	 * @param string              $path             Absolute key-file path.
	 * @param string              $content          File contents.
	 * @param int[]               $modes            Candidate file modes.
	 * @param bool                $exclusive_create Whether the target must not already exist.
	 * @return true|\WP_Error
	 */
	private static function write_key_file_via_filesystem( \WP_Filesystem_Base $filesystem, string $path, string $content, array $modes, bool $exclusive_create ) {
		$dir = dirname( $path );

		try {
			if ( ! $filesystem->is_dir( $dir ) && ! $filesystem->mkdir( $dir, DataDirectoryProtection::get_runtime_root_mode(), true ) ) {
					return new \WP_Error( 'key_dir_create_failed', sprintf( /* translators: %s: key directory path. */ __( 'Cannot create directory for key file: %s', 'sitefort' ), $dir ) );
			}

			if ( $exclusive_create && $filesystem->exists( $path ) ) {
				return new \WP_Error( 'key_file_exists', __( 'Key file already exists.', 'sitefort' ) );
			}

			$temp_path    = $path . '.tmp.' . self::random_suffix();
			$applied_mode = null;

			foreach ( $modes as $candidate_mode ) {
				if ( $filesystem->put_contents( $temp_path, $content, $candidate_mode ) ) {
					$read_back = $filesystem->get_contents( $temp_path );
					if ( is_string( $read_back ) && $read_back === $content ) {
						$applied_mode = $candidate_mode;
						break;
					}
				}

				if ( $filesystem->exists( $temp_path ) ) {
					$filesystem->delete( $temp_path, false );
				}
			}

			if ( ! is_int( $applied_mode ) ) {
				return new \WP_Error( 'key_write_failed', __( 'Could not write the key file through the configured WordPress filesystem transport.', 'sitefort' ) );
			}

			if ( $exclusive_create && $filesystem->exists( $path ) ) {
				$filesystem->delete( $temp_path, false );
				return new \WP_Error( 'key_file_exists', __( 'Key file already exists.', 'sitefort' ) );
			}

			if ( ! self::move_file( $temp_path, $path ) ) {
				if ( $filesystem->exists( $temp_path ) ) {
					$filesystem->delete( $temp_path, false );
				}

				return new \WP_Error( 'key_finalize_failed', __( 'Could not finalize key file. Check directory permissions.', 'sitefort' ) );
			}

			if ( ! self::verify_written_contents( $path, $content ) ) {
				self::delete_path( $path );
				return new \WP_Error( 'key_verify_failed', __( 'Key file write verification failed.', 'sitefort' ) );
			}

			self::set_file_permissions( $path, $applied_mode );
		} catch ( \Throwable $exception ) {
			return new \WP_Error( 'key_write_failed', __( 'The configured WordPress filesystem transport failed during the key file write.', 'sitefort' ) );
		}

		return true;
	}

	/**
	 * Persist a known key locally for backup restoration.
	 *
	 * File-backed sites update the local key file. Constant-backed sites update
	 * the SITEFORT_MASTER_KEY value in wp-config.php instead.
	 *
	 * @param string $key Raw 32-byte key.
	 * @return true|\WP_Error True on success, WP_Error on failure.
	 */
	public static function write_key_file( string $key ) {
		try {
			// Restoration must also work when the previous key is unreadable.
			self::prepare_for_encryption( false );
		} catch ( \RuntimeException $exception ) {
			return new \WP_Error( 'encryption_write_busy', $exception->getMessage(), [ 'status' => 409 ] );
		}
		if ( strlen( $key ) !== self::KEY_BYTES ) {
			return new \WP_Error( 'invalid_key', sprintf( /* translators: %d: required key length in bytes. */ __( 'Key must be exactly %d bytes.', 'sitefort' ), self::KEY_BYTES ) );
		}

		if ( null !== self::get_configured_constant_key() ) {
			$result = self::persist_key_to_wp_config( $key, true, false );
			if ( is_wp_error( $result ) ) {
				return $result;
			}

			self::$cache      = $key;
			self::$last_error = null;

			return true;
		}

		$path    = self::get_key_file_path();
		$result = self::write_key_file_payload( $path, $key, 'Restored', false );
		if ( is_wp_error( $result ) ) {
			return $result;
		}

		self::$cache      = $key;
		self::$last_error = null;

		return true;
	}

	/**
	 * Persist SITEFORT_MASTER_KEY into wp-config.php.
	 *
	 * @param string $key                       Raw key bytes.
	 * @param bool   $require_existing_constant Whether the define must already exist.
	 * @param bool   $keep_backup               Whether to preserve the backup path for rollback.
	 * @return array{path:string,backup_path:?string,permissions:?int}|\WP_Error
	 */
	public static function persist_key_to_wp_config( string $key, bool $require_existing_constant = false, bool $keep_backup = false ) {
		if ( strlen( $key ) !== self::KEY_BYTES ) {
			return new \WP_Error( 'invalid_key', sprintf( /* translators: %d: required key length in bytes. */ __( 'Key must be exactly %d bytes.', 'sitefort' ), self::KEY_BYTES ) );
		}

		if ( ! self::can_write_to_wp_config() ) {
			return new \WP_Error(
				'writes_disabled',
				__( 'Write to Files is disabled in SiteFort Settings. Enable it to update SITEFORT_MASTER_KEY automatically, or update wp-config.php manually.', 'sitefort' )
			);
		}

		$wp_config = self::resolve_wp_config_path();
		if ( ! is_string( $wp_config ) || $wp_config === '' || ! file_exists( $wp_config ) ) {
			return new \WP_Error( 'config_not_found', __( 'Could not locate wp-config.php in ABSPATH or one directory above.', 'sitefort' ) );
		}

		$dir          = dirname( $wp_config );
		$file_writable = wp_is_writable( $wp_config );
		$dir_writable  = is_dir( $dir ) && wp_is_writable( $dir );
		$filesystem    = FilesystemMutation::get_filesystem();

		if ( ! $dir_writable && ! $file_writable && ! $filesystem ) {
			return new \WP_Error(
				'config_not_writable',
				__( 'wp-config.php is not writable, and its parent directory is not writable for atomic replacement.', 'sitefort' )
			);
		}

		$current = self::read_file_contents( $wp_config );
		if ( ! is_string( $current ) ) {
			return new \WP_Error( 'config_read_failed', __( 'Could not read wp-config.php.', 'sitefort' ) );
		}

		$updated = self::upsert_key_constant_in_config( $current, base64_encode( $key ), $require_existing_constant );
		if ( ! is_string( $updated ) ) {
			return new \WP_Error(
				$require_existing_constant ? 'constant_not_found' : 'config_compose_failed',
				$require_existing_constant
						? __('Could not locate SITEFORT_MASTER_KEY define in wp-config.php.', 'sitefort')
					: __('Could not safely inject SITEFORT_MASTER_KEY into wp-config.php.', 'sitefort')
			);
		}

		if ( $updated === $current ) {
			return [
				'path'        => $wp_config,
				'backup_path' => null,
				'permissions' => is_int( @fileperms( $wp_config ) ) ? ( @fileperms( $wp_config ) & 0777 ) : null,
			];
		}

		$backup = $wp_config . '.sitefort-key-backup-' . self::random_suffix() . '.php';
		if ( ! self::copy_path( $wp_config, $backup, 0600 ) ) {
			return new \WP_Error( 'config_backup_failed', __( 'Could not create backup of wp-config.php.', 'sitefort' ) );
		}

		$original_perms = @fileperms( $wp_config );
		$original_mode  = is_int( $original_perms ) ? ( $original_perms & 0777 ) : null;
		$write_result   = $filesystem && ! $dir_writable && ! $file_writable
			? self::write_existing_file_via_filesystem( $filesystem, $wp_config, $updated, $original_mode, true )
			: ( $dir_writable
				? self::atomic_replace_existing_file( $wp_config, $updated, $original_mode )
				: self::direct_write_existing_file( $wp_config, $updated, $original_mode ) );

		if ( is_wp_error( $write_result ) ) {
			if ( ! self::restore_backup_file( $backup, $wp_config, $original_mode ) ) {
				return new \WP_Error(
					'config_restore_failed',
					$write_result->get_error_message() . ' wp-config.php backup could not be restored automatically; backup preserved at ' . basename( $backup ) . '.'
				);
			}

			wp_delete_file( $backup );

			return $write_result;
		}

		if ( ! self::verify_written_contents( $wp_config, $updated ) ) {
			if ( ! self::restore_backup_file( $backup, $wp_config, $original_mode ) ) {
				return new \WP_Error(
					'config_verify_restore_failed',
					__( 'Post-write verification for wp-config.php failed, and the backup could not be restored automatically.', 'sitefort' )
				);
			}

			wp_delete_file( $backup );

			return new \WP_Error( 'config_verify_failed', __( 'Post-write verification for wp-config.php failed. The original file was restored.', 'sitefort' ) );
		}

		if ( is_int( $original_mode ) ) {
			self::set_file_permissions( $wp_config, $original_mode );
		}

		if ( ! $keep_backup ) {
			wp_delete_file( $backup );
		}

		return [
			'path'        => $wp_config,
			'backup_path' => $keep_backup ? $backup : null,
			'permissions' => $original_mode,
		];
	}

	/**
	 * Replace or inject SITEFORT_MASTER_KEY in wp-config.php contents.
	 *
	 * @return string|null
	 */
	private static function upsert_key_constant_in_config( string $content, string $b64, bool $require_existing_constant ): ?string {
		$define = "define('SITEFORT_MASTER_KEY', '" . $b64 . "');";
		$pattern = "/define\s*\(\s*['\"]SITEFORT_MASTER_KEY['\"]\s*,\s*['\"][^'\"]*['\"]\s*\)\s*;/";
		$updated = preg_replace( $pattern, $define, $content, 1, $count );

		if ( null === $updated ) {
			return null;
		}

		if ( $count > 0 ) {
			return $updated;
		}

		if ( $require_existing_constant ) {
			return null;
		}

		$comment_pattern = "/^[ \t]*\/\*\s*That's all, stop editing!.*$/mi";
		$updated = preg_replace( $comment_pattern, $define . "\n\n$0", $content, 1, $comment_count );
		if ( is_string( $updated ) && $comment_count > 0 ) {
			return $updated;
		}

		$settings_pattern = "/^[ \t]*require(?:_once)?\s*\(\s*ABSPATH\s*\.\s*['\"]wp-settings\.php['\"]\s*\)\s*;\s*$/mi";
		$updated = preg_replace( $settings_pattern, $define . "\n\n$0", $content, 1, $settings_count );
		if ( is_string( $updated ) && $settings_count > 0 ) {
			return $updated;
		}

		return rtrim( $content ) . "\n\n" . $define . "\n";
	}

	/**
	 * Atomically replace an existing file via temp file + move.
	 *
	 * @return true|\WP_Error
	 */
	private static function atomic_replace_existing_file( string $path, string $contents, ?int $mode ) {
		$dir = dirname( $path );
		$temp = tempnam( $dir, '.sitefort-' );
		if ( ! is_string( $temp ) || $temp === '' ) {
				$filesystem = FilesystemMutation::get_filesystem();
			if ( $filesystem ) {
				return self::write_existing_file_via_filesystem( $filesystem, $path, $contents, $mode, true );
			}

			return new \WP_Error( 'temp_file_failed', __( 'Could not create temporary file for atomic write.', 'sitefort' ) );
		}

		if ( is_int( $mode ) ) {
			self::set_file_permissions( $temp, $mode );
		}

		if ( ! self::write_bytes_to_file( $temp, $contents, $mode ) ) {
			wp_delete_file( $temp );
			return new \WP_Error( 'config_write_failed', __( 'Could not write updated file contents.', 'sitefort' ) );
		}

		if ( ! self::move_file( $temp, $path ) ) {
			wp_delete_file( $temp );
			return new \WP_Error( 'config_rename_failed', __( 'Atomic replacement of the file failed.', 'sitefort' ) );
		}

		return true;
	}

	/**
	 * Overwrite an existing file directly when the directory cannot be replaced atomically.
	 *
	 * @return true|\WP_Error
	 */
	private static function direct_write_existing_file( string $path, string $contents, ?int $mode ) {
		$filesystem = FilesystemMutation::get_filesystem();
		if ( $filesystem && ! wp_is_writable( $path ) ) {
			return self::write_existing_file_via_filesystem( $filesystem, $path, $contents, $mode, false );
		}

		return FilesystemMutation::with_temporary_file_permissions(
			$path,
			static function () use ( $path, $contents, $mode ) {
				if ( ! self::write_bytes_to_file( $path, $contents, $mode ) ) {
					return new \WP_Error( 'config_write_failed', __( 'Could not write updated file contents.', 'sitefort' ) );
				}

				return true;
			}
		);
	}

	/**
	 * Rewrite an existing file through a WP_Filesystem adapter.
	 *
	 * @return true|\WP_Error
	 */
	private static function write_existing_file_via_filesystem( \WP_Filesystem_Base $filesystem, string $path, string $contents, ?int $mode, bool $prefer_atomic ) {
		$target_mode = is_int( $mode ) && $mode > 0
			? $mode
			: ( defined( 'FS_CHMOD_FILE' ) ? (int) FS_CHMOD_FILE : 0644 );

		try {
			if ( $prefer_atomic ) {
				$temp_path = $path . '.tmp.' . self::random_suffix();
				if ( $filesystem->put_contents( $temp_path, $contents, $target_mode ) ) {
					if ( self::move_file( $temp_path, $path ) ) {
						return true;
					}

					if ( $filesystem->exists( $temp_path ) ) {
						$filesystem->delete( $temp_path, false );
					}
				}
			}

			if ( $filesystem->put_contents( $path, $contents, $target_mode ) ) {
				return true;
			}
		} catch ( \Throwable $exception ) {
			return new \WP_Error( 'config_write_failed', __( 'The configured WordPress filesystem transport failed during the write.', 'sitefort' ) );
		}

		return new \WP_Error( 'config_write_failed', __( 'Could not write updated file contents through the configured WordPress filesystem transport.', 'sitefort' ) );
	}

	private static function restore_backup_file( string $backup, string $destination, ?int $mode ): bool {
		if ( ! self::copy_path( $backup, $destination, $mode ) ) {
			return false;
		}

		return true;
	}

	/**
	 * @return string|false
	 */
	private static function read_file_contents( string $path ) {
		return FilesystemMutation::read_file_contents( $path );
	}

	private static function write_bytes_to_file( string $path, string $contents, ?int $mode = null ): bool {
		return FilesystemMutation::write_bytes_to_file( $path, $contents, $mode );
	}

	private static function verify_written_contents( string $path, string $expected ): bool {
		$read = self::read_file_contents( $path );
		return is_string( $read ) && $read === $expected;
	}

	private static function move_file( string $source, string $destination ): bool {
		return FilesystemMutation::move_path( $source, $destination );
	}

	private static function set_file_permissions( string $path, int $permissions ): bool {
		return FilesystemMutation::apply_file_permissions( $path, $permissions );
	}

	private static function can_write_to_wp_config(): bool {
		if ( class_exists( '\SiteFort\Modules\Tools\ConfigFilePolicy' ) ) {
			return \SiteFort\Modules\Tools\ConfigFilePolicy::can_write_to_files();
		}

		return true;
	}

	/**
	 * Whether wp-config.php can be updated directly without prompting for
	 * filesystem credentials.
	 */
	private static function can_directly_write_wp_config(): bool {
		if ( ! self::can_write_to_wp_config() ) {
			return false;
		}

		$wp_config = self::resolve_wp_config_path();
		if ( ! is_string( $wp_config ) || $wp_config === '' || ! file_exists( $wp_config ) ) {
			return false;
		}

		$dir = dirname( $wp_config );

		return wp_is_writable( $wp_config ) || ( is_dir( $dir ) && wp_is_writable( $dir ) );
	}

	/**
	 * @return string|false
	 */
	private static function resolve_wp_config_path() {
		if ( class_exists( '\SiteFort\Modules\Tools\ConfigFilePolicy' ) ) {
			return \SiteFort\Modules\Tools\ConfigFilePolicy::get_wp_config_path();
		}

		$candidates = [ ABSPATH . 'wp-config.php' ];
		$parent     = dirname( ABSPATH ) . '/wp-config.php';
		if ( ! file_exists( dirname( ABSPATH ) . '/wp-settings.php' ) ) {
			$candidates[] = $parent;
		}

		foreach ( $candidates as $candidate ) {
			if ( file_exists( $candidate ) ) {
				return $candidate;
			}
		}

		return false;
	}

	private static function random_suffix(): string {
		try {
			return bin2hex( random_bytes( 8 ) );
		} catch ( \Throwable $exception ) {
			return wp_generate_password( 16, false, false );
		}
	}
}
