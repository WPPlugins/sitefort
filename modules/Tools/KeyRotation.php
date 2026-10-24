<?php

declare(strict_types=1);

namespace SiteFort\Modules\Tools;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Includes\FilesystemMutation;
use SiteFort\Includes\GuardedDataFile;
use SiteFort\Includes\MasterKey;
use SiteFort\Includes\SecretManager;
use SiteFort\Modules\Cloud\Service\CloudSettings;
use SiteFort\Modules\Cloud\Service\KeyBackupService;
use SiteFort\Modules\Scanner\Queue\ScanQueue;
use SiteFort\Modules\TwoFactor\TOTPProvider;
use SiteFort\Includes\InstallationScope;

/** Transactional installation rotation with durable filesystem/DB recovery. */
class KeyRotation {
	private const MAX_ROWS = 10000;
	private const MAX_BYTES = 16777216;
	private bool $transaction = false;
	private array $option_names = [];
	private string $failure_code = 'key_rotation_failed';

	/** @return array<string,mixed>|\WP_Error */
	public function rotate() {
		$journal_path = MasterKey::rotation_journal_path();
		$backup_path = MasterKey::rotation_backup_path();
		$legacy_backup = MasterKey::get_key_file_path() . '.bak';
		if ( ( file_exists( $backup_path ) || file_exists( $legacy_backup ) ) && ! file_exists( $journal_path ) ) {
			return new \WP_Error( 'previous_rotation_incomplete', sprintf(
				/* translators: %s: literal recovery backup filename. */
				__( 'An earlier encryption key backup needs review. Preserve %s and restore the matching key before retrying rotation.', 'sitefort' ), basename( file_exists( $legacy_backup ) ? $legacy_backup : $backup_path )
			) );
		}
		if ( is_multisite() && ! InstallationScope::is_network_installation() ) {
			return new \WP_Error( 'rotation_multisite_unsupported', __( 'Encryption key rotation is unavailable on multisite until every site and shared encrypted file can be migrated safely.', 'sitefort' ) );
		}
		$began = false;
		try {
			MasterKey::begin_rotation();
			$began = true;
			$journal = MasterKey::read_rotation_journal();
			if ( $journal !== null ) {
				$committed = $this->recover( $journal );
				$this->invalidate_caches();
				return $committed ? $this->completed( $journal['source'], true ) : [ 'source' => $journal['source'], 'recovered' => true, 'rotated' => false ];
			}
			$active = ScanQueue::get();
			if ( $active && in_array( $active['status'] ?? '', [ 'pending', 'running' ], true ) ) {
				return new \WP_Error( 'scan_active', __( 'Cannot rotate key while a scan is in progress. Please wait for the scan to complete.', 'sitefort' ) );
			}
			$this->assert_no_quarantine();
			$tables = $this->transaction_tables();
			$old_key = MasterKey::get();
			$new_key = random_bytes( 32 );
			$this->query( 'START TRANSACTION' );
			$this->transaction = true;
			$snapshot = $this->collect( $tables );
			$replacement = $this->encrypt_snapshot( $snapshot, $old_key, $new_key );
			MasterKey::set_override( $old_key );
			$backup = MasterKey::write_rotation_backup( $old_key );
			if ( is_wp_error( $backup ) ) {
				throw new \RuntimeException( $backup->get_error_message() );
			}
			$journal = [ 'old_hash' => hash( 'sha256', $old_key ), 'new_hash' => hash( 'sha256', $new_key ), 'commit' => bin2hex( random_bytes( 32 ) ), 'source' => MasterKey::get_source() ];
			$content = GuardedDataFile::header() . wp_json_encode( $journal );
			$written = FilesystemMutation::rewrite_existing_file( $journal_path, $content, 0600 );
			if ( is_wp_error( $written ) || ! FilesystemMutation::verify_written_contents( $journal_path, $content ) ) {
				throw new \RuntimeException( 'journal_unavailable' );
			}
			$this->persist_snapshot( $tables, $replacement );
			global $wpdb;
			$options = self::identifier( InstallationScope::options_table() );
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Validated table identifier; values prepared.
			$this->query( $wpdb->prepare( "INSERT INTO {$options} (option_name, option_value, autoload) VALUES (%s, %s, 'no') ON DUPLICATE KEY UPDATE option_value = VALUES(option_value)", MasterKey::ROTATION_COMMIT_OPTION, $journal['commit'] ) );
			MasterKey::assert_write_lock();
			$swap = MasterKey::write_key_file( $new_key );
			if ( is_wp_error( $swap ) || ! hash_equals( $new_key, MasterKey::read_persisted_key() ) ) {
				throw new \RuntimeException( 'key_write_failed' );
			}
			// A lost COMMIT response is reconciled against the durable marker.
			$this->query( 'COMMIT' );
			$this->transaction = false;
			$this->recover( $journal );
			$this->invalidate_caches();
			return $this->completed( $journal['source'], false );
		} catch ( \Throwable $exception ) {
			if ( ! $began ) {
				return new \WP_Error( 'rotation_in_progress', $exception->getMessage() );
			}
			try {
				if ( $this->transaction ) {
					$this->query( 'ROLLBACK' );
					$this->transaction = false;
				}
				$journal = MasterKey::read_rotation_journal();
				if ( $journal !== null ) {
					$committed = $this->recover( $journal );
					$this->invalidate_caches();
					if ( $committed ) {
						return $this->completed( $journal['source'], true );
					}
				} elseif ( $began && isset( $old_key ) ) {
					MasterKey::set_override( $old_key );
					// A backup without a journal is removable only when the
					// original key is still durably present.
					if ( hash_equals( $old_key, MasterKey::read_persisted_key() ) && file_exists( $backup_path ) && ! MasterKey::delete_path( $backup_path ) ) {
						throw new \RuntimeException( 'Recovery backup cleanup failed.' );
					}
				}
			} catch ( \Throwable $recovery_error ) {
				$this->invalidate_caches();
				return new \WP_Error( 'rotation_recovery_required', __( 'Encryption rotation could not finish recovery. The recovery files have been preserved. Restore database and filesystem access, then retry rotation to finish recovery.', 'sitefort' ) );
			}
			$this->invalidate_caches();
			return new \WP_Error( $this->failure_code, self::failure_message( $exception->getMessage() ) );
		} finally {
			if ( $began ) {
				MasterKey::end_rotation();
			}
		}
	}

	/** Reject dependent files rather than silently strand their recovery keys. */
	private function assert_no_quarantine(): void {
		$dir = WP_CONTENT_DIR . '/sitefort-data/quarantine';
		if ( ! file_exists( $dir ) ) {
			return;
		}
		if ( is_link( $dir ) || ! is_dir( $dir ) || ! is_readable( $dir ) ) {
			$this->failure_code = 'rotation_quarantine_retained';
			throw new \RuntimeException( 'quarantine_unverified' );
		}
		$seen = 0;
		$files = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $dir, \FilesystemIterator::SKIP_DOTS ), \RecursiveIteratorIterator::SELF_FIRST );
		foreach ( $files as $file ) {
			if ( ++$seen > self::MAX_ROWS || $file->isLink() || ( ! $file->isDir() && ! in_array( $file->getFilename(), [ '.htaccess', 'web.config', 'index.php', 'index.html' ], true ) ) ) {
				$this->failure_code = 'rotation_quarantine_retained';
				throw new \RuntimeException( 'quarantine_retained' );
			}
		}
	}

	/** Verify transaction-safe stores before changing any key; never run DDL. */
	private function transaction_tables(): array {
		global $wpdb;
		$tables = [];
		foreach ( [ 'options' => InstallationScope::options_table(), 'cloud' => InstallationScope::table_prefix() . 'sitefort_settings', '2fa' => InstallationScope::table_prefix() . 'sitefort_two_factor' ] as $kind => $table ) {
			self::identifier( $table );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- A transaction must cover every encrypted data store.
			$engine = $wpdb->get_var( $wpdb->prepare( 'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s', $table ) );
			$this->assert_read();
			if ( strtolower( (string) $engine ) !== 'innodb' ) {
				$this->failure_code = 'rotation_storage_unsupported';
				throw new \RuntimeException( 'transaction_tables_unavailable' );
			}
			$tables[ $kind ] = self::identifier( $table );
		}
		return $tables;
	}

	private function collect( array $tables ): array {
		global $wpdb;
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Identifiers validated; values prepared; lock ciphertext through COMMIT.
		$options = $wpdb->get_results( $wpdb->prepare( "SELECT option_name, option_value FROM {$tables['options']} WHERE option_name LIKE %s LIMIT 10001 FOR UPDATE", $wpdb->esc_like( SecretManager::OPTION_PREFIX ) . '%' ), ARRAY_A );
		$this->assert_read();
		$result = [ 'options' => $options, 'cloud' => null, '2fa' => [] ];
		if ( isset( $tables['cloud'] ) ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Lock singleton credential storage.
			$result['cloud'] = $wpdb->get_row( "SELECT cloud_settings FROM {$tables['cloud']} WHERE id = 1 FOR UPDATE", ARRAY_A );
			$this->assert_read();
		}
		if ( isset( $tables['2fa'] ) ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Inspect rather than perform a migration inside the transaction.
			$columns = $wpdb->get_col( "SHOW COLUMNS FROM {$tables['2fa']}" );
			$this->assert_read();
			$pending = in_array( 'pending_totp_secret', $columns, true ) ? ', pending_totp_secret' : '';
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Suffix is a fixed literal, not user input.
			$result['2fa'] = $wpdb->get_results( "SELECT user_id, totp_secret{$pending} FROM {$tables['2fa']} LIMIT 10001 FOR UPDATE", ARRAY_A );
			$this->assert_read();
		}
		$encoded = wp_json_encode( $result );
		if ( ! is_array( $options ) || count( $options ) > self::MAX_ROWS || count( $result['2fa'] ) > self::MAX_ROWS || ! is_string( $encoded ) || strlen( $encoded ) > self::MAX_BYTES ) {
			$this->failure_code = 'rotation_limit';
			throw new \RuntimeException( 'rotation_inventory_limit' );
		}
		$this->option_names = array_column( $options, 'option_name' );
		return $result;
	}

	private function encrypt_snapshot( array $snapshot, string $old_key, string $new_key ): array {
		foreach ( $snapshot['options'] as &$row ) {
			$row['option_value'] = $this->reencrypt( $row['option_value'], $row['option_name'], $old_key, $new_key );
		}
		unset( $row );
		if ( $snapshot['cloud'] !== null && ! empty( $snapshot['cloud']['cloud_settings'] ) ) {
			$cloud = json_decode( $snapshot['cloud']['cloud_settings'], true );
			if ( ! is_array( $cloud ) ) {
				throw new \RuntimeException( 'cloud_storage_invalid' );
			}
			foreach ( [ 'site_token_enc' => 'sitefort_cloud:site_token', 'site_secret_enc' => 'sitefort_cloud:site_secret' ] as $field => $context ) {
				if ( isset( $cloud[ $field ] ) && $cloud[ $field ] !== '' ) {
					$cloud[ $field ] = $this->reencrypt( $cloud[ $field ], $context, $old_key, $new_key );
				}
			}
			$snapshot['cloud']['cloud_settings'] = wp_json_encode( $cloud );
		}
		foreach ( $snapshot['2fa'] as &$row ) {
			foreach ( [ 'totp_secret', 'pending_totp_secret' ] as $field ) {
				if ( isset( $row[ $field ] ) && $row[ $field ] !== '' ) {
					$row[ $field ] = $this->reencrypt( $row[ $field ], TOTPProvider::SECRET_CONTEXT, $old_key, $new_key );
				}
			}
		}
		unset( $row );
		MasterKey::set_override( $old_key );
		return $snapshot;
	}

	private function reencrypt( string $ciphertext, string $context, string $old_key, string $new_key ): string {
		if ( $ciphertext === '' ) {
			return '';
		}
		MasterKey::set_override( $old_key );
		$plain = SecretManager::decrypt( $ciphertext, $context );
		if ( $plain === false ) {
			$this->failure_code = 'rotation_secret_invalid';
			throw new \RuntimeException( 'secret_decrypt_failed' );
		}
		MasterKey::set_override( $new_key );
		$encrypted = SecretManager::encrypt( $plain, $context );
		if ( SecretManager::decrypt( $encrypted, $context ) !== $plain ) {
			throw new \RuntimeException( 're_encryption_failed' );
		}
		return $encrypted;
	}

	private function persist_snapshot( array $tables, array $snapshot ): void {
		global $wpdb;
		foreach ( $snapshot['options'] as $row ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Validated table identifier; values prepared.
			$this->query( $wpdb->prepare( "UPDATE {$tables['options']} SET option_value = %s WHERE option_name = %s", $row['option_value'], $row['option_name'] ) );
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Fresh readback inside the transaction.
			$actual = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$tables['options']} WHERE option_name = %s", $row['option_name'] ) );
			$this->assert_read();
			$this->assert_same( $row['option_value'], $actual );
		}
		if ( $snapshot['cloud'] !== null && $snapshot['cloud']['cloud_settings'] !== null ) {
			$value = $snapshot['cloud']['cloud_settings'];
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Validated table identifier; values prepared.
			$this->query( $wpdb->prepare( "UPDATE {$tables['cloud']} SET cloud_settings = %s WHERE id = 1", $value ) );
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter
			$actual = $wpdb->get_var( "SELECT cloud_settings FROM {$tables['cloud']} WHERE id = 1" );
			$this->assert_read();
			$this->assert_same( (string) $value, (string) $actual );
		}
		foreach ( $snapshot['2fa'] as $row ) {
			foreach ( [ 'totp_secret', 'pending_totp_secret' ] as $field ) {
				if ( ! array_key_exists( $field, $row ) || $row[ $field ] === null ) {
					continue;
				}
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Validated table identifier; column is from the fixed literal list.
				$this->query( $wpdb->prepare( "UPDATE {$tables['2fa']} SET {$field} = %s WHERE user_id = %d", $row[ $field ], $row['user_id'] ) );
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Column is from the fixed literal list.
				$actual = $wpdb->get_var( $wpdb->prepare( "SELECT {$field} FROM {$tables['2fa']} WHERE user_id = %d", $row['user_id'] ) );
				$this->assert_read();
			$this->assert_same( $row[ $field ], $actual );
			}
		}
	}

	/** Restore/finalize based on durable DB state, including an ambiguous COMMIT. */
	private function recover( array $journal ): bool {
		MasterKey::assert_write_lock();
		$committed = MasterKey::rotation_was_committed( $journal );
		$key = MasterKey::get_rotation_recovery_key();
		$result = MasterKey::write_key_file( $key );
		if ( is_wp_error( $result ) || ! hash_equals( $key, MasterKey::read_persisted_key() ) ) {
			throw new \RuntimeException( 'Encryption recovery key could not be restored.' );
		}
		// Evict before removing the journal. While it exists, readers bypass
		// persistent ciphertext caches, so stale values cannot refill them.
		global $wpdb;
		$options = self::identifier( InstallationScope::options_table() );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Recovery in a new process has no in-memory inventory of option names.
		$this->option_names = $wpdb->get_col( $wpdb->prepare( "SELECT option_name FROM {$options} WHERE option_name LIKE %s", $wpdb->esc_like( SecretManager::OPTION_PREFIX ) . '%' ) );
		$this->assert_read();
		$this->invalidate_caches();
		if ( ! MasterKey::delete_path( MasterKey::rotation_backup_path() ) || ! MasterKey::delete_path( MasterKey::rotation_journal_path() ) ) {
			throw new \RuntimeException( 'Encryption recovery files could not be cleaned up.' );
		}
		return $committed;
	}

	private function completed( string $source, bool $recovered ): array {
		$runtime_ready = true;
		try {
			\SiteFort\Modules\Firewall\Firewall::invalidate_runtime_assets_reconcile_cache();
			$runtime_ready = \SiteFort\Modules\Firewall\ExtendedProtection\ConfigCoordinator::ensure_runtime_assets_current();
		} catch ( \Throwable $exception ) {
			$runtime_ready = false;
		}
		try {
			KeyBackupService::send_backup();
		} catch ( \Throwable $exception ) {
			sitefort_log( '[SiteFort] Key rotation completed; remote backup needs retry.' );
		}
		return [ 'source' => $source, 'rotated' => true, 'recovered' => $recovered, 'runtime_ready' => $runtime_ready ];
	}

	private function invalidate_caches(): void {
		foreach ( array_merge( $this->option_names, [ MasterKey::ROTATION_COMMIT_OPTION, 'alloptions', 'notoptions' ] ) as $name ) {
			InstallationScope::invalidate_option_cache( $name );
		}
		CloudSettings::reset_cache();
	}

	private function query( string $sql ): void {
		if ( $sql !== 'ROLLBACK' ) {
			MasterKey::assert_write_lock();
		}
		if ( ! $this->execute_query( $sql ) ) {
			throw new \RuntimeException( 'encrypted_write_failed' );
		}
		if ( $sql !== 'ROLLBACK' ) {
			MasterKey::assert_write_lock();
		}
	}

	/**
	 * wpdb retries after reconnecting. Inside this transaction that could replay
	 * an UPDATE in autocommit mode after losing both transaction and lock.
	 * Use its current mysqli connection once, without reconnect/retry.
	 */
	protected function execute_query( string $sql ): bool {
		global $wpdb;
		$connection = $wpdb->dbh;
		if ( ! ( $connection instanceof \mysqli ) ) {
			return false;
		}
		try {
			// phpcs:ignore WordPress.DB.RestrictedFunctions.mysql_mysqli_query -- Rotation must never replay transaction writes on a replacement connection.
			return $connection->query( $wpdb->remove_placeholder_escape( $sql ) ) !== false;
		} catch ( \Throwable $exception ) {
			return false;
		}
	}
	private function assert_read(): void {
		global $wpdb;
		if ( $wpdb->last_error !== '' ) {
			throw new \RuntimeException( 'inventory_read_failed' );
		}
	}
	private function assert_same( string $expected, $actual ): void {
		if ( ! is_string( $actual ) || ! hash_equals( $expected, $actual ) ) {
			throw new \RuntimeException( 'write_verification_failed' );
		}
	}
	private static function identifier( string $table ): string {
		if ( ! preg_match( '/^[A-Za-z0-9_]{1,64}$/D', $table ) ) {
			throw new \InvalidArgumentException( 'Invalid rotation table identifier.' );
		}
		return '`' . $table . '`';
	}
	/** Translate expected failures only when presenting them to the operator. */
	private static function failure_message( string $code ): string {
		$messages = [
			'journal_unavailable' => __( 'Could not persist the encryption rotation recovery record.', 'sitefort' ),
			'key_write_failed' => __( 'The new encryption key could not be written and verified.', 'sitefort' ),
			'quarantine_unverified' => __( 'Quarantine storage could not be verified. Rotation has not changed the key.', 'sitefort' ),
			'quarantine_retained' => __( 'Retained quarantine files still require the current encryption key. Rotation is unavailable while those files are retained.', 'sitefort' ),
			'transaction_tables_unavailable' => __( 'Encryption rotation requires accessible InnoDB tables so every secret can be restored on failure.', 'sitefort' ),
			'rotation_inventory_limit' => __( 'The encrypted data exceeds the safe interactive rotation limit. No key has been changed.', 'sitefort' ),
			'cloud_storage_invalid' => __( 'Cloud credential storage is invalid. Rotation has not changed the key.', 'sitefort' ),
			'secret_decrypt_failed' => __( 'A stored secret could not be decrypted. No key has been changed; restore the matching key before retrying.', 'sitefort' ),
			're_encryption_failed' => __( 'Re-encrypted data failed verification. No key has been changed.', 'sitefort' ),
			'encrypted_write_failed' => __( 'Encryption rotation could not persist all data. Recovery will preserve the matching key.', 'sitefort' ),
			'inventory_read_failed' => __( 'Encryption data could not be read completely. Rotation has stopped.', 'sitefort' ),
			'write_verification_failed' => __( 'An encrypted data write could not be verified. Rotation has stopped.', 'sitefort' ),
		];
		return $messages[ $code ] ?? __( 'Encryption rotation could not complete. The matching key and recovery data have been preserved; check storage access before retrying.', 'sitefort' );
	}

}
