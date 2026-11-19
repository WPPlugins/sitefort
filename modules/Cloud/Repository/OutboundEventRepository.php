<?php

declare(strict_types=1);

namespace SiteFort\Modules\Cloud\Repository;

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Core\Installer;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Durable, scanner-independent storage for outbound Console and webhook events.
 */
final class OutboundEventRepository {

	public const TABLE_NAME = 'sitefort_outbound_events';

	public const DESTINATION_CONSOLE = 'console';
	public const DESTINATION_WEBHOOK = 'webhook';

	public const STATUS_PENDING   = 'pending';
	public const STATUS_LEASED    = 'leased';
	public const STATUS_SENT      = 'sent';
	public const STATUS_DEAD      = 'dead';
	public const STATUS_CANCELLED = 'cancelled';

	public const MAX_EVENT_DATA_BYTES = 1048576; // 1 MiB.
	private const MAX_ERROR_BYTES      = 1024;
	private const CONSOLE_MAX_ACTIVE_ROWS = 4750;
	private const CONSOLE_MAX_ACTIVE_BYTES = 62914560; // 60 MiB.
	private const CONSOLE_CRITICAL_MAX_ACTIVE_ROWS = 5000;
	private const CONSOLE_CRITICAL_MAX_ACTIVE_BYTES = 67108864; // 64 MiB.
	private const WEBHOOK_MAX_ACTIVE_ROWS = 1000;
	private const WEBHOOK_MAX_ACTIVE_BYTES = 16777216; // 16 MiB.

	/** @var array<string,bool> Per-site readiness for multisite/blog switching. */
	private static array $storage_ready = [];

	private \wpdb $wpdb;
	private string $table_name;

	public function __construct( ?\wpdb $wpdb = null ) {
		$this->wpdb       = $wpdb ?: $GLOBALS['wpdb'];
		$this->table_name = InstallationScope::table_prefix( $this->wpdb ) . self::TABLE_NAME;
	}

	/**
	 * Persist one logical delivery. Duplicate destination/event pairs are no-ops.
	 *
	 * @param array<string,mixed> $event_data
	 * @return int|\WP_Error Row ID or an error.
	 */
	public function enqueue(
		string $destination,
		string $event_id,
		string $event_type,
		array $event_data,
		int $priority = 100,
		int $max_attempts = 8,
		int $available_at = 0
	) {
		if ( ! self::is_valid_destination( $destination ) ) {
			return new \WP_Error( 'sitefort_outbound_invalid_destination', __( 'Invalid outbound event destination.', 'sitefort' ) );
		}
		if ( ! self::is_valid_event_id( $event_id ) ) {
			return new \WP_Error( 'sitefort_outbound_invalid_event_id', __( 'Invalid outbound event ID.', 'sitefort' ) );
		}
		if ( ! self::is_valid_event_type( $event_type ) ) {
			return new \WP_Error( 'sitefort_outbound_invalid_event_type', __( 'Invalid outbound event type.', 'sitefort' ) );
		}
		if ( ! $this->ensure_storage() ) {
			return new \WP_Error( 'sitefort_outbound_storage_unavailable', __( 'Outbound event storage is unavailable.', 'sitefort' ) );
		}

		$encoded = wp_json_encode( $event_data, defined( 'JSON_INVALID_UTF8_SUBSTITUTE' ) ? JSON_INVALID_UTF8_SUBSTITUTE : 0 );
		if ( ! is_string( $encoded ) ) {
			return new \WP_Error( 'sitefort_outbound_json_failed', __( 'Outbound event data could not be encoded.', 'sitefort' ) );
		}
		if ( strlen( $encoded ) > self::MAX_EVENT_DATA_BYTES ) {
			return new \WP_Error( 'sitefort_outbound_payload_too_large', __( 'Outbound event data exceeds the local delivery limit.', 'sitefort' ) );
		}

		$now          = time();
		$priority     = max( 0, min( 255, $priority ) );
		$max_attempts = max( 1, min( 20, $max_attempts ) );
		$available_at = $available_at > 0 ? $available_at : $now;
		$table        = $this->table_identifier();

		// Preserve the original row and delivery state when a legacy cron event is replayed.
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- SchemaInspector returns a validated, quoted table identifier.
		$sql = $this->wpdb->prepare(
			"INSERT INTO {$table}
				(destination, event_id, event_type, event_data, payload_bytes, status, priority, attempts, max_attempts, available_at, lease_token, lease_until, last_error, last_http_code, created_at, updated_at, sent_at)
				VALUES (%s, %s, %s, %s, %d, %s, %d, 0, %d, %d, '', 0, NULL, 0, %d, %d, 0)
			ON DUPLICATE KEY UPDATE id = LAST_INSERT_ID(id)",
			$destination,
			$event_id,
				$event_type,
				$encoded,
				strlen( $encoded ),
				self::STATUS_PENDING,
			$priority,
			$max_attempts,
			$available_at,
			$now,
			$now
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared write to a validated plugin-owned table.
		$result = $this->wpdb->query( $sql );
		if ( false === $result ) {
			return new \WP_Error(
				'sitefort_outbound_insert_failed',
				$this->wpdb->last_error !== '' ? sanitize_text_field( $this->wpdb->last_error ) : __('Outbound event could not be persisted.', 'sitefort')
			);
		}

		$row_id = (int) $this->wpdb->insert_id;
		$is_new = 1 === (int) $result;
		if ( $is_new && $this->is_over_active_capacity( $destination, $priority ) ) {
			// Preserve existing and leased work when capacity is exhausted.
			$removed = $this->wpdb->delete(
				$this->table_name,
				[
					'id'       => $row_id,
					'status'   => self::STATUS_PENDING,
					'attempts' => 0,
				],
				[ '%d', '%s', '%d' ]
			);
			if ( 1 === (int) $removed ) {
				return new \WP_Error(
					'sitefort_outbound_capacity_reached',
					__( 'Outbound event storage reached its active delivery limit.', 'sitefort' )
				);
			}
		}

		// Supplement daily retention on hosts with unreliable cron.
		if ( $is_new && $row_id > 0 && 0 === $row_id % 100 ) {
			$this->prune( 100 );
		}

		return $row_id;
	}

	/**
	 * Atomically claim a bounded batch for one destination.
	 *
	 * @return array{token:string,rows:array<int,array<string,mixed>>}|null
	 */
	public function claim_batch( string $destination, int $limit = 25, int $lease_seconds = 90 ): ?array {
		if ( ! self::is_valid_destination( $destination ) || ! $this->ensure_storage() ) {
			return null;
		}

		$this->recover_expired_leases( $destination );

		$now         = time();
		$limit       = max( 1, min( 50, $limit ) );
		$lease_until = $now + max( 30, min( 300, $lease_seconds ) );
		$token       = wp_generate_uuid4();
		$table       = $this->table_identifier();

		// Keep exhausted pending rows out of the claim index.
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- SchemaInspector returns a validated, quoted table identifier.
		$dead_sql = $this->wpdb->prepare(
			"UPDATE {$table}
			SET status = %s, available_at = 0, lease_token = '', lease_until = 0,
				last_error = %s, updated_at = %d
			WHERE destination = %s AND status = %s AND attempts >= max_attempts",
			self::STATUS_DEAD,
			'maximum attempts reached',
			$now,
			$destination,
			self::STATUS_PENDING
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared reconciliation on a validated plugin-owned table.
		$this->wpdb->query( $dead_sql );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- SchemaInspector returns a validated, quoted table identifier.
		$claim_sql = $this->wpdb->prepare(
			"UPDATE {$table}
			SET status = %s, lease_token = %s, lease_until = %d,
				attempts = attempts + 1, updated_at = %d
			WHERE destination = %s AND status = %s AND available_at <= %d
			ORDER BY priority ASC, id ASC
			LIMIT %d",
			self::STATUS_LEASED,
			$token,
			$lease_until,
			$now,
			$destination,
			self::STATUS_PENDING,
			$now,
			$limit
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared atomic lease on a validated plugin-owned table.
		$claimed = $this->wpdb->query( $claim_sql );
		if ( false === $claimed || 0 === (int) $claimed ) {
			return null;
		}

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- SchemaInspector returns a validated, quoted table identifier.
		$rows_sql = $this->wpdb->prepare(
			"SELECT id, destination, event_id, event_type, event_data, priority, attempts, max_attempts, created_at
			FROM {$table}
			WHERE destination = %s AND status = %s AND lease_token = %s
			ORDER BY priority ASC, id ASC",
			$destination,
			self::STATUS_LEASED,
			$token
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared read from a validated plugin-owned table.
		$rows = $this->wpdb->get_results( $rows_sql, ARRAY_A );

		return [
			'token' => $token,
			'rows'  => is_array( $rows ) ? $rows : [],
		];
	}

	/** @param int[] $ids */
	public function mark_sent( string $token, array $ids ): bool {
		$ids = self::normalize_ids( $ids );
		if ( $token === '' || empty( $ids ) || ! $this->ensure_storage() ) {
			return false;
		}

		$id_sql = implode( ',', $ids );
		$table  = $this->table_identifier();
		$now    = time();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table identifier is validated and the ID list contains normalized integers only.
		$sql    = $this->wpdb->prepare(
			"UPDATE {$table}
			SET status = %s, available_at = 0, lease_token = '', lease_until = 0,
				last_error = NULL, last_http_code = 0, updated_at = %d, sent_at = %d
			WHERE status = %s AND lease_token = %s AND id IN ({$id_sql})",
			self::STATUS_SENT,
			$now,
			$now,
			self::STATUS_LEASED,
			$token
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- IDs are normalized integers and table identifier is validated.
		$result = $this->wpdb->query( $sql );

		return false !== $result && (int) $result > 0;
	}

	/** @param int[] $ids */
	public function retry_claimed( string $token, array $ids, string $error, int $http_code, int $delay_seconds ): bool {
		$ids = self::normalize_ids( $ids );
		if ( $token === '' || empty( $ids ) || ! $this->ensure_storage() ) {
			return false;
		}

		$now       = time();
		$next      = $now + max( 30, min( DAY_IN_SECONDS, $delay_seconds ) );
		$error     = self::normalize_error( $error );
		$http_code = max( 0, min( 599, $http_code ) );
		$id_sql    = implode( ',', $ids );
		$table     = $this->table_identifier();

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table identifier is validated and the ID list contains normalized integers only.
		$sql = $this->wpdb->prepare(
			"UPDATE {$table}
			SET status = IF(attempts >= max_attempts, %s, %s),
				available_at = IF(attempts >= max_attempts, 0, %d),
				lease_token = '', lease_until = 0, last_error = %s,
				last_http_code = %d, updated_at = %d
			WHERE status = %s AND lease_token = %s AND id IN ({$id_sql})",
			self::STATUS_DEAD,
			self::STATUS_PENDING,
			$next,
			$error,
			$http_code,
			$now,
			self::STATUS_LEASED,
			$token
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- IDs are normalized integers and table identifier is validated.
		$result = $this->wpdb->query( $sql );

		return false !== $result && (int) $result > 0;
	}

	/** @param int[] $ids */
	public function release_claimed( string $token, array $ids, int $delay_seconds = 1 ): bool {
		$ids = self::normalize_ids( $ids );
		if ( $token === '' || empty( $ids ) || ! $this->ensure_storage() ) {
			return false;
		}

		$id_sql = implode( ',', $ids );
		$table  = $this->table_identifier();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table identifier is validated and the ID list contains normalized integers only.
		$sql    = $this->wpdb->prepare(
			"UPDATE {$table}
			SET status = %s, available_at = %d, lease_token = '', lease_until = 0,
				attempts = IF(attempts > 0, attempts - 1, 0), updated_at = %d
			WHERE status = %s AND lease_token = %s AND id IN ({$id_sql})",
			self::STATUS_PENDING,
			time() + max( 1, min( 60, $delay_seconds ) ),
			time(),
			self::STATUS_LEASED,
			$token
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- IDs are normalized integers and table identifier is validated.
		$result = $this->wpdb->query( $sql );

		return false !== $result && (int) $result > 0;
	}

	/** @param int[] $ids */
	public function mark_dead( string $token, array $ids, string $error, int $http_code = 0 ): bool {
		$ids = self::normalize_ids( $ids );
		if ( $token === '' || empty( $ids ) || ! $this->ensure_storage() ) {
			return false;
		}

		$id_sql = implode( ',', $ids );
		$table  = $this->table_identifier();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table identifier is validated and the ID list contains normalized integers only.
		$sql    = $this->wpdb->prepare(
			"UPDATE {$table}
			SET status = %s, available_at = 0, lease_token = '', lease_until = 0,
				last_error = %s, last_http_code = %d, updated_at = %d
			WHERE status = %s AND lease_token = %s AND id IN ({$id_sql})",
			self::STATUS_DEAD,
			self::normalize_error( $error ),
			max( 0, min( 599, $http_code ) ),
			time(),
			self::STATUS_LEASED,
			$token
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- IDs are normalized integers and table identifier is validated.
		$result = $this->wpdb->query( $sql );

		return false !== $result && (int) $result > 0;
	}

	public function cancel_pending( string $destination, string $reason ): int {
		if ( ! self::is_valid_destination( $destination ) || ! $this->ensure_storage() ) {
			return 0;
		}

		$table = $this->table_identifier();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- SchemaInspector returns a validated, quoted table identifier.
		$sql   = $this->wpdb->prepare(
			"UPDATE {$table}
			SET status = %s, available_at = 0, lease_token = '', lease_until = 0,
				last_error = %s, updated_at = %d
			WHERE destination = %s AND status = %s",
			self::STATUS_CANCELLED,
			self::normalize_error( $reason ),
			time(),
			$destination,
			self::STATUS_PENDING
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared cancellation on a validated plugin-owned table.
		$result = $this->wpdb->query( $sql );

		return false === $result ? 0 : (int) $result;
	}

	public function recover_expired_leases( string $destination = '' ): int {
		if ( ( $destination !== '' && ! self::is_valid_destination( $destination ) ) || ! $this->ensure_storage() ) {
			return 0;
		}

		$now   = time();
		$table = $this->table_identifier();

		// Keep the two query shapes explicit so placeholder counts remain statically verifiable.
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- SchemaInspector returns a validated, quoted table identifier.
		if ( $destination !== '' ) {
			$sql = $this->wpdb->prepare(
				"UPDATE {$table}
				SET status = IF(attempts >= max_attempts, %s, %s),
					available_at = IF(attempts >= max_attempts, 0, %d),
					lease_token = '', lease_until = 0, last_error = %s, updated_at = %d
				WHERE status = %s AND lease_until > 0 AND lease_until <= %d AND destination = %s",
				self::STATUS_DEAD,
				self::STATUS_PENDING,
				$now + 60,
				'delivery lease expired',
				$now,
				self::STATUS_LEASED,
				$now,
				$destination
			);
		} else {
			$sql = $this->wpdb->prepare(
				"UPDATE {$table}
				SET status = IF(attempts >= max_attempts, %s, %s),
					available_at = IF(attempts >= max_attempts, 0, %d),
					lease_token = '', lease_until = 0, last_error = %s, updated_at = %d
				WHERE status = %s AND lease_until > 0 AND lease_until <= %d",
				self::STATUS_DEAD,
				self::STATUS_PENDING,
				$now + 60,
				'delivery lease expired',
				$now,
				self::STATUS_LEASED,
				$now
			);
		}
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared lease recovery on a validated plugin-owned table.
		$result = $this->wpdb->query( $sql );

		return false === $result ? 0 : (int) $result;
	}

	public function next_available_at( string $destination ): ?int {
		if ( ! self::is_valid_destination( $destination ) || ! $this->ensure_storage() ) {
			return null;
		}

		$table = $this->table_identifier();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- SchemaInspector returns a validated, quoted table identifier.
		$sql   = $this->wpdb->prepare(
			"SELECT MIN(available_at) FROM {$table} WHERE destination = %s AND status = %s",
			$destination,
			self::STATUS_PENDING
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared schedule probe on a validated plugin-owned table.
		$next = $this->wpdb->get_var( $sql );

		return null === $next ? null : (int) $next;
	}

	public function prune( int $batch_size = 500 ): int {
		if ( ! $this->ensure_storage() ) {
			return 0;
		}

		$table      = $this->table_identifier();
		$batch_size = max( 1, min( 500, $batch_size ) );
		$sent_cutoff = time() - ( 7 * DAY_IN_SECONDS );
		$dead_cutoff = time() - ( 30 * DAY_IN_SECONDS );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- SchemaInspector returns a validated, quoted table identifier.
		$sql = $this->wpdb->prepare(
			"DELETE FROM {$table}
			WHERE (status IN (%s, %s) AND updated_at < %d)
			   OR (status = %s AND updated_at < %d)
			ORDER BY id ASC LIMIT %d",
			self::STATUS_SENT,
			self::STATUS_CANCELLED,
			$sent_cutoff,
			self::STATUS_DEAD,
			$dead_cutoff,
			$batch_size
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared retention cleanup on a validated plugin-owned table.
		$result = $this->wpdb->query( $sql );

		return false === $result ? 0 : (int) $result;
	}

	/**
	 * @return array{pending:int,leased:int,dead:int,oldest_pending:int}
	 */
	public function health(): array {
		$health = [ 'pending' => 0, 'leased' => 0, 'dead' => 0, 'oldest_pending' => 0 ];
		if ( ! $this->ensure_storage() ) {
			return $health;
		}

		$table = $this->table_identifier();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- SchemaInspector returns a validated, quoted table identifier.
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Static aggregate on a validated plugin-owned table.
		$rows = $this->wpdb->get_results(
			"SELECT status, COUNT(*) AS total, MIN(created_at) AS oldest FROM {$table}
			WHERE status IN ('pending','leased','dead') GROUP BY status",
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		foreach ( is_array( $rows ) ? $rows : [] as $row ) {
			$status = (string) ( $row['status'] ?? '' );
			if ( isset( $health[ $status ] ) ) {
				$health[ $status ] = (int) ( $row['total'] ?? 0 );
			}
			if ( self::STATUS_PENDING === $status ) {
				$health['oldest_pending'] = (int) ( $row['oldest'] ?? 0 );
			}
		}

		return $health;
	}

	private function ensure_storage(): bool {
		if ( ! empty( self::$storage_ready[ $this->table_name ] ) ) {
			return true;
		}

		if ( ! $this->storage_schema_ready() ) {
			Installer::ensure_outbound_events_table_schema();
			SchemaInspector::flush_cache( $this->table_name );
		}

		self::$storage_ready[ $this->table_name ] = $this->storage_schema_ready();
		return self::$storage_ready[ $this->table_name ];
	}

	private function storage_schema_ready(): bool {
		return SchemaInspector::table_exists( $this->table_name )
			&& SchemaInspector::has_columns(
				$this->table_name,
				[
					'id',
					'destination',
					'event_id',
					'event_type',
					'event_data',
					'payload_bytes',
					'status',
					'priority',
					'attempts',
					'max_attempts',
					'available_at',
					'lease_token',
					'lease_until',
					'last_error',
					'last_http_code',
					'created_at',
					'updated_at',
					'sent_at',
				]
			)
			&& SchemaInspector::has_indexes(
				$this->table_name,
				[ 'destination_event', 'idx_claim', 'idx_capacity', 'idx_lease', 'idx_cleanup' ]
			)
			&& SchemaInspector::table_engine_ready( $this->table_name );
	}

	private function is_over_active_capacity( string $destination, int $priority ): bool {
		$table = $this->table_identifier();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- SchemaInspector returns a validated, quoted table identifier.
		$sql   = $this->wpdb->prepare(
			"SELECT COUNT(*) AS active_rows, COALESCE(SUM(payload_bytes), 0) AS active_bytes
			FROM {$table}
			WHERE destination = %s AND status IN (%s, %s)",
			$destination,
			self::STATUS_PENDING,
			self::STATUS_LEASED
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Validated plugin table identifier; bounded operational aggregate.
		$usage = $this->wpdb->get_row( $sql, ARRAY_A );
		if ( ! is_array( $usage ) ) {
			// Keep the persisted row if the capacity query itself fails.
			return false;
		}

		if ( self::DESTINATION_WEBHOOK === $destination ) {
			$max_rows  = self::WEBHOOK_MAX_ACTIVE_ROWS;
			$max_bytes = self::WEBHOOK_MAX_ACTIVE_BYTES;
		} elseif ( $priority <= 20 ) {
			$max_rows  = self::CONSOLE_CRITICAL_MAX_ACTIVE_ROWS;
			$max_bytes = self::CONSOLE_CRITICAL_MAX_ACTIVE_BYTES;
		} else {
			$max_rows  = self::CONSOLE_MAX_ACTIVE_ROWS;
			$max_bytes = self::CONSOLE_MAX_ACTIVE_BYTES;
		}

		return (int) ( $usage['active_rows'] ?? 0 ) > $max_rows
			|| (int) ( $usage['active_bytes'] ?? 0 ) > $max_bytes;
	}

	private function table_identifier(): string {
		return SchemaInspector::table_identifier( $this->table_name );
	}

	private static function is_valid_destination( string $destination ): bool {
		return in_array( $destination, [ self::DESTINATION_CONSOLE, self::DESTINATION_WEBHOOK ], true );
	}

	private static function is_valid_event_id( string $event_id ): bool {
		return 1 === preg_match( '/^[a-f0-9]{8}-[a-f0-9]{4}-[1-5][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i', $event_id );
	}

	private static function is_valid_event_type( string $event_type ): bool {
		return 1 === preg_match( '/^[a-z0-9._-]{1,64}$/', $event_type );
	}

	/** @param mixed[] $ids @return int[] */
	private static function normalize_ids( array $ids ): array {
		$ids = array_values( array_unique( array_filter( array_map( 'absint', $ids ) ) ) );
		return array_map( 'intval', $ids );
	}

	private static function normalize_error( string $error ): string {
		$error = sanitize_textarea_field( $error );
		return substr( $error, 0, self::MAX_ERROR_BYTES );
	}
}
