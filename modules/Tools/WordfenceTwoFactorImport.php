<?php

declare(strict_types=1);

namespace SiteFort\Modules\Tools;

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\Capabilities;
use SiteFort\Includes\InstallationScope;
use SiteFort\Includes\MasterKey;
use SiteFort\Includes\SecretManager;
use SiteFort\Modules\TwoFactor\EmailOTPProvider;
use SiteFort\Modules\TwoFactor\EnrollmentStatus;
use SiteFort\Modules\TwoFactor\EnrollmentStore;
use SiteFort\Modules\TwoFactor\RecoveryCodes;
use SiteFort\Modules\TwoFactor\SessionAssurance;
use SiteFort\Modules\TwoFactor\TOTPProvider;
use SiteFort\Modules\TwoFactor\TwoFactor;
use SiteFort\Modules\TwoFactor\UserDirectory;
use WP_Error;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Copies Wordfence Login Security authenticator enrollments and unused recovery codes into SiteFort 2FA. */
final class WordfenceTwoFactorImport {

	public const READY            = 'ready';
	public const IMPORTED         = 'imported';
	public const ALREADY_ENROLLED = 'already_enrolled';
	public const USER_MISSING     = 'user_missing';
	public const NOT_PERMITTED    = 'not_permitted';
	public const INACTIVE         = 'inactive';
	public const UNSUPPORTED      = 'unsupported';
	public const FAILED           = 'failed';

	private const SOURCE_TABLE      = 'wfls_2fa_secrets';
	private const ACTIVATE_CAP      = 'wf2fa_activate_2fa_self';
	private const RUN_OPTION        = 'sitefort_wordfence_2fa_import';
	private const LOCK_NAME         = 'wordfence_2fa_import';
	private const LOCK_TTL          = 60;
	private const PREVIEW_LIMIT     = 500;
	private const IMPORT_LIMIT      = 100;
	private const MAX_BUDGET        = 5.0;
	private const MIN_SECRET_BYTES  = 10;
	private const MAX_SECRET_BYTES  = 64;
	private const CODE_HEX_LENGTH   = 16;
	private const MAX_CODES         = 10;
	private const ACCOUNT_SAMPLE    = 25;
	private const MAX_CLOCK_SKEW     = 90;
	private const MAX_CLOCK_OFFSET  = 5;

	private ?\WP_User $actor;

	/** @var array<int,array<string,mixed>> */
	private array $blog_roles = [];

	/** WP-CLI passes null to import without per-account permission checks. */
	public function __construct( ?\WP_User $actor ) {
		$this->actor = $actor;
	}

	public static function source_table(): ?string {
		global $wpdb;

		$table = $wpdb->base_prefix . self::SOURCE_TABLE;

		return SchemaInspector::table_exists( $table ) ? $table : null;
	}

	/** @return array{users:int,pending:int,last_run:?array}|null Null when there is nothing to import. */
	public static function status(): ?array {
		$users = self::count_source_users();
		if ( $users <= 0 ) {
			return null;
		}

		return [ 'users' => $users, 'pending' => self::count_pending_users(), 'last_run' => self::last_run() ];
	}

	/** @return array{blockers:array<array{code:string,message:string}>,warnings:array<array{code:string,message:string}>,state:array{wordfence_active:bool,sitefort_enabled:bool,network:bool}} */
	public function readiness(): array {
		$blockers = [];
		$warnings = [];
		$settings = EnrollmentStatus::settings();

		if ( null === self::source_table() ) {
			$blockers[] = self::notice( 'source_missing', __( 'No Wordfence 2FA data was found.', 'sitefort' ) );
		}
		if ( ! self::storage_ready() ) {
			$blockers[] = self::notice( 'storage_not_ready', __( 'SiteFort 2FA storage is not up to date. Reload the page and try again. If this persists, run Diagnostics.', 'sitefort' ) );
		}
		if ( ! EnrollmentStore::import_storage_ready() ) {
			$blockers[] = self::notice( 'storage_not_transactional', __( 'Import requires InnoDB tables for two-factor enrollments, recovery codes, and login sessions. Ask the database administrator to check these tables before retrying. No accounts have been changed by this request.', 'sitefort' ) );
		}
		$clock_offset = self::wordfence_clock_offset();
		if ( null === $clock_offset ) {
			$blockers[] = self::notice( 'clock_unavailable', __( 'Wordfence clock settings could not be verified. Check database access and refresh Wordfence time synchronization before retrying.', 'sitefort' ) );
		} elseif ( abs( $clock_offset ) > self::MAX_CLOCK_OFFSET ) {
			$blockers[] = self::notice( 'clock_mismatch', sprintf(
				/* translators: %d: clock difference in seconds. */
				__( 'Wordfence time differs from the server clock by %d seconds. Synchronize the server clock and refresh Wordfence time synchronization before importing. Authenticator codes may otherwise stop working in SiteFort.', 'sitefort' ), abs( $clock_offset )
			) );
		}
		if ( ! in_array( 'totp', TwoFactor::allowed_methods( $settings ), true ) ) {
			$blockers[] = self::notice( 'totp_not_allowed', __( 'Authenticator apps are not an allowed 2FA method. Allow them in the 2FA policy before importing.', 'sitefort' ) );
		}
		if ( ! self::encryption_ready() ) {
			$blockers[] = self::notice( 'encryption_unavailable', __( 'Encrypted storage is unavailable, so authenticator secrets cannot be saved. Try again in a moment. If this persists, check the encryption key in Diagnostics.', 'sitefort' ) );
		}

		if ( empty( $settings['enabled'] ) ) {
			$warnings[] = self::notice( 'two_factor_disabled', __( '2FA is turned off in SiteFort. Imported accounts are not asked for a code until 2FA is turned on.', 'sitefort' ) );
		}
		$wordfence_active = in_array( 'wordfence_2fa', array_column( TwoFactor::detect_conflicts(), 'code' ), true );
		$network          = InstallationScope::uses_shared_storage();
		if ( $wordfence_active ) {
			$warnings[] = self::notice( 'wordfence_active', __( 'Wordfence 2FA is still active. Both plugins can ask for a code at sign-in. Avoid sign-ins and authenticator or recovery-code changes during the migration: changes in Wordfence are not synchronized after accounts are copied.', 'sitefort' ) );
		}
		if ( $network ) {
			$warnings[] = self::notice( 'sessions_reverify', __( 'Imported accounts that are signed in elsewhere on the network must sign in again.', 'sitefort' ) );
		}

		return [
			'blockers' => $blockers,
			'warnings' => $warnings,
			'state'    => [
				'wordfence_active' => $wordfence_active,
				'sitefort_enabled' => ! empty( $settings['enabled'] ),
				'network'          => $network,
			],
		];
	}

	/** @return array<string,mixed>|WP_Error The first batch also carries readiness. */
	public function preview( int $after_id ) {
		$batch = $this->run_batch( $after_id, false );
		if ( is_wp_error( $batch ) ) {
			return $batch;
		}

		$batch['total'] = self::count_source_users();
		if ( 0 === $after_id ) {
			$batch['readiness'] = $this->readiness();
		}

		return $batch;
	}

	/** @return array<string,mixed>|WP_Error */
	public function import( int $after_id, string $run_id, string $request_id = '' ) {
		$lock = ToolLock::acquire( self::LOCK_NAME, self::LOCK_TTL );
		if ( is_wp_error( $lock ) ) {
			return $lock;
		}
		if ( null === $lock ) {
			return new WP_Error( 'import_in_progress', __( 'Another 2FA import is running. Try again when it finishes.', 'sitefort' ), [ 'status' => 409 ] );
		}

		try {
			InstallationScope::invalidate_option_cache( self::RUN_OPTION );
			$saved = InstallationScope::get_option( self::RUN_OPTION, null );
			$actor_id = $this->actor ? $this->actor->ID : 0;
			// Only the most recent response is needed by the sequential batch client.
			if ( is_array( $saved ) && ( $saved['actor_id'] ?? null ) === $actor_id
				&& isset( $saved['response'] ) && is_array( $saved['response'] )
				&& ( $saved['after_id'] ?? null ) === $after_id
				&& ( '' === $run_id || hash_equals( (string) $saved['id'], $run_id ) )
				&& ( '' !== $request_id
					? hash_equals( (string) ( $saved['request_id'] ?? '' ), $request_id )
					: '' !== $run_id ) ) {
				return $saved['response'];
			}
			$blockers = $this->readiness()['blockers'];
			if ( ! empty( $blockers ) ) {
				return new WP_Error( 'import_blocked', $blockers[0]['message'], [ 'status' => 409 ] );
			}

			$run = $this->resolve_run( $after_id, $run_id );
			if ( is_wp_error( $run ) ) {
				return $run;
			}

			$batch = $this->run_batch( $after_id, true );
			if ( is_wp_error( $batch ) ) {
				return $batch;
			}

			foreach ( $batch['counts'] as $outcome => $count ) {
				$run['counts'][ $outcome ] = (int) ( $run['counts'][ $outcome ] ?? 0 ) + $count;
			}
			$run['updated_at'] = time();
			if ( null === $batch['next'] ) {
				$run['completed_at'] = $run['updated_at'];
			}
			$response = $batch + [ 'run_id' => $run['id'], 'run' => $run['counts'], 'total' => self::count_source_users() ];
			$run['actor_id'] = $actor_id;
			$run['after_id'] = $after_id;
			$run['next_after_id'] = $batch['next'];
			$run['request_id'] = $request_id;
			$run['response'] = $response;
			if ( ! InstallationScope::update_option( self::RUN_OPTION, $run, false ) && InstallationScope::get_option( self::RUN_OPTION ) !== $run ) {
				return new WP_Error( 'run_not_saved', __( 'Import progress could not be saved. Try again; accounts already imported are skipped.', 'sitefort' ), [ 'status' => 500 ] );
			}

			if ( null !== $run['completed_at'] && ! empty( $run['counts'][ self::IMPORTED ] ) ) {
				do_action( 'sitefort_tools_action_completed', 'import_wordfence_2fa' );
			}

			return $response;
		} finally {
			$lock->release();
		}
	}

	/** @return array{id:string,actor:string,started_at:int,updated_at:int,completed_at:?int,counts:array<string,int>}|null */
	public static function last_run(): ?array {
		$run = InstallationScope::get_option( self::RUN_OPTION, null );
		if ( ! is_array( $run ) || ! is_string( $run['id'] ?? null ) ) {
			return null;
		}

		return [
			'id'           => $run['id'],
			'actor'        => (string) ( $run['actor'] ?? '' ),
			'started_at'   => (int) ( $run['started_at'] ?? 0 ),
			'updated_at'   => (int) ( $run['updated_at'] ?? 0 ),
			'completed_at' => isset( $run['completed_at'] ) ? (int) $run['completed_at'] : null,
			'counts'       => array_map( 'intval', is_array( $run['counts'] ?? null ) ? $run['counts'] : [] ),
		];
	}

	/** @return array<string,mixed>|WP_Error */
	private function resolve_run( int $after_id, string $run_id ) {
		if ( 0 === $after_id && '' === $run_id ) {
			$now = time();

			return [
				'id'           => bin2hex( random_bytes( 16 ) ),
				'actor'        => $this->actor ? $this->actor->user_login : 'WP-CLI',
				'started_at'   => $now,
				'updated_at'   => $now,
				'completed_at' => null,
				'counts'       => [],
			];
		}

		$run = InstallationScope::get_option( self::RUN_OPTION, null );
		if ( ! is_array( $run ) || ! hash_equals( (string) ( $run['id'] ?? '' ), $run_id ) || null !== $run['completed_at'] ) {
			return new WP_Error( 'import_superseded', __( 'Another 2FA import started after this one. Reload the page to see the latest results.', 'sitefort' ), [ 'status' => 409 ] );
		}
		if ( ( $run['actor_id'] ?? null ) !== ( $this->actor ? $this->actor->ID : 0 ) || ( $run['next_after_id'] ?? null ) !== $after_id ) {
			return new WP_Error( 'import_superseded', __( 'Import progress changed. Review the remaining accounts before restarting.', 'sitefort' ), [ 'status' => 409 ] );
		}

		return $run;
	}

	/** @return array{processed:int,next:?int,counts:array<string,int>,accounts?:array<array{id:int,login:string,name:string,outcome:string}>}|WP_Error */
	private function run_batch( int $after_id, bool $write ) {
		$started = microtime( true );
		$limit   = $write ? self::IMPORT_LIMIT : self::PREVIEW_LIMIT;
		$rows    = self::fetch_rows( $after_id, $limit );
		if ( is_wp_error( $rows ) ) {
			return $rows;
		}

		$user_ids = array_map( static fn( object $row ): int => (int) $row->user_id, $rows );
		cache_users( $user_ids );
		$enrolled  = self::enrolled_user_ids( $user_ids );
		$budget    = self::time_budget();
		$counts    = [];
		$accounts  = [];
		$cursor    = $after_id;
		$processed = 0;

		foreach ( $rows as $row ) {
			if ( $processed > 0 && microtime( true ) - $started >= $budget ) {
				break;
			}

			$outcome = $this->classify( $row, isset( $enrolled[ (int) $row->user_id ] ) );
			if ( $write && self::READY === $outcome ) {
				$outcome = $this->import_row( $row );
			}

			$counts[ $outcome ] = ( $counts[ $outcome ] ?? 0 ) + 1;
			$cursor             = (int) $row->id;
			if ( ! $write && count( $accounts ) < self::ACCOUNT_SAMPLE && ! in_array( $outcome, [ self::USER_MISSING, self::NOT_PERMITTED ], true ) ) {
				$user       = get_userdata( (int) $row->user_id );
				$accounts[] = [
					'id'      => $user->ID,
					'login'   => $user->user_login,
					'name'    => $user->display_name,
					'outcome' => $outcome,
				];
			}
			++$processed;
		}

		if ( ! empty( $counts[ self::IMPORTED ] ) ) {
			UserDirectory::flush_coverage();
		}

		$batch = [
			'processed' => $processed,
			'next'      => $processed === count( $rows ) && count( $rows ) < $limit ? null : $cursor,
			'counts'    => $counts,
		];

		return $write ? $batch : $batch + [ 'accounts' => $accounts ];
	}

	private function classify( object $row, bool $enrolled ): string {
		$user = get_userdata( (int) $row->user_id );
		if ( ! $user instanceof \WP_User ) {
			return self::USER_MISSING;
		}
		if ( null !== $this->actor && ! Capabilities::can_edit_user_account( $user->ID ) ) {
			return self::NOT_PERMITTED;
		}
		if ( $enrolled ) {
			return self::ALREADY_ENROLLED;
		}
		if ( ! $this->protected_by_wordfence( $user ) ) {
			return self::INACTIVE;
		}

		return null === self::credential( $row ) ? self::UNSUPPORTED : self::READY;
	}

	private function import_row( object $row ): string {
		$user       = get_userdata( (int) $row->user_id );
		$credential = self::credential( $row );
		if ( ! $user instanceof \WP_User ) {
			return self::USER_MISSING;
		}
		if ( null === $credential ) {
			return self::UNSUPPORTED;
		}

		$now          = time();
		$ctime        = (int) $row->ctime;
		$vtime        = (int) $row->vtime;
		$confirmed_at = $ctime > 0 && $ctime <= $now ? $ctime : $now;
		$last_used_at = $vtime > 0 && $vtime <= $now + self::MAX_CLOCK_SKEW ? min( $vtime, $now ) : null;

		$outcome = EnrollmentStore::with_lock( $user->ID, static function () use ( $user, $credential, $confirmed_at, $last_used_at, $vtime ): string {
			if ( EnrollmentStore::is_enrolled( EnrollmentStore::get_row( $user->ID ) ) ) {
				return self::ALREADY_ENROLLED;
			}
			// Codes Wordfence already accepted must not be replayed here.
			if ( null !== $last_used_at && ! TOTPProvider::raise_replay_floor( $user->ID, TOTPProvider::step_at( $vtime ) ) ) {
				return self::FAILED;
			}

			try {
				$stored = MasterKey::encryption_scope( static fn(): bool => EnrollmentStore::import_confirmed(
					$user->ID,
					SecretManager::encrypt( TOTPProvider::base32_encode( $credential['secret'] ), TOTPProvider::SECRET_CONTEXT ),
					$confirmed_at,
					$last_used_at,
					$credential['codes']
				) );
			} catch ( \Throwable $e ) {
				sitefort_log( '[SiteFort] Wordfence 2FA import could not encrypt the secret for user ' . $user->ID . ': ' . $e->getMessage() );
				return self::FAILED;
			}
			if ( ! $stored ) {
				return self::FAILED;
			}

			EnrollmentStatus::clear_deadline( $user->ID );

			return self::IMPORTED;
		} );

		if ( self::IMPORTED !== $outcome ) {
			if ( self::ALREADY_ENROLLED !== $outcome ) {
				sitefort_log( '[SiteFort] Wordfence 2FA import failed for user ' . $user->ID . '.' );
			}

			return is_string( $outcome ) ? $outcome : self::FAILED;
		}

		if ( null !== $this->actor && $this->actor->ID === $user->ID ) {
			SessionAssurance::mark_current_session( $user->ID );
		}
		do_action( 'sitefort_2fa_imported', $user->ID, [
			'username'                 => $user->user_login,
			'source'                   => 'wordfence',
			'actor'                    => $this->actor ? $this->actor->user_login : 'WP-CLI',
			'recovery_codes_remaining' => RecoveryCodes::get_remaining_count( $user->ID ),
		] );

		return self::IMPORTED;
	}

	/** @return array{secret:string,codes:string[]}|null */
	private static function credential( object $row ): ?array {
		if ( 'authenticator' !== (string) $row->mode ) {
			return null;
		}

		$secret = self::hex_to_binary( (string) $row->secret );
		$length = strlen( $secret );
		if ( $length < self::MIN_SECRET_BYTES || $length > self::MAX_SECRET_BYTES ) {
			return null;
		}

		$codes = array_filter(
			str_split( strtolower( (string) $row->recovery ), self::CODE_HEX_LENGTH ),
			static fn( string $code ): bool => strlen( $code ) === self::CODE_HEX_LENGTH && ctype_xdigit( $code )
		);

		return [ 'secret' => $secret, 'codes' => array_slice( array_values( $codes ), 0, self::MAX_CODES ) ];
	}

	/** Match Wordfence's role-based enrollment check. */
	private function protected_by_wordfence( \WP_User $user ): bool {
		global $wpdb;

		if ( ! is_multisite() ) {
			return user_can( $user, self::ACTIVATE_CAP );
		}
		if ( is_super_admin( $user->ID ) ) {
			return true;
		}

		foreach ( array_keys( get_blogs_of_user( $user->ID ) ) as $blog_id ) {
			$blog_id = (int) $blog_id;
			$roles   = get_user_meta( $user->ID, $wpdb->get_blog_prefix( $blog_id ) . 'capabilities', true );
			if ( ! is_array( $roles ) ) {
				continue;
			}

			$definitions = $this->blog_roles( $blog_id );
			foreach ( array_keys( array_filter( $roles ) ) as $role ) {
				if ( ! empty( $definitions[ $role ]['capabilities'][ self::ACTIVATE_CAP ] ) ) {
					return true;
				}
			}
		}

		return false;
	}

	/** @return array<string,mixed> */
	private function blog_roles( int $blog_id ): array {
		global $wpdb;

		if ( ! isset( $this->blog_roles[ $blog_id ] ) ) {
			$roles = get_blog_option( $blog_id, $wpdb->get_blog_prefix( $blog_id ) . 'user_roles', [] );
			$this->blog_roles[ $blog_id ] = is_array( $roles ) ? $roles : [];
		}

		return $this->blog_roles[ $blog_id ];
	}

	/**
	 * One row per account: the oldest, which is the row Wordfence verifies against.
	 *
	 * @return object[]|WP_Error
	 */
	private static function fetch_rows( int $after_id, int $limit ) {
		global $wpdb;

		$source = self::source_table();
		if ( null === $source ) {
			return new WP_Error( 'source_missing', __( 'No Wordfence 2FA data was found.', 'sitefort' ), [ 'status' => 404 ] );
		}

		$table = SchemaInspector::table_identifier( $source );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Reads another plugin's table once per batch.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT s.id, s.user_id, HEX(s.secret) AS secret, HEX(s.recovery) AS recovery, s.ctime, s.vtime, s.mode
				 FROM {$table} s
				 WHERE s.id > %d
				   AND NOT EXISTS ( SELECT 1 FROM {$table} o WHERE o.user_id = s.user_id AND o.id < s.id )
				 ORDER BY s.id ASC
				 LIMIT %d",
				$after_id,
				$limit
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		if ( ! is_array( $rows ) || '' !== (string) $wpdb->last_error ) {
			return new WP_Error( 'source_unreadable', __( 'Wordfence 2FA data could not be read. Try again.', 'sitefort' ), [ 'status' => 500 ] );
		}

		return $rows;
	}

	private static function count_source_users(): int {
		global $wpdb;

		$source = self::source_table();
		if ( null === $source ) {
			return 0;
		}

		$table = SchemaInspector::table_identifier( $source );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter
		return max( 0, (int) $wpdb->get_var( "SELECT COUNT(DISTINCT user_id) FROM {$table}" ) );
	}

	/** Existing accounts with Wordfence data and no SiteFort 2FA; role and permission checks happen at review. */
	private static function count_pending_users(): int {
		global $wpdb;

		$source = self::source_table();
		if ( null === $source ) {
			return 0;
		}

		$table = SchemaInspector::table_identifier( $source );
		$users = SchemaInspector::table_identifier( $wpdb->users );
		if ( ! self::storage_ready() ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter
			return max( 0, (int) $wpdb->get_var( "SELECT COUNT(DISTINCT s.user_id) FROM {$table} s INNER JOIN {$users} u ON u.ID = s.user_id" ) );
		}

		$two_factor = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_two_factor' );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Validated identifiers, no user input.
		$count = (int) $wpdb->get_var(
			"SELECT COUNT(DISTINCT s.user_id)
			 FROM {$table} s
			 INNER JOIN {$users} u ON u.ID = s.user_id
			 LEFT JOIN {$two_factor} t ON t.user_id = s.user_id AND t.is_enabled = 1 AND t.confirmed_at > 0
			 WHERE t.user_id IS NULL"
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		return max( 0, $count );
	}

	/**
	 * @param int[] $user_ids
	 * @return array<int,int>
	 */
	private static function enrolled_user_ids( array $user_ids ): array {
		global $wpdb;

		if ( empty( $user_ids ) || ! self::storage_ready() ) {
			return [];
		}

		$table        = SchemaInspector::table_identifier( InstallationScope::table_prefix() . 'sitefort_two_factor' );
		$placeholders = implode( ',', array_fill( 0, count( $user_ids ), '%d' ) );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$ids = $wpdb->get_col( $wpdb->prepare( "SELECT user_id FROM {$table} WHERE user_id IN ({$placeholders}) AND is_enabled = 1 AND confirmed_at > 0", $user_ids ) );
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,PluginCheck.Security.DirectDB.UnescapedDBParameter

		return array_flip( array_map( 'intval', is_array( $ids ) ? $ids : [] ) );
	}

	private static function storage_ready(): bool {
		return TwoFactor::is_schema_current()
			&& EnrollmentStore::is_confirmation_schema_current()
			&& EmailOTPProvider::is_setup_schema_current()
			&& EmailOTPProvider::is_authenticated_schema_current()
			&& RecoveryCodes::is_schema_current();
	}

	private static function encryption_ready(): bool {
		try {
			$sealed = MasterKey::encryption_scope( static fn(): string => SecretManager::encrypt( 'probe', TOTPProvider::SECRET_CONTEXT ) );

			return 'probe' === SecretManager::decrypt( $sealed, TOTPProvider::SECRET_CONTEXT );
		} catch ( \Throwable $e ) {
			sitefort_log( '[SiteFort] Wordfence 2FA import encryption check failed: ' . $e->getMessage() );
			return false;
		}
	}

	/** Read the clock offset Wordfence uses to verify codes. */
	private static function wordfence_clock_offset(): ?int {
		global $wpdb;
		try {
			if ( is_callable( [ '\\WordfenceLS\\Controller_Time', 'time' ] ) ) {
				$now = time();
				$corrected = \WordfenceLS\Controller_Time::time( $now );
				return is_int( $corrected ) ? $corrected - $now : null;
			}

			// Wordfence can be deactivated while its enrollment and clock tables remain.
			$table = $wpdb->base_prefix . 'wfls_settings';
			$settings = [];
			if ( SchemaInspector::table_exists( $table ) ) {
				$table = SchemaInspector::table_identifier( $table );
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Validated identifier, fixed setting names; no credentials read.
				$rows = $wpdb->get_results( "SELECT name, value FROM {$table} WHERE name IN ('use-ntp', 'ntp-offset', 'ntp-failure-count')" );
				if ( ! is_array( $rows ) || '' !== (string) $wpdb->last_error ) {
					return null;
				}
				foreach ( $rows as $row ) {
					$settings[ $row->name ] = $row->value;
				}
			} elseif ( '' !== (string) $wpdb->last_error ) {
				return null;
			}
			$failures = self::clock_integer( $settings['ntp-failure-count'] ?? '0' );
			$offset = isset( $settings['ntp-offset'] ) ? self::clock_integer( $settings['ntp-offset'] ) : null;
			if ( null === $failures || ( isset( $settings['ntp-offset'] ) && null === $offset ) ) {
				return null;
			}
			$use_ntp = strtolower( (string) ( $settings['use-ntp'] ?? '1' ) );
			if ( ! in_array( $use_ntp, [ '', '0', '1', 'false', 'true' ], true ) ) {
				return null;
			}
			// Mirrors Wordfence 8.x: NTP is used only with a measured offset <= 30s,
			// fewer than three failures, and no explicit disable. Otherwise core falls back.
			if ( ! ( defined( 'WORDFENCE_LS_DISABLE_NTP' ) && WORDFENCE_LS_DISABLE_NTP )
				&& in_array( $use_ntp, [ '1', 'true' ], true ) && $failures >= 0 && $failures < 3
				&& null !== $offset && abs( $offset ) <= 30 ) {
				return $offset;
			}
			foreach ( [ 'wfconfig', 'wfConfig' ] as $suffix ) {
				$table = $wpdb->base_prefix . $suffix;
				if ( ! SchemaInspector::table_exists( $table ) ) {
					if ( '' !== (string) $wpdb->last_error ) {
						return null;
					}
					continue;
				}
				$table = SchemaInspector::table_identifier( $table );
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Read the core fallback clock offset only.
				$value = $wpdb->get_var( "SELECT val FROM {$table} WHERE name = 'timeoffset_wf' LIMIT 1" );
				if ( '' !== (string) $wpdb->last_error ) {
					return null;
				}
				return self::clock_integer( $value ?? '0' );
			}
			return 0;
		} catch ( \Throwable $e ) {
			return null;
		}
	}

	private static function clock_integer( $value ): ?int {
		$value = filter_var( $value, FILTER_VALIDATE_INT );
		return false === $value ? null : $value;
	}

	private static function time_budget(): float {
		$limit = (int) ini_get( 'max_execution_time' );

		return $limit > 0 ? min( self::MAX_BUDGET, $limit / 3 ) : self::MAX_BUDGET;
	}

	private static function hex_to_binary( string $hex ): string {
		if ( '' === $hex || 0 !== strlen( $hex ) % 2 || ! ctype_xdigit( $hex ) ) {
			return '';
		}

		$binary = hex2bin( $hex );

		return false === $binary ? '' : $binary;
	}

	/** @return array{code:string,message:string} */
	private static function notice( string $code, string $message ): array {
		return [ 'code' => $code, 'message' => $message ];
	}
}
