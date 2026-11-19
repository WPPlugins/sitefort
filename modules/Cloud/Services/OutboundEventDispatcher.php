<?php

declare(strict_types=1);

namespace SiteFort\Modules\Cloud\Services;

use SiteFort\Modules\Cloud\Repository\OutboundEventRepository;
use SiteFort\Modules\Cloud\SecureApi;
use SiteFort\Modules\Cloud\Service\CloudSettings;
use SiteFort\Modules\Cloud\Service\ConsoleGate;
use SiteFort\Modules\Notifications\WebhookDelivery;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Bounded workers for the scanner-independent outbound event table.
 */
final class OutboundEventDispatcher {

	private const CONSOLE_BATCH_SIZE = 50;
	private const ALERT_GATHER_SECONDS = 30;
	private const WEBHOOK_BATCH_SIZE = 3;
	private const LEASE_SECONDS      = 90;
	private const CONSOLE_BATCH_BYTES = OutboundEventRepository::MAX_EVENT_DATA_BYTES;
	private const LOG_TRANSIENT      = 'sitefort_outbound_event_log_throttle';

	/** @param array<string,mixed> $data @return int|\WP_Error */
	public static function enqueue_console( string $event_id, string $event_type, array $data, int $priority = 100, int $available_at = 0 ) {
		$result = ( new OutboundEventRepository() )->enqueue(
			OutboundEventRepository::DESTINATION_CONSOLE,
			$event_id,
			$event_type,
			$data,
			$priority,
			8,
			$available_at
		);
		if ( ! is_wp_error( $result ) ) {
			$delay = $available_at - time();
			self::schedule_console( $delay > 0 ? $delay : self::ALERT_GATHER_SECONDS );
		} else {
			self::log_failure( $result->get_error_message() );
		}
		return $result;
	}

	/** @param array<string,mixed> $data @return int|\WP_Error */
	public static function enqueue_webhook( string $event_id, string $event_type, array $data ) {
		$result = ( new OutboundEventRepository() )->enqueue(
			OutboundEventRepository::DESTINATION_WEBHOOK,
			$event_id,
			$event_type,
			$data,
			100,
			5
		);
		if ( ! is_wp_error( $result ) ) {
			self::schedule_webhook();
		} else {
			self::log_failure( $result->get_error_message() );
		}
		return $result;
	}

	public static function dispatch_console(): void {
		$repository = new OutboundEventRepository();
		$api = self::build_console_api();
		if ( null === $api ) {
			// Revoked approval discards what was queued; other pauses keep it for later.
			if ( empty( CloudSettings::get_all()['console_gate_allowed'] ) ) {
				$repository->cancel_pending( OutboundEventRepository::DESTINATION_CONSOLE, 'Console access not approved on this site' );
			}
			return;
		}

		$claim      = $repository->claim_batch(
			OutboundEventRepository::DESTINATION_CONSOLE,
			self::CONSOLE_BATCH_SIZE,
			self::LEASE_SECONDS
		);
		if ( null === $claim || empty( $claim['rows'] ) ) {
			self::schedule_pending( $repository, OutboundEventRepository::DESTINATION_CONSOLE );
			return;
		}

		$token         = (string) $claim['token'];
		$ids           = [];
		$deferred_ids  = [];
		$events        = [];
		$delivery_rows = [];
		$batch_bytes   = 0;
		foreach ( $claim['rows'] as $row ) {
			$id   = (int) ( $row['id'] ?? 0 );
			$stored_data = (string) ( $row['event_data'] ?? '' );
			$data        = json_decode( $stored_data, true );
			if ( $id <= 0 || ! is_array( $data ) ) {
				if ( $id > 0 ) {
					$repository->mark_dead( $token, [ $id ], 'stored event data is invalid' );
				}
				continue;
			}
			$row_bytes = strlen( $stored_data ) + 256;
			if ( ! empty( $events ) && $batch_bytes + $row_bytes > self::CONSOLE_BATCH_BYTES ) {
				$deferred_ids[] = $id;
				continue;
			}

			$ids[]           = $id;
			$delivery_rows[] = $row;
			$batch_bytes    += $row_bytes;
			$events[]        = [
				'event_id'        => (string) ( $row['event_id'] ?? '' ),
				'event_type'      => (string) ( $row['event_type'] ?? '' ),
				'data'            => $data,
				'source_revision' => self::source_revision( $row ),
			];
		}
		if ( ! empty( $deferred_ids ) ) {
			$repository->release_claimed( $token, $deferred_ids );
			self::schedule_console( 1 );
		}

		if ( empty( $ids ) ) {
			return;
		}

		$result = $api->post_background_detailed(
			'services/state/push',
			[
				'events'         => $events,
				'plugin_version' => defined( 'SITEFORT_VERSION' ) ? SITEFORT_VERSION : 'dev',
			]
		);

		if ( ! empty( $result['success'] ) ) {
			$repository->mark_sent( $token, $ids );
			self::schedule_pending( $repository, OutboundEventRepository::DESTINATION_CONSOLE );
			return;
		}

		$error = trim( (string) ( $result['error_code'] ?? '' ) . ': ' . (string) ( $result['error'] ?? '' ), ': ' );
		$code  = (int) ( $result['http_code'] ?? 0 );
		if ( empty( $result['retryable'] ) ) {
			// Isolate a terminal batch rejection to the offending row.
			if ( count( $delivery_rows ) > 1 ) {
				self::dispatch_console_rows_individually( $api, $repository, $token, $delivery_rows );
				return;
			}
			$repository->mark_dead( $token, $ids, $error !== '' ? $error : 'permanent Console delivery failure', $code );
			self::log_failure( $error );
			return;
		}

		$delay = max(
			self::retry_delay_for_rows( $delivery_rows ),
			(int) ( $result['retry_after'] ?? 0 )
		);
		$repository->retry_claimed( $token, $ids, $error !== '' ? $error : 'temporary Console delivery failure', $code, $delay );
		self::schedule_console( $delay );
	}

	public static function dispatch_webhooks( WebhookDelivery $delivery ): void {
		$repository = new OutboundEventRepository();
		if ( ! $delivery->is_enabled() ) {
			$repository->cancel_pending( OutboundEventRepository::DESTINATION_WEBHOOK, 'webhook delivery disabled' );
			return;
		}

		$claim = $repository->claim_batch(
			OutboundEventRepository::DESTINATION_WEBHOOK,
			self::WEBHOOK_BATCH_SIZE,
			self::LEASE_SECONDS
		);
		if ( null === $claim || empty( $claim['rows'] ) ) {
			self::schedule_pending( $repository, OutboundEventRepository::DESTINATION_WEBHOOK );
			return;
		}

		$token = (string) $claim['token'];
		foreach ( $claim['rows'] as $row ) {
			$id   = (int) ( $row['id'] ?? 0 );
			$data = json_decode( (string) ( $row['event_data'] ?? '' ), true );
			if ( $id <= 0 || ! is_array( $data ) ) {
				if ( $id > 0 ) {
					$repository->mark_dead( $token, [ $id ], 'stored webhook data is invalid' );
				}
				continue;
			}

			$result = $delivery->send_detailed( (string) ( $row['event_type'] ?? '' ), $data );
			if ( ! empty( $result['success'] ) ) {
				$repository->mark_sent( $token, [ $id ] );
				continue;
			}

			$error = (string) ( $result['error'] ?? 'webhook delivery failed' );
			$code  = (int) ( $result['http_code'] ?? 0 );
			if ( empty( $result['retryable'] ) ) {
				$repository->mark_dead( $token, [ $id ], $error, $code );
				self::log_failure( $error );
				continue;
			}

			$delay = max(
				self::retry_delay_for_rows( [ $row ] ),
				(int) ( $result['retry_after'] ?? 0 )
			);
			$repository->retry_claimed( $token, [ $id ], $error, $code, $delay );
		}

		self::schedule_pending( $repository, OutboundEventRepository::DESTINATION_WEBHOOK );
	}

	public static function maintain(): void {
		$repository = new OutboundEventRepository();
		$repository->recover_expired_leases();
		for ( $pass = 0; $pass < 10; $pass++ ) {
			if ( $repository->prune( 500 ) < 500 ) {
				break;
			}
		}
		self::ensure_scheduled( $repository );
	}

	/**
	 * Repair a missed worker schedule from a privileged request or maintenance run.
	 */
	public static function ensure_scheduled( ?OutboundEventRepository $repository = null ): void {
		$repository = $repository ?: new OutboundEventRepository();
		foreach ( [ OutboundEventRepository::DESTINATION_CONSOLE, OutboundEventRepository::DESTINATION_WEBHOOK ] as $destination ) {
			$next = $repository->next_available_at( $destination );
			if ( null !== $next && $next <= time() ) {
				self::schedule_at( $destination, $next );
			}
		}
	}

	public static function schedule_console( int $delay = 1 ): void {
		self::schedule( StatePush::NOTIFICATION_DISPATCH_HOOK, max( 1, $delay ) );
	}

	private static function schedule_pending( OutboundEventRepository $repository, string $destination ): void {
		$next = $repository->next_available_at( $destination );
		if ( null !== $next ) {
			self::schedule_at( $destination, $next );
		}
	}

	private static function schedule_at( string $destination, int $timestamp ): void {
		if ( OutboundEventRepository::DESTINATION_WEBHOOK === $destination ) {
			self::schedule_webhook( $timestamp - time() );
		} else {
			self::schedule_console( $timestamp - time() );
		}
	}

	public static function schedule_webhook( int $delay = 1 ): void {
		self::schedule( 'sitefort_webhook_retry', max( 1, $delay ) );
	}

	public static function schedule_audit( int $delay ): void {
		self::schedule( StatePush::AUDIT_DISPATCH_HOOK, max( 1, $delay ) );
	}

	public static function deterministic_event_id( string $namespace, string $value ): string {
		$hex     = substr( hash( 'sha256', $namespace . "\0" . $value ), 0, 32 );
		$hex[12] = '5';
		$hex[16] = dechex( ( hexdec( $hex[16] ) & 0x3 ) | 0x8 );

		return substr( $hex, 0, 8 ) . '-'
			. substr( $hex, 8, 4 ) . '-'
			. substr( $hex, 12, 4 ) . '-'
			. substr( $hex, 16, 4 ) . '-'
			. substr( $hex, 20, 12 );
	}

	private static function schedule( string $hook, int $delay ): void {
		$timestamp = time() + $delay;
		if ( function_exists( '\\as_get_scheduled_actions' ) && function_exists( '\\as_schedule_single_action' ) ) {
			try {
				// Pending only, so a running dispatch can still queue its successor.
				$pending = InstallationScope::as_get_scheduled_actions( [
					'hook'     => $hook,
					'args'     => [],
					'group'    => 'sitefort_cloud',
					'status'   => 'pending',
					'orderby'  => 'date',
					'order'    => 'ASC',
					'per_page' => 1,
				] );
				$next = is_array( $pending ) ? reset( $pending ) : false;
				$date = is_object( $next ) && method_exists( $next, 'get_schedule' ) ? $next->get_schedule()->get_date() : null;
				if ( $date instanceof \DateTimeInterface && $date->getTimestamp() <= $timestamp + 5 ) {
					return;
				}

				$action_id = InstallationScope::as_schedule_single_action( $timestamp, $hook, [], 'sitefort_cloud' );
				if ( (int) $action_id > 0 ) {
					return;
				}
				self::log_failure( 'Action Scheduler did not accept ' . $hook . '.' );
			} catch ( \Throwable $throwable ) {
				self::log_failure( $throwable->getMessage() );
			}
		}

		$next = InstallationScope::wp_next_scheduled( $hook, [] );
		if ( false !== $next && (int) $next <= $timestamp + 5 ) {
			return;
		}
		// WP-Cron refuses a twin event within ten minutes; the earlier run reschedules the rest.
		if ( false !== $next ) {
			InstallationScope::wp_clear_scheduled_hook( $hook, [], true );
		}
		$result = InstallationScope::wp_schedule_single_event( $timestamp, $hook, [], true );
		if ( is_wp_error( $result ) ) {
			self::log_failure( $result->get_error_message() );
		} elseif ( ! $result ) {
			self::log_failure( 'WP-Cron did not accept ' . $hook . '.' );
		}
	}

	/** @param array<int,array<string,mixed>> $rows */
	private static function dispatch_console_rows_individually(
		SecureApi $api,
		OutboundEventRepository $repository,
		string $token,
		array $rows
	): void {
		foreach ( $rows as $row ) {
			$id   = (int) ( $row['id'] ?? 0 );
			$data = json_decode( (string) ( $row['event_data'] ?? '' ), true );
			if ( $id <= 0 || ! is_array( $data ) ) {
				if ( $id > 0 ) {
					$repository->mark_dead( $token, [ $id ], 'stored event data is invalid' );
				}
				continue;
			}

			$result = $api->post_background_detailed(
				'services/state/push',
				[
					'events' => [
						[
							'event_id'        => (string) ( $row['event_id'] ?? '' ),
							'event_type'      => (string) ( $row['event_type'] ?? '' ),
							'data'            => $data,
							'source_revision' => self::source_revision( $row ),
						],
					],
					'plugin_version' => defined( 'SITEFORT_VERSION' ) ? SITEFORT_VERSION : 'dev',
				]
			);

			if ( ! empty( $result['success'] ) ) {
				$repository->mark_sent( $token, [ $id ] );
				continue;
			}

			$error = trim( (string) ( $result['error_code'] ?? '' ) . ': ' . (string) ( $result['error'] ?? '' ), ': ' );
			$code  = (int) ( $result['http_code'] ?? 0 );
			if ( empty( $result['retryable'] ) ) {
				$repository->mark_dead( $token, [ $id ], $error !== '' ? $error : 'permanent Console delivery failure', $code );
				self::log_failure( $error );
				continue;
			}

			$delay = max( self::retry_delay_for_rows( [ $row ] ), (int) ( $result['retry_after'] ?? 0 ) );
			$repository->retry_claimed( $token, [ $id ], $error !== '' ? $error : 'temporary Console delivery failure', $code, $delay );
		}

		self::schedule_pending( $repository, OutboundEventRepository::DESTINATION_CONSOLE );
	}

	/**
	 * Order events by their original enqueue time, then row ID.
	 *
	 * @param array<string,mixed> $row
	 */
	private static function source_revision( array $row ): string {
		return sprintf( '%020d:%020d', (int) ( $row['created_at'] ?? 0 ), (int) ( $row['id'] ?? 0 ) );
	}

	private static function build_console_api(): ?SecureApi {
		$settings = ConsoleGate::sync_settings();
		if ( null === $settings ) {
			return null;
		}

		return new SecureApi(
			(string) ( $settings['license_key'] ?? '' ),
			(string) $settings['site_token'],
			(string) $settings['site_secret']
		);
	}

	/** @param array<int,array<string,mixed>> $rows */
	private static function retry_delay_for_rows( array $rows ): int {
		$attempt = 1;
		foreach ( $rows as $row ) {
			$attempt = max( $attempt, (int) ( $row['attempts'] ?? 1 ) );
		}
		$delays = [ 60, 300, 900, 3600, 21600, 86400 ];
		$delay  = $delays[ min( count( $delays ) - 1, max( 0, $attempt - 1 ) ) ];
		$jitter = function_exists( 'wp_rand' ) ? wp_rand( 0, max( 1, (int) floor( $delay * 0.1 ) ) ) : 0;
		return $delay + $jitter;
	}

	private static function log_failure( string $message ): void {
		if ( InstallationScope::get_transient( self::LOG_TRANSIENT ) ) {
			return;
		}
		InstallationScope::set_transient( self::LOG_TRANSIENT, '1', 5 * MINUTE_IN_SECONDS );
		sitefort_log( '[SiteFort] Outbound event delivery: ' . sanitize_text_field( $message ) );
	}
}
