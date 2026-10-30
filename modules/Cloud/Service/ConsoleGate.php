<?php

declare(strict_types=1);

namespace SiteFort\Modules\Cloud\Service;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Modules\AuditLog\AuditLog;
use SiteFort\Modules\Cloud\Services\StatePush;

/**
 * Console access needs two independent switches, and only this class combines them:
 *
 * - console_enabled is Console's side. Console turns it on for sites linked to an account that
 *   uses Console (license sync, activation, console.enable/disable). It never means the site agreed.
 * - console_gate_allowed is the site's side. Only wp-admin sets it (plus the pre-gate grandfather
 *   migration); no Console payload can.
 *
 * Reporting and remote commands require both: use access_allowed() or sync_settings(), never
 * either flag alone. While the gate is closed, an "on" request from Console is held pending.
 */
class ConsoleGate {

	/** Commands Console may send while access is off: the toggle itself and license-only sync. */
	public const ACCESS_INDEPENDENT_COMMANDS = [ 'console.enable', 'console.disable', 'license.sync' ];

	/**
	 * Both sides agree. Remote commands check this; outbound reporting uses sync_settings().
	 *
	 * @param array<string,mixed>|null $settings Cloud settings, read fresh when omitted.
	 */
	public static function access_allowed( ?array $settings = null ): bool {
		$settings = $settings ?? CloudSettings::get_all();

		return ! empty( $settings['console_gate_allowed'] ) && ! empty( $settings['console_enabled'] );
	}

	/**
	 * Settings for a signed Console report, or null when this site must not report.
	 *
	 * @return array<string,mixed>|null
	 */
	public static function sync_settings(): ?array {
		$settings = CloudSettings::get_all();
		if ( ! self::access_allowed( $settings ) ) {
			return null;
		}
		if ( empty( $settings['site_token'] ) || empty( $settings['site_secret'] ) ) {
			return null;
		}
		$migration_status = strtolower( trim( (string) ( $settings['migration_status'] ?? 'none' ) ) );
		if ( $migration_status !== '' && $migration_status !== 'none' ) {
			return null; // Migrated copy is paused until Console resolves the move.
		}

		return $settings;
	}

	public static function is_access_independent_command( string $command ): bool {
		return in_array( strtolower( $command ), self::ACCESS_INDEPENDENT_COMMANDS, true );
	}

	/**
	 * @return array{gate_allowed:bool,pending_request:bool,connected:bool,last_request_at:int,effective_state:string,label:string}
	 */
	public static function status(): array {
		$settings = CloudSettings::get_all();

		$gate_allowed     = ! empty( $settings['console_gate_allowed'] );
		// Enforced on read so a racing command write cannot leave the pair inconsistent.
		$pending_request  = ! $gate_allowed && ! empty( $settings['console_pending_request'] );
		$connected        = ! empty( $settings['console_enabled'] );
		$last_request_at  = absint( $settings['console_last_request_at'] ?? 0 );
		$linked           = ! empty( $settings['site_token'] ) && ! empty( $settings['site_secret'] );
		$effective_state  = ( $linked && self::access_allowed( $settings ) ) ? 'on' : 'off';

		if ( ! $gate_allowed && ! $pending_request ) {
			$label = __( 'Not Connected', 'sitefort' );
		} elseif ( ! $gate_allowed && $pending_request ) {
			$label = __( 'Waiting for Approval', 'sitefort' );
		} elseif ( 'off' === $effective_state ) {
			$label = __( 'Enabled, Not Connected', 'sitefort' );
		} else {
			$label = __( 'Connected', 'sitefort' );
		}

		return [
			'gate_allowed'     => $gate_allowed,
			'pending_request'  => $pending_request,
			'connected'        => $connected,
			'last_request_at'  => $last_request_at,
			'effective_state'  => $effective_state,
			'label'            => $label,
		];
	}

	/**
	 * Never reads the gate flag from Console, so no payload can open the gate remotely.
	 *
	 * @return array<string,mixed>
	 */
	public static function handle_console_command( bool $desired_state ): array {
		$settings = CloudSettings::get_all();
		$gate_allowed = ! empty( $settings['console_gate_allowed'] );

		// Console's side is recorded either way; a closed gate still keeps access off.
		$changes = [ 'console_enabled' => $desired_state ];
		if ( ! $gate_allowed && $desired_state && empty( $settings['console_pending_request'] ) ) {
			$changes['console_pending_request'] = true;
			$changes['console_last_request_at'] = time();
			AuditLog::add_log( 'Console Connection Requested', [], 'warning', 'settings' );
		} elseif ( ! $gate_allowed && ! $desired_state && ! empty( $settings['console_pending_request'] ) ) {
			// Doubles as Console's only way to withdraw a pending request.
			$changes['console_pending_request'] = false;
			AuditLog::add_log( 'Console Connection Request Withdrawn', [], 'warning', 'settings' );
		}
		CloudSettings::update( $changes );

		if ( $gate_allowed && $desired_state ) {
			StatePush::schedule_full_push();
		}

		return self::command_result();
	}

	/**
	 * Full gate state on every ack, so Console never has to infer it from the command name.
	 *
	 * @return array<string,mixed>
	 */
	private static function command_result(): array {
		$status = self::status();

		return [
			'ok'                      => true,
			'console_enabled'         => $status['connected'],
			'pending'                 => $status['pending_request'],
			'console_gate_allowed'    => $status['gate_allowed'],
			'console_pending_request' => $status['pending_request'],
		];
	}

	/**
	 * @return array{gate_allowed:bool}
	 */
	public static function set_gate( bool $allowed ): array {
		if ( $allowed ) {
			// Nothing else clears pending once the gate is open.
			CloudSettings::update( [
				'console_gate_allowed'    => true,
				'console_pending_request' => false,
			] );
			AuditLog::add_log( 'Console Gate Enabled', [], 'warning', 'settings' );
			StatePush::push_gate_status_after_response();
			if ( self::access_allowed() ) {
				StatePush::schedule_full_push();
			}
			return [ 'gate_allowed' => true ];
		}

		// console_enabled stays as Console set it; the closed gate alone stops access.
		CloudSettings::update( [
			'console_gate_allowed'     => false,
			'console_pending_request'  => false,
		] );
		AuditLog::add_log( 'Console Gate Disabled', [], 'warning', 'settings' );
		StatePush::push_gate_status_after_response();

		return [ 'gate_allowed' => false ];
	}

	/**
	 * @return array{gate_allowed:bool,connected:bool}
	 */
	public static function approve(): array {
		$changes = [
			'console_gate_allowed'    => true,
			'console_pending_request' => false,
		];
		// A pending request is Console asking for on; without one, Console's side stays as Console set it.
		if ( self::status()['pending_request'] ) {
			$changes['console_enabled'] = true;
		}
		CloudSettings::update( $changes );
		AuditLog::add_log( 'Console Connection Approved', [], 'warning', 'settings' );
		// schedule_full_push() alone is cron-dependent and can strand Console on "waiting".
		StatePush::push_gate_status_after_response();
		$connected = self::access_allowed();
		if ( $connected ) {
			StatePush::schedule_full_push();
		}

		return [ 'gate_allowed' => true, 'connected' => $connected ];
	}

	/**
	 * @return array{pending_request:bool}
	 */
	public static function dismiss(): array {
		CloudSettings::update( [ 'console_pending_request' => false ] );
		AuditLog::add_log( 'Console Connection Dismissed', [], 'warning', 'settings' );
		StatePush::push_gate_status_after_response();

		return [ 'pending_request' => false ];
	}

	public static function mark_grandfathered(): void {
		CloudSettings::update( [ 'console_gate_allowed' => true ] );
		AuditLog::add_log( 'Console Connection Grandfathered', [], 'warning', 'settings' );
	}
}
