<?php

declare(strict_types=1);

namespace SiteFort\Modules\Cloud\Service;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Includes\Capabilities;
use SiteFort\Includes\SettingsStore;
use SiteFort\Includes\InstallationScope;
use SiteFort\Modules\WhiteLabel\WhiteLabel;

/** wp-admin notice for a pending Console connection request; SiteFort pages show ConsoleGateBanner instead. */
class ConsoleGateNotice {

	private const NOTICE_DISMISSED_AT_KEY = 'console_gate_notice_dismissed_at';

	// Shared with the in-app banner, so dismissing either one hides both.
	public static function pending_notice_is_active(): bool {
		$status = ConsoleGate::status();
		if ( ! $status['pending_request'] ) {
			return false;
		}

		$dismissed_at = absint( SettingsStore::get_field( SettingsStore::COL_STATE, self::NOTICE_DISMISSED_AT_KEY, 0 ) );
		return $dismissed_at !== $status['last_request_at'];
	}

	public static function render(): void {
		if ( ! Capabilities::can_manage_plugin() || ! self::pending_notice_is_active() ) {
			return;
		}

		WhiteLabel::render_notice( [
			'title'   => __( 'Console connection needs your approval', 'sitefort' ),
			'copy'    => __( 'Review the request to allow SiteFort Console to manage this site and receive site reports.', 'sitefort' ),
			'action'  => [
				'label' => __( 'Review request', 'sitefort' ),
				'url'   => add_query_arg( 'tab', 'integrations', InstallationScope::admin_url( 'admin.php?page=sitefort-settings' ) ) . '#console-connection',
			],
			'dismiss' => [ 'action' => 'sitefort_dismiss_console_gate_notice', 'nonce' => wp_create_nonce( 'sitefort_nonce' ) ],
		] );
	}

	// Cosmetic only; the next request shows it again.
	public static function handle_dismiss_pending_ajax(): void {
		check_ajax_referer( 'sitefort_nonce', false );
		if ( ! Capabilities::can_manage_plugin() ) {
			wp_send_json_error( [ 'message' => __( 'Unauthorized', 'sitefort' ) ], 403 );
		}

		$status = ConsoleGate::status();
		SettingsStore::set_field( SettingsStore::COL_STATE, self::NOTICE_DISMISSED_AT_KEY, $status['last_request_at'] );
		wp_send_json_success();
	}
}
