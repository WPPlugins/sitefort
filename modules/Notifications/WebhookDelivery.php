<?php

declare(strict_types=1);

namespace SiteFort\Modules\Notifications;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Includes\RemoteUrlValidator;
use SiteFort\Includes\SecretManager;
use SiteFort\Modules\Cloud\Services\OutboundEventDispatcher;
use SiteFort\Includes\InstallationScope;

/**
 * Webhook Delivery - sends security notifications to Slack, Discord, or generic webhooks.
 *
 * Supports three providers:
 *  - slack:   Sends Block Kit formatted messages.
 *  - discord: Sends embed-formatted messages.
 *  - generic: Sends a plain JSON payload.
 *
 */
class WebhookDelivery {

	private const SLACK_URL_PATTERN = '/^https:\/\/hooks\.slack\.com\/services\/.+$/';
	private const DISCORD_URL_PATTERN = '/^https:\/\/(discord\.com|discordapp\.com)\/api\/webhooks\/.+$/';

	/**
	 * @var array<string,mixed>|NotificationSettings
	 */
	private $settings_source;

	/**
	 * @param array<string,mixed>|NotificationSettings $settings_source
	 */
	public function __construct( $settings_source ) {
		$this->settings_source = $settings_source;
	}

	/**
	 * Resolve the latest webhook settings.
	 *
	 * @return array<string,mixed>
	 */
	private function get_settings(): array {
		if ( $this->settings_source instanceof NotificationSettings ) {
			return $this->settings_source->get_all();
		}

		if ( is_array( $this->settings_source ) ) {
			return $this->settings_source;
		}

		return [];
	}

	/**
	 * Validate and normalize webhook provider.
	 */
	private function normalize_provider( string $provider ): string {
		return in_array( $provider, [ 'slack', 'discord', 'generic' ], true ) ? $provider : 'slack';
	}

	/**
	 * Validate a webhook URL against the selected provider.
	 */
	public static function validate_webhook_url( string $provider, string $url ): bool {
		$provider = in_array( $provider, [ 'slack', 'discord', 'generic' ], true ) ? $provider : 'slack';
		$url = trim( $url );
		if ( '' === $url ) {
			return false;
		}

		if ( ! RemoteUrlValidator::is_safe_https_url( $url ) ) {
			return false;
		}

		if ( 'slack' === $provider ) {
			return 1 === preg_match( self::SLACK_URL_PATTERN, $url );
		}

		if ( 'discord' === $provider ) {
			return 1 === preg_match( self::DISCORD_URL_PATTERN, $url );
		}

		return true;
	}

	private function resolve_target( array $settings ): array {
		if ( $this->settings_source instanceof NotificationSettings ) {
			return $this->settings_source->resolve_active_webhook();
		}

		$provider = $this->normalize_provider(
			(string) ( $settings['webhook_active_provider'] ?? $settings['webhook_provider'] ?? 'slack' )
		);

		$url = '';
		if ( isset( $settings['webhook_provider_urls'] ) && is_array( $settings['webhook_provider_urls'] ) ) {
			$url = trim( (string) ( $settings['webhook_provider_urls'][ $provider ] ?? '' ) );
		}

		if ( '' === $url ) {
			$url = trim( (string) ( $settings['webhook_url'] ?? '' ) );
		}

		if ( ! self::validate_webhook_url( $provider, $url ) ) {
			$url = '';
		}

		return [
			'provider' => $provider,
			'url'      => $url,
		];
	}

	/**
	 * Whether webhook delivery is enabled and configured.
	 */
	public function is_enabled(): bool {
		$settings = $this->get_settings();
		if ( empty( $settings['webhook_enabled'] ) ) {
			return false;
		}

		$target = $this->resolve_target( $settings );
		return '' !== $target['url'];
	}

	/**
	 * Send notification to Slack/Discord/generic webhook.
	 *
	 * @param string $event_type Event identifier (e.g. 'security.scan_completed').
	 * @param array  $data       Event-specific data.
	 * @param bool   $is_retry   Whether this is a retry attempt (prevents infinite retry chains).
	 * @return bool Whether the webhook responded successfully.
	 */
	public function send( string $event_type, array $data, bool $is_retry = false ): bool {
		$result = $this->send_detailed( $event_type, $data );

		if ( empty( $result['success'] ) && ! $is_retry && ! empty( $result['retryable'] ) ) {
			OutboundEventDispatcher::enqueue_webhook(
				wp_generate_uuid4(),
				$event_type,
				$data
			);
		}

		return ! empty( $result['success'] );
	}

	/**
	 * Send once and expose enough detail for durable retry handling.
	 *
	 * @return array{success:bool,retryable:bool,http_code:int,error:string,retry_after:int}
	 */
	public function send_detailed( string $event_type, array $data ): array {
		$settings = $this->get_settings();
		if ( empty( $settings['webhook_enabled'] ) ) {
			return $this->delivery_result( false, false, 0, 'webhook delivery disabled' );
		}

		if ( 'security.firewall_block' === $event_type && ! $this->is_firewall_digest_payload( $data ) ) {
			return $this->delivery_result( true, false, 0, '' );
		}

		$target = $this->resolve_target( $settings );
		$url = $target['url'];
		if ( '' === $url ) {
			return $this->delivery_result( false, false, 0, 'webhook URL is invalid' );
		}

		$provider = $target['provider'];

		$payload  = $this->format_payload( $provider, $event_type, $data );
		$body_json = wp_json_encode( $payload );
		if ( false === $body_json ) {
			return $this->delivery_result( false, false, 0, 'webhook payload encoding failed' );
		}

		$headers = [ 'Content-Type' => 'application/json' ];

		// Send the webhook signature header for generic receivers.
		if ( 'generic' === $provider ) {
			$secret = $this->get_webhook_secret();
			if ( $secret ) {
				$signature = 'sha256=' . hash_hmac( 'sha256', $body_json, $secret );
				$headers['X-SiteFort-Signature'] = $signature;
			}
		}

		$request_args = [
			'body'    => $body_json,
			'headers' => $headers,
			'timeout' => 5,
			'reject_unsafe_urls' => true,
		];

		$response = function_exists( 'wp_safe_remote_post' )
			? wp_safe_remote_post( $url, $request_args )
			: wp_remote_post( $url, $request_args );

		if ( is_wp_error( $response ) ) {
			return $this->delivery_result( false, true, 0, $response->get_error_message() );
		}

		$response_code = (int) wp_remote_retrieve_response_code( $response );
		if ( $response_code >= 200 && $response_code < 300 ) {
			return $this->delivery_result( true, false, $response_code, '' );
		}

		$retryable = in_array( $response_code, [ 408, 425, 429 ], true ) || $response_code >= 500;
		$retry_after = $retryable
			? $this->parse_retry_after( (string) wp_remote_retrieve_header( $response, 'retry-after' ) )
			: 0;

		return $this->delivery_result(
			false,
			$retryable,
			$response_code,
			$response_code > 0 ? 'webhook returned HTTP ' . $response_code : 'webhook returned no HTTP status',
			$retry_after
		);
	}

	/** @return array{success:bool,retryable:bool,http_code:int,error:string,retry_after:int} */
	private function delivery_result(
		bool $success,
		bool $retryable,
		int $http_code,
		string $error,
		int $retry_after = 0
	): array {
		return [
			'success'     => $success,
			'retryable'   => $retryable,
			'http_code'   => $http_code,
			'error'       => $error,
			'retry_after' => max( 0, min( DAY_IN_SECONDS, $retry_after ) ),
		];
	}

	private function parse_retry_after( string $value ): int {
		$value = trim( $value );
		if ( '' === $value ) {
			return 0;
		}

		if ( ctype_digit( $value ) ) {
			return (int) $value;
		}

		$timestamp = strtotime( $value );
		return false === $timestamp ? 0 : max( 0, $timestamp - time() );
	}

	/**
	 * Firewall webhook delivery is digest-only. Legacy single-block payloads are ignored.
	 */
	private function is_firewall_digest_payload( array $data ): bool {
		return isset( $data['blocked_count'] )
			|| isset( $data['digest_period'] )
			|| ( isset( $data['by_type'] ) && is_array( $data['by_type'] ) );
	}

	/**
	 * Retry handler for failed webhook deliveries.
	 *
	 * Hooked to 'sitefort_webhook_retry' via the Notifications module.
	 *
	 * @param string $event_type Event identifier.
	 * @param array  $data       Event-specific data.
	 */
	public function retry_send( string $event_type = '', array $data = [] ): void {
		// Import pre-upgrade cron payloads, then run the payload-free durable worker.
		if ( '' !== $event_type ) {
			$encoded = wp_json_encode( [ $event_type, $data ] );
			OutboundEventDispatcher::enqueue_webhook(
				OutboundEventDispatcher::deterministic_event_id(
					'legacy_webhook_retry',
					is_string( $encoded ) ? $encoded : $event_type
				),
				$event_type,
				$data
			);
		}

		OutboundEventDispatcher::dispatch_webhooks( $this );
	}

	/**
	 * Get or auto-generate the webhook signing secret.
	 *
	 * @return string|false The HMAC secret, or false if encryption is unavailable.
	 */
	private function get_webhook_secret() {
		$secret = SecretManager::get( 'webhook_hmac_secret' );
		if ( false === $secret || '' === $secret ) {
			// Auto-generate a 32-byte hex secret on first use.
			try {
				$secret = bin2hex( random_bytes( 32 ) );
				SecretManager::set( 'webhook_hmac_secret', $secret );
			} catch ( \Exception $e ) {
				return false;
			}
		}
		return $secret;
	}

	/**
	 * Normalize a scalar value for message output.
	 */
	private function normalize_text( $value, int $max_length = 160 ): string {
		if ( ! is_scalar( $value ) ) {
			return '';
		}

		$text = trim( wp_strip_all_tags( (string) $value ) );
		if ( '' === $text ) {
			return '';
		}

		if ( strlen( $text ) > $max_length ) {
			return substr( $text, 0, $max_length - 3 ) . '...';
		}

		return $text;
	}

	/**
	 * Add a fact row when the value is non-empty.
	 *
	 * @param array<int,array{key:string,label:string,value:string}> $facts Internal rows; keys are not emitted.
	 * @param mixed                                       $value
	 */
	private function add_fact( array &$facts, string $label, $value, string $key ): void {
		$text = $this->normalize_text( $value );
		if ( '' === $text ) {
			return;
		}

		$facts[] = [
			'key'   => $key,
			'label' => $label,
			'value' => $text,
		];
	}

	/**
	 * Normalize keyed counters from event payloads.
	 *
	 * @return array<string,int>
	 */
	private function normalize_counts( array $counts ): array {
		$normalized = [];
		foreach ( $counts as $key => $value ) {
			if ( ! is_scalar( $key ) ) {
				continue;
			}

			$normalized[ sanitize_key( (string) $key ) ] = max( 0, (int) $value );
		}

		return $normalized;
	}

	/**
	 * Resolve the SiteFort admin destination for the current event.
	 */
	private function get_action_url( string $event_type ): string {
		if ( in_array( $event_type, [ 'security.firewall_block', 'security.login_lockout' ], true ) ) {
			return InstallationScope::admin_url( 'admin.php?page=sitefort-firewall' );
		}

		if ( in_array( $event_type, [ 'security.scan_completed', 'security.vuln_detected', 'security.scan_failure' ], true ) ) {
			return InstallationScope::admin_url( 'admin.php?page=sitefort-scanner' );
		}

		return InstallationScope::admin_url( 'admin.php?page=sitefort-settings&tab=notifications' );
	}

	/**
	 * Resolve the primary action label for the current event.
	 */
	private function get_action_label( string $event_type ): string {
		if ( in_array( $event_type, [ 'security.scan_completed', 'security.vuln_detected', 'security.scan_failure' ], true ) ) {
			return __('Review Findings', 'sitefort');
		}

		if ( in_array( $event_type, [ 'security.firewall_block', 'security.login_lockout' ], true ) ) {
			return __('Review Firewall', 'sitefort');
		}

		return __('Open SiteFort', 'sitefort');
	}

	/**
	 * Resolve the notification accent color.
	 */
	private function get_event_color( string $event_type, array $data, string $severity ): int {
		if ( 'critical' === $severity ) {
			return 16711680;
		}

		if ( 'high' === $severity ) {
			return 16098851;
		}

		if ( 'security.scan_completed' === $event_type ) {
			$counts = $this->normalize_counts( (array) ( $data['by_type'] ?? [] ) );
			if ( ( $counts['malware'] ?? 0 ) > 0 ) {
				return 16711680;
			}
		}

		if ( in_array( $event_type, [ 'security.scan_failure', 'security.firewall_block', 'security.plugin_deactivated', 'security.login_url_changed' ], true ) ) {
			return 16098851;
		}

		return 3447003;
	}

	/**
	 * Build a normalized event presentation for webhook providers.
	 *
	 * @return array{
	 *   label:string,
	 *   title:string,
	 *   summary:string,
	 *   facts:array<int,array{label:string,value:string}>,
	 *   action_label:string,
	 *   action_url:string,
	 *   color:int,
	 *   severity:string,
	 *   site_name:string,
	 *   site_url:string,
	 *   site_display:string,
	 *   timestamp:string
	 * }
	 */
	private function build_presentation( string $event_type, array $data ): array {
		$labels = [
			'security.scan_completed'     => __('Scan Results', 'sitefort'),
			'security.vuln_detected'      => __('Vulnerability Detection', 'sitefort'),
			'security.scan_failure'       => __('Scan Error', 'sitefort'),
			'security.firewall_block'     => __('Firewall Block Digest', 'sitefort'),
			'security.login_lockout'      => __('Login Lockout', 'sitefort'),
			'security.2fa_change'         => 'Two-Factor Authentication Change',
			'security.tools_action'       => __('Administrative Tool Usage', 'sitefort'),
			'security.admin_login'        => __('Administrator Login', 'sitefort'),
			'security.plugin_deactivated' => 'SiteFort Deactivated',
			'security.login_url_changed'  => __('Login URL Changed', 'sitefort'),
		];

		$site_url     = home_url();
		$site_name    = $this->normalize_text( get_bloginfo( 'name' ), 120 );
		$site_host    = $this->normalize_text( wp_parse_url( $site_url, PHP_URL_HOST ), 120 );
		$site_display = $site_name;
		if ( '' !== $site_host && '' !== $site_name && strtolower( $site_host ) !== strtolower( $site_name ) ) {
			$site_display = $site_name . ' (' . $site_host . ')';
		} elseif ( '' === $site_display ) {
			$site_display = $site_host;
		}

		$label     = $labels[ $event_type ] ?? $this->normalize_text( $event_type );
		$severity  = strtolower( $this->normalize_text( $data['severity'] ?? '', 20 ) );
		$timestamp = $this->normalize_text( $data['detected_at'] ?? $data['login_time'] ?? $data['details']['Time'] ?? '', 40 );
		if ( '' === $timestamp ) {
			$timestamp = gmdate( 'Y-m-d H:i:s' ) . ' UTC';
		}

		$title   = $label;
		$summary = $this->normalize_text( $data['message'] ?? '', 280 );
		$facts   = [];
			$this->add_fact( $facts, __( 'Site', 'sitefort' ), $site_display, 'site' );

		switch ( $event_type ) {
			case 'security.scan_completed':
				$issues_count    = max( 0, (int) ( $data['issues_count'] ?? 0 ) );
				$counts          = $this->normalize_counts( (array) ( $data['by_type'] ?? [] ) );
				$malware_count   = $counts['malware'] ?? 0;
				$vuln_count      = $counts['vulnerability'] ?? 0;
				$other_count     = max( 0, $issues_count - $malware_count - $vuln_count );
					$severity_label = NotificationService::severity_label( $severity );
					$title           = ( 'none' !== $severity && '' !== $severity )
						? sprintf( /* translators: %s: severity label. */ __( '%s scan findings detected', 'sitefort' ), $severity_label )
						: __( 'Security scan findings detected', 'sitefort' );
					$summary         = sprintf(
						/* translators: 1: number of findings, 2: highest severity. */
						_n( 'Scan completed with %1$d finding. Highest severity: %2$s.', 'Scan completed with %1$d findings. Highest severity: %2$s.', $issues_count, 'sitefort' ),
						$issues_count,
						$severity_label
					);
					$this->add_fact( $facts, __( 'Severity', 'sitefort' ), $severity_label, 'severity' );
					$this->add_fact( $facts, __( 'Findings', 'sitefort' ), (string) $issues_count, 'findings' );
				if ( $malware_count > 0 ) {
						$this->add_fact( $facts, __( 'Malware', 'sitefort' ), (string) $malware_count, 'malware' );
				}
				if ( $vuln_count > 0 ) {
						$this->add_fact( $facts, __( 'Vulnerabilities', 'sitefort' ), (string) $vuln_count, 'vulnerabilities' );
				}
				if ( $other_count > 0 ) {
						$this->add_fact( $facts, __( 'Other Findings', 'sitefort' ), (string) $other_count, 'other_findings' );
				}
					$this->add_fact( $facts, __( 'Scan ID', 'sitefort' ), $data['scan_id'] ?? '', 'scan_id' );
				break;

			case 'security.vuln_detected':
				$vulns = isset( $data['vulnerabilities'] ) && is_array( $data['vulnerabilities'] ) ? $data['vulnerabilities'] : [];
				$count = isset( $data['count'] ) ? (int) $data['count'] : count( $vulns );
					$severity_label = NotificationService::severity_label( $severity );
					if ( $count > 1 ) {
						$title   = sprintf( /* translators: %d: vulnerability count. */ _n( '%d vulnerability detected', '%d vulnerabilities detected', $count, 'sitefort' ), $count );
						$summary = sprintf( /* translators: 1: vulnerability count, 2: severity. */ _n( '%1$d known vulnerability detected. Highest severity: %2$s.', '%1$d known vulnerabilities detected. Highest severity: %2$s.', $count, 'sitefort' ), $count, $severity_label );
						$this->add_fact( $facts, __( 'New Vulnerabilities', 'sitefort' ), (string) $count, 'new_vulnerabilities' );
						$this->add_fact( $facts, __( 'Highest Severity', 'sitefort' ), $severity_label, 'highest_severity' );
					$components = [];
					foreach ( array_slice( $vulns, 0, 5 ) as $vuln ) {
							$components[] = $this->normalize_text( (string) ( $vuln['plugin_name'] ?? __( 'Unknown', 'sitefort' ) ) );
					}
					if ( ! empty( $components ) ) {
							$this->add_fact( $facts, __( 'Components', 'sitefort' ), implode( ', ', $components ) . ( $count > 5 ? ', ...' : '' ), 'components' );
					}
				} else {
					$first = ! empty( $vulns ) && is_array( $vulns[0] ) ? $vulns[0] : [];
						$component = $this->normalize_text( (string) ( $first['plugin_name'] ?? __( 'Unknown component', 'sitefort' ) ) );
						$title   = ( 'none' !== $severity && '' !== $severity ) ? sprintf( /* translators: %s: severity label. */ __( '%s vulnerability detected', 'sitefort' ), $severity_label ) : __( 'Vulnerability detected', 'sitefort' );
						$summary = sprintf( /* translators: %s: component name. */ __( 'Known vulnerability detected in %s.', 'sitefort' ), $component );
						$this->add_fact( $facts, __( 'Component', 'sitefort' ), $component, 'component' );
						$this->add_fact( $facts, __( 'Severity', 'sitefort' ), $severity_label, 'severity' );
						$this->add_fact( $facts, 'CVE', (string) ( $first['cve_id'] ?? '' ), 'cve' );
				}
				break;

			case 'security.scan_failure':
				$title   = __( 'Security scan could not complete', 'sitefort' );
					$summary = '' !== $summary ? $summary : __( 'SiteFort could not finish the latest scan.', 'sitefort' );
					$this->add_fact( $facts, __( 'Failure Type', 'sitefort' ), $data['type'] ?? '', 'failure_type' );
					$this->add_fact( $facts, __( 'Scan ID', 'sitefort' ), $data['scan_id'] ?? '', 'scan_id' );
				break;

			case 'security.firewall_block':
				$blocked_count = max( 0, (int) ( $data['blocked_count'] ?? 0 ) );
				$digest_period = $this->normalize_text( $data['digest_period'] ?? '', 40 );
				$title   = __( 'Firewall block digest', 'sitefort' );
					if ( '' === $summary ) {
						$summary = '' !== $digest_period
							? sprintf( /* translators: 1: request count, 2: digest period. */ _n( 'SiteFort blocked %1$d request during the %2$s.', 'SiteFort blocked %1$d requests during the %2$s.', $blocked_count, 'sitefort' ), $blocked_count, $digest_period )
							: sprintf( /* translators: %d: request count. */ _n( 'SiteFort blocked %d request.', 'SiteFort blocked %d requests.', $blocked_count, 'sitefort' ), $blocked_count );
					}
					$this->add_fact( $facts, __( 'Digest Period', 'sitefort' ), $digest_period, 'digest_period' );
					$this->add_fact( $facts, __( 'Total Blocks', 'sitefort' ), $blocked_count > 0 ? (string) $blocked_count : '', 'total_blocks' );
				break;

			case 'security.login_lockout':
				$title   = __( 'Login lockout activated', 'sitefort' );
					$summary = '' !== $summary ? $summary : __( 'SiteFort locked out repeated failed login attempts.', 'sitefort' );
					$this->add_fact( $facts, __( 'Scope', 'sitefort' ), 'user' === $this->normalize_text( $data['type'] ?? '', 20 ) ? __( 'Account', 'sitefort' ) : __( 'IP Address', 'sitefort' ), 'scope' );
					$this->add_fact( $facts, __( 'Identifier', 'sitefort' ), $data['identifier'] ?? '', 'identifier' );
					$this->add_fact( $facts, __( 'Threshold', 'sitefort' ), $data['threshold'] ?? '', 'threshold' );
					$this->add_fact( $facts, __( 'Window', 'sitefort' ), $data['detection_window'] ?? '', 'window' );
					$this->add_fact( $facts, __( 'Lockout', 'sitefort' ), $data['lockout_duration'] ?? '', 'lockout' );
				break;

			case 'security.2fa_change':
				$title   = __( 'Two-factor authentication updated', 'sitefort' );
					$summary = '' !== $summary ? $summary : __( 'SiteFort updated two-factor authentication settings.', 'sitefort' );
					$this->add_fact( $facts, __( 'User', 'sitefort' ), $data['username'] ?? '', 'user' );
					$this->add_fact( $facts, __( 'Action', 'sitefort' ), NotificationService::action_label( $this->normalize_text( $data['action'] ?? '', 30 ) ), 'action' );
				break;

			case 'security.tools_action':
				$title   = __( 'Security tool action completed', 'sitefort' );
					$summary = '' !== $summary ? $summary : __( 'A SiteFort administrative tool finished successfully.', 'sitefort' );
					$this->add_fact( $facts, __( 'Action', 'sitefort' ), $data['details']['Action'] ?? '', 'action' );
				break;

			case 'security.admin_login':
				$title   = __( 'Administrator login detected', 'sitefort' );
					$summary = '' !== $summary ? $summary : __( 'An administrator authenticated successfully.', 'sitefort' );
					$this->add_fact( $facts, __( 'User', 'sitefort' ), $data['username'] ?? '', 'user' );
					$this->add_fact( $facts, __( 'IP Address', 'sitefort' ), $data['ip_address'] ?? '', 'ip_address' );
					$this->add_fact( $facts, __( 'Browser', 'sitefort' ), $data['browser'] ?? '', 'browser' );
				break;

			case 'security.plugin_deactivated':
				$title   = __( 'SiteFort plugin deactivated', 'sitefort' );
					$summary = '' !== $summary ? $summary : __( 'SiteFort was deactivated on this site.', 'sitefort' );
					$this->add_fact( $facts, __( 'User', 'sitefort' ), $data['username'] ?? '', 'user' );
					$this->add_fact( $facts, __( 'IP Address', 'sitefort' ), $data['details']['IP Address'] ?? '', 'ip_address' );
				break;
		}

			$this->add_fact( $facts, __( 'Time', 'sitefort' ), $timestamp, 'time' );

		if ( isset( $data['details'] ) && is_array( $data['details'] ) ) {
			foreach ( $data['details'] as $detail_label => $detail_value ) {
				if ( ! is_scalar( $detail_label ) ) {
					continue;
				}

				$label_text = NotificationService::detail_label( $this->normalize_text( $detail_label, 40 ) );
				$detail_key = strtolower( str_replace( ' ', '_', (string) $detail_label ) );
				if ( $detail_key === 'ip' ) $detail_key = 'ip_address';
				if ( '' === $label_text ) {
					continue;
				}

				$already_present = false;
				foreach ( $facts as $fact ) {
					if ( $fact['key'] === $detail_key ) {
						$already_present = true;
						break;
					}
				}
				if ( $already_present ) {
					continue;
				}

				$this->add_fact( $facts, $label_text, $detail_value, $detail_key );
			}
		}

		return [
			'label'        => $label,
			'title'        => $this->normalize_text( $title, 120 ),
			'summary'      => $this->normalize_text( $summary, 280 ),
			// Preserve the existing public label/value shape; deduplication keys stay internal.
			'facts'        => array_map( static fn( array $fact ): array => [ 'label' => $fact['label'], 'value' => $fact['value'] ], $facts ),
			'action_label' => $this->get_action_label( $event_type ),
			'action_url'   => $this->get_action_url( $event_type ),
			'color'        => $this->get_event_color( $event_type, $data, $severity ),
			'severity'     => $severity,
			'site_name'    => $site_name,
			'site_url'     => $site_url,
			'site_display' => $site_display,
			'timestamp'    => $timestamp,
		];
	}

	/**
	 * Format the webhook payload for the given provider.
	 *
	 * @param string $provider   One of 'slack', 'discord', 'generic'.
	 * @param string $event_type Event identifier.
	 * @param array  $data       Event-specific data.
	 * @return array Payload to send as JSON.
	 */
	private function format_payload( string $provider, string $event_type, array $data ): array {
		$presentation = $this->build_presentation( $event_type, $data );
			$message      = sprintf( /* translators: 1: notification title, 2: site name or URL. */ __( '[SiteFort] %1$s on %2$s', 'sitefort' ), $presentation['title'], $presentation['site_display'] );

		if ( $provider === 'slack' ) {
			$blocks = [
				[
					'type' => 'header',
					'text' => [
						'type' => 'plain_text',
						'text' => "\xF0\x9F\x9B\xA1\xEF\xB8\x8F " . $presentation['title'],
					],
				],
				[
					'type' => 'section',
					'text' => [
						'type' => 'mrkdwn',
						'text' => $presentation['summary'],
					],
				],
			];

			$fields = [];
			foreach ( array_slice( $presentation['facts'], 0, 10 ) as $fact ) {
				$fields[] = [
					'type' => 'mrkdwn',
					'text' => '*' . $fact['label'] . "*\n" . $fact['value'],
				];
			}
			if ( ! empty( $fields ) ) {
				$blocks[] = [
					'type'   => 'section',
					'fields' => $fields,
				];
			}

			$blocks[] = [
				'type' => 'actions',
				'elements' => [
					[
						'type' => 'button',
						'text' => [
							'type' => 'plain_text',
							'text' => $presentation['action_label'],
						],
						'url' => $presentation['action_url'],
					],
				],
			];

			$blocks[] = [
				'type' => 'context',
				'elements' => [
					[
						'type' => 'mrkdwn',
						'text' => 'SiteFort | ' . $presentation['label'] . ' | ' . $presentation['site_display'],
					],
				],
			];

			return [
				'text'   => $message,
				'blocks' => $blocks,
			];
		}

		if ( $provider === 'discord' ) {
			$fields = [];
			foreach ( array_slice( $presentation['facts'], 0, 12 ) as $fact ) {
				$fields[] = [
					'name'   => $fact['label'],
					'value'  => $fact['value'],
					'inline' => true,
				];
			}

			return [
				'content' => $message,
				'embeds'  => [
					[
						'title'       => "\xF0\x9F\x9B\xA1\xEF\xB8\x8F " . $presentation['title'],
						'description' => $presentation['summary'],
						'url'         => $presentation['action_url'],
						'color'       => $presentation['color'],
						'fields'      => $fields,
						'footer'      => [ 'text' => 'SiteFort | ' . $presentation['label'] ],
						'timestamp'   => gmdate( 'c' ),
					],
				],
			];
		}

		return [
			'event'        => $event_type,
			'label'        => $presentation['label'],
			'title'        => $presentation['title'],
			'summary'      => $presentation['summary'],
			'site'         => $presentation['site_name'],
			'site_url'     => $presentation['site_url'],
			'severity'     => $presentation['severity'],
			'facts'        => $presentation['facts'],
			'action_label' => $presentation['action_label'],
			'action_url'   => $presentation['action_url'],
			'timestamp'    => time(),
			'data'         => $data,
		];
	}
}
