<?php

declare(strict_types=1);

namespace SiteFort\Modules\Notifications;

use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Email delivery and notification event forwarding.
 */
class NotificationService {

	/** Translate stable codes only where they are presented to people. */
	public static function severity_label( string $severity ): string {
		$labels = [ 'critical' => __( 'Critical', 'sitefort' ), 'high' => __( 'High', 'sitefort' ), 'medium' => __( 'Medium', 'sitefort' ), 'low' => __( 'Low', 'sitefort' ), 'none' => __( 'None', 'sitefort' ) ];
		return $labels[ strtolower( $severity ) ] ?? __( 'Unknown', 'sitefort' );
	}

	public static function detail_label( string $key ): string {
		$labels = [
			'user' => __( 'User', 'sitefort' ), 'username' => __( 'Username', 'sitefort' ),
			'account' => __( 'Account', 'sitefort' ), 'reset_by' => __( 'Reset by', 'sitefort' ),
			'ip' => __( 'IP address', 'sitefort' ), 'ip_address' => __( 'IP address', 'sitefort' ),
			'method' => __( 'Method', 'sitefort' ), 'tool' => __( 'Tool', 'sitefort' ),
			'action' => __( 'Action', 'sitefort' ), 'status' => __( 'Status', 'sitefort' ),
			'time' => __( 'Time', 'sitefort' ), 'result' => __( 'Result', 'sitefort' ),
			'old_url' => __( 'Previous URL', 'sitefort' ), 'new_url' => __( 'New URL', 'sitefort' ),
			'lockout_type' => __( 'Lockout type', 'sitefort' ), 'identifier' => __( 'Identifier', 'sitefort' ),
			'reason' => __( 'Reason', 'sitefort' ), 'user_agent' => __( 'User agent', 'sitefort' ),
			'digest_period' => __( 'Digest period', 'sitefort' ), 'total_blocks' => __( 'Total blocks', 'sitefort' ),
			'top_attack_types' => __( 'Top attack types', 'sitefort' ),
			'protection_rule' => __( 'Protection rule', 'sitefort' ), 'request' => __( 'Request', 'sitefort' ),
		];
		$normalized = strtolower( str_replace( ' ', '_', $key ) );
		// Unknown extension/provider keys are data, not gettext catalog keys.
		return $labels[ $normalized ] ?? $key;
	}

	public static function action_label( string $action ): string {
		$labels = [ 'enabled' => __( 'Enabled', 'sitefort' ), 'disabled' => __( 'Disabled', 'sitefort' ), 'enable' => __( 'Enable', 'sitefort' ), 'disable' => __( 'Disable', 'sitefort' ), 'regenerated' => __( 'Regenerated', 'sitefort' ), 'reset' => __( 'Reset', 'sitefort' ), 'method_changed' => __( 'Method changed', 'sitefort' ) ];
		return $labels[ strtolower( $action ) ] ?? $action;
	}

	public static function firewall_type_label( string $type ): string {
		$labels = [ 'IP Ban' => __( 'IP Ban', 'sitefort' ), 'UA Ban' => __( 'UA Ban', 'sitefort' ), 'Bot Ban' => __( 'Bot Ban', 'sitefort' ), 'Rate Limit' => __( 'Rate Limit', 'sitefort' ), 'Country Block' => __( 'Country Block', 'sitefort' ), 'Community Blocklist' => __( 'Network Threat Protection', 'sitefort' ), 'Sensitive Path' => __( 'Sensitive Path', 'sitefort' ), 'Scanner Probe' => __( 'Scanner Probe', 'sitefort' ), 'Login Lockout' => __( 'Login Lockout', 'sitefort' ), 'Firewall Block' => __( 'Firewall Block', 'sitefort' ) ];
		return $labels[ $type ] ?? $type;
	}

	/**
	 * Email time format, "Oct 18, 2026 at 6:20 AM UTC". Accepts a timestamp, a
	 * "... UTC" string, or a site-local MySQL datetime; returns anything else as is.
	 *
	 * @param int|string $value
	 */
	public static function display_time( $value ): string {
		if ( is_int( $value ) ) {
			$timestamp = $value;
		} elseif ( is_string( $value ) && '' !== $value ) {
			$timestamp = ' UTC' === substr( $value, -4 ) ? strtotime( $value ) : (int) get_gmt_from_date( $value, 'U' );
		} else {
			return '';
		}

		if ( ! $timestamp ) {
			return (string) $value;
		}

		/* translators: UTC date and time format used in emails, see https://www.php.net/manual/datetime.format.php */
		return wp_date( __( 'M j, Y \a\t g:i A \U\T\C', 'sitefort' ), $timestamp, new \DateTimeZone( 'UTC' ) );
	}

	/**
	 * "Chrome on Windows" summary shown beside the full user agent. Order matters:
	 * Edge and Opera also send "Chrome/", iOS and Android also send "Mac OS X" and "Linux".
	 */
	public static function describe_user_agent( string $user_agent ): string {
		$browsers = [ 'Edg' => 'Edge', 'OPR/' => 'Opera', 'Firefox/' => 'Firefox', 'FxiOS/' => 'Firefox', 'CriOS/' => 'Chrome', 'Chrome/' => 'Chrome', 'Safari/' => 'Safari' ];
		$systems  = [ 'iPhone' => 'iOS', 'iPad' => 'iPadOS', 'Android' => 'Android', 'Windows' => 'Windows', 'CrOS' => 'ChromeOS', 'Mac OS X' => 'macOS', 'Linux' => 'Linux' ];

		$browser = '';
		foreach ( $browsers as $needle => $name ) {
			if ( false !== strpos( $user_agent, $needle ) ) {
				$browser = $name;
				break;
			}
		}

		$system = '';
		foreach ( $systems as $needle => $name ) {
			if ( false !== strpos( $user_agent, $needle ) ) {
				$system = $name;
				break;
			}
		}

		if ( '' !== $browser && '' !== $system ) {
			return sprintf( /* translators: 1: browser name, 2: operating system. */ __( '%1$s on %2$s', 'sitefort' ), $browser, $system );
		}

		return '' !== $browser ? $browser : $system;
	}

	/**
	 * Who triggered the current request, and from where.
	 *
	 * @return array{actor:string,ip:string,user_agent:string}
	 */
	public static function request_actor(): array {
		$user = wp_get_current_user();
		if ( $user->exists() ) {
			$actor = $user->user_login;
		} elseif ( defined( 'WP_CLI' ) && WP_CLI ) {
			$actor = 'WP-CLI';
		} elseif ( wp_doing_cron() ) {
			$actor = __( 'Scheduled task', 'sitefort' );
		} else {
			$actor = __( 'No signed-in user (remote or automated)', 'sitefort' );
		}

		return [
			'actor'      => $actor,
			'ip'         => \SiteFort\Includes\IpDetector::get_ip(),
			'user_agent' => \SiteFort\Includes\IpDetector::get_server_value( 'HTTP_USER_AGENT' ),
		];
	}

	private NotificationSettings $settings;

	/**
	 * Severity rank for threshold comparison (higher = more severe).
	 */
	private const SEVERITY_RANK = [
		'low'      => 0,
		'medium'   => 1,
		'high'     => 2,
		'critical' => 3,
	];

	/**
	 * Events that support severity-based filtering.
	 */
	private const SEVERITY_FILTERABLE_EVENTS = [
		'security.scan_completed',
		'security.vuln_detected',
	];

	/**
	 * Human-readable labels for event types.
	 */
	private static function event_label( string $event, array $data = [] ): string {
		if ( 'security.2fa_change' === $event ) {
			if ( 'enrolled' === ( $data['action'] ?? '' ) ) {
				return __( 'Two-factor authentication enabled', 'sitefort' );
			}
			if ( 'disabled' === ( $data['action'] ?? '' ) ) {
				return __( 'Two-factor authentication disabled', 'sitefort' );
			}
			if ( 'reset' === ( $data['action'] ?? '' ) ) {
				return __( 'Two-factor authentication reset', 'sitefort' );
			}
			if ( 'method_changed' === ( $data['action'] ?? '' ) ) {
				return __( 'Two-factor method changed', 'sitefort' );
			}
		}

		if ( 'security.tools_action' === $event && isset( $data['details']['Action'] ) && is_scalar( $data['details']['Action'] ) && '' !== (string) $data['details']['Action'] ) {
			return (string) $data['details']['Action'];
		}

		$labels = [
			'security.scan_completed' => __( 'Scan results', 'sitefort' ),
			'security.vuln_detected' => __( 'Vulnerabilities found', 'sitefort' ),
			'security.scan_failure' => __( 'Security scan could not complete', 'sitefort' ),
			'security.firewall_block' => __( 'Firewall activity summary', 'sitefort' ),
			'security.login_lockout' => __( 'Sign-ins temporarily blocked', 'sitefort' ),
			'security.2fa_change' => __( 'Two-factor authentication changed', 'sitefort' ),
			'security.tools_action' => __( 'Security tool used', 'sitefort' ),
			'security.admin_login' => __( 'Administrator sign-in', 'sitefort' ),
			'security.plugin_deactivated' => sprintf( /* translators: %s: product name. */ __( '%s deactivated', 'sitefort' ), (string) self::get_branding_context()['brand_name'] ),
			'security.login_url_changed' => __( 'Private login URL changed', 'sitefort' ),
		];
		return $labels[ $event ] ?? __( 'Security notification', 'sitefort' );
	}

	/**
	 * Template file map for event types.
	 */
	private const TEMPLATE_MAP = [
		'security.scan_completed'    => 'scan-complete.php',
		'security.vuln_detected'     => 'vuln-alert.php',
		'security.login_lockout'     => 'login-lockout.php',
		'security.2fa_change'        => 'generic.php',
		'security.firewall_block'    => 'firewall-digest.php',
		'security.scan_failure'      => 'scan-failure.php',
		'security.tools_action'      => 'generic.php',
		'security.admin_login'       => 'admin-login.php',
		'security.plugin_deactivated' => 'generic.php',
		'security.login_url_changed' => 'login-url-changed.php',
	];

	/**
	 * Resolve white-label branding for notification rendering.
	 *
	 * @return array<string,string|bool>
	 */
	public static function get_branding_context(): array {
		$branding = class_exists( '\\SiteFort\\Modules\\WhiteLabel\\WhiteLabel' )
			? \SiteFort\Modules\WhiteLabel\WhiteLabel::get_active_branding()
			: [];

		$plugin_name = sanitize_text_field( (string) ( $branding['plugin_name'] ?? '' ) );
		if ( '' === $plugin_name ) {
			$plugin_name = 'SiteFort';
		}

		$company_name = sanitize_text_field( (string) ( $branding['company_name'] ?? '' ) );
		if ( '' === $company_name ) {
			$company_name = $plugin_name;
		}

		$email_from_name = sanitize_text_field( (string) ( $branding['email_from_name'] ?? '' ) );

		return [
			'brand_name'       => $plugin_name,
			'company_name'     => $company_name,
			'email_from_name'  => '' !== $email_from_name ? $email_from_name : $plugin_name,
			'logo_url'         => esc_url( $branding['logo_url'] ?? '', [ 'https' ] ),
			'support_url'      => esc_url( $branding['support_url'] ?? '', [ 'https' ] ),
			'hide_attribution' => ! empty( $branding['hide_attribution'] ),
		];
	}

	/**
	 * Build the shared email template data.
	 *
	 * @param array<string,mixed> $data Template-specific data.
	 * @return array<string,mixed>
	 */
	public static function build_template_data( string $label, array $data = [] ): array {
		return array_merge( $data, self::get_branding_context(), [
			// Decoded here; templates escape on output.
			'site_name' => \SiteFort\Includes\SiteIdentity::installation_name(),
			'site_url'  => InstallationScope::home_url(),
			'label'     => $label,
		] );
	}

	/**
	 * Render an inner email template inside the global base wrapper.
	 *
	 * @param array<string,mixed> $data Template data including global base fields.
	 */
	public static function render_template_file( string $template_path, array $data ): string {
		$template_path = self::resolve_template_path( $template_path );
		if ( '' === $template_path ) {
			$template_path = __DIR__ . '/templates/generic.php';
		}

		ob_start();
		include $template_path;
		$inner_content = (string) ob_get_clean();

		// Templates may set $sitefort_preheader to their one-line summary for the inbox preview.
		if ( ! isset( $data['preheader'] ) && isset( $sitefort_preheader ) && is_string( $sitefort_preheader ) ) {
			$data['preheader'] = $sitefort_preheader;
		}

		return self::render_base_template( $inner_content, $data );
	}

	/**
	 * Wrap rendered inner content in the global base email template.
	 *
	 * @param array<string,mixed> $data Template data including global base fields.
	 */
	public static function render_base_template( string $inner_content, array $data ): string {
		$base_path = __DIR__ . '/templates/base.php';

		ob_start();
		$content = $inner_content;
		include $base_path;
		return (string) ob_get_clean();
	}

	/**
	 * Resolve a PHP template path inside the plugin before including it.
	 */
	private static function resolve_template_path( string $template_path ): string {
		$real_template = realpath( $template_path );
		if ( false === $real_template || ! is_file( $real_template ) || ! is_readable( $real_template ) ) {
			return '';
		}

		if ( substr( $real_template, -4 ) !== '.php' ) {
			return '';
		}

		$plugin_root = defined( 'SITEFORT_PLUGIN_DIR' ) ? realpath( SITEFORT_PLUGIN_DIR ) : realpath( dirname( __DIR__, 2 ) );
		if ( false === $plugin_root ) {
			return '';
		}

		$plugin_root = rtrim( $plugin_root, DIRECTORY_SEPARATOR ) . DIRECTORY_SEPARATOR;
		if ( strpos( $real_template, $plugin_root ) !== 0 ) {
			return '';
		}

		return $real_template;
	}

	/**
	 * Send global-template HTML mail with the plugin's scoped mail filters.
	 *
	 * Derive the plain-text part from HTML unless the caller provides one.
	 *
	 * @param mixed  $recipients Recipient email address(es).
	 * @param string $text       Plain-text body; derived from the HTML when empty.
	 */
	public static function send_html_mail( $recipients, string $subject, string $html, string $from_name = '', string $text = '' ): bool {
		$recipients = self::normalize_mail_recipients( $recipients );
		if ( empty( $recipients ) ) {
			return false;
		}

		$from_name   = sanitize_text_field( $from_name );
		$from_filter = static function ( string $name ) use ( $from_name ): string {
			return '' !== $from_name ? $from_name : $name;
		};
		$alt_body    = '' !== $text ? $text : self::html_to_text( $html );
		$alt_filter  = static function ( $phpmailer ) use ( $alt_body ): void {
			$phpmailer->AltBody = $alt_body;
		};

		add_filter( 'wp_mail_content_type', [ self::class, 'html_content_type' ] );
		add_action( 'phpmailer_init', $alt_filter );
		if ( '' !== $from_name ) {
			add_filter( 'wp_mail_from_name', $from_filter );
		}

		try {
			return wp_mail( $recipients, sanitize_text_field( $subject ), $html );
		} finally {
			if ( '' !== $from_name ) {
				remove_filter( 'wp_mail_from_name', $from_filter );
			}
			remove_action( 'phpmailer_init', $alt_filter );
			remove_filter( 'wp_mail_content_type', [ self::class, 'html_content_type' ] );
		}
	}

	private static function html_to_text( string $html ): string {
		$html = (string) preg_replace( '#<(head|style|script)\b[^>]*>.*?</\1>#is', '', $html );
		$html = (string) preg_replace( '#<!--preheader-->.*?<!--/preheader-->#is', '', $html );
		$html = (string) preg_replace_callback(
			'#<a\b[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>#is',
			static function ( array $m ): string {
				$label = trim( wp_strip_all_tags( $m[2] ) );
				return $label === $m[1] || '' === $label ? $m[1] : $label . ' (' . $m[1] . ')';
			},
			$html
		);
		$html = (string) preg_replace( '#</th>\s*<th\b[^>]*>#i', ' | ', $html );
		$html = (string) preg_replace( '#</td>\s*<td\b[^>]*>#i', ': ', $html );
		$html = (string) preg_replace( '#<br\s*/?>#i', "\n", $html );
		$html = (string) preg_replace( '#</(p|div|h[1-6]|tr|li|table)>#i', "\n\n", $html );

		$text  = html_entity_decode( wp_strip_all_tags( $html ), ENT_QUOTES, 'UTF-8' );
		$text  = (string) preg_replace( '/[ \t]+/', ' ', $text );
		$lines = array_map( 'trim', explode( "\n", $text ) );

		return trim( (string) preg_replace( "/\n{3,}/", "\n\n", implode( "\n", $lines ) ) );
	}

	/**
	 * Normalize mail recipients to validated email addresses.
	 *
	 * @param mixed $recipients Raw recipient value accepted by wp_mail.
	 * @return array<int,string>
	 */
	public static function normalize_mail_recipients( $recipients ): array {
		$normalized = NotificationSettings::normalize_recipient_email_string( $recipients );
		if ( '' === $normalized ) {
			return [];
		}

		return array_values( array_filter( array_map( 'trim', explode( ',', $normalized ) ) ) );
	}

	public function __construct( NotificationSettings $settings ) {
		$this->settings = $settings;
	}

	/**
	 * Send a notification for an event.
	 *
	 * @param string $event_type One of the known event keys.
	 * @param array  $data       Event-specific data for the template.
	 * @param array  $options    Optional delivery overrides:
	 *                           - email (bool): whether to send email
	 *                           - push (bool): whether to push webhook events
	 *                           - respect_cooldown (bool): whether cooldowns apply
	 * @return bool Whether any delivery channel was triggered.
	 */
	public function send( string $event_type, array $data, array $options = [] ): bool {
		$options = wp_parse_args( $options, [
			'email'            => true,
			'push'             => true,
			'respect_cooldown' => true,
			// Merged into the email render only; never reaches webhook or
			// cloud push channels. For secrets like unlock links.
			'email_only_data'  => [],
		] );

		if ( ! $this->passes_delivery_guards( $event_type, $data, ! empty( $options['respect_cooldown'] ) ) ) {
			return false;
		}

		$email_sent = false;
		if ( ! empty( $options['email'] ) && $this->settings->is_email_enabled() ) {
			$email_data = is_array( $options['email_only_data'] ) && ! empty( $options['email_only_data'] )
				? array_merge( $data, $options['email_only_data'] )
				: $data;
			$email_sent = $this->send_email( $event_type, $email_data );
		}

		$push_dispatched = false;
		if ( ! empty( $options['push'] ) ) {
			do_action( 'sitefort_push_notification_event', $event_type, $data );
			$push_dispatched = true;
		}

		return $email_sent || $push_dispatched;
	}

	/**
	 * Apply the shared event delivery guards before any channel is triggered.
	 */
	private function passes_delivery_guards( string $event_type, array $data, bool $respect_cooldown = true ): bool {
		if ( ! $this->settings->is_event_enabled( $event_type ) ) {
			return false;
		}

		if ( ! $this->passes_severity_threshold( $event_type, $data ) ) {
			return false;
		}

        if ( $respect_cooldown && ! $this->check_cooldown( $event_type, $data ) ) {
            return false;
        }

		return true;
	}

	/**
	 * Check if the event's severity meets the configured threshold.
	 *
	 * Non-filterable events always pass. If data has no severity key, pass through.
	 * Threshold 'all' means no filtering.
	 */
	private function passes_severity_threshold( string $event_type, array $data ): bool {
		if ( ! in_array( $event_type, self::SEVERITY_FILTERABLE_EVENTS, true ) ) {
			return true;
		}

		$threshold = $this->settings->get_severity_threshold( $event_type );
		if ( 'all' === $threshold ) {
			return true;
		}

		$severity = $data['severity'] ?? null;
		if ( null === $severity || ! isset( self::SEVERITY_RANK[ $severity ] ) ) {
			return true; // No severity data - pass through.
		}

		$threshold_rank = self::SEVERITY_RANK[ $threshold ] ?? 0;
		$event_rank     = self::SEVERITY_RANK[ $severity ];

		return $event_rank >= $threshold_rank;
	}

	/**
	 * Check cooldown for an event. Returns true if NOT in cooldown (ok to send).
	 */
    private function check_cooldown( string $event_type, array $data ): bool {
        $cooldown = $this->settings->get_cooldown( $event_type );
        if ( $cooldown <= 0 ) {
            return true;
        }

        $key = 'sitefort_notif_cd_' . md5( $this->build_cooldown_scope( $event_type, $data ) );
        if ( InstallationScope::get_transient( $key ) ) {
            return false; // In cooldown.
        }

        InstallationScope::set_transient( $key, '1', $cooldown );
        return true;
    }

    /**
     * Build a cooldown scope that matches the event's actual deduplication unit.
     */
    private function build_cooldown_scope( string $event_type, array $data ): string {
        if ( $event_type === 'security.login_lockout' ) {
            $type       = isset( $data['type'] ) && is_scalar( $data['type'] ) ? sanitize_key( (string) $data['type'] ) : 'unknown';
            $identifier = isset( $data['identifier'] ) && is_scalar( $data['identifier'] ) ? sanitize_text_field( (string) $data['identifier'] ) : '';
            if ( $identifier !== '' ) {
                // Don't let an earlier lockout email suppress the 2FA one.
                $reason = isset( $data['reason'] ) && 'two_factor_failures' === $data['reason'] ? '|2fa' : '';
                return $event_type . '|' . $type . '|' . $identifier . $reason;
            }
        }

		return $event_type;
	}

	/**
	 * Send the actual email.
	 */
	private function send_email( string $event_type, array $data ): bool {
		$recipients = $this->settings->get_recipients();
		if ( empty( $recipients ) ) {
			return false;
		}

		$data['email_branding'] = in_array( $event_type, [ 'security.login_lockout', 'security.firewall_block' ], true ) ? 'plugin' : 'site';
		$data       = self::build_template_data( self::event_label( $event_type, $data ), $data );
		$brand_name = (string) $data['brand_name'];
		$label      = $this->build_subject_label( $event_type, $data );
		$site_name  = (string) $data['site_name'];
		$subject    = sanitize_text_field( sprintf( /* translators: 1: site name, 2: notification title. */ __( '[%1$s] %2$s', 'sitefort' ), $site_name, $label ) );

		$html      = $this->render_template( $event_type, $data );
		$from_name = 'plugin' === $data['email_branding'] ? (string) $data['email_from_name'] : $site_name;
		$sent      = self::send_html_mail( $recipients, $subject, $html, $from_name );

		if ( ! $sent && function_exists( 'sitefort_log' ) ) {
			sitefort_log( sprintf( '[%s Notifications] Email delivery failed for event %s to %s.', $brand_name, $event_type, implode( ', ', $recipients ) ) );
		}

		return $sent;
	}

	/**
	 * Build an email subject label without changing the in-template event label.
	 *
	 * @param array<string,mixed> $data
	 */
	private function build_subject_label( string $event_type, array $data ): string {
		$label = isset( $data['label'] ) && is_scalar( $data['label'] )
			? (string) $data['label']
			: __( 'Security notification', 'sitefort' );

		if ( 'security.firewall_block' === $event_type && isset( $data['blocked_count'] ) ) {
			$count = (int) $data['blocked_count'];
			return sprintf( /* translators: %s: blocked request count. */ _n( 'Firewall summary: %s request blocked', 'Firewall summary: %s requests blocked', $count, 'sitefort' ), number_format_i18n( $count ) );
		}

		if ( 'security.scan_completed' === $event_type && isset( $data['issues_count'] ) ) {
			$count = (int) $data['issues_count'];
			return sprintf( /* translators: %d: number of scan issues. */ _n( 'Security scan found %d issue', 'Security scan found %d issues', $count, 'sitefort' ), $count );
		}

		if ( 'security.vuln_detected' === $event_type && isset( $data['count'] ) ) {
			$count = (int) $data['count'];
			return sprintf( /* translators: %d: number of vulnerabilities. */ _n( '%d vulnerability detected', '%d vulnerabilities detected', $count, 'sitefort' ), $count );
		}

		return $label;
	}

	/**
	 * HTML content type filter for wp_mail.
	 */
	public static function html_content_type(): string {
		return 'text/html';
	}

	/**
	 * Render an email template with data.
	 */
	private function render_template( string $event_type, array $data ): string {
		$template_file = self::TEMPLATE_MAP[ $event_type ] ?? 'generic.php';

		return self::render_template_file( __DIR__ . '/templates/' . $template_file, $data );
	}
}
