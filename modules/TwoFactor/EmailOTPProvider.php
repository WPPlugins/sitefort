<?php

declare(strict_types=1);

namespace SiteFort\Modules\TwoFactor;

use SiteFort\Core\Database\SchemaInspector;
use SiteFort\Includes\IpDetector;
use SiteFort\Includes\SiteIdentity;
use SiteFort\Modules\Notifications\NotificationService;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Email verification codes for enrollment, account actions, and sign-in. */
class EmailOTPProvider {

	/** Length of the generated numeric code. */
	private const CODE_LENGTH = 6;

	/** Code TTL in seconds (10 minutes). */
	private const CODE_TTL = 600;

	/** Minimum interval between sends in seconds. */
	private const COOLDOWN = 60;

	/** Maximum verification attempts per code. */
	private const MAX_ATTEMPTS = 5;

	/**
	 * Generate and deliver an email OTP for an authenticated setup flow.
	 */
	public static function send_setup_code( int $user_id ): bool {
		return true === self::send_authenticated_code( $user_id, 'setup' );
	}

	/** @return true|\WP_Error */
	public static function send_authenticated_code( int $user_id, string $context ) {
		if ( ! in_array( $context, [ 'setup', 'account' ], true ) ) {
			return new \WP_Error( 'sitefort_2fa_invalid_email_context', __( 'This email verification request is not supported.', 'sitefort' ), [ 'status' => 400 ] );
		}

		$user = get_userdata( $user_id );
		if ( ! $user || ! is_email( $user->user_email ) ) {
			return new \WP_Error( 'sitefort_2fa_email_invalid', __( 'A valid email address is required. Update it in the account profile.', 'sitefort' ), [ 'status' => 400 ] );
		}

		return EnrollmentStore::with_lock( $user_id, static function () use ( $user_id, $context, $user ) {
			$state = self::load_authenticated_state( $user_id );
			if ( ! is_array( $state ) ) {
				return self::code_storage_error();
			}

			$sent_at = (int) ( $state['setup_email_sent_at'] ?? 0 );
			if ( $context === ( $state['setup_email_context'] ?? null ) && ! empty( $state['setup_email_delivered'] ) && $sent_at > 0 && ( time() - $sent_at ) < self::COOLDOWN ) {
				return true;
			}

			$code      = self::generate_plaintext_code();
			$site_name = SiteIdentity::name();
			$sent      = self::send_email( $user->user_email, $code, $site_name, $context, $user->user_login );

			if ( is_wp_error( $sent ) ) {
				return $sent;
			}

			$now = time();
			$code_hash = self::hash_code_for_storage( $code );
			if ( '' === $code_hash ) {
				return self::code_storage_error();
			}

			$saved = self::update_authenticated_state(
				$user_id,
				[
					'setup_email_code_hash' => $code_hash,
					'setup_email_context'   => $context,
					'setup_email_attempts'  => 0,
					'setup_email_sent_at'   => $now,
					'setup_email_delivered' => 1,
					'updated_at'            => $now,
				]
			);

			return $saved ? true : self::code_storage_error();
		} );
	}

	private static function code_storage_error(): \WP_Error {
		return new \WP_Error( 'sitefort_2fa_storage_unavailable', __( 'Unable to save the verification code. Try again shortly.', 'sitefort' ), [ 'status' => 503 ] );
	}

	/**
	 * Verify a submitted email OTP for an authenticated setup flow.
	 */
	public static function verify_setup_code( int $user_id, string $code ): bool {
		return self::verify_authenticated_code( $user_id, $code, 'setup' );
	}

	/**
	 * Verify an email OTP issued for an authenticated account action.
	 */
	public static function verify_account_action_code( int $user_id, string $code ): bool {
		return self::verify_authenticated_code( $user_id, $code, 'account' );
	}

	private static function verify_authenticated_code( int $user_id, string $code, string $context ): bool {
		return true === EnrollmentStore::with_lock( $user_id, static function () use ( $user_id, $code, $context ): bool {
			$state = self::load_authenticated_state( $user_id );
			if ( ! is_array( $state ) || empty( $state['setup_email_code_hash'] ) || $context !== ( $state['setup_email_context'] ?? null ) ) {
				return false;
			}

			$sent_at = (int) ( $state['setup_email_sent_at'] ?? 0 );
			if ( $sent_at <= 0 || ( time() - $sent_at ) > self::CODE_TTL ) {
				self::reset_authenticated_state( $user_id );
				return false;
			}

			$attempts = (int) ( $state['setup_email_attempts'] ?? 0 );

			if ( $attempts >= self::MAX_ATTEMPTS ) {
				self::reset_authenticated_state( $user_id );
				return false;
			}

			$stored_hash = (string) $state['setup_email_code_hash'];

			if ( self::verify_stored_code( (string) $code, $stored_hash ) ) {
				return self::reset_authenticated_state( $user_id );
			}

			$next_attempts = $attempts + 1;
			if ( $next_attempts >= self::MAX_ATTEMPTS ) {
				self::reset_authenticated_state( $user_id );
				return false;
			}

			self::update_authenticated_state(
				$user_id,
				[
					'setup_email_attempts' => $next_attempts,
					'updated_at'           => time(),
				]
			);

			return false;
		} );
	}

	/**
	 * Clear any pending authenticated email OTP state for the user.
	 */
	private static function reset_authenticated_state( int $user_id ): bool {
		return self::update_authenticated_state(
			$user_id,
			[
				'setup_email_code_hash' => null,
				'setup_email_context'   => null,
				'setup_email_attempts'  => 0,
				'setup_email_sent_at'   => null,
				'setup_email_delivered' => 0,
				'updated_at'            => time(),
			]
		);
	}

	/**
	 * Ensure the authenticated-setup email OTP columns exist.
	 */
	public static function is_setup_schema_current(): bool {
		return SchemaInspector::has_columns(
			InstallationScope::table_prefix() . 'sitefort_two_factor',
			[
				'setup_email_code_hash',
				'setup_email_attempts',
				'setup_email_sent_at',
				'setup_email_delivered',
			]
		);
	}

	public static function is_setup_hash_schema_current(): bool {
		$table_name = InstallationScope::table_prefix() . 'sitefort_two_factor';

		return self::is_setup_schema_current()
			&& self::column_supports_password_hash_storage( $table_name, 'setup_email_code_hash' );
	}

	public static function is_authenticated_schema_current(): bool {
		return self::is_setup_hash_schema_current()
			&& is_array( SchemaInspector::get_column( InstallationScope::table_prefix() . 'sitefort_two_factor', 'setup_email_context' ) );
	}

	/** Generate a cryptographically random, zero-padded 6-digit code. */
	public static function generate_plaintext_code(): string {
		return str_pad( (string) random_int( 0, 999999 ), self::CODE_LENGTH, '0', STR_PAD_LEFT );
	}

	public static function hash_code_for_storage( string $code ): string {
		$hash = password_hash( $code, PASSWORD_DEFAULT );

		return is_string( $hash ) ? $hash : '';
	}

	public static function verify_stored_code( string $code, string $stored_hash ): bool {
		if ( '' === $stored_hash ) {
			return false;
		}

		$hash_info = password_get_info( $stored_hash );
		if ( empty( $hash_info['algo'] ) ) {
			return false;
		}

		return password_verify( $code, $stored_hash );
	}

	public static function column_supports_password_hash_storage( string $table_name, string $column_name ): bool {
		$column = SchemaInspector::get_column( $table_name, $column_name );
		if ( ! is_array( $column ) ) {
			return false;
		}

		$type = strtolower( (string) ( $column['Type'] ?? '' ) );
		if ( in_array( $type, [ 'text', 'mediumtext', 'longtext' ], true ) ) {
			return true;
		}

		if ( preg_match( '/^varchar\((\d+)\)$/', $type, $matches ) ) {
			return (int) ( $matches[1] ?? 0 ) >= 255;
		}

		return false;
	}

	public static function send_challenge_code( int $user_id, string $code, string $context = 'login' ): bool {
		$user = get_userdata( $user_id );
		if ( ! $user || empty( $user->user_email ) ) {
			return false;
		}

		$site_name = SiteIdentity::name();
		return true === self::send_email( $user->user_email, $code, $site_name, $context, $user->user_login );
	}

	public static function cooldown_seconds(): int {
		return self::COOLDOWN;
	}

	public static function max_attempts(): int {
		return self::MAX_ATTEMPTS;
	}

	public static function has_recent_authenticated_code( int $user_id, string $context = 'setup' ): bool {
		$state = self::load_authenticated_state( $user_id );
		if ( ! is_array( $state ) || empty( $state['setup_email_code_hash'] ) || empty( $state['setup_email_delivered'] ) || $context !== ( $state['setup_email_context'] ?? null ) ) {
			return false;
		}

		$sent_at = (int) ( $state['setup_email_sent_at'] ?? 0 );
		$age     = time() - $sent_at;

		return $sent_at > 0 && $age >= 0 && $age < self::COOLDOWN;
	}

	/**
	 * Load the current authenticated OTP state for a user.
	 *
	 * @return array<string,mixed>|null
	 */
	private static function load_authenticated_state( int $user_id ): ?array {
		global $wpdb;

		$table_name = InstallationScope::table_prefix() . 'sitefort_two_factor';
		if ( ! SchemaInspector::table_exists( $table_name ) || ! self::is_authenticated_schema_current() ) {
			return null;
		}

		$table = SchemaInspector::table_identifier( $table_name );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$row = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT user_id, setup_email_code_hash, setup_email_context, setup_email_attempts, setup_email_sent_at, setup_email_delivered
				 FROM {$table}
				 WHERE user_id = %d
				 LIMIT 1",
				$user_id
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

		if ( ! is_array( $row ) ) {
			return null;
		}

		$row['setup_email_attempts']  = (int) ( $row['setup_email_attempts'] ?? 0 );
		$row['setup_email_sent_at']   = (int) ( $row['setup_email_sent_at'] ?? 0 );
		$row['setup_email_delivered'] = ! empty( $row['setup_email_delivered'] );

		return $row;
	}

	/**
	 * Persist authenticated OTP state to the plugin-owned 2FA row.
	 *
	 * @param array<string,mixed> $fields Fields to update.
	 */
	private static function update_authenticated_state( int $user_id, array $fields ): bool {
		global $wpdb;

		$table_name = InstallationScope::table_prefix() . 'sitefort_two_factor';
		if ( ! SchemaInspector::table_exists( $table_name ) || ! self::is_setup_schema_current() || empty( $fields ) ) {
			return false;
		}

		$formats = [];
		foreach ( $fields as $value ) {
			if ( is_int( $value ) ) {
				$formats[] = '%d';
			} elseif ( is_null( $value ) ) {
				$formats[] = null;
			} else {
				$formats[] = '%s';
			}
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Updates a single row in a plugin-owned table.
		$updated = $wpdb->update(
			$table_name,
			$fields,
			[ 'user_id' => $user_id ],
			$formats,
			[ '%d' ]
		);

		return 1 === (int) $updated;
	}

	/**
	 * @param string $context 'login', 'setup', 'account', or 'reset'.
	 * @return true|\WP_Error
	 */
	private static function send_email( string $email, string $code, string $site_name, string $context = 'login', string $account = '' ) {
		$site_strong = '<strong>' . esc_html( $site_name ) . '</strong>';

		if ( 'setup' === $context ) {
			$subject_label   = __( 'Confirm email codes for two-factor authentication', 'sitefort' );
			$heading         = __( 'Confirm email codes', 'sitefort' );
			$intro_format    = /* translators: %s: site name */ __( 'Enter this code on the 2FA settings screen to confirm email codes for your account on %s.', 'sitefort' );
			$details_heading = __( 'Setup request details', 'sitefort' );
			$warning_format  = /* translators: %s: site name */ __( 'If you did not start this setup, do not use or share this code. Visit %s directly and change your password.', 'sitefort' );
		} elseif ( 'reset' === $context ) {
			$subject_label   = __( 'Confirm your 2FA reset', 'sitefort' );
			$heading         = __( 'Confirm your 2FA reset', 'sitefort' );
			$intro_format    = /* translators: %s: site name */ __( 'Enter this code on the sign-in screen to reset two-factor authentication for your account on %s. This removes your current verification method and recovery codes.', 'sitefort' );
			$details_heading = __( 'Reset request details', 'sitefort' );
			$warning_format  = /* translators: %s: site name */ __( 'If you did not request this reset, do not use or share this code. Visit %s directly and change your password.', 'sitefort' );
		} elseif ( 'account' === $context ) {
			$subject_label   = __( 'Confirm your recovery code request', 'sitefort' );
			$heading         = __( 'Confirm your recovery code request', 'sitefort' );
			$intro_format    = /* translators: %s: site name */ __( 'Enter this code on the account screen to generate new recovery codes for your account on %s.', 'sitefort' );
			$details_heading = __( 'Recovery code request details', 'sitefort' );
			$warning_format  = /* translators: %s: site name */ __( 'If you did not request new recovery codes, do not use or share this code. Visit %s directly and change your password.', 'sitefort' );
		} else {
			$subject_label   = __( 'Your sign-in verification code', 'sitefort' );
			$heading         = __( 'Verify your sign-in', 'sitefort' );
			$intro_format    = /* translators: %s: site name */ __( 'Enter this code on the sign-in screen to continue to %s.', 'sitefort' );
			$details_heading = __( 'Sign-in request details', 'sitefort' );
			$warning_format  = /* translators: %s: site name */ __( 'If you did not try to sign in, do not use or share this code. Visit %s directly and change your password.', 'sitefort' );
		}

		$subject       = sprintf( /* translators: 1: site name, 2: email subject. */ __( '[%1$s] %2$s', 'sitefort' ), $site_name, $subject_label );
		$minutes       = (int) ceil( self::CODE_TTL / 60 );
		$minutes_label = sprintf( /* translators: %d: number of minutes. */ _n( '%d minute', '%d minutes', $minutes, 'sitefort' ), $minutes );
		$expiry_format = /* translators: %s: code lifetime, e.g. "10 minutes". */ __( 'This code expires in %s and can be used once.', 'sitefort' );
		$no_share      = __( 'Do not share this code with anyone.', 'sitefort' );
		$requested     = self::describe_request( $account );

		$data = NotificationService::build_template_data(
			$subject,
			[
				'audience'        => 'user',
				'preheader'       => sprintf( $intro_format, $site_name ) . ' ' . sprintf( $expiry_format, $minutes_label ),
				'code'            => $code,
				'heading'         => $heading,
				'intro_html'      => sprintf( esc_html( $intro_format ), $site_strong ),
				'expiry_html'     => sprintf( esc_html( $expiry_format ), '<strong>' . esc_html( $minutes_label ) . '</strong>' ),
				'no_share'        => $no_share,
				'details_heading' => $details_heading,
				'requested'       => $requested,
				'warning'         => sprintf( $warning_format, $site_name ),
			]
		);

		$html = NotificationService::render_template_file( __DIR__ . '/templates/email-otp.php', $data );

		$reason = 'unknown';
		$capture_failure = static function ( \WP_Error $error ) use ( &$reason, $subject ): void {
			$data = $error->get_error_data();
			if ( is_array( $data ) && isset( $data['subject'] ) && $data['subject'] !== sanitize_text_field( $subject ) ) {
				return;
			}
			// Mail errors may include the code and SMTP details; keep only the category.
			$reason = self::mail_failure_reason( $error->get_error_messages() );
		};
		add_action( 'wp_mail_failed', $capture_failure );
		try {
			$sent = NotificationService::send_html_mail( $email, $subject, $html, $site_name );
		} finally {
			remove_action( 'wp_mail_failed', $capture_failure );
		}

		return $sent ? true : self::mail_delivery_error( $reason );
	}

	/** @param string[] $messages */
	private static function mail_failure_reason( array $messages ): string {
		global $phpmailer;

		$patterns = [
			'authenticate'        => [ 'smtp_authentication', 'SMTP Error: Could not authenticate.' ],
			'connect_host'        => [ 'smtp_connection', 'SMTP Error: Could not connect to SMTP host.' ],
			'smtp_connect_failed' => [ 'smtp_connection', 'SMTP connect() failed.' ],
			'execute'             => [ 'mail_unavailable', 'Could not execute: ' ],
			'instantiate'         => [ 'mail_unavailable', 'Could not instantiate mail function.' ],
			'from_failed'         => [ 'sender_rejected', 'The following From address failed: ' ],
			'recipients_failed'   => [ 'recipient_rejected', 'SMTP Error: The following recipients failed: ' ],
		];
		$translations = $phpmailer instanceof \PHPMailer\PHPMailer\PHPMailer ? $phpmailer->getTranslations() : [];
		foreach ( $patterns as $key => [ $reason, $english ] ) {
			foreach ( array_unique( [ $english, $translations[ $key ] ?? $english ] ) as $pattern ) {
				foreach ( $messages as $message ) {
					if ( '' !== $pattern && false !== stripos( $message, $pattern ) ) {
						return $reason;
					}
				}
			}
		}

		return 'unknown';
	}

	private static function mail_delivery_error( string $reason ): \WP_Error {
		if ( ! current_user_can( 'manage_options' ) && ! current_user_can( 'manage_network_options' ) ) {
			return new \WP_Error( 'sitefort_2fa_email_failed', __( 'The verification code couldn’t be sent. Try again, or contact the site administrator.', 'sitefort' ), [ 'status' => 500 ] );
		}

		$messages = [
			'smtp_authentication' => __( 'The email server rejected the SMTP login. Check the SMTP username and password.', 'sitefort' ),
			'smtp_connection'     => __( 'The site couldn’t connect to the email server. Check the SMTP host and port.', 'sitefort' ),
			'mail_unavailable'    => __( 'This server can’t send email. Set up an SMTP plugin or contact the hosting provider.', 'sitefort' ),
			'sender_rejected'     => __( 'The email server rejected the sender address. Check the From address in the SMTP plugin settings.', 'sitefort' ),
			'recipient_rejected'  => __( 'The email server rejected the recipient address. Check the account email address.', 'sitefort' ),
			'unknown'             => __( 'The verification code couldn’t be sent. Check the site’s email delivery setup or contact the hosting provider.', 'sitefort' ),
		];

		return new \WP_Error( 'sitefort_2fa_email_failed', $messages[ $reason ] ?? $messages['unknown'], [ 'status' => 500, 'reason' => $reason ] );
	}

	/**
	 * Account and request details for the verification email.
	 *
	 * @return array<int,array{label:string,value:string,mono?:bool}>
	 */
	private static function describe_request( string $account ): array {
		$rows = [];
		if ( '' !== $account ) {
			$rows[] = [ 'label' => __( 'Account', 'sitefort' ), 'value' => $account ];
		}
		$rows[] = [ 'label' => __( 'Time', 'sitefort' ), 'value' => NotificationService::display_time( time() ) ];

		$ip = IpDetector::get_ip();
		if ( '' !== $ip ) {
			$rows[] = [ 'label' => __( 'IP address', 'sitefort' ), 'value' => $ip ];
		}

		$user_agent = IpDetector::get_server_value( 'HTTP_USER_AGENT' );
		$browser    = NotificationService::describe_user_agent( $user_agent );
		if ( '' !== $browser ) {
			$rows[] = [ 'label' => __( 'Browser', 'sitefort' ), 'value' => $browser ];
		}
		if ( '' !== $user_agent ) {
			$rows[] = [ 'label' => __( 'User agent', 'sitefort' ), 'value' => $user_agent, 'mono' => true ];
		}

		return $rows;
	}
}
