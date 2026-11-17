<?php

declare(strict_types=1);

namespace SiteFort\Modules\Settings;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Includes\SettingsStore;
use SiteFort\Modules\Cloudflare\Manager as CloudflareManager;
use SiteFort\Modules\Firewall\FirewallConfigService;
use SiteFort\Modules\Firewall\FirewallSettings;
use SiteFort\Modules\Firewall\LockoutManager;
use SiteFort\Modules\Firewall\RuleEngine;
use SiteFort\Modules\Hardening\Hardening;
use SiteFort\Modules\Headers\Headers;
use SiteFort\Modules\Notifications\NotificationSettings;
use SiteFort\Modules\Scanner\Service\ScannerSettings;
use SiteFort\Modules\TwoFactor\TwoFactor;

/**
 * Settings export and import for Tools and Console.
 *
 * Imports validate every section first, write without save hooks, verify each
 * write and roll back on failure. Side effects run only after all sections are
 * saved; a failed side effect is reported as a partial import.
 */
class ImportExport {

	private const FORMAT_VERSION = 1;

	private const COLUMNS = [
		'sitefort_firewall_settings'     => SettingsStore::COL_FIREWALL,
		'sitefort_hardening_settings'    => SettingsStore::COL_HARDENING,
		'sitefort_2fa_settings'          => SettingsStore::COL_TWOFA,
		'sitefort_headers_settings'      => SettingsStore::COL_HEADERS,
		'sitefort_notification_settings' => SettingsStore::COL_NOTIFICATIONS,
		'sitefort_cloudflare_settings'   => SettingsStore::COL_CLOUDFLARE,
		'sitefort_global_settings'       => SettingsStore::COL_GLOBAL,
		'sitefort_scanner_settings'      => 'scanner',
	];

	/**
	 * Fields that stay with the site: credentials, infrastructure, users and webhooks.
	 * The CAPTCHA threshold is part of the locally verified CAPTCHA configuration.
	 */
	private const LOCAL_FIELDS = [
		'firewall'        => [ 'origin_enforcement_mode', 'proxy_detection', 'proxy_header', 'trusted_proxy_preset', 'trusted_proxies', 'geoip_account_id', 'geoip_license_key' ],
		'hardening'       => [ 'captcha_enabled', 'captcha_provider', 'captcha_site_key', 'captcha_secret_key', 'captcha_provider_profiles', 'captcha_verified_fingerprint', 'captcha_accepted_fingerprint', 'captcha_test_mode', 'captcha_threshold' ],
		'notifications'   => [ 'recipient_admin_contacts', 'webhook_enabled', 'webhook_active_provider' ],
		'global_settings' => [ 'server_type', 'nginx_file', 'write_to_files', 'audit_log_storage' ],
		'scanner'         => [ 'scanExclusions' ],
	];

	/** These default to the site admin email, so they are exported only when set explicitly. */
	private const ADMIN_EMAIL_DEFAULTS = [
		'global_settings' => [ 'notification_email' ],
		'scanner'         => [ 'notificationEmail' ],
	];

	private const SECRET_KEYS = [ 'captcha_secret_key', 'captcha_verified_fingerprint', 'captcha_accepted_fingerprint', 'geoip_license_key', 'api_token', 'global_api_key', 'license_key', 'site_token', 'site_secret', 'site_token_enc', 'site_secret_enc', 'webhook_url', 'webhook_provider_urls' ];

	private const RULE_LIST_KEYS = [ 'banned_ips', 'allowlist', 'banned_user_agents', 'trusted_user_agents', 'geoip_countries' ];

	public function export(): array {
		$settings = [];
		foreach ( self::COLUMNS as $key => $column ) {
			$raw      = $this->read( $column );
			$portable = array_intersect_key( $this->effective( $column, $raw ), $this->portable_defaults( $column ) );
			foreach ( self::ADMIN_EMAIL_DEFAULTS[ $column ] ?? [] as $field ) {
				if ( ! array_key_exists( $field, $raw ) ) {
					unset( $portable[ $field ] );
				}
			}
			if ( $column === SettingsStore::COL_FIREWALL ) {
				$portable['banned_ips'] = ( new LockoutManager() )->portable_bans( (string) $portable['banned_ips'] );
			}
			if ( $column === SettingsStore::COL_CLOUDFLARE ) {
				$policy             = ( new CloudflareManager() )->sanitize_configuration_policy( (array) $portable['policy'], [] );
				$portable['policy'] = array_intersect_key( $policy, CloudflareManager::configuration_defaults()['policy'] );
			}
			$settings[ $key ] = $this->strip_secrets( $portable );
		}

		return [
			'format_version' => self::FORMAT_VERSION,
			'version'        => SITEFORT_VERSION,
			'exported_at'    => time(),
			'settings'       => $settings,
			'excluded'       => self::LOCAL_FIELDS,
		];
	}

	/**
	 * @return \WP_Error|array<string,mixed>
	 */
	public function import( array $data ) {
		$warnings   = [];
		$operations = [];
		$lockouts   = new LockoutManager();
		$old_meta   = $lockouts->configuration_metadata();
		$next_meta  = $old_meta;

		try {
			$this->validate_envelope( $data );
			foreach ( $data['settings'] as $key => $value ) {
				if ( ! isset( self::COLUMNS[ $key ] ) ) {
					$warnings[] = sprintf( /* translators: %s: settings section key from the import file. */ __( 'Unsupported section excluded: %s.', 'sitefort' ), sanitize_text_field( (string) $key ) );
					continue;
				}
				if ( ! is_array( $value ) ) {
					throw new \InvalidArgumentException( sprintf( /* translators: %s: settings section key from the import file. */ __( 'Malformed section: %s.', 'sitefort' ), $key ) );
				}

				$column  = self::COLUMNS[ $key ];
				$patch   = $this->shape( $value, $this->portable_defaults( $column ), $key, $warnings );
				$raw     = $this->read( $column );
				$current = $this->effective( $column, $raw );
				$events  = [];

				if ( $column === SettingsStore::COL_NOTIFICATIONS && array_key_exists( 'recipient_email', $patch ) ) {
					// Normalized before comparison: addresses are lowercased and sorted.
					$patch['recipient_email'] = NotificationSettings::strict_recipient_email_string( $patch['recipient_email'] );
					if ( $patch['recipient_email'] === null ) {
						$this->invalid( $key . '.recipient_email' );
					}
				}
				if ( $column === SettingsStore::COL_FIREWALL ) {
					$this->validate_rules( $patch );
					$prepared  = $lockouts->prepare_configuration( $current, $patch );
					$patch     = $prepared['patch'];
					$next_meta = $prepared['metadata'];
					$events    = $prepared['events'];
					foreach ( $prepared['lifted'] as $ip ) {
						$warnings[] = sprintf( /* translators: %s: IP address or network range. */ __( 'Temporary ban on %s was lifted by an imported allowlist entry.', 'sitefort' ), $ip );
					}
				}

				$next = $this->prepare( $column, $current, $patch );
				$this->assert_preserved_values( $patch, $next, $key );
				$stored = $this->overlay( $raw, $current, $next );

				$operations[] = [
					'column'            => $column,
					'section'           => $key,
					'raw'               => $raw,
					'effective_current' => $current,
					'next'              => $next,
					'stored'            => $stored,
					'changed'           => ! $this->same( $raw, $stored ),
					'events'            => $events,
				];
			}
			if ( $operations === [] ) {
				throw new \InvalidArgumentException( __( 'No supported settings sections were provided.', 'sitefort' ) );
			}
		} catch ( \Throwable $exception ) {
			return $this->error( 'import_invalid_settings', $exception->getMessage(), 400, [], [], $warnings );
		}

		$attempted    = [];
		$meta_written = false;
		try {
			if ( $next_meta !== $old_meta && $lockouts->configuration_metadata( true ) !== $old_meta ) {
				throw new \RuntimeException( __( 'Firewall lockouts changed while the import was being prepared. Please retry.', 'sitefort' ) );
			}
			foreach ( $operations as $operation ) {
				if ( ! $operation['changed'] ) {
					continue;
				}
				if ( ! $this->same( $this->fresh_read( $operation['column'] ), $operation['raw'] ) ) {
					throw new \RuntimeException( __( 'Settings changed while the import was being prepared. Please retry.', 'sitefort' ) );
				}
				// Recorded before writing: a writer can fail after the row was saved.
				$attempted[] = $operation;
				if ( ! $this->write( $operation['column'], $operation['stored'] ) || ! $this->same( $this->fresh_read( $operation['column'] ), $operation['stored'] ) ) {
					throw new \RuntimeException( __( 'Unable to save or verify an imported settings section.', 'sitefort' ) );
				}
			}
			if ( $next_meta !== $old_meta ) {
				$meta_written = true;
				if ( ! $lockouts->persist_configuration_metadata( $next_meta ) || $lockouts->configuration_metadata( true ) !== $next_meta ) {
					throw new \RuntimeException( __( 'Unable to save firewall rule metadata.', 'sitefort' ) );
				}
			}
		} catch ( \Throwable $exception ) {
			if ( $attempted === [] && ! $meta_written ) {
				return $this->error( 'import_conflict', $exception->getMessage(), 409, [], [], $warnings );
			}
			$failed = $this->rollback( $attempted, $meta_written ? $old_meta : null, $lockouts );
			$this->audit( $failed ? 'rollback_incomplete' : 'rolled_back', $attempted );

			return $this->error(
				'import_save_failed',
				$failed
					? __( 'Import failed and some settings could not be restored.', 'sitefort' )
					: __( 'Import failed. Previous settings were restored; runtime changes were not started.', 'sitefort' ),
				500,
				$attempted,
				$failed,
				$warnings
			);
		}

		$effect_failures = [];
		$notices         = [];
		foreach ( $attempted as $operation ) {
			try {
				$this->effects( $operation );
			} catch ( \Throwable $exception ) {
				$effect_failures[] = $operation['column'];
				$warnings[]        = sprintf( /* translators: 1: settings section key, 2: activation error message. */ __( 'Settings saved, but activation needs attention for %1$s: %2$s', 'sitefort' ), $operation['section'], sanitize_text_field( $exception->getMessage() ) );
			}
			if ( $operation['column'] === SettingsStore::COL_HARDENING ) {
				$notice = $this->login_url_notice( $operation['effective_current'], $operation['next'] );
				if ( $notice !== null ) {
					$notices[] = $notice;
				}
			}
		}

		$results = [];
		foreach ( $operations as $operation ) {
			if ( in_array( $operation['column'], $effect_failures, true ) ) {
				$results[ $operation['section'] ] = 'activation_failed';
			} else {
				$results[ $operation['section'] ] = $operation['changed'] ? 'applied' : 'unchanged';
			}
		}

		$status = $effect_failures ? 'partial' : 'success';
		$this->audit( $status, $attempted );

		return [
			'ok'              => $status === 'success',
			'status'          => $status,
			'applied_columns' => array_column( $attempted, 'column' ),
			'sections'        => array_column( $operations, 'section' ),
			'results'         => $results,
			'warnings'        => $warnings,
			'notices'         => $notices,
			'effect_failures' => $effect_failures,
		];
	}

	private function validate_envelope( array $data ): void {
		if ( ! isset( $data['version'] ) || ! is_string( $data['version'] ) || ! preg_match( '/^\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.-]+)?$/D', $data['version'] ) ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Returned as REST error data, never rendered here.
			throw new \InvalidArgumentException( __( 'Import version must be a valid version string.', 'sitefort' ) );
		}
		if ( explode( '.', $data['version'] )[0] !== explode( '.', SITEFORT_VERSION )[0] ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Returned as REST error data, never rendered here.
			throw new \InvalidArgumentException( __( 'The import was created for a different major SiteFort version.', 'sitefort' ) );
		}
		if ( isset( $data['format_version'] ) && $data['format_version'] !== self::FORMAT_VERSION ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Returned as REST error data, never rendered here.
			throw new \InvalidArgumentException( __( 'Unsupported configuration format version.', 'sitefort' ) );
		}
		if ( ! isset( $data['settings'] ) || ! is_array( $data['settings'] ) ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Returned as REST error data, never rendered here.
			throw new \InvalidArgumentException( __( 'Settings must be an object.', 'sitefort' ) );
		}
	}

	/**
	 * Restore rows in reverse order, then lockout metadata when it was written.
	 *
	 * @return string[] Columns that could not be restored.
	 */
	private function rollback( array $attempted, ?array $old_meta, LockoutManager $lockouts ): array {
		$failed = [];
		foreach ( array_reverse( $attempted ) as $operation ) {
			try {
				if ( ! $this->write( $operation['column'], $operation['raw'] ) || ! $this->same( $this->fresh_read( $operation['column'] ), $operation['raw'] ) ) {
					$failed[] = $operation['column'];
				}
			} catch ( \Throwable $ignored ) {
				$failed[] = $operation['column'];
			}
		}
		if ( $old_meta !== null ) {
			try {
				if ( ! $lockouts->persist_configuration_metadata( $old_meta ) ) {
					$failed[] = 'lockout_metadata';
				}
			} catch ( \Throwable $ignored ) {
				$failed[] = 'lockout_metadata';
			}
		}

		return $failed;
	}

	private function login_url_notice( array $previous, array $next ): ?string {
		$was_on = ! empty( $previous['rename_login_url_enabled'] );
		$is_on  = ! empty( $next['rename_login_url_enabled'] ) && (string) ( $next['rename_login_url_slug'] ?? '' ) !== '';
		if ( ! $was_on && ! $is_on ) {
			return null;
		}
		if ( $was_on && $is_on && ( $previous['rename_login_url_slug'] ?? '' ) === $next['rename_login_url_slug'] ) {
			return null;
		}
		if ( ! $is_on ) {
			return __( 'Custom login URL is off. The default WordPress login page is active.', 'sitefort' );
		}

		return sprintf( /* translators: %s: login page URL. */ __( 'Login URL is now %s', 'sitefort' ), home_url( '/' . $next['rename_login_url_slug'] ) );
	}

	private function defaults( string $column ): array {
		switch ( $column ) {
			case SettingsStore::COL_FIREWALL:
				return FirewallSettings::defaults();
			case SettingsStore::COL_HARDENING:
				return Hardening::get_default_settings();
			case SettingsStore::COL_TWOFA:
				return TwoFactor::get_default_settings();
			case SettingsStore::COL_HEADERS:
				return Headers::get_default_settings();
			case SettingsStore::COL_NOTIFICATIONS:
				return ( new NotificationSettings() )->get_storage_defaults();
			case SettingsStore::COL_CLOUDFLARE:
				return CloudflareManager::configuration_defaults();
			case SettingsStore::COL_GLOBAL:
				return array_map(
					static function ( array $entry ) {
						return $entry['default'];
					},
					SettingsSchema::get_owned_schema()
				);
			case 'scanner':
				return ScannerSettings::get_defaults();
		}

		return [];
	}

	/** Stored values over defaults, as each module reads them; notification maps merge per key. */
	private function effective( string $column, array $raw ): array {
		$defaults = $this->defaults( $column );
		$current  = array_replace( $defaults, $raw );
		if ( $column === SettingsStore::COL_NOTIFICATIONS ) {
			foreach ( [ 'events', 'cooldowns', 'severity_thresholds', 'digest_schedules' ] as $key ) {
				$current[ $key ] = array_replace( $defaults[ $key ], (array) ( $raw[ $key ] ?? [] ) );
			}
		}

		return $current;
	}

	private function portable_defaults( string $column ): array {
		$schema = array_diff_key( $this->defaults( $column ), array_flip( self::LOCAL_FIELDS[ $column ] ?? [] ) );
		if ( $column === SettingsStore::COL_HEADERS ) {
			// Any feature name is valid, not just the defaults.
			$schema['permissions_directives'] = [];
		}

		return $schema;
	}

	private function read( string $column ): array {
		return $column === 'scanner' ? SettingsStore::get_service_settings( 'settings' ) : SettingsStore::get( $column );
	}

	private function fresh_read( string $column ): array {
		SettingsStore::invalidate_cache();

		return $this->read( $column );
	}

	private function write( string $column, array $settings ): bool {
		return $column === 'scanner'
			? SettingsStore::save_service_settings( 'settings', $settings )
			: SettingsStore::save( $column, $settings, false );
	}

	/** Compares stored forms: JSON storage turns integral floats into integers. */
	private function same( $a, $b ): bool {
		return wp_json_encode( $a ) === wp_json_encode( $b );
	}

	private static function is_map( $value ): bool {
		return is_array( $value ) && $value !== [] && count( array_filter( array_keys( $value ), 'is_string' ) ) === count( $value );
	}

	/** Merges maps recursively and replaces lists, including empty lists, in full. */
	private static function merge( array $current, array $patch ): array {
		foreach ( $patch as $key => $value ) {
			$current[ $key ] = self::is_map( $value ) && isset( $current[ $key ] ) && is_array( $current[ $key ] )
				? self::merge( $current[ $key ], $value )
				: $value;
		}

		return $current;
	}

	/**
	 * Applies only the values that differ from what the module reads now, so
	 * defaults keep applying at read time. Stored maps are updated per key and
	 * lose keys the new value removed; other values are replaced.
	 */
	private function overlay( array $raw, array $current, array $next ): array {
		foreach ( $next as $key => $value ) {
			if ( array_key_exists( $key, $current ) && $this->same( $current[ $key ], $value ) ) {
				continue;
			}
			if ( self::is_map( $value ) && isset( $raw[ $key ], $current[ $key ] ) && self::is_map( $raw[ $key ] ) && is_array( $current[ $key ] ) ) {
				$map         = $this->overlay( $raw[ $key ], $current[ $key ], $value );
				$raw[ $key ] = array_diff_key( $map, array_diff_key( $current[ $key ], $value ) );
				continue;
			}
			$raw[ $key ] = $value;
		}

		return $raw;
	}

	/** Checks types against the defaults without converting text or adding missing fields. */
	private function shape( array $input, array $schema, string $path, array &$warnings ): array {
		$output = [];
		foreach ( $input as $key => $value ) {
			$field = $path . '.' . $key;
			if ( ! array_key_exists( $key, $schema ) ) {
				$warnings[] = sprintf( /* translators: %s: settings field path from the import file. */ __( 'Site-specific or unsupported field excluded: %s.', 'sitefort' ), sanitize_text_field( $field ) );
				continue;
			}

			$default = $schema[ $key ];
			if ( is_bool( $default ) ) {
				if ( ! in_array( $value, [ true, false, 0, 1, 'true', 'false', '0', '1' ], true ) ) {
					$this->invalid( $field );
				}
				$value = filter_var( $value, FILTER_VALIDATE_BOOLEAN );
			} elseif ( is_int( $default ) || is_float( $default ) ) {
				if ( ( ! is_int( $value ) && ! is_float( $value ) ) || ! is_finite( (float) $value ) || ( is_int( $default ) && (int) $value != $value ) ) {
					$this->invalid( $field );
				}
				$value = is_int( $default ) ? (int) $value : (float) $value;
			} elseif ( is_string( $default ) ) {
				// Values the module sanitizer would alter are rejected rather than changed.
				if ( ! is_string( $value ) || sanitize_textarea_field( $value ) !== trim( $value ) ) {
					$this->invalid( $field );
				}
			} elseif ( is_array( $default ) ) {
				if ( ! is_array( $value ) ) {
					$this->invalid( $field );
				}
				if ( self::is_map( $default ) ) {
					$value = $this->shape( $value, $default, $field, $warnings );
				} else {
					foreach ( $value as $item ) {
						if ( ! is_string( $item ) || sanitize_textarea_field( $item ) !== trim( $item ) ) {
							$this->invalid( $field );
						}
					}
					// An empty default can also be a map, such as CSP directives.
					if ( $default !== [] ) {
						$value = array_values( $value );
					}
				}
			}
			$output[ $key ] = $value;
		}

		return $output;
	}

	private function invalid( string $field ): void {
		// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Returned as REST error data, never rendered here.
		throw new \InvalidArgumentException( sprintf( /* translators: %s: settings field path from the import file. */ __( 'Invalid or lossy setting value: %s. No settings were changed.', 'sitefort' ), sanitize_text_field( $field ) ) );
	}

	/** Rejects entries the rule normalizers would drop. */
	private function validate_rules( array $patch ): void {
		foreach ( self::RULE_LIST_KEYS as $key ) {
			if ( ! isset( $patch[ $key ] ) ) {
				continue;
			}
			foreach ( preg_split( '/[\r\n,]+/', $patch[ $key ], -1, PREG_SPLIT_NO_EMPTY ) ?: [] as $entry ) {
				if ( trim( $entry ) === '' ) {
					continue;
				}
				if ( $key === 'geoip_countries' ) {
					$valid = RuleEngine::normalize_country_codes( $entry );
				} elseif ( $key === 'banned_user_agents' || $key === 'trusted_user_agents' ) {
					$valid = RuleEngine::normalize_user_agent_patterns( $entry );
				} else {
					$valid = RuleEngine::normalize_ip_entries( $entry, true );
				}
				if ( ! $valid ) {
					$this->invalid( $key );
				}
			}
		}
	}

	private function prepare( string $column, array $current, array $patch ): array {
		switch ( $column ) {
			case SettingsStore::COL_FIREWALL:
				$next = FirewallSettings::apply_patch( $current, $patch );
				if ( empty( $current['enabled'] ) && ! empty( $next['enabled'] ) ) {
					$next['origin_enforcement_mode'] = FirewallConfigService::MODE_PENDING_VALIDATION;
				}
				FirewallSettings::assert_supported_configuration( $next );

				return FirewallSettings::prepare_for_storage( $next );

			case SettingsStore::COL_HARDENING:
				$clean = Hardening::sanitize_settings_patch( $patch );
				if ( ! Hardening::validate_configuration_patch( $clean ) ) {
					// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Returned as REST error data, never rendered here.
					throw new \InvalidArgumentException( __( 'Hardening settings are incompatible with this site or require local CAPTCHA verification.', 'sitefort' ) );
				}
				$this->validate_roles( $clean['password_policy_roles'] ?? null );

				return self::merge( $current, $clean );

			case SettingsStore::COL_TWOFA:
				$this->validate_roles( $patch['enforce_for_roles'] ?? null );

				return TwoFactor::sanitize_settings_patch( $current, $patch );

			case SettingsStore::COL_HEADERS:
				// Directive maps replace the stored map instead of extending it.
				foreach ( [ 'csp_custom_directives', 'permissions_directives' ] as $key ) {
					if ( array_key_exists( $key, $patch ) ) {
						$current[ $key ] = [];
					}
				}

				return Headers::sanitize_settings_patch( $current, $patch );

			case SettingsStore::COL_NOTIFICATIONS:
				$next = ( new NotificationSettings() )->sanitize_policy_patch( $current, $patch );
				if ( array_key_exists( 'recipient_email', $patch ) ) {
					$next['recipient_email'] = $patch['recipient_email'];
				}

				return $next;

			case SettingsStore::COL_CLOUDFLARE:
				$next           = self::merge( $current, $patch );
				$next['policy'] = ( new CloudflareManager() )->sanitize_configuration_policy( (array) $current['policy'], (array) ( $patch['policy'] ?? [] ) );

				return $next;

			case SettingsStore::COL_GLOBAL:
				$schema = SettingsSchema::get_owned_schema();
				$next   = $current;
				foreach ( $patch as $key => $value ) {
					$next[ $key ] = SettingsSchema::sanitize( $value, $schema[ $key ] );
				}
				// The schema stores the level as free text.
				if ( ! in_array( $next['audit_log_level'], [ 'all', 'standard', 'warning' ], true ) ) {
					$this->invalid( 'audit_log_level' );
				}

				return $next;

			case 'scanner':
				return ScannerSettings::sanitize_settings_patch( $current, $patch );
		}

		return self::merge( $current, $patch );
	}

	/** Rejects truncated, clamped or replaced values instead of saving a different policy. */
	private function assert_preserved_values( array $patch, array $next, string $path ): void {
		foreach ( $patch as $key => $value ) {
			$field = $path . '.' . $key;
			if ( ! array_key_exists( $key, $next ) ) {
				$this->invalid( $field );
			}
			$actual = $next[ $key ];
			if ( is_array( $value ) ) {
				if ( ! is_array( $actual ) ) {
					$this->invalid( $field );
				}
				if ( self::is_map( $value ) ) {
					$this->assert_preserved_values( $value, $actual, $field );
				} elseif ( $value !== $actual ) {
					$this->invalid( $field );
				}
				continue;
			}
			if ( $value === $actual ) {
				continue;
			}
			// Rule normalizers change case and separators; validate_rules() already checked every entry.
			if ( in_array( $key, self::RULE_LIST_KEYS, true ) || ( is_string( $value ) && trim( $value ) === $actual ) ) {
				continue;
			}
			$this->invalid( $field );
		}
	}

	private function validate_roles( $roles ): void {
		if ( $roles === null ) {
			return;
		}
		$available = wp_roles()->roles;
		foreach ( $roles as $role ) {
			if ( ! isset( $available[ $role ] ) ) {
				// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Returned as REST error data, never rendered here.
				throw new \InvalidArgumentException( sprintf( /* translators: %s: WordPress role key. */ __( 'Role "%s" is unavailable on this site. No settings were changed.', 'sitefort' ), sanitize_text_field( $role ) ) );
			}
		}
	}

	protected function effects( array $operation ): void {
		$column   = $operation['column'];
		$previous = $operation['effective_current'];
		$next     = $operation['next'];

		// Module cleanup runs before the save hook so a failing listener cannot skip it.
		if ( $column === SettingsStore::COL_FIREWALL ) {
			FirewallConfigService::apply_configuration_effects( $previous, $next );
			( new LockoutManager() )->dispatch_configuration_events( $operation['events'] ?? [] );
			if ( empty( $previous['blocklist_enabled'] ) && ! empty( $next['blocklist_enabled'] ) ) {
				( new \SiteFort\Modules\Firewall\Blocklist\BlocklistService( $next ) )->on_enabled();
			}
		} elseif ( $column === SettingsStore::COL_TWOFA ) {
			TwoFactor::apply_settings_side_effects( $previous, $next );
		} elseif ( $column === SettingsStore::COL_HARDENING ) {
			Hardening::apply_configuration_effects( $previous, $next );
		} elseif ( $column === SettingsStore::COL_CLOUDFLARE ) {
			( new CloudflareManager() )->schedule_reconcile( 5 );
		} elseif ( $column === 'scanner' && ( $previous['schedule'] ?? null ) !== ( $next['schedule'] ?? null ) ) {
			$result = \SiteFort\Modules\Scanner\Queue\ScanCron::reconcile_scheduled_scan( $next, null, true );
			if ( is_wp_error( $result ) ) {
				// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Returned as REST error data, never rendered here.
				throw new \RuntimeException( sanitize_text_field( $result->get_error_message() ) );
			}
		}

		do_action( 'sitefort_settings_saved_' . ( $column === 'scanner' ? 'scanner_settings' : $column ), $next );
	}

	private function error( string $code, string $message, int $status, array $operations, array $failures, array $warnings ): \WP_Error {
		return new \WP_Error(
			$code,
			sanitize_text_field( $message ),
			[
				'status'            => $status,
				'operation_status'  => 'failed',
				'applied_columns'   => array_column( $operations, 'column' ),
				'rollback_failed'   => $failures !== [],
				'rollback_failures' => $failures,
				'warnings'          => $warnings,
			]
		);
	}

	protected function audit( string $status, array $operations ): void {
		try {
			\SiteFort\Modules\AuditLog\AuditLog::add_log( 'Configuration Import', [ 'status' => $status, 'sections' => array_column( $operations, 'section' ) ], 'warning', 'settings' );
		} catch ( \Throwable $ignored ) {
			// A logging failure must not fail a saved import.
		}
	}

	private function strip_secrets( array $data ): array {
		foreach ( $data as $key => $value ) {
			if ( in_array( $key, self::SECRET_KEYS, true ) ) {
				unset( $data[ $key ] );
			} elseif ( is_array( $value ) ) {
				$data[ $key ] = $this->strip_secrets( $value );
			}
		}

		return $data;
	}
}
