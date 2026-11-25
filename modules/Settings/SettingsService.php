<?php

declare(strict_types=1);

namespace SiteFort\Modules\Settings;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use SiteFort\Includes\Interfaces\SettingsProvider;
use SiteFort\Includes\SettingsStore;

/**
 * Aggregation service that collects, validates, and distributes settings
 * across multiple SettingsProvider instances.
 */
class SettingsService {

	private const SETTINGS_COLUMN = SettingsStore::COL_GLOBAL;
	private const ADVANCED_CONTEXT_KEYS = [
		'data_retention_days',
		'audit_log_enabled',
		'audit_log_storage',
		'audit_file_retention_days',
		'audit_log_level',
		'server_type',
		'nginx_file',
		'write_to_files',
	];
	private const AUDIT_CONTEXT_KEYS = [
		'audit_log_enabled',
		'audit_log_storage',
		'audit_log_level',
		'data_retention_days',
	];

	/** @var SettingsProvider[] */
	private array $providers = [];

	/**
	 * Register a settings provider.
	 *
	 * @param string           $key      Unique provider key.
	 * @param SettingsProvider  $provider Provider instance.
	 */
	public function register_provider( string $key, SettingsProvider $provider ): void {
		$this->providers[ $key ] = $provider;
	}

	/**
	 * Get aggregated settings from all providers + owned settings.
	 *
	 * @return array<string, mixed>
	 */
	public function get_all(): array {
		$settings = $this->get_owned_settings();

		foreach ( $this->providers as $provider ) {
			$settings = array_merge( $settings, $provider->get_settings() );
		}

		return $settings;
	}

	/**
	 * Get a scoped settings payload for admin UI surfaces that only need a subset.
	 *
	 * @return array<string, mixed>
	 */
	public function get_context( string $context ): array {
		$context = sanitize_key( $context );

		switch ( $context ) {
			case 'advanced':
				return $this->pick_settings( $this->get_owned_settings(), self::ADVANCED_CONTEXT_KEYS );

			case 'audit':
				return $this->pick_settings( $this->get_owned_settings(), self::AUDIT_CONTEXT_KEYS );

			case 'license':
				return $this->get_provider_settings( 'cloud' );

			case 'full':
			default:
				return $this->get_all();
		}
	}

	/**
	 * Validate input and distribute to owning providers.
	 *
	 * @param array<string, mixed> $input Raw input from request.
	 * @return true|\WP_Error
	 */
	public function save( array $input ) {
		$owned_schema = SettingsSchema::get_owned_schema();
		$owned_values = [];
		$owned_current = SettingsStore::get( self::SETTINGS_COLUMN );
		$operations = [];

		// Sanitize and collect settings owned by the Settings module.
		foreach ( $owned_schema as $key => $schema ) {
			if ( array_key_exists( $key, $input ) ) {
				$owned_values[ $key ] = SettingsSchema::sanitize( $input[ $key ], $schema );
			}
		}

		if ( ! empty( $owned_values ) ) {
			$operations[] = [
				'id'       => 'owned',
				'current'  => $owned_current,
				'next'     => array_merge( $owned_current, $owned_values ),
				'save'     => static function ( array $payload ): bool {
					return SettingsStore::save( self::SETTINGS_COLUMN, $payload );
				},
			];
		}

		// Route remaining keys to registered providers.
		foreach ( $this->providers as $provider ) {
			$provider_schema = $provider->get_settings_schema();
			$provider_values = [];

			foreach ( $provider_schema as $key => $schema ) {
				if ( ! empty( $schema['readonly'] ) ) {
					continue;
				}

				if ( array_key_exists( $key, $input ) ) {
					$provider_values[ $key ] = SettingsSchema::sanitize( $input[ $key ], $schema );
				}
			}

			if ( ! empty( $provider_values ) ) {
				$provider_state   = $provider->get_settings();
				$provider_current = [];

				foreach ( $provider_schema as $key => $schema ) {
					if ( ! empty( $schema['readonly'] ) ) {
						continue;
					}

					$provider_current[ $key ] = SettingsSchema::sanitize( $provider_state[ $key ] ?? ( $schema['default'] ?? null ), $schema );
				}

				$operations[] = [
					'id'       => 'provider_' . spl_object_hash( $provider ),
					'current'  => $provider_current,
					'next'     => array_merge( $provider_current, $provider_values ),
					'save'     => static function ( array $payload ) use ( $provider ): bool {
						return $provider->save_settings( $payload );
					},
				];
			}
		}

		if ( empty( $operations ) ) {
			return true;
		}

		$applied = [];
		foreach ( $operations as $operation ) {
			$saved = $operation['save']( $operation['next'] );
			if ( ! $saved ) {
				$this->rollback_operations( $applied );
				return new \WP_Error(
					'sitefort_settings_save_failed',
					__( 'Failed to save settings. Changes were rolled back.', 'sitefort' ),
					[ 'status' => 500 ]
				);
			}

			$applied[] = $operation;
		}

		return true;
	}

	/**
	 * Best-effort rollback for already-applied operations.
	 *
	 * @param array<int, array{id:string,current:array,next:array,save:callable}> $applied
	 */
	private function rollback_operations( array $applied ): void {
		$reversed = array_reverse( $applied );
		foreach ( $reversed as $operation ) {
			try {
				$operation['save']( $operation['current'] );
			} catch ( \Throwable $ignored ) {
				// Best-effort rollback only.
			}
		}
	}

	/**
	 * Get settings owned directly by the Settings module.
	 *
	 * @return array<string, mixed>
	 */
	private function get_owned_settings(): array {
		$schema   = SettingsSchema::get_owned_schema();
		$defaults = [];
		foreach ( $schema as $key => $def ) {
			$defaults[ $key ] = $def['default'];
		}

		return SettingsStore::get( self::SETTINGS_COLUMN, $defaults );
	}

	/**
	 * @return array<string, mixed>
	 */
	private function get_provider_settings( string $key ): array {
		if ( ! isset( $this->providers[ $key ] ) ) {
			return [];
		}

		return $this->providers[ $key ]->get_settings();
	}

	/**
	 * @param array<string, mixed> $settings
	 * @param array<int, string>  $keys
	 * @return array<string, mixed>
	 */
	private function pick_settings( array $settings, array $keys ): array {
		return array_intersect_key( $settings, array_flip( $keys ) );
	}
}
