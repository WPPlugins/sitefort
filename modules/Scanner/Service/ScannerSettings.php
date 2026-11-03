<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Service;

use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Scanner settings defaults, validation, and storage helpers.
 */
class ScannerSettings {

    private const REMOVED_SETTINGS_KEYS = [
        'hash_cache_keys',
        'malware_sig_version',
        'hash_cache_epoch',
        'scope_core',
        'scope_vuln',
        'scope_plugins',
        'scope_themes',
        'scope_uploads',
        'scope_root',
        'lowResourceMode',
    ];
    private const ALLOWED_SCHEDULES = [ 'none', 'every_6_hours', 'every_12_hours', 'daily', 'weekly' ];
    private const ALLOWED_INTENSITIES = [ 'standard', 'deep' ];
    private const DEFAULT_MAX_SCAN_DURATION = 6 * HOUR_IN_SECONDS;
    private static $table_ready = false;
    /** @var string|null Table-prefix context for the current request (multisite). */
    private static ?string $context_prefix = null;

    /**
     * Get all settings with defaults applied.
     * 
     * @return array
     */
    public static function get_all() {
        $stored = self::strip_removed_settings( self::get_stored_settings() );
        $defaults = self::get_defaults();
        $settings = wp_parse_args( $stored, $defaults );
        $settings['schedule'] = self::normalize_schedule( $settings['schedule'] ?? $defaults['schedule'], (string) $defaults['schedule'] );
        $settings['scanIntensity'] = self::normalize_scan_intensity( $settings['scanIntensity'] ?? $defaults['scanIntensity'], (string) $defaults['scanIntensity'] );
        $settings['quarantine_retention_days'] = self::normalize_quarantine_retention_days(
            $settings['quarantine_retention_days'] ?? $defaults['quarantine_retention_days'],
            (int) $defaults['quarantine_retention_days']
        );
        $raw_scan_exclusions        = array_key_exists( 'scanExclusions', $stored )
            ? $stored['scanExclusions']
            : ( $defaults['scanExclusions'] ?? '' );
        $settings['scanExclusions'] = self::normalize_scan_exclusions( $raw_scan_exclusions );

        return $settings;
    }

    /**
     * Save settings.
     * 
     * @param array $input Raw input array
     * @return bool Success
     */
    public static function save( $input ) {
        $settings = self::sanitize_settings_patch( self::get_all(), $input );

        $saved = self::save_settings( $settings );
        if ( $saved ) {
            do_action( 'sitefort_settings_saved_scanner_settings', $settings );
        }

        return $saved;
    }

    /** Shared by settings saves and configuration import. */
    public static function sanitize_settings_patch( array $current, array $input ): array {
        $defaults = self::get_defaults();
        $current  = wp_parse_args( $current, $defaults );
        $schedule = self::normalize_schedule( $input['schedule'] ?? $current['schedule'], $current['schedule'] );

        return [
            'schedule'           => $schedule,
            'scanIntensity'      => self::normalize_scan_intensity( $input['scanIntensity'] ?? $current['scanIntensity'], $current['scanIntensity'] ),
            'emailNotifications' => filter_var( $input['emailNotifications'] ?? $current['emailNotifications'], FILTER_VALIDATE_BOOLEAN ),
            'notificationEmail'  => sanitize_email( $input['notificationEmail'] ?? $current['notificationEmail'] ),
            'scanMaxDuration'    => absint( $input['scanMaxDuration'] ?? $current['scanMaxDuration'] ),
            'stageMaxExecutionTime' => absint( $input['stageMaxExecutionTime'] ?? $current['stageMaxExecutionTime'] ),
            'scanExclusions'     => self::normalize_scan_exclusions(
                array_key_exists( 'scanExclusions', $input ) ? $input['scanExclusions'] : $current['scanExclusions']
            ),
            'quarantine_retention_days' => self::normalize_quarantine_retention_days(
                $input['quarantine_retention_days'] ?? $current['quarantine_retention_days'],
                (int) $current['quarantine_retention_days']
            ),
        ];
    }

    /**
     * Get default settings.
     * 
     * @return array
     */
    public static function get_defaults() {
        return [
            'schedule'           => 'daily',
            'scanIntensity'      => 'standard',
            'emailNotifications' => false,
            'notificationEmail'  => InstallationScope::admin_email(),
            'scanMaxDuration'    => 0,
            'stageMaxExecutionTime' => 0,
            'scanExclusions'     => '',
            'quarantine_retention_days' => 30,
        ];
    }

    /**
     * Get a specific setting value.
     * 
     * @param string $key Setting key
     * @return mixed Setting value or null if invalid key
     */
    public static function get( $key ) {
        $all = self::get_all();
        return $all[$key] ?? null;
    }

    public static function max_scan_duration(): int {
        $max = absint( self::get_all()['scanMaxDuration'] ?? 0 );
        if ( $max > 0 ) {
            return $max;
        }

        /**
         * Fallback scan-duration ceiling when no explicit limit is set.
         *
         * @param int $seconds Default 6 hours.
         */
        return absint( apply_filters( 'sitefort_scanner_default_max_duration', self::DEFAULT_MAX_SCAN_DURATION ) );
    }

    private static function normalize_schedule( $value, string $fallback ): string {
        $candidate = sanitize_key( (string) $value );
        if ( ! in_array( $candidate, self::ALLOWED_SCHEDULES, true ) ) {
            $candidate = sanitize_key( $fallback );
        }
        if ( ! in_array( $candidate, self::ALLOWED_SCHEDULES, true ) ) {
            $candidate = self::get_defaults()['schedule'];
        }

        return $candidate;
    }

    private static function normalize_scan_intensity( $value, string $fallback ): string {
        $candidate = sanitize_key( (string) $value );
        if ( ! in_array( $candidate, self::ALLOWED_INTENSITIES, true ) ) {
            $candidate = sanitize_key( $fallback );
        }
        if ( ! in_array( $candidate, self::ALLOWED_INTENSITIES, true ) ) {
            $candidate = self::get_defaults()['scanIntensity'];
        }

        return $candidate;
    }

    /**
     * Normalize quarantine retention days.
     *
     * @param mixed $value
     * @param int   $fallback
     * @return int
     */
    private static function normalize_quarantine_retention_days( $value, int $fallback ): int {
        $candidate = absint( $value );
        if ( $candidate <= 0 ) {
            $candidate = absint( $fallback );
        }
        if ( $candidate <= 0 ) {
            $candidate = (int) self::get_defaults()['quarantine_retention_days'];
        }

        return max( 1, min( 30, $candidate ) );
    }

    /**
     * Normalize scan exclusions while preserving explicit operator intent.
     *
     * @param mixed $value
     * @return string
     */
    public static function normalize_scan_exclusions( $value ): string {
        $raw = is_string( $value ) ? $value : '';

        $lines = preg_split( "/\r\n|\n|\r/", sanitize_textarea_field( $raw ) );
        if ( ! is_array( $lines ) ) {
            return '';
        }

        $normalized = [];
        $seen       = [];

        foreach ( $lines as $line ) {
            $candidate = trim( (string) $line );
            if ( $candidate === '' ) {
                continue;
            }

            $fingerprint = strtolower( $candidate );
            if ( isset( $seen[ $fingerprint ] ) ) {
                continue;
            }

            $seen[ $fingerprint ] = true;
            $normalized[]         = $candidate;
        }

        return implode( "\n", $normalized );
    }

    /**
     * Persist settings into the scanner settings table.
     *
     * @param array $settings Settings payload.
     * @return bool Success.
     */
    private static function save_settings( array $settings ): bool {
        self::ensure_table();
        return \SiteFort\Includes\SettingsStore::save_service_settings( 'settings', $settings );
    }

    /**
     * Load stored settings without defaults.
     *
     * @return array
     */
    private static function get_stored_settings(): array {
        self::ensure_table();

        return \SiteFort\Includes\SettingsStore::get_service_settings( 'settings' );
    }

    /** Reset table readiness when the installation table prefix changes. */
    private static function sync_context(): void {
        $prefix = InstallationScope::table_prefix();
        if ( self::$context_prefix === $prefix ) {
            return;
        }

        self::$context_prefix = $prefix;
        self::$table_ready    = false;
    }

    /**
     * Ensure the settings table exists for this install.
     *
     * Delegates to SettingsStore (the single version-gated schema owner) so
     * dbDelta runs once per version.
     *
     * @return void
     */
    private static function ensure_table(): void {
        self::sync_context();

        if ( self::$table_ready ) {
            return;
        }

        if ( \SiteFort\Includes\SettingsStore::ensure_table_exists() ) {
            self::$table_ready = true;
        }
    }

    private static function strip_removed_settings( array $settings ): array {
        foreach ( self::REMOVED_SETTINGS_KEYS as $key ) {
            unset( $settings[ $key ] );
        }

        return $settings;
    }
}
