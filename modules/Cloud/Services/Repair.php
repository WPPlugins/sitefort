<?php

declare(strict_types=1);

namespace SiteFort\Modules\Cloud\Services;

use SiteFort\Includes\FilesystemMutation;
use SiteFort\Includes\RemoteUrlValidator;
use SiteFort\Modules\Cloud\SecureApi;

if ( ! defined( 'ABSPATH' ) ) { exit; }


class Repair {

    /** @var SecureApi */
    private $api;

    public function __construct( SecureApi $api ) {
        $this->api = $api;
    }

    /**
     * Request a repair URL for a specific file context.
     * 
     * @param string $type
     * @param string $slug
     * @param string $version
     * @param string $file_path
     * @param string $locale Optional locale used for localized WordPress core manifests.
     * @return string|false Download URL or false on failure.
     */
    public function get_download_url( string $type, string $slug, string $version, string $file_path, string $locale = '' ) {
        $payload = [
            'type'      => $type,
            'slug'      => $slug,
            'version'   => $version,
            'file_path' => $file_path,
        ];
        if ( $locale !== '' ) {
            $payload['locale'] = $locale;
        }

        $response = $this->api->post( 'repair/file', $payload );

        if ( is_wp_error( $response ) ) {
            sitefort_log( 'Repair API Error: ' . $response->get_error_message() );
            return false;
        }

        if ( empty( $response['status'] ) || $response['status'] !== 'found' ) {
            if ( is_array( $response ) ) {
                $status = (string) ( $response['status'] ?? 'unknown' );
                $message = (string) ( $response['message'] ?? '' );
                sitefort_log( 'Repair API Status: ' . $status . ( $message !== '' ? " ({$message})" : '' ) );
            }
            return false;
        }

        $download_url = is_string( $response['download_url'] ?? null ) ? trim( (string) $response['download_url'] ) : '';
        if ( '' === $download_url || ! RemoteUrlValidator::is_trusted_vault_url( $download_url ) ) {
            sitefort_log( 'Repair API returned an untrusted download URL.' );
            return false;
        }

        return $download_url;
    }

    /**
     * Download and replace a file with its clean version from the Vault.
     * 
     * @param string $abs_path Absolute path to the file to repair.
     * @param string $type Component type ('core', 'plugin', or 'theme').
     * @param string $slug Component slug (for example `wordpress`, `wordpress-es_ES`, or `files-man`).
     * @param string $version Component version.
     * @param string $rel_path Relative path within the component (e.g., 'wp-admin/index.php').
     * @param string $expected_hash Expected SHA-256 hash for integrity verification.
     * @param string $locale Optional locale used for localized WordPress core manifests.
     * @return bool|string True on success, error message on failure.
     */
    public function repair_file( string $abs_path, string $type, string $slug, string $version, string $rel_path, string $expected_hash, string $locale = '' ) {
        if ( ! file_exists( $abs_path ) && ! wp_is_writable( dirname( $abs_path ) ) ) {
             return __('Target directory is not writable.', 'sitefort');
        }
        if ( file_exists( $abs_path ) && ! wp_is_writable( $abs_path ) ) {
            return __('Target file is not writable.', 'sitefort');
        }
        if ( ! preg_match( '/^[a-f0-9]{64}$/', $expected_hash ) ) {
            return __('Invalid expected hash for repair verification.', 'sitefort');
        }
        if ( $type === 'core' && ! \SiteFort\Includes\WordPressCorePackage::matches( $version, $locale, $slug ) ) {
            return __('Repair not supported for this file context.', 'sitefort');
        }

        $url = $this->get_download_url( $type, $slug, $version, $rel_path, $locale );
        if ( ! $url ) {
            return __('Could not retrieve repair URL from Cloud Vault.', 'sitefort');
        }
        if ( ! RemoteUrlValidator::is_trusted_vault_url( $url ) ) {
            return __('Cloud Vault returned an untrusted repair URL.', 'sitefort');
        }

        $temp_file = download_url( $url );
        if ( is_wp_error( $temp_file ) ) {
            return sprintf( /* translators: %1$s: file download error message. */ __('Download failed: %1$s', 'sitefort'), $temp_file->get_error_message());
        }

        $download_hash = hash_file( 'sha256', $temp_file );
        if ( ! is_string( $download_hash ) || strtolower( $download_hash ) !== strtolower( $expected_hash ) ) {
            wp_delete_file( $temp_file );
            return __('Downloaded repair file failed integrity verification.', 'sitefort');
        }

        // The installed package may have changed during the download.
        if ( $type === 'core' && ! \SiteFort\Includes\WordPressCorePackage::matches( $version, $locale, $slug ) ) {
            wp_delete_file( $temp_file );
            return __('Repair not supported for this file context.', 'sitefort');
        }

        if ( ! FilesystemMutation::move_path( $temp_file, $abs_path ) ) {
            wp_delete_file( $temp_file );
            return __('Failed to overwrite file system.', 'sitefort');
        }

        if ( function_exists( 'opcache_invalidate' ) ) {
            @opcache_invalidate( $abs_path, true );
        }

        return true;
    }
}
