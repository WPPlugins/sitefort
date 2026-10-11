<?php

declare(strict_types=1);
namespace SiteFort\Modules\Cloud\Services;
use SiteFort\Modules\Cloud\SecureApi;
use SiteFort\Modules\Cloud\Service\CloudSettings;
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Two-step v2 destination lookup: 4-byte prefix screening, then confirmation of the full
 * hashes whose prefix matched. Intel resolves a group from the listed hashes it contains,
 * and every hash it can list is returned by screening, so unmatched hashes are never sent.
 */
final class DestinationLookup {
    public const CONFIRM_GROUPS = 100;
    private const SCOPES = [ 'exact_host', 'host_subtree', 'exact_url', 'exact_path', 'path_prefix' ];

    private $api;
    private $scan_id;

    public function __construct( string $scan_id ) {
        $settings = CloudSettings::get_all();
        $this->api = new SecureApi( $settings['license_key'] ?? '', $settings['site_token'] ?? '', $settings['site_secret'] ?? '' );
        $this->scan_id = $scan_id;
    }

    /**
     * @param string[] $prefixes 8-hex-digit hash prefixes.
     * @return array{generation:string,coverage:string,matches:array<string,bool>}|\WP_Error
     */
    public function screen( array $prefixes, string $generation ) {
        // All-digit prefixes come back from PHP array keys as integers; Intel requires strings.
        $prefixes = array_map( 'strval', array_values( $prefixes ) );
        $body = [ 'canonicalization_version' => 2, 'prefixes' => $prefixes ];
        if ( $generation !== '' ) { $body['generation'] = $generation; }
        $response = $this->api->post( 'services/intelligence/reputation/v2/prefixes', $body, SecureApi::SCANNER_WORKER_TIMEOUT_SECONDS, SecureApi::SCANNER_WORKER_MAX_ATTEMPTS );
        if ( is_wp_error( $response ) ) { return $response; }
        if ( ! self::valid_meta( $response, $generation ) || ! is_array( $response['matches'] ?? null ) ) { return self::invalid(); }
        $requested = array_fill_keys( $prefixes, true );
        $matches = [];
        foreach ( $response['matches'] as $prefix ) {
            if ( ! is_string( $prefix ) || ! isset( $requested[ $prefix ] ) || isset( $matches[ $prefix ] ) ) { return self::invalid(); }
            $matches[ $prefix ] = true;
        }
        return [ 'generation' => $response['generation'], 'coverage' => $response['coverage'], 'matches' => $matches ];
    }

    /**
     * Confirm up to CONFIRM_GROUPS destinations. Group IDs are blinded per request so Intel
     * cannot correlate the same destination across requests or sites.
     *
     * @param array<int,array{id:string,hashes:array<string,string>}> $groups Matched hash => local scope.
     * @return array{coverage:string,results:array<int,array<string,string>>}|\WP_Error Results only for listed or allowed destinations.
     */
    public function confirm( array $groups, string $generation ) {
        if ( ! $groups || count( $groups ) > self::CONFIRM_GROUPS ) { return self::invalid(); }
        $key = random_bytes( 32 );
        $local = [];
        $payload = [];
        foreach ( $groups as $group ) {
            $blinded = hash_hmac( 'sha256', $group['id'], $key );
            $local[ $blinded ] = $group;
            $payload[] = [ 'id' => $blinded, 'hashes' => array_keys( $group['hashes'] ) ];
        }
        $body = [ 'canonicalization_version' => 2, 'generation' => $generation, 'groups' => $payload ];
        if ( $this->scan_id !== '' ) { $body['scan_id'] = $this->scan_id; }
        $response = $this->api->post( 'services/intelligence/reputation/v2/confirm', $body, SecureApi::SCANNER_WORKER_TIMEOUT_SECONDS, SecureApi::SCANNER_WORKER_MAX_ATTEMPTS );
        if ( is_wp_error( $response ) ) { return $response; }
        if ( ! self::valid_meta( $response, $generation ) || ! is_array( $response['results'] ?? null ) || count( $response['results'] ) !== count( $local ) ) { return self::invalid(); }
        $seen = [];
        $results = [];
        foreach ( $response['results'] as $row ) {
            $blinded = is_array( $row ) ? ( $row['id'] ?? null ) : null;
            if ( ! is_string( $blinded ) || ! isset( $local[ $blinded ] ) || isset( $seen[ $blinded ] ) ) { return self::invalid(); }
            $seen[ $blinded ] = true;
            $verdict = $row['verdict'] ?? '';
            if ( $verdict === 'no_match' ) { continue; }
            if ( ! in_array( $verdict, [ 'listed', 'allowed' ], true ) || ! self::valid_match( $row, $local[ $blinded ]['hashes'] ) ) { return self::invalid(); }
            $results[] = [ 'id' => $local[ $blinded ]['id'], 'verdict' => $verdict ] + array_intersect_key( $row, array_flip( [ 'full_hash', 'match_scope', 'category', 'severity' ] ) );
        }
        return [ 'coverage' => $response['coverage'], 'results' => $results ];
    }

    private static function valid_match( array $row, array $hashes ): bool {
        $hash = $row['full_hash'] ?? '';
        $scope = $row['match_scope'] ?? '';
        // Unknown categories are accepted; the finding falls back to generic wording.
        return is_string( $hash ) && isset( $hashes[ $hash ] ) && in_array( $scope, self::SCOPES, true ) && $scope === $hashes[ $hash ]
            && in_array( $row['severity'] ?? '', [ 'low', 'medium', 'high', 'critical' ], true )
            && is_string( $row['category'] ?? null ) && preg_match( '/^[a-z][a-z_]{0,49}$/D', $row['category'] );
    }

    private static function valid_meta( $response, string $generation ): bool {
        return is_array( $response ) && ( $response['schema_version'] ?? 0 ) === 2 && ( $response['canonicalization_version'] ?? 0 ) === 2
            && is_string( $response['generation'] ?? null ) && preg_match( '/^[0-9a-f]{32}$/D', $response['generation'] )
            && ( $generation === '' || $generation === $response['generation'] )
            && in_array( $response['coverage'] ?? '', [ 'complete', 'limited' ], true );
    }

    private static function invalid(): \WP_Error {
        return new \WP_Error( 'destination_response_invalid', __( 'External destination checking returned an invalid or incomplete response.', 'sitefort' ) );
    }
}
