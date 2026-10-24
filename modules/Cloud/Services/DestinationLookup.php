<?php

declare(strict_types=1);
namespace SiteFort\Modules\Cloud\Services;
use SiteFort\Modules\Cloud\SecureApi;
use SiteFort\Modules\Cloud\Service\CloudSettings;
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Hash-prefix screening and full-hash confirmation for external destinations. */
final class DestinationLookup {
    public const CONFIRM_GROUPS = 100;
    private const CONFIRM_CACHE_LIMIT = 1000;
    private const SCOPES = [ 'exact_host', 'host_subtree', 'exact_url', 'exact_path', 'path_prefix' ];

    private $api;
    private $scan_id;
    /** Worker-local verdicts, keyed by generation and hash set. */
    private array $confirmed = [];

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
     * Confirm matching hash sets and return results under the original destination IDs.
     *
     * @param array<int,array{id:string,hashes:array<string,string>}> $groups Matched hash => local scope.
     * @return array{coverage:string,results:array<int,array<string,string>>}|\WP_Error Results only for listed or allowed destinations.
     */
    public function confirm( array $groups, string $generation ) {
        if ( ! $groups || count( $groups ) > self::CONFIRM_GROUPS ) { return self::invalid(); }
        $key = null;
        $local = [];
        $by_id = [];
        $payload = [];
        $signatures = [];
        $resolved = [];
        foreach ( $groups as $group ) {
            $hashes = $group['hashes'];
            ksort( $hashes, SORT_STRING );
            $signature = $generation . ':' . hash( 'sha256', (string) wp_json_encode( $hashes ) );
            $signatures[ $group['id'] ] = $signature;
            if ( isset( $resolved[ $signature ] ) ) { continue; }
            if ( isset( $this->confirmed[ $signature ] ) ) {
                $resolved[ $signature ] = $this->confirmed[ $signature ];
                continue;
            }
            if ( isset( $local[ $signature ] ) ) { continue; }
            $key ??= random_bytes( 32 );
            $blinded = hash_hmac( 'sha256', $group['id'], $key );
            $local[ $signature ] = $hashes;
            $by_id[ $blinded ] = $signature;
            $payload[] = [ 'id' => $blinded, 'hashes' => array_keys( $hashes ) ];
        }
        if ( $payload ) {
            $body = [ 'canonicalization_version' => 2, 'generation' => $generation, 'groups' => $payload ];
            if ( $this->scan_id !== '' ) { $body['scan_id'] = $this->scan_id; }
            $response = $this->api->post( 'services/intelligence/reputation/v2/confirm', $body, SecureApi::SCANNER_WORKER_TIMEOUT_SECONDS, SecureApi::SCANNER_WORKER_MAX_ATTEMPTS );
            if ( is_wp_error( $response ) ) { return $response; }
            if ( ! self::valid_meta( $response, $generation ) || ! is_array( $response['results'] ?? null ) || count( $response['results'] ) !== count( $local ) ) { return self::invalid(); }
            $seen = [];
            foreach ( $response['results'] as $row ) {
                $blinded = is_array( $row ) ? ( $row['id'] ?? null ) : null;
                if ( ! is_string( $blinded ) || ! isset( $by_id[ $blinded ] ) || isset( $seen[ $blinded ] ) ) { return self::invalid(); }
                $seen[ $blinded ] = true;
                $signature = $by_id[ $blinded ];
                $verdict = $row['verdict'] ?? '';
                if ( $verdict !== 'no_match' && ( ! in_array( $verdict, [ 'listed', 'allowed' ], true ) || ! self::valid_match( $row, $local[ $signature ] ) ) ) { return self::invalid(); }
                $resolved[ $signature ] = [
                    'coverage' => $response['coverage'],
                    'result' => array_intersect_key( $row, array_flip( [ 'verdict', 'full_hash', 'match_scope', 'category', 'severity' ] ) ),
                ];
            }
            // Cache only after the entire response passes validation.
            foreach ( array_keys( $local ) as $signature ) {
                $this->confirmed[ $signature ] = $resolved[ $signature ];
            }
            while ( count( $this->confirmed ) > self::CONFIRM_CACHE_LIMIT ) { unset( $this->confirmed[ array_key_first( $this->confirmed ) ] ); }
        }
        $coverage = 'complete';
        $results = [];
        foreach ( $groups as $group ) {
            $value = $resolved[ $signatures[ $group['id'] ] ];
            if ( $value['coverage'] === 'limited' ) { $coverage = 'limited'; }
            if ( $value['result']['verdict'] !== 'no_match' ) { $results[] = [ 'id' => $group['id'] ] + $value['result']; }
        }
        return [ 'coverage' => $coverage, 'results' => $results ];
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
