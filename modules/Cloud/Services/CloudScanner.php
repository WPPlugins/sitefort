<?php

declare(strict_types=1);

namespace SiteFort\Modules\Cloud\Services;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

use SiteFort\Modules\Cloud\SecureApi;
use SiteFort\Modules\Cloud\Service\CloudSettings;

class CloudScanner {

    /**
     * Run preflight check to validate environment and get signature version.
     * 
     * @return array|\WP_Error Preflight result or error.
     */
    public function preflight_check() {
        $settings = CloudSettings::get_all();
        $api = new SecureApi( 
            $settings['license_key'] ?? '', 
            $settings['site_token'] ?? '',
            $settings['site_secret'] ?? ''
        );
        
        return $api->get( 'services/intelligence/scan/preflight', [], SecureApi::SCANNER_WORKER_TIMEOUT_SECONDS, SecureApi::SCANNER_WORKER_MAX_ATTEMPTS );
    }

    /**
     * Atomically run preflight and request capacity for a scan.
     *
     * @return array|\WP_Error
     */
    public function start_scan_session( string $scan_id, string $source, string $intensity, string $cadence = '', int $due_at = 0 ) {
        $settings = CloudSettings::get_all();
        $api = new SecureApi(
            $settings['license_key'] ?? '',
            $settings['site_token'] ?? '',
            $settings['site_secret'] ?? ''
        );
        $body = [
            'schema_version' => 1,
            'scan_id'        => $scan_id,
            'source'         => $source,
            'intensity'      => 'deep' === $intensity ? 'deep' : 'standard',
        ];
        if ( '' !== $cadence ) {
            $body['cadence'] = $cadence;
        }
        if ( $due_at > 0 ) {
            $body['due_at'] = $due_at;
        }

        $nonce = '';
        try { $nonce = bin2hex( random_bytes( 32 ) ); } catch ( \Throwable $error ) { /* Live scanning remains available without a cache nonce. */ }
        $body['cache_capabilities'] = \SiteFort\Modules\Scanner\Security\VerdictReceipt::capabilities();
        $body['cache_nonce'] = $nonce;
        $response = $api->post(
            'services/intelligence/scan/start-session', $body,
            SecureApi::SCANNER_WORKER_TIMEOUT_SECONDS, SecureApi::SCANNER_WORKER_MAX_ATTEMPTS
        );
        if ( is_array( $response ) ) { $response['_cache_nonce'] = $nonce; }
        return $response;
    }

    /** @return array|\WP_Error */
    public function heartbeat_scan_session( string $scan_id ) {
        $settings = CloudSettings::get_all();
        $api = new SecureApi(
            $settings['license_key'] ?? '',
            $settings['site_token'] ?? '',
            $settings['site_secret'] ?? ''
        );

        $nonce = '';
        try { $nonce = bin2hex( random_bytes( 32 ) ); } catch ( \Throwable $error ) { /* Live scanning remains available without a cache nonce. */ }
        $response = $api->post(
            'services/intelligence/scan/heartbeat-session',
            [ 'scan_id' => $scan_id, 'cache_nonce' => $nonce, 'cache_capabilities' => \SiteFort\Modules\Scanner\Security\VerdictReceipt::capabilities() ],
            SecureApi::SCANNER_WORKER_TIMEOUT_SECONDS, SecureApi::SCANNER_WORKER_MAX_ATTEMPTS
        );
        if ( is_array( $response ) ) { $response['_cache_nonce'] = $nonce; }
        return $response;
    }

    /** @return array|\WP_Error */
    public function finish_scan_session( string $scan_id ) {
        $settings = CloudSettings::get_all();
        $api = new SecureApi(
            $settings['license_key'] ?? '',
            $settings['site_token'] ?? '',
            $settings['site_secret'] ?? ''
        );

        return $api->post(
            'services/intelligence/scan/finish-session',
            [ 'scan_id' => $scan_id ],
            SecureApi::SCANNER_WORKER_TIMEOUT_SECONDS,
            SecureApi::SCANNER_WORKER_MAX_ATTEMPTS
        );
    }


	/**
	 * Check the protected site's domain and the server IP Intel observes on the request.
	 *
	 * @return array{ip_reputation:array,domain_reputation:array,domain_status:string}|\WP_Error
	 */
	public function check_site_reputation( string $host ) {
		$settings = CloudSettings::get_all();
		$api = new SecureApi(
			$settings['license_key'] ?? '',
			$settings['site_token'] ?? '',
			$settings['site_secret'] ?? ''
		);

		$response = $api->post(
			'services/intelligence/reputation',
			[ 'domain' => $host, 'inspect_server_ip' => true, 'include_source_status' => true ],
			SecureApi::SCANNER_WORKER_TIMEOUT_SECONDS,
			SecureApi::SCANNER_WORKER_MAX_ATTEMPTS
		);
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		if (
			! is_array( $response )
			|| ! is_array( $response['ip_reputation'] ?? null )
			|| ! is_array( $response['domain_reputation'] ?? null )
			|| ! in_array( $response['ip_reputation']['status'] ?? '', [ 'available', 'limited', 'not_available' ], true )
			|| ! is_string( $response['domain_status'] ?? null )
		) {
			return new \WP_Error( 'reputation_response_invalid', __( 'Site reputation checking returned an invalid response.', 'sitefort' ) );
		}

		$ip_reputation = $response['ip_reputation'];
		$address = $ip_reputation['ip'] ?? '';
		if ( ! is_string( $address ) || ! filter_var( $address, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			unset( $ip_reputation['ip'] );
			$ip_reputation['status'] = 'not_available';
		}

		return [
			'ip_reputation'     => $ip_reputation,
			'domain_reputation' => $response['domain_reputation'],
			'domain_status'     => $response['domain_status'],
		];
	}

    /**
     * Suspicious/malicious WordPress usernames used to detect backdoor accounts.
     *
     * @param string|null $expected_version Feed version pinned for the scan.
     * @return array|\WP_Error
     */
    public function get_user_patterns( ?string $expected_version = null ) {
        $feed = IntelFeedStore::resolve( IntelFeedStore::SUSPICIOUS_USERS, $expected_version );
        return is_wp_error( $feed ) ? $feed : $feed['data'];
    }

    /**
     * Weak password dictionary.
     *
     * @param string|null $expected_version Feed version pinned for the scan.
     * @return array|\WP_Error
     */
    public function get_password_dictionary( ?string $expected_version = null ) {
        $feed = IntelFeedStore::resolve( IntelFeedStore::WEAK_PASSWORDS, $expected_version );
        return is_wp_error( $feed ) ? $feed : $feed['data'];
    }
}
