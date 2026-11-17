<?php

declare(strict_types=1);

namespace SiteFort\Modules\Cloud;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

use SiteFort\Modules\Cloud\Service\CloudSettings;
use SiteFort\Includes\InstallationScope;
use SiteFort\Includes\SettingsStore;

/**
 * Signed HTTP client for Console and Intel.
 */
class SecureApi {

    private const CONSOLE_API_URL = 'https://console.securewp.net/api/v1';
    
    private const CLOUD_API_URL = 'https://intel.securewp.net/v1';

    private const REQUEST_TIMEOUT_SECONDS = 15;
    // Status polling recovers ACKs that time out.
    private const CONTROL_PLANE_TIMEOUT_SECONDS = 2;
    public const SCANNER_WORKER_TIMEOUT_SECONDS = 10;
    public const SCANNER_WORKER_MAX_ATTEMPTS = 1;

    /**
     * Activation/connect POST paths that support backend idempotency caching.
     */
    private const IDEMPOTENT_POST_PATH_SUFFIXES = [
        '/api/v1/services/connect/verify-otp',
        '/api/v1/services/connect/private/verify-otp',
        '/api/v1/services/connect/retry',
        '/api/v1/services/connect/activate-free',
        '/api/v1/services/connect/verify-license',
        '/api/v1/services/connect/private/verify-license',
        '/api/v1/services/connect/console/exchange',
        '/api/v1/services/connect/private/console/exchange',
    ];

    /**
     * Prefix for route-scoped non-blocking API backoff transients.
     */
    private const BACKOFF_TRANSIENT_PREFIX = 'sitefort_api_backoff_';

    /** Intel's signed clock correction for a request refused only for its timestamp. */
    private const CLOCK_PREFIX     = "sitefort-clock-v1\n";
    private const CLOCK_OFFSET_KEY = 'clock_offset';
    private const MAX_CLOCK_OFFSET = 7 * DAY_IN_SECONDS;

    private static ?int $clock_offset = null;
    
    private $site_token;
    private $site_secret;
    private $correlation_id;

    /**
     * Explicit Cloud endpoint routing map.
     * Keys are caller-facing endpoints, values are Cloud API paths.
     */
    private const CLOUD_ROUTE_MAP = [
        'services/intelligence/scan/preflight'     => '/scan/preflight',
        'services/intelligence/scan/start-session' => '/scan/start-session',
        'services/intelligence/scan/heartbeat-session' => '/scan/heartbeat-session',
        'services/intelligence/scan/finish-session' => '/scan/finish-session',
        'services/intelligence/check-hash'         => '/scan/check-hash',
        'services/intelligence/get-secure-link'    => '/scan/get-secure-link',
        'services/intelligence/reputation'         => '/scan/reputation',
        'services/intelligence/reputation/v2/prefixes' => '/scan/reputation/v2/prefixes',
        'services/intelligence/reputation/v2/confirm' => '/scan/reputation/v2/confirm',
        'services/intelligence/vulnerabilities'    => '/vulnerabilities/',
        'services/intelligence/suspicious-usernames' => '/scan/suspicious-usernames',
        'services/intelligence/dictionary'         => '/scan/dictionary',
        'services/intelligence/db-patterns'        => '/scan/db-patterns',
        'repair/file'                              => '/repair/file',
        'services/intelligence/threat-blocklist'   => '/threats/blocklist',
        'services/intelligence/community-reports'  => '/threats/reports',
        'services/intelligence/threat-manifest'    => '/threats/intel/manifest',
        'services/intelligence/exploit-manifest'   => '/threats/exploit/manifest',
        'services/ip-detect/init'                  => '/ip-detect/init',
    ];

    /**
     * Explicit Console endpoint routing map.
     * Keys are caller-facing endpoints, values are Console API paths.
     */
    private const CONSOLE_ROUTE_MAP = [
        'services/connect/request-otp'      => '/services/connect/request-otp',
        'services/connect/request-license-otp' => '/services/connect/request-license-otp',
        'services/connect/private/request-otp' => '/services/connect/private/request-otp',
        'services/connect/private/request-license-otp' => '/services/connect/private/request-license-otp',
        'services/connect/private/verify-otp' => '/services/connect/private/verify-otp',
        'services/connect/private/verify-license' => '/services/connect/private/verify-license',
        'services/connect/verify-otp'       => '/services/connect/verify-otp',
        'services/connect/console/init'     => '/services/connect/console/init',
        'services/connect/private/console/init' => '/services/connect/private/console/init',
        'services/connect/console/exchange' => '/services/connect/console/exchange',
        'services/connect/private/console/exchange' => '/services/connect/private/console/exchange',
        'services/connect/console/exchange/preview' => '/services/connect/console/exchange/preview',
        'services/connect/retry'            => '/services/connect/retry',
        'services/connect/activate-free'    => '/services/connect/activate-free',
        'services/connect/verify-license'   => '/services/connect/verify-license',
        'services/connect/deactivate'       => '/services/connect/deactivate',
        'services/connect/telemetry'        => '/services/connect/telemetry',
        'services/license/check'            => '/services/license/check',
        // Key backup (escrow)
        'services/connect/key-backup'             => '/services/connect/key-backup',
        'services/connect/key-backup/request-otp' => '/services/connect/key-backup/request-otp',
        'services/connect/key-backup/retrieve'    => '/services/connect/key-backup/retrieve',
        'services/connect/migration/resolve'      => '/services/connect/migration/resolve',
        'services/connect/migration-reissue'      => '/services/connect/migration-reissue',
        // C2 push-based endpoints
        'services/state/push'               => '/services/state/push',
        'services/commands/ack'             => '/services/commands/ack',
        'services/integration-secrets/envelope' => '/services/integration-secrets/envelope',
    ];

    public function __construct( string $license_key, string $site_token = '', string $site_secret = '' ) {
        $this->site_token = $site_token;
        $this->site_secret = $site_secret;
        $this->correlation_id = $this->generate_correlation_id();
    }

    /**
     * Client signed with the site's stored Cloud credentials.
     */
    public static function from_settings(): self {
        $settings = CloudSettings::get_all();

        return new self(
            (string) ( $settings['license_key'] ?? '' ),
            (string) ( $settings['site_token'] ?? '' ),
            (string) ( $settings['site_secret'] ?? '' )
        );
    }

    private function generate_correlation_id(): string {
        return sprintf(
            '%s-%s-%s',
            substr( md5( InstallationScope::home_url() ), 0, 8 ),
            time(),
            wp_generate_password( 8, false )
        );
    }

    /**
     * Allowed base domain suffixes for the Cloud API override constant.
     * Any override must start with https:// and end with one of these.
     */
    private const CLOUD_API_ALLOWED_SUFFIXES = [
        '.securewp.net',
        '.intel.securewp.net',
    ];

    /**
     * Allowed base domain suffixes for the Console API override constant.
     */
    private const CONSOLE_API_ALLOWED_SUFFIXES = [
        '.securewp.net',
        '.console.securewp.net',
    ];

    /**
     * Return the override constant value only if it is safe (HTTPS, allowed domain).
     * Falls back to the hardcoded constant when the override is absent or invalid.
     *
     * @param string $constant_name PHP constant name (e.g. 'SITEFORT_CLOUD_API_URL').
     * @param string $fallback      Hardcoded default URL.
     * @param string[] $allowed_suffixes Domain suffix allowlist.
     * @return string Validated base URL.
     */
    private static function validated_base_url( string $constant_name, string $fallback, array $allowed_suffixes ): string {
        if ( ! defined( $constant_name ) ) {
            return $fallback;
        }

        $value = (string) constant( $constant_name );

        // Must use HTTPS.
        if ( strpos( $value, 'https://' ) !== 0 ) {
            sitefort_log( "[SiteFort] {$constant_name} override rejected: must use HTTPS. Using default." );
            return $fallback;
        }

        // Must end with an allowed domain suffix.
        $host = (string) wp_parse_url( $value, PHP_URL_HOST );
        foreach ( $allowed_suffixes as $suffix ) {
            if ( str_ends_with( $host, $suffix ) || $host === ltrim( $suffix, '.' ) ) {
                return rtrim( $value, '/' );
            }
        }

        sitefort_log( "[SiteFort] {$constant_name} override rejected: host '{$host}' not in allowlist. Using default." );
        return $fallback;
    }

    /** Cloud URL for an unsigned call to a public route, honouring the validated override. */
    public static function public_cloud_url( string $path ): string {
        return self::validated_base_url( 'SITEFORT_CLOUD_API_URL', self::CLOUD_API_URL, self::CLOUD_API_ALLOWED_SUFFIXES ) . $path;
    }

    /**
     * Resolve endpoint to full URL based on path.
     * Uses explicit routing maps to avoid implicit endpoint guessing.
     */
    private function resolve_endpoint( string $endpoint ) {
        $endpoint = ltrim( $endpoint, '/' );

        if ( strpos( $endpoint, 'jobs/' ) === 0 ) {
            // Validate the job sub-path: only alphanumeric, hyphens, underscores, and forward slashes.
            $job_sub = substr( $endpoint, strlen( 'jobs/' ) );
            if ( $job_sub === '' || ! preg_match( '/^[a-zA-Z0-9\-_\/]+$/', $job_sub ) ) {
                return new \WP_Error( 'invalid_endpoint', __( 'Invalid jobs endpoint path.', 'sitefort' ) );
            }
            $base_cloud = self::validated_base_url( 'SITEFORT_CLOUD_API_URL', self::CLOUD_API_URL, self::CLOUD_API_ALLOWED_SUFFIXES );
            return $base_cloud . '/scan/' . $endpoint;
        }

        if ( array_key_exists( $endpoint, self::CLOUD_ROUTE_MAP ) ) {
            $base_cloud = self::validated_base_url( 'SITEFORT_CLOUD_API_URL', self::CLOUD_API_URL, self::CLOUD_API_ALLOWED_SUFFIXES );
            return $base_cloud . self::CLOUD_ROUTE_MAP[ $endpoint ];
        }

        if ( array_key_exists( $endpoint, self::CONSOLE_ROUTE_MAP ) ) {
            $base_console = self::validated_base_url( 'SITEFORT_CONSOLE_API_URL', self::CONSOLE_API_URL, self::CONSOLE_API_ALLOWED_SUFFIXES );
            return $base_console . self::CONSOLE_ROUTE_MAP[ $endpoint ];
        }

        return new \WP_Error( 'unknown_endpoint', sprintf( /* translators: %s: API endpoint name. */ __( 'Unknown API endpoint: %s', 'sitefort' ), $endpoint ) );
    }

    public function get( string $endpoint, array $params = [], ?int $timeout_seconds = null, ?int $max_attempts = null ) {
        $resolved = $this->resolve_endpoint( $endpoint );
        if ( is_wp_error( $resolved ) ) {
            return $resolved;
        }
        $resolved = $this->with_console_site_url( $resolved );
        $url = add_query_arg( $params, $resolved );
        
        $args = [
            'timeout'   => $this->normalize_timeout_seconds( $timeout_seconds ),
            'sslverify' => true,
            'redirection' => 0,
        ];

        return $this->request_with_retry( 'GET', $url, $args, '', $max_attempts );
    }

    public function post( string $endpoint, array $body = [], ?int $timeout_seconds = null, ?int $max_attempts = null ) {
        $url = $this->resolve_endpoint( $endpoint );
        if ( is_wp_error( $url ) ) {
            return $url;
        }
        $url = $this->with_console_site_url( $url );
        $flags = 0;
        if ( defined( 'JSON_INVALID_UTF8_SUBSTITUTE' ) ) {
            $flags |= JSON_INVALID_UTF8_SUBSTITUTE;
        }
        $json_body = json_encode( $body, $flags );
        
        if ( $json_body === false ) {
            return new \WP_Error( 
                'json_encode_error', 
                sprintf( /* translators: %s: JSON encoding error. */ __( 'Failed to encode request body: %s', 'sitefort' ), json_last_error_msg() )
            );
        }

        $args = [
            'body'      => $json_body,
            'timeout'   => $this->normalize_timeout_seconds( $timeout_seconds ),
            'sslverify' => true,
            'redirection' => 0,
        ];

        return $this->request_with_retry( 'POST', $url, $args, $json_body, $max_attempts );
    }

    private function normalize_timeout_seconds( ?int $timeout_seconds ): int {
        if ( null === $timeout_seconds || $timeout_seconds <= 0 ) {
            return self::REQUEST_TIMEOUT_SECONDS;
        }

        return max( 1, min( self::REQUEST_TIMEOUT_SECONDS, $timeout_seconds ) );
    }

    private function normalize_max_attempts( ?int $max_attempts, int $default_max_attempts ): int {
        if ( null === $max_attempts || $max_attempts <= 0 ) {
            return max( 1, $default_max_attempts );
        }

        return max( 1, min( 3, $max_attempts ) );
    }

    /**
     * Send once; the caller handles retries.
     *
     * @param string $endpoint API endpoint.
     * @param array  $body     Request body.
     * @return bool Whether the request succeeded (2xx).
     */
    public function post_background( string $endpoint, array $body = [] ): bool {
        return $this->post_background_detailed( $endpoint, $body )['success'];
    }

    /**
     * Perform one background POST and return delivery metadata for durable queues.
     *
     * @param int  $timeout_seconds      Per-request timeout, bounded to 1-15 seconds.
     * @param bool $ignore_local_backoff Ignore route backoff for lifecycle delivery.
     * @return array{success:bool,retryable:bool,request_made:bool,http_code:int,error_code:string,error:string,retry_after:int}
     */
    public function post_background_detailed(
        string $endpoint,
        array $body = [],
        int $timeout_seconds = 5,
        bool $ignore_local_backoff = false
    ): array {
        $failure = [
            'success'      => false,
            'retryable'    => false,
            'request_made' => false,
            'http_code'    => 0,
            'error_code'   => 'request_failed',
            'error'        => __( 'Background request failed.', 'sitefort' ),
            'retry_after'  => 0,
        ];

        $url = $this->resolve_endpoint( $endpoint );
        if ( is_wp_error( $url ) ) {
            $failure['error_code'] = sanitize_key( $url->get_error_code() );
            $failure['error']      = sanitize_text_field( $url->get_error_message() );
            return $failure;
        }
        $url = $this->with_console_site_url( $url );

        $backoff_key   = $this->get_backoff_transient_key( 'POST', $url );
        $backoff_until = (int) InstallationScope::get_transient( $backoff_key );
        if ( ! $ignore_local_backoff && $backoff_until > time() ) {
            $failure['retryable']   = true;
            $failure['error_code']  = 'local_backoff';
            $failure['error']       = __('A route-level API backoff is active.', 'sitefort');
            $failure['retry_after'] = max( 1, $backoff_until - time() );
            return $failure;
        }

        $flags = defined( 'JSON_INVALID_UTF8_SUBSTITUTE' ) ? JSON_INVALID_UTF8_SUBSTITUTE : 0;
        $json_body = wp_json_encode( $body, $flags );
        if ( ! is_string( $json_body ) ) {
            $failure['error_code'] = 'json_encode_error';
            $failure['error']      = __('Background request body could not be encoded.', 'sitefort');
            return $failure;
        }

        $headers  = $this->get_signed_headers( 'POST', $url, $json_body );
        try {
            $response = wp_remote_post(
                $url,
                [
                    'body'        => $json_body,
                    'headers'     => $headers,
                    'timeout'     => max( 1, min( 15, $timeout_seconds ) ),
                    'sslverify'   => true,
                    'redirection' => 0,
                ]
            );
        } catch ( \Throwable $error ) {
            $response = new \WP_Error( 'http_exception', $error->getMessage() );
        }

        $failure['request_made'] = true;
        if ( is_wp_error( $response ) ) {
            $failure['retryable']  = true;
            $failure['error_code'] = sanitize_key( $response->get_error_code() );
            $failure['error']      = sanitize_text_field( $response->get_error_message() );
            InstallationScope::set_transient( $backoff_key, time() + 1, 1 );
            return $failure;
        }

        $code = (int) wp_remote_retrieve_response_code( $response );
        $failure['http_code'] = $code;
        if ( $code >= 200 && $code < 300 ) {
            return [
                'success'      => true,
                'retryable'    => false,
                'request_made' => true,
                'http_code'    => $code,
                'error_code'   => '',
                'error'        => '',
                'retry_after'  => 0,
            ];
        }

        $this->capture_migration_pending_response( $response );

        $response_body = json_decode( (string) wp_remote_retrieve_body( $response ), true );
        $top_message   = is_array( $response_body ) ? (string) ( $response_body['message'] ?? '' ) : '';
        $detail        = is_array( $response_body ) ? ( $response_body['detail'] ?? null ) : null;
        $detail        = is_array( $detail ) ? $detail : [];
        $error_code    = sanitize_key( (string) ( $detail['error_code'] ?? $detail['code'] ?? 'http_error' ) );
        $message       = sanitize_text_field( (string) ( $detail['message'] ?? $top_message ) );
        if ( $message === '' ) {
            $message = sanitize_text_field( (string) wp_remote_retrieve_response_message( $response ) );
        }
        if ( $message === '' ) {
            $message = __( 'Console rejected the outbound event.', 'sitefort' );
        }

        $retry_after = $this->response_retry_after( $response, is_array( $response_body ) ? $response_body : [] );

        $retryable = $code === 0
            || in_array( $code, [ 401, 403, 408, 409, 425, 429 ], true )
            || $code >= 500;
        if ( $retryable ) {
            $route_backoff = max( 1, $retry_after );
            InstallationScope::set_transient( $backoff_key, time() + $route_backoff, $route_backoff );
        }

        $failure['retryable']   = $retryable;
        $failure['error_code']  = $error_code !== '' ? $error_code : 'http_error';
        $failure['error']       = substr( $message, 0, 1024 );
        $failure['retry_after'] = max( 0, min( DAY_IN_SECONDS, $retry_after ) );
        return $failure;
    }

    /**
     * Send control-plane events independently of state-push backoff.
     * Retry server/network failures once, with a two-second timeout per attempt.
     *
     * @param string $endpoint API endpoint.
     * @param array  $body     Request body.
     * @return bool Whether the request succeeded (2xx).
     */
    public function post_control_plane( string $endpoint, array $body = [] ): bool {
        $url = $this->resolve_endpoint( $endpoint );
        if ( is_wp_error( $url ) ) {
            return false;
        }
        $url = $this->with_console_site_url( $url );

        $flags = 0;
        if ( defined( 'JSON_INVALID_UTF8_SUBSTITUTE' ) ) {
            $flags |= JSON_INVALID_UTF8_SUBSTITUTE;
        }
        $json_body = json_encode( $body, $flags );
        if ( $json_body === false ) {
            return false;
        }

        $max_attempts = 2;
        for ( $attempt = 1; $attempt <= $max_attempts; $attempt++ ) {
            $headers  = $this->get_signed_headers( 'POST', $url, $json_body );
            try {
                $response = wp_remote_post( $url, [
                    'body'                => $json_body,
                    'headers'             => $headers,
                    'timeout'             => self::CONTROL_PLANE_TIMEOUT_SECONDS,
                    'limit_response_size' => 65536,
                    'sslverify'           => true,
                    'redirection'         => 0,
                ] );
            } catch ( \Throwable $error ) {
                $response = new \WP_Error( 'http_exception', $error->getMessage() );
            }

            if ( ! is_wp_error( $response ) ) {
                $code = wp_remote_retrieve_response_code( $response );
                if ( $code >= 200 && $code < 300 ) {
                    return true;
                }
                $this->capture_migration_pending_response( $response );
                if ( $code < 500 ) {
                    return false;
                }
            }
        }

        return false;
    }

    private function request_with_retry( string $method, string $url, array $args, string $body, ?int $max_attempts_override = null ) {
        $backoff_key = $this->get_backoff_transient_key( $method, $url );
        $backoff_until = (int) InstallationScope::get_transient( $backoff_key );
        if ( $backoff_until > 0 && time() < $backoff_until ) {
            return new \WP_Error(
                'rate_limited',
                sprintf( /* translators: %d: retry delay in seconds. */ _n( 'API request temporarily deferred. Try again in %d second.', 'API request temporarily deferred. Try again in %d seconds.', $backoff_until - time(), 'sitefort' ), $backoff_until - time() ),
                [ 'retry_after' => $backoff_until - time() ]
            );
        }

        if ( strpos( (string) wp_parse_url( $url, PHP_URL_PATH ), '/scan/reputation/v2/' ) !== false ) {
            $args['limit_response_size'] = 1048576;
        }
        $attempts = 0;
        $clock_retried = false;
        // Default retries stay GET-only; scanner workers pass an explicit attempt cap.
        $max_attempts = $this->normalize_max_attempts( $max_attempts_override, $method === 'GET' ? 3 : 1 );

        do {
            $attempts++;
            // Re-sign every attempt to prevent replay detection on retries.
            $args['headers'] = $this->get_signed_headers( $method, $url, $body );
            try {
                if ( $method === 'GET' ) {
                    $response = wp_remote_get( $url, $args );
                } else {
                    $response = wp_remote_post( $url, $args );
                }

                if ( ! is_wp_error( $response ) ) {
                    $code = wp_remote_retrieve_response_code( $response );
                    if ( $code === 403 && ! $clock_retried && $this->learn_clock_offset( $response, (string) $args['headers']['X-Request-Id'] ) ) {
                        // Refused for this site's clock: sign again with Intel's time, once.
                        $clock_retried = true;
                        $attempts--;
                        continue;
                    }
                    $processed = $this->process_response( $response );
                    $error_data = is_wp_error( $processed ) ? (array) $processed->get_error_data() : [];
                    $retry_after = (int) ( $error_data['retry_after'] ?? 0 );
                    if ( $retry_after > 0 && ( $code === 429 || $code >= 500 ) ) {
                        InstallationScope::set_transient( $backoff_key, time() + $retry_after, $retry_after );
                        return $processed;
                    }
                    if ( $code < 500 ) {
                        return $processed;
                    }
                }
            } catch ( \Throwable $e ) {
                $response = new \WP_Error( 'http_exception', $e->getMessage() );
            }
            
            if ( $attempts < $max_attempts ) {
                $backoff_seconds = (int) pow( 2, $attempts - 1 );
                InstallationScope::set_transient( $backoff_key, time() + $backoff_seconds, $backoff_seconds );
            }

        } while ( $attempts < $max_attempts );

        // Slow subsequent calls after repeated failure.
        $retry_after = 4;
        InstallationScope::set_transient( $backoff_key, time() + $retry_after, $retry_after );

        $processed = $this->process_response( $response );
        if ( is_wp_error( $processed ) ) {
            $error_data = $processed->get_error_data();
            if ( is_array( $error_data ) && ! empty( $error_data['retry_after'] ) ) {
                return $processed;
            }
            return $this->add_error_data(
                $processed,
                [
                    'retry_after' => $retry_after,
                ]
            );
        }

        return $processed;
    }

    private function get_backoff_transient_key( string $method, string $url ): string {
        $host = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
        $path = (string) wp_parse_url( $url, PHP_URL_PATH );
        $fingerprint = strtoupper( $method ) . '|' . $host . '|' . $path;

        return self::BACKOFF_TRANSIENT_PREFIX . substr( hash( 'sha256', $fingerprint ), 0, 16 );
    }

    /**
     * Merge additional machine-readable metadata onto a WP_Error.
     *
     * @param \WP_Error           $error Error instance.
     * @param array<string,mixed> $extra Additional data.
     * @return \WP_Error
     */
    private function add_error_data( \WP_Error $error, array $extra ): \WP_Error {
        $code = $error->get_error_code();
        $data = $error->get_error_data( $code );
        if ( ! is_array( $data ) ) {
            $data = [];
        }

        $error->add_data( array_merge( $data, $extra ), $code );
        return $error;
    }

    private function with_console_site_url( string $url ): string {
        if ( $this->site_token === '' || $this->site_secret === '' ) {
            return $url;
        }

        $console_base = self::validated_base_url( 'SITEFORT_CONSOLE_API_URL', self::CONSOLE_API_URL, self::CONSOLE_API_ALLOWED_SUFFIXES );
        if ( strpos( $url, $console_base ) !== 0 ) {
            return $url;
        }

        return add_query_arg( [ 'site_url' => (string) InstallationScope::home_url() ], $url );
    }

    /**
     * Persist migration status from Console client errors so background workers
     * stop retrying once the migrated copy is paused.
     */
    private function capture_migration_pending_response( $response ): void {
        if ( is_wp_error( $response ) ) {
            return;
        }

        $code = wp_remote_retrieve_response_code( $response );
        if ( $code < 400 || $code >= 500 ) {
            return;
        }

        $data = json_decode( wp_remote_retrieve_body( $response ), true );
        if ( ! is_array( $data ) ) {
            return;
        }

        $detail = $data['detail'] ?? null;
        if ( ! is_array( $detail ) ) {
            return;
        }

        $error_code = strtolower( trim( (string) ( $detail['error_code'] ?? '' ) ) );
        if ( $error_code !== 'site_migration_pending' ) {
            return;
        }

        $migration_status = sanitize_text_field( (string) ( $detail['migration_status'] ?? 'pending' ) );
        if ( $migration_status === '' ) {
            $migration_status = 'pending';
        }

        $pending_url = esc_url_raw( (string) ( $detail['migration_pending_url'] ?? '' ) );
        if ( $pending_url === '' ) {
            $pending_url = esc_url_raw( (string) InstallationScope::home_url() );
        }
        $linked_url = esc_url_raw( (string) ( $detail['linked_site_url'] ?? '' ) );
        $replace_allowed = ! array_key_exists( 'migration_replace_allowed', $detail ) || (bool) $detail['migration_replace_allowed'];
        $replace_message = sanitize_text_field( (string) ( $detail['migration_replace_message'] ?? '' ) );

        CloudSettings::update_stored_fields( [
            'linked_record_url'         => $linked_url,
            'migration_status'          => $migration_status,
            'migration_pending_url'     => $pending_url,
            'migration_replace_allowed' => $replace_allowed,
            'migration_replace_message' => $replace_message,
        ] );
    }

    private function get_plugin_version(): string {
        $version = defined( 'SITEFORT_VERSION' ) ? (string) SITEFORT_VERSION : 'dev';
        $version = preg_replace( '/[^A-Za-z0-9._+-]/', '', $version );
        return is_string( $version ) && $version !== '' ? $version : 'dev';
    }

    /** For requests the caller sends itself. */
    public function signed_headers( string $method, string $url, string $body = '' ): array {
        return $this->get_signed_headers( $method, $url, $body );
    }

    /** Seconds Intel's clock is ahead of this site's, learned from a signed correction; 0 when unknown. */
    public static function clock_offset(): int {
        if ( self::$clock_offset === null ) {
            $stored = SettingsStore::get_field( SettingsStore::COL_STATE, self::CLOCK_OFFSET_KEY, [] );
            $offset = is_array( $stored ) ? (int) ( $stored['offset'] ?? 0 ) : 0;
            self::$clock_offset = abs( $offset ) <= self::MAX_CLOCK_OFFSET ? $offset : 0;
        }
        return self::$clock_offset;
    }

    /**
     * Learns Intel's clock only from a refusal signed for this request, so nobody on the path can move it.
     *
     * @param array|\WP_Error $response
     */
    private function learn_clock_offset( $response, string $request_id ): bool {
        $data = json_decode( (string) wp_remote_retrieve_body( $response ), true );
        if ( ! is_array( $data ) || ( $data['code'] ?? '' ) !== 'clock_skew' || $this->site_secret === '' ) {
            return false;
        }
        $server_time = trim( (string) wp_remote_retrieve_header( $response, 'x-sitefort-server-time' ) );
        $signature   = strtolower( trim( (string) wp_remote_retrieve_header( $response, 'x-sitefort-clock-signature' ) ) );
        if ( ! ctype_digit( $server_time ) || ! preg_match( '/^[a-f0-9]{64}$/D', $signature ) ) {
            return false;
        }
        $expected = hash_hmac( 'sha256', self::CLOCK_PREFIX . $server_time . "\n" . $request_id, (string) $this->site_secret );
        $offset   = (int) $server_time - time();
        if ( ! hash_equals( $expected, $signature ) || abs( $offset ) > self::MAX_CLOCK_OFFSET ) {
            return false;
        }
        SettingsStore::set_field( SettingsStore::COL_STATE, self::CLOCK_OFFSET_KEY, [ 'offset' => $offset, 'at' => time() ] );
        self::$clock_offset = $offset;
        sitefort_log( sprintf( 'SiteFort: the site clock differs from SiteFort Intelligence by %d seconds; requests are signed with the corrected time.', $offset ) );
        return true;
    }

    private function get_signed_headers( string $method, string $url, string $body ): array {
        $timestamp = (string) ( time() + self::clock_offset() );
        $nonce = $this->generate_nonce();
        $request_id = $this->generate_request_id();
        $body_hash = hash( 'sha256', $body );
        $signature = $this->sign_request( $method, $url, $timestamp, $nonce, $request_id, $body_hash );
        $plugin_version = $this->get_plugin_version();
        $home_url = str_replace( [ "\r", "\n" ], '', (string) InstallationScope::home_url() );

        $headers = [
            'X-Site-Token'        => $this->site_token,
            'X-Correlation-ID'    => $this->correlation_id,
            'X-Request-Timestamp' => $timestamp,
            'X-Request-Nonce'     => $nonce,
            'X-Request-Id'        => $request_id,
            'X-Request-Body-Hash' => $body_hash,
            'X-Request-Signature-Version' => '3',
            'X-Request-Signature' => $signature,
            'Content-Type'        => 'application/json',
            'Accept'              => 'application/json',
            'User-Agent'          => 'SiteFort/' . $plugin_version . '; ' . $home_url,
        ];

        if ( $this->should_send_idempotency_header( $method, $url ) ) {
            $headers['X-Idempotency-Key'] = $this->build_idempotency_key( $method, $url, $body );
        }

        return $headers;
    }
    
    /**
     * Create canonical HMAC-SHA256 signature for request integrity.
     * 
     * @param string $method HTTP method
     * @param string $url Full URL
     * @param string $timestamp Unix timestamp
     * @param string $nonce Request nonce
     * @param string $request_id Request id
     * @param string $body_hash SHA-256 hex of body
     * @return string Hex-encoded signature
     */
    private function sign_request( string $method, string $url, string $timestamp, string $nonce, string $request_id, string $body_hash ): string {
        $payload = $this->build_canonical_payload( $method, $url, $timestamp, $nonce, $request_id, $body_hash );
        
        return hash_hmac( 'sha256', $payload, $this->site_secret );
    }

    private function generate_nonce(): string {
        try {
            return bin2hex( random_bytes( 16 ) );
        } catch ( \Throwable $e ) {
            return wp_generate_password( 32, false );
        }
    }

    private function generate_request_id(): string {
        return wp_generate_uuid4();
    }

    private function build_canonical_payload( string $method, string $url, string $timestamp, string $nonce, string $request_id, string $body_hash ): string {
        $parts = wp_parse_url( $url );
        $path = $parts['path'] ?? '/';
        $query = $parts['query'] ?? '';
        $canonical_query = $this->canonicalize_query( $query );
        $method = strtoupper( $method );

        return implode( "\n", [
            $method,
            $path,
            $canonical_query,
            $timestamp,
            $nonce,
            $request_id,
            $body_hash,
        ] );
    }

    private function canonicalize_query( string $query ): string {
        if ( ! class_exists( '\SiteFort\Includes\RequestVerifier' ) ) {
            require_once SITEFORT_PLUGIN_DIR . 'includes/RequestVerifier.php';
        }
        return \SiteFort\Includes\RequestVerifier::canonicalize_query( $query );
    }

    /**
     * Whether a request should include X-Idempotency-Key.
     */
    private function should_send_idempotency_header( string $method, string $url ): bool {
        if ( strtoupper( $method ) !== 'POST' ) {
            return false;
        }

        $parts = wp_parse_url( $url );
        $path = (string) ( $parts['path'] ?? '' );
        if ( $path === '' ) {
            return false;
        }

        foreach ( self::IDEMPOTENT_POST_PATH_SUFFIXES as $suffix ) {
            if ( str_ends_with( $path, $suffix ) ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Build stable idempotency key from request scope + body.
     *
     * For the console exchange endpoint the key is based on the exchange code
     * rather than the full body. The proof body contains a random nonce and
     * request_id that change on every call, making the key non-stable
     * and defeating the backend's activation response cache. Keying on the
     * exchange code (which is already the backend's idempotency scope) allows
     * the backend to serve a cached response on retry after a plugin timeout,
     * even if the exchange code was already consumed on the first attempt.
     */
    private function build_idempotency_key( string $method, string $url, string $body ): string {
        $parts = wp_parse_url( $url );
        $path  = (string) ( $parts['path'] ?? '' );
        $query = (string) ( $parts['query'] ?? '' );

        if (
            str_ends_with( $path, '/services/connect/console/exchange' )
            || str_ends_with( $path, '/services/connect/private/console/exchange' )
        ) {
            $decoded  = json_decode( $body, true );
            $code     = is_array( $decoded ) ? (string) ( $decoded['code'] ?? '' ) : '';
            $site_url = is_array( $decoded ) ? (string) ( $decoded['site_url'] ?? '' ) : '';
            if ( $code !== '' ) {
                $scope = implode( '|', [ strtoupper( $method ), $path, $code, $site_url ] );
                return hash( 'sha256', $scope );
            }
        }

        $scope = implode( '|', [
            strtoupper( $method ),
            $path,
            $this->canonicalize_query( $query ),
            $body,
        ] );
        return hash( 'sha256', $scope );
    }

    /**
     * Extract a user-facing error message from API detail payloads.
     *
     * @param mixed $detail Error detail payload.
     */
    private function extract_error_message( $detail ): string {
        if ( is_string( $detail ) ) {
            $msg = trim( $detail );
            if ( $msg !== '' ) {
                return $msg;
            }
        }

        if ( ! is_array( $detail ) ) {
            return '';
        }

        if ( isset( $detail['message'] ) && is_string( $detail['message'] ) ) {
            $msg = trim( $detail['message'] );
            if ( $msg !== '' ) {
                return $msg;
            }
        }

        $messages = [];
        foreach ( $detail as $entry ) {
            if ( is_string( $entry ) ) {
                $msg = trim( $entry );
                if ( $msg !== '' ) {
                    $messages[] = $msg;
                }
                continue;
            }
            if ( is_array( $entry ) && isset( $entry['msg'] ) && is_string( $entry['msg'] ) ) {
                $msg = trim( $entry['msg'] );
                if ( $msg !== '' ) {
                    $messages[] = $msg;
                }
            }
        }

        if ( ! empty( $messages ) ) {
            return implode( '; ', $messages );
        }

        return '';
    }

    private function process_response( $response ) {
        if ( is_wp_error( $response ) ) {
            return $response;
        }

        $code = wp_remote_retrieve_response_code( $response );
        if ( $code < 200 || ( $code >= 300 && $code < 400 ) ) {
            return new \WP_Error( 'api_status_invalid', __( 'Unexpected response from cloud service. Please try again later.', 'sitefort' ), [ 'status' => $code ] );
        }
        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );
        $data = is_array( $data ) ? $data : [];
        $retry_after = $this->response_retry_after( $response, $data );

        if ( $code >= 500 ) {
            $message = $data['message'] ?? '';
            if ( ! is_string( $message ) || trim( $message ) === '' ) {
                $message = $this->extract_error_message( $data['detail'] ?? null );
            }
            if ( ! is_string( $message ) || trim( $message ) === '' ) {
                $message = __( 'Cloud service temporarily unavailable. Please try again later.', 'sitefort' );
            }
            $error_data = [ 'status' => $code, 'response' => $data ];
            if ( $retry_after > 0 ) {
                $error_data['retry_after'] = $retry_after;
            }
            return new \WP_Error(
                'api_server_error',
                $message,
                $error_data
            );
        }

        if ( $body !== '' && empty( $data ) && json_last_error() !== JSON_ERROR_NONE ) {
            return new \WP_Error(
                'api_parse_error',
                __( 'Unexpected response from cloud service. Please try again later.', 'sitefort' ),
                [ 'status' => $code ]
            );
        }

        if ( ! is_array( $data ) ) {
            $data = [];
        }

        if ( $code >= 400 ) {
            $detail = $data['detail'] ?? null;
            $this->capture_migration_pending_response( $response );
            $msg = $data['message'] ?? '';
            if ( ! is_string( $msg ) || trim( $msg ) === '' ) {
                $msg = $this->extract_error_message( $detail );
            }
            if ( ! is_string( $msg ) || trim( $msg ) === '' ) {
                $msg = __('Unknown API Error', 'sitefort');
            }
            if ( is_array( $msg ) ) {
                $msg = implode( '; ', array_map( 'strval', $msg ) );
            }
            return new \WP_Error(
                'api_error',
                (string) $msg,
                array_filter( [
                    'status' => $code,
                    'detail' => $detail,
                    'response' => $data,
                    'retry_after' => $retry_after,
                ], static function( $value, $key ): bool {
                    return 'retry_after' !== $key || (int) $value > 0;
                }, ARRAY_FILTER_USE_BOTH )
            );
        }

        return $data;
    }

    /**
     * Resolve Retry-After from either the standard response header or JSON body.
     */
    private function response_retry_after( $response, array $data ): int {
        $retry_after = isset( $data['retry_after_seconds'] ) ? (int) $data['retry_after_seconds'] : 0;
        $header = trim( (string) wp_remote_retrieve_header( $response, 'retry-after' ) );
        if ( ctype_digit( $header ) ) {
            $retry_after = (int) $header;
        } elseif ( '' !== $header ) {
            $retry_at = strtotime( $header );
            if ( false !== $retry_at ) {
                $retry_after = max( 0, $retry_at - time() );
            }
        }

        return max( 0, min( DAY_IN_SECONDS, $retry_after ) );
    }

}
