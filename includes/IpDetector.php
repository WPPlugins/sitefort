<?php

declare(strict_types=1);

namespace SiteFort\Includes;

if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Central IP detection. Every module resolves visitor IPs through get_ip()
 * rather than reading $_SERVER directly.
 *
 * resolve() returns the address and the confidence behind it. Enforcement
 * reads the confidence; where evidence is missing the address is REMOTE_ADDR
 * and the confidence says it may not be blocked on.
 *
 * Evidence order: manual selection, probe, provider, configured trusted
 * proxies, then the request alone.
 *
 * Chains use the rightmost public address. The leftmost is client-controlled.
 */
class IpDetector {

    public const READINESS_TRANSIENT = 'sitefort_ip_readiness';
    public const PROVIDER_OPTION = 'sitefort_ip_provider';
    public const RESOLUTION_OPTION = 'sitefort_ip_resolution';

    /** A probe confirmed this header, index and hop. */
    public const CONFIDENCE_VERIFIED = 'verified';

    /** Stated by an admin, through a manual header or trusted proxy config. */
    public const CONFIDENCE_DECLARED = 'declared';

    /** Nothing in front, so the connection address is the visitor. */
    public const CONFIDENCE_CONNECTION = 'connection';

    /** Something in front, but what it forwards is unconfirmed. */
    public const CONFIDENCE_INFERRED = 'inferred';

    /** Two candidate public addresses, nothing here tells them apart. */
    public const CONFIDENCE_AMBIGUOUS = 'ambiguous';

    /** A named header is absent, and nothing may stand in for it. */
    public const CONFIDENCE_SELECTION_UNREADABLE = 'selection_unreadable';

    /** No request context, as in CLI or cron. */
    public const CONFIDENCE_UNKNOWN = 'unknown';

    /** Allowlist: blocking needs evidence, not just the absence of a problem. */
    public const ENFORCEABLE_CONFIDENCE = [
        self::CONFIDENCE_VERIFIED,
        self::CONFIDENCE_DECLARED,
        self::CONFIDENCE_CONNECTION,
    ];

    /** Why the selected address is allowed to represent a visitor. */
    public const BASIS_RUNTIME_OVERRIDE        = 'runtime_override';
    public const BASIS_OPERATOR_OVERRIDE       = 'operator_override';
    public const BASIS_PROBE_VERIFIED          = 'probe_verified';
    public const BASIS_PROVIDER_NETWORK        = 'provider_network';
    public const BASIS_CONFIGURED_TRUSTED_PEER = 'configured_trusted_peer';
    public const BASIS_DIRECT_CONNECTION       = 'direct_connection';
    public const BASIS_HEADER_CONFLICT         = 'header_conflict';
    public const BASIS_UNCONFIGURED             = 'unconfigured';

    /** Peer checks used by the early WAF. */
    public const PEER_VALIDATION_TRUSTED_PROXY    = 'trusted_proxy';
    public const PEER_VALIDATION_PROVIDER_NETWORK = 'provider_network';

    /** Extra assurance signal; does not change confidence or enforcement. */
    public const CHAIN_ASSURANCE_STANDARD            = 'standard';
    public const CHAIN_ASSURANCE_PUBLIC_OVER_PRIVATE = 'public_over_private';

    // Priority order. CF-Connecting-IP leads because it is single-valued and
    // gated on Cloudflare's network; other CDNs are covered by X-Forwarded-For.
    public const PROXY_HEADERS = [
        'HTTP_CF_CONNECTING_IP',
        'HTTP_X_FORWARDED_FOR',
        'HTTP_FORWARDED',
        'HTTP_X_REAL_IP',
        'HTTP_X_CLIENT_IP',
        'HTTP_CLIENT_IP',
        'HTTP_X_CLUSTER_CLIENT_IP',
    ];

    private const LOOPBACK_RANGES = [ '127.0.0.0/8', '::1/128' ];

    /** @var array<string,mixed>|null */
    private static ?array $cached_resolution = null;

    /** @var array|null */
    private static ?array $cached_settings = null;

    /** @var array<string,bool> */
    private static array $internal_hop_cache = [];

    /** @var array<string,string[]> */
    private static array $effective_trusted_cache = [];

    // ------------------------------------------------------------------
    // Public API
    // ------------------------------------------------------------------

    /**
     * @param bool       $refresh           Bypass the per-request cache.
     * @param array|null $settings_override Sanitized firewall settings.
     */
    public static function get_ip( bool $refresh = false, ?array $settings_override = null ): string {
        if ( $refresh && null === $settings_override ) {
            self::$cached_resolution = null;
        }

        return (string) self::resolve( $settings_override )['ip'];
    }

    /**
     * @param array|null $settings_override Sanitized firewall settings.
     * @return array{ip: string, header: string, chain_index: int, confidence: string, peer: string, candidate: string, provider: string, basis: string, chain_assurance: string, candidate_header: string}
     */
    public static function resolve( ?array $settings_override = null ): array {
        if ( null === $settings_override && null !== self::$cached_resolution ) {
            return self::$cached_resolution;
        }

        $resolution = self::compute_resolution( $settings_override );

        if ( null === $settings_override ) {
            self::$cached_resolution = $resolution;
        }

        return $resolution;
    }

    /** @param array<string,mixed> $resolution */
    private static function is_enforceable( array $resolution ): bool {
        return in_array( (string) ( $resolution['confidence'] ?? '' ), self::ENFORCEABLE_CONFIDENCE, true );
    }

    /**
     * @param array<string,mixed>|null $settings_override
     * @return array<string,mixed>
     */
    private static function compute_resolution( ?array $settings_override ): array {
        $override = apply_filters( 'sitefort_pre_get_ip', null );
        if ( is_string( $override ) && self::is_valid_ip( $override ) ) {
            return self::resolution(
                self::normalize_ip( $override ),
                '',
                -1,
                self::CONFIDENCE_DECLARED,
                self::get_remote_addr(),
                '',
                '',
                [ 'basis' => self::BASIS_RUNTIME_OVERRIDE ]
            );
        }

        $settings = is_array( $settings_override ) ? $settings_override : self::get_settings();
        $mode     = (string) ( $settings['proxy_detection'] ?? 'automatic' );
        $peer     = self::get_remote_addr();

        if ( '' === $peer ) {
            return self::resolution( '', '', -1, self::CONFIDENCE_UNKNOWN, '', '', '', [ 'basis' => self::BASIS_UNCONFIGURED ] );
        }

        if ( 'disabled' === $mode ) {
            return self::resolution(
                self::normalize_ip( $peer ),
                'REMOTE_ADDR',
                -1,
                self::CONFIDENCE_CONNECTION,
                $peer,
                '',
                '',
                [ 'basis' => self::BASIS_OPERATOR_OVERRIDE ]
            );
        }

        // An empty manual selection means REMOTE_ADDR.
        if (
            'manual' === $mode
            && '' === (string) ( $settings['proxy_header'] ?? '' )
        ) {
            return self::resolution(
                self::normalize_ip( $peer ),
                'REMOTE_ADDR',
                -1,
                self::CONFIDENCE_CONNECTION,
                $peer,
                '',
                '',
                [ 'basis' => self::BASIS_OPERATOR_OVERRIDE ]
            );
        }

        $probe = self::probe_evidence( $peer, $settings );

        if ( 'manual' === $mode ) {
            $manual = self::manual_resolution( $settings, $peer, $probe );
            if ( null !== $manual ) {
                return $manual;
            }

            // Naming a header rules out the others, so there is no fallback.
            $selected = (string) ( $settings['proxy_header'] ?? '' );
            if ( '' !== $selected && in_array( $selected, self::PROXY_HEADERS, true ) ) {
                return self::resolution(
                    self::normalize_ip( $peer ),
                    'REMOTE_ADDR',
                    -1,
                    self::CONFIDENCE_SELECTION_UNREADABLE,
                    $peer,
                    '',
                    '',
                    [ 'basis' => self::BASIS_OPERATOR_OVERRIDE ]
                );
            }
        }

        if ( null !== $probe ) {
            return $probe;
        }

        $provider = self::provider_resolution( $settings, $peer );
        if ( null !== $provider ) {
            return $provider;
        }

        if ( self::ip_matches_list( $peer, self::get_effective_trusted_proxies( $settings ) ) ) {
            $trusted = self::trusted_hop_resolution( $settings, $peer );
            if ( null !== $trusted ) {
                return $trusted;
            }
        }

        return self::unconfigured_resolution( $settings, $peer );
    }

    /**
     * @param array<string,mixed>      $settings
     * @param array<string,mixed>|null $probe
     * @return array<string,mixed>|null Null when the selection yields nothing.
     */
    private static function manual_resolution( array $settings, string $peer, ?array $probe ): ?array {
        $header = (string) ( $settings['proxy_header'] ?? '' );

        if ( '' === $header || ! in_array( $header, self::PROXY_HEADERS, true ) ) {
            return null;
        }

        $metadata = [];
        $ip       = self::extract_ip_from_header( $header, $settings, false, $metadata );
        if ( '' === $ip || ! self::is_valid_ip( $ip ) ) {
            return null;
        }

        // A probe agreeing with the selection also supplies the chain position.
        if ( null !== $probe && $header === (string) $probe['header'] ) {
            return $probe;
        }

        $ip = self::normalize_ip( $ip );

        $competing = self::unidentified_chain_address( $ip, self::known_infrastructure_ranges( $settings ), $header );
        if ( '' !== $competing ) {
            return self::resolution(
                $ip,
                $header,
                -1,
                self::CONFIDENCE_AMBIGUOUS,
                $peer,
                $competing,
                '',
                [
                    'basis'          => self::BASIS_OPERATOR_OVERRIDE,
                    'chain_assurance' => self::chain_assurance_from_metadata( $metadata ),
                ]
            );
        }

        return self::resolution(
            $ip,
            $header,
            -1,
            self::CONFIDENCE_DECLARED,
            $peer,
            '',
            '',
            [
                'basis'          => self::BASIS_OPERATOR_OVERRIDE,
                'chain_assurance' => self::chain_assurance_from_metadata( $metadata ),
            ]
        );
    }

    /**
     * @param array<string,mixed>|null $settings
     * @return array<string,mixed>|null
     */
    private static function probe_evidence( string $peer, ?array $settings = null ): ?array {
        if ( ! class_exists( 'SiteFort\\Includes\\IpProbe' ) ) {
            require_once __DIR__ . '/IpProbe.php';
        }

        $probe = IpProbe::get_recommendation();
        if ( ! IpProbe::is_evidence_valid( $probe ) ) {
            return null;
        }

        // No stable hop to match when REMOTE_ADDR is already the visitor.
        if ( ! empty( $probe['origin_restored'] ) ) {
            if ( self::ip_matches_list( $peer, self::known_infrastructure_ranges( $settings ) ) ) {
                return null;
            }

            return self::resolution(
                self::normalize_ip( $peer ),
                'REMOTE_ADDR',
                -1,
                self::CONFIDENCE_VERIFIED,
                $peer,
                '',
                '',
                [ 'basis' => self::BASIS_PROBE_VERIFIED ]
            );
        }

        // A different hop means the topology changed since the probe ran.
        $hop = self::normalize_ip( (string) ( $probe['remote_addr'] ?? '' ) );
        if ( '' === $hop || $hop !== self::normalize_ip( $peer ) ) {
            return null;
        }

        if ( 'direct' === ( $probe['status'] ?? '' ) ) {
            return self::resolution(
                self::normalize_ip( $peer ),
                'REMOTE_ADDR',
                -1,
                self::CONFIDENCE_VERIFIED,
                $peer,
                '',
                '',
                [ 'basis' => self::BASIS_PROBE_VERIFIED ]
            );
        }

        $header = (string) ( $probe['header'] ?? '' );
        if ( ! in_array( $header, self::PROXY_HEADERS, true ) ) {
            return null;
        }

        $index = isset( $probe['chain_index'] ) ? (int) $probe['chain_index'] : -1;
        $ip    = $index >= 0
            ? self::extract_ip_at_index( $header, $index )
            : self::extract_ip_from_header( $header, [] );

        if ( '' === $ip || ! self::is_valid_ip( $ip ) ) {
            return null;
        }

        return self::resolution(
            self::normalize_ip( $ip ),
            $header,
            $index,
            self::CONFIDENCE_VERIFIED,
            $peer,
            '',
            '',
            [ 'basis' => self::BASIS_PROBE_VERIFIED ]
        );
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>|null
     */
    private static function provider_resolution( array $settings, string $peer ): ?array {
        $verified = ProxyProviders::identify_verified_peer(
            self::edge_peer( $peer ),
            static fn( string $header ): string => self::get_server_value( $header )
        );

        if ( null === $verified ) {
            return null;
        }

        $ip = self::extract_ip_from_header( $verified['header'], $settings );
        if ( '' === $ip || ! self::is_valid_ip( $ip ) ) {
            return null;
        }

        return self::resolution(
            self::normalize_ip( $ip ),
            $verified['header'],
            -1,
            self::CONFIDENCE_DECLARED,
            $peer,
            '',
            $verified['provider'],
            [
                'basis' => self::BASIS_PROVIDER_NETWORK,
            ]
        );
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>|null
     */
    private static function trusted_hop_resolution( array $settings, string $peer ): ?array {
        $edge = self::edge_peer( $peer );

        $candidates = [];

        foreach ( self::PROXY_HEADERS as $header ) {
            if ( ! ProxyProviders::header_allowed_from_peer( $header, $edge ) ) {
                continue;
            }

            $metadata = [];
            $ip       = self::extract_ip_from_header( $header, $settings, true, $metadata );
            if ( '' === $ip || ! self::is_valid_ip( $ip ) ) {
                continue;
            }

            $candidates[] = [
                'header'   => $header,
                'ip'       => self::normalize_ip( $ip ),
                'metadata' => $metadata,
                'generic'  => '' === ProxyProviders::header_owner( $header ),
            ];
        }

        if ( [] === $candidates ) {
            return self::resolution(
                self::normalize_ip( $peer ),
                'REMOTE_ADDR',
                -1,
                self::CONFIDENCE_CONNECTION,
                $peer,
                '',
                '',
                [
                    'basis' => self::BASIS_CONFIGURED_TRUSTED_PEER,
                ]
            );
        }

        $selected = $candidates[0];

        // Disagreeing generic headers are ambiguous; priority is not evidence.
        foreach ( $candidates as $candidate ) {
            if (
                empty( $selected['generic'] )
                || empty( $candidate['generic'] )
                || $candidate['ip'] === $selected['ip']
            ) {
                continue;
            }

            return self::resolution(
                (string) $selected['ip'],
                (string) $selected['header'],
                -1,
                self::CONFIDENCE_AMBIGUOUS,
                $peer,
                (string) $candidate['ip'],
                '',
                [
                    'basis'            => self::BASIS_HEADER_CONFLICT,
                    'chain_assurance'  => self::chain_assurance_from_metadata( (array) $selected['metadata'] ),
                    'candidate_header' => (string) $candidate['header'],
                ]
            );
        }

        $header   = (string) $selected['header'];
        $ip       = (string) $selected['ip'];
        $metadata = (array) $selected['metadata'];

        // An approved hop cannot say which of two public chain addresses is
        // the visitor and which is an upstream CDN.
        $competing = self::unidentified_chain_address( $ip, self::known_infrastructure_ranges( $settings ), $header );
        if ( '' !== $competing ) {
            return self::resolution(
                $ip,
                $header,
                -1,
                self::CONFIDENCE_AMBIGUOUS,
                $peer,
                $competing,
                '',
                [
                    'basis'           => self::BASIS_CONFIGURED_TRUSTED_PEER,
                    'chain_assurance' => self::chain_assurance_from_metadata( $metadata ),
                ]
            );
        }

        return self::resolution(
            $ip,
            $header,
            -1,
            self::CONFIDENCE_DECLARED,
            $peer,
            '',
            '',
            [
                'basis'           => self::BASIS_CONFIGURED_TRUSTED_PEER,
                'chain_assurance' => self::chain_assurance_from_metadata( $metadata ),
            ]
        );
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function unconfigured_resolution( array $settings, string $peer ): array {
        $peer_norm = self::normalize_ip( $peer );

        // Private peer: something is in front, but not what it forwards.
        if ( ! self::is_public_ip( $peer ) ) {
            $candidate = self::find_public_header_candidate();

            return self::resolution(
                $peer_norm,
                'REMOTE_ADDR',
                -1,
                self::CONFIDENCE_INFERRED,
                $peer,
                null !== $candidate ? $candidate['ip'] : '',
                '',
                [ 'basis' => self::BASIS_UNCONFIGURED ]
            );
        }

        $competitor = self::competing_public_address( $settings, $peer_norm );

        if ( '' === $competitor ) {
            return self::resolution(
                $peer_norm,
                'REMOTE_ADDR',
                -1,
                self::CONFIDENCE_CONNECTION,
                $peer,
                '',
                '',
                [ 'basis' => self::BASIS_DIRECT_CONNECTION ]
            );
        }

        // An unlisted CDN and a forged header look identical from one request,
        // so keep the address the client cannot choose.
        return self::resolution(
            $peer_norm,
            'REMOTE_ADDR',
            -1,
            self::CONFIDENCE_AMBIGUOUS,
            $peer,
            $competitor,
            '',
            [ 'basis' => self::BASIS_UNCONFIGURED ]
        );
    }

    /**
     * A public address in a readable proxy header that is not the peer. Scans
     * whole chains: a proxy appending itself leaves the visitor to its left.
     *
     * @param array<string,mixed> $settings
     */
    private static function competing_public_address( array $settings, string $peer ): string {
        $infrastructure = self::known_infrastructure_ranges( $settings );
        $edge           = self::edge_peer( self::get_remote_addr() );

        foreach ( self::PROXY_HEADERS as $header ) {
            if ( '' === self::get_server_value( $header ) ) {
                continue;
            }

            if ( ! ProxyProviders::header_allowed_from_peer( $header, $edge ) ) {
                continue;
            }

            foreach ( self::chain_addresses( $header ) as $ip ) {
                if ( ! self::is_public_ip( $ip ) || $ip === $peer ) {
                    continue;
                }

                if ( self::ip_matches_list( $ip, $infrastructure ) ) {
                    continue;
                }

                return $ip;
            }
        }

        return '';
    }

    /** @return array<string,mixed> */
    private static function resolution(
        string $ip,
        string $header,
        int $chain_index,
        string $confidence,
        string $peer,
        string $candidate = '',
        string $provider = '',
        array $metadata = []
    ): array {
        return [
            'ip'               => $ip,
            'header'           => $header,
            'chain_index'      => $chain_index,
            'confidence'       => $confidence,
            'peer'             => self::normalize_ip( $peer ),
            'candidate'        => $candidate,
            'candidate_header' => (string) ( $metadata['candidate_header'] ?? '' ),
            'provider'         => $provider,
            'basis'            => (string) ( $metadata['basis'] ?? self::BASIS_UNCONFIGURED ),
            'chain_assurance'  => (string) ( $metadata['chain_assurance'] ?? self::CHAIN_ASSURANCE_STANDARD ),
        ];
    }

    /** @param array<string,mixed> $metadata */
    private static function chain_assurance_from_metadata( array $metadata ): string {
        return ! empty( $metadata['public_over_private'] )
            ? self::CHAIN_ASSURANCE_PUBLIC_OVER_PRIVATE
            : self::CHAIN_ASSURANCE_STANDARD;
    }

    /** Behind a local reverse proxy the edge is one step up the chain. */
    private static function edge_peer( string $peer ): string {
        if ( '' === $peer || ! self::is_internal_hop( $peer ) ) {
            return $peer;
        }

        $forwarded = self::forwarded_peer_address();

        return '' !== $forwarded ? $forwarded : $peer;
    }

    /**
     * Infrastructure rather than possible visitors: hops traffic reaches this
     * site through. Used to judge chain ambiguity and to refuse blocking them.
     *
     * @param array<string,mixed>|null $settings
     * @return string[]
     */
    public static function known_infrastructure_ranges( ?array $settings = null ): array {
        $settings = is_array( $settings ) ? $settings : self::get_settings();

        return array_values(
            array_unique(
                array_merge(
                    self::get_effective_trusted_proxies( $settings ),
                    ProxyProviders::all_ranges()
                )
            )
        );
    }

    /**
     * Describe the effective runtime IP resolution for the current request.
     *
     * This diagnostic helper is intentionally separate from get_ip() so the
     * visitor-facing hot path stays minimal. Admin surfaces can use this to
     * explain whether SiteFort is relying on a proxy header or on REMOTE_ADDR
     * that was already restored upstream by the web server/proxy layer.
     *
     * @param array|null $settings_override Optional sanitized firewall settings override.
     * @return array{ip: string, source: string, source_key: string, source_mode: string, restored_from: string}
     */
    public static function get_detection_details( ?array $settings_override = null ): array {
        $settings   = is_array( $settings_override ) ? $settings_override : self::get_settings();
        $resolution = self::resolve( $settings );
        $header     = (string) $resolution['header'];

        return [
            'ip'            => (string) $resolution['ip'],
            'source'        => '' !== $header ? self::format_source_label( $header ) : 'REMOTE_ADDR',
            'source_key'    => '' !== $header ? $header : 'REMOTE_ADDR',
            'source_mode'   => self::source_mode_for( $resolution ),
            'restored_from' => self::origin_restored_header( $resolution ),
        ];
    }

    /** @param array<string,mixed> $resolution */
    private static function source_mode_for( array $resolution ): string {
        $header = (string) $resolution['header'];

        if ( '' === $header || 'REMOTE_ADDR' === $header ) {
            return '' !== self::origin_restored_header( $resolution )
                ? 'restored_remote_addr'
                : 'direct_remote_addr';
        }

        switch ( (string) $resolution['confidence'] ) {
            case self::CONFIDENCE_VERIFIED:
                return 'probe_verified_header';
            case self::CONFIDENCE_DECLARED:
                return '' !== (string) $resolution['provider'] ? 'provider_verified_header' : 'declared_header';
            default:
                return 'unconfirmed_header';
        }
    }

    /**
     * Whether the origin restored the visitor IP into REMOTE_ADDR. Claimed only
     * on probe evidence, never inferred from a header echoing REMOTE_ADDR.
     *
     * @param array<string,mixed> $resolution
     */
    private static function origin_restored_header( array $resolution ): string {
        if ( self::CONFIDENCE_VERIFIED !== (string) $resolution['confidence'] ) {
            return '';
        }

        if ( ! class_exists( 'SiteFort\\Includes\\IpProbe' ) ) {
            require_once __DIR__ . '/IpProbe.php';
        }

        $probe = IpProbe::get_recommendation();
        if ( ! $probe || empty( $probe['origin_restored'] ) ) {
            return '';
        }

        return (string) ( $probe['header'] ?? '' );
    }

    /**
     * Diagnostic tool: scan all headers and report what each one contains.
     *
     * Used by the admin "IP Detection" settings panel to help users pick
     * the correct header. Intentionally bypasses trusted proxy validation
     * because it is an admin-only tool.
     *
     * Returns ALL known proxy headers (including absent ones with present=false)
     * so the frontend can render a complete diagnostic table.
     *
     * @return array{recommended: array, all_headers: array, remote_addr: string, suggested_preset: string, suggested_trusted_proxy: string, has_proxy: bool, recommended_mode: string, origin_restored: bool, restored_from: string}
     */
    public static function detect_best_configuration(): array {
        $results = [];
        $recommended = null;

        foreach ( self::PROXY_HEADERS as $header ) {
            $raw = self::get_server_value( $header );
            $present = ! empty( $raw );
            $ip = '';
            $is_public = false;

            if ( $present ) {
                $ip = self::extract_ip_from_header( $header, [] );
                if ( '' !== $ip && self::is_valid_ip( $ip ) ) {
                    $is_public = self::is_public_ip( $ip );
                } else {
                    $ip = '';
                }
            }

            $entry = [
                'header'    => $header,
                'ip'        => $ip,
                'is_public' => $is_public,
                'raw'       => (string) $raw,
                'present'   => $present,
            ];
            $results[] = $entry;

            // Recommend the first present header that has a public IP.
            if ( null === $recommended && $present && $is_public && '' !== $ip ) {
                $recommended = $entry;
            }
        }

        $remote_addr = self::get_remote_addr();

        // Judge the site, not the selection, or a refused header recommends manual again.
        $automatic_view = self::get_settings();
        $automatic_view['proxy_detection'] = 'automatic';
        $automatic_view['proxy_header']    = '';

        $resolution    = self::resolve( $automatic_view );
        $restored_from = self::origin_restored_header( $resolution );

        if ( '' !== $restored_from ) {
            $recommended = [
                'header'    => 'REMOTE_ADDR',
                'ip'        => $remote_addr,
                'is_public' => self::is_public_ip( $remote_addr ),
                'raw'       => $remote_addr,
                'present'   => true,
            ];
        }

        // If no proxy header has a public IP, recommend REMOTE_ADDR (disabled mode).
        if ( null === $recommended ) {
            $recommended = [
                'header'    => 'REMOTE_ADDR',
                'ip'        => $remote_addr,
                'is_public' => self::is_public_ip( $remote_addr ),
                'raw'       => $remote_addr,
                'present'   => true,
            ];
        }

        $reader = static fn( string $header ): string => self::get_server_value( $header );
        $suggested_preset = 'none';
        if ( '' === $restored_from ) {
            $verified = ProxyProviders::identify_verified_peer( self::edge_peer( $remote_addr ), $reader );
            if ( null !== $verified ) {
                $suggested_preset = $verified['provider'];
            } else {
                $suggested = ProxyProviders::suggest_from_request( $reader );
                $suggested_preset = $suggested[0] ?? 'none';
            }
        }

        // A hop whose headers stay unread until it is named.
        $suggested_trusted_proxy = '';
        if (
            '' === $restored_from
            && '' !== $remote_addr
            && 'REMOTE_ADDR' !== ( $recommended['header'] ?? '' )
            && ! empty( $recommended['is_public'] )
            && ! self::is_enforceable( $resolution )
        ) {
            $suggested_trusted_proxy = $remote_addr;
        }

        $has_proxy = ( $recommended['header'] !== 'REMOTE_ADDR' ) || '' !== $restored_from;
        $recommended_mode = 'disabled';
        if ( '' !== $restored_from ) {
            $recommended_mode = 'automatic';
        } elseif ( $has_proxy ) {
            $recommended_mode = self::is_enforceable( $resolution ) ? 'automatic' : 'manual';
        }

        return [
            'recommended'      => $recommended,
            'all_headers'      => $results,
            'remote_addr'      => $remote_addr,
            'remote_addr_is_public' => self::is_public_ip( $remote_addr ),
            'suggested_preset' => $suggested_preset,
            'suggested_trusted_proxy' => $suggested_trusted_proxy,
            'has_proxy'        => $has_proxy,
            'recommended_mode' => $recommended_mode,
            'origin_restored'  => '' !== $restored_from,
            'restored_from'    => $restored_from,
        ];
    }

    /**
     * Get the list of supported proxy headers.
     *
     * @return string[]
     */
    public static function get_proxy_headers(): array {
        return self::PROXY_HEADERS;
    }

    /**
     * Read a string value from $_SERVER with consistent unslashing and sanitization.
     *
     * @param string $key Server array key.
     * @return string
     */
    public static function get_server_value( string $key ): string {
        if ( ! isset( $_SERVER[ $key ] ) || is_array( $_SERVER[ $key ] ) ) {
            return '';
        }

        return sanitize_text_field( wp_unslash( (string) $_SERVER[ $key ] ) );
    }

    /**
     * Reset the per-request cache.
     *
     * Primarily for unit testing. In production, the cache lives for the
     * entire PHP request and is automatically discarded at shutdown.
     */
    public static function reset_cache(): void {
        self::$cached_resolution = null;
        self::$cached_settings = null;
        self::$internal_hop_cache = [];
        self::$effective_trusted_cache = [];
        ProxyProviders::reset_cache();
    }

    /**
     * Build a signature for the IP-detection settings that affect readiness.
     *
     * This prevents stale readiness snapshots from one proxy configuration
     * from being reused after firewall settings change remotely.
     *
     * @param array<string,mixed>|null $settings_override
     */
    public static function get_readiness_signature( ?array $settings_override = null ): string {
        $settings = is_array( $settings_override ) ? $settings_override : self::get_settings();

        $trusted_proxies = $settings['trusted_proxies'] ?? '';
        if ( is_array( $trusted_proxies ) ) {
            $trusted_entries = array_map( 'strval', $trusted_proxies );
        } else {
            $trusted_entries = preg_split( '/[\r\n,]+/', (string) $trusted_proxies, -1, PREG_SPLIT_NO_EMPTY );
        }

        $trusted_entries = array_values(
            array_filter(
                array_map(
                    static fn( string $entry ): string => trim( $entry ),
                    is_array( $trusted_entries ) ? $trusted_entries : []
                ),
                static fn( string $entry ): bool => $entry !== ''
            )
        );

        return md5(
            wp_json_encode(
                [
                    'proxy_detection'      => (string) ( $settings['proxy_detection'] ?? 'automatic' ),
                    'proxy_header'         => (string) ( $settings['proxy_header'] ?? '' ),
                    'trusted_proxy_preset' => (string) ( $settings['trusted_proxy_preset'] ?? 'none' ),
                    'trusted_proxies'      => $trusted_entries,
                ]
            )
        );
    }

    /**
     * Determine whether a cached readiness snapshot still matches the current
     * IP-detection configuration.
     *
     * @param array<string,mixed>|null $readiness
     * @param array<string,mixed>|null $settings_override
     */
    public static function is_readiness_signature_compatible( ?array $readiness, ?array $settings_override = null ): bool {
        if ( ! is_array( $readiness ) || ! isset( $readiness['ready'] ) ) {
            return false;
        }

        $signature = (string) ( $readiness['settings_signature'] ?? '' );
        if ( '' === $signature ) {
            return false;
        }

        return hash_equals( self::get_readiness_signature( $settings_override ), $signature );
    }

    // ------------------------------------------------------------------
    // Header parsing
    // ------------------------------------------------------------------

    /**
     * Chains resolve to the rightmost public address; the leftmost is
     * client-controlled.
     *
     * @param string $header   $_SERVER key.
     * @param array  $settings Firewall settings, for the trusted proxy list.
     * @param array|null $metadata Optional parsing signals populated by reference.
     * @return string Validated IP, or ''.
     */
    private static function extract_ip_from_header( string $header, array $settings, bool $vendor_gate = true, ?array &$metadata = null ): string {
        $metadata = [ 'public_over_private' => false ];
        $raw = self::get_server_value( $header );
        if ( '' === $raw ) {
            return '';
        }

        // Never gates an admin's explicit selection: range data can be stale.
        if ( $vendor_gate && ! ProxyProviders::header_allowed_from_peer( $header, self::edge_peer( self::get_remote_addr() ) ) ) {
            return '';
        }

        // RFC 7239 Forwarded header uses structured syntax: for="[ip]:port"
        if ( 'HTTP_FORWARDED' === $header ) {
            return self::parse_rfc7239( $raw, $settings, $metadata );
        }

        // Comma-separated headers (X-Forwarded-For and others).
        // Format: client, proxy1, proxy2
        if ( strpos( $raw, ',' ) !== false ) {
            return self::parse_chain( $raw, $settings, $metadata );
        }

        // Single-value header.
        $ip = self::sanitize_ip( trim( $raw ) );
        if ( self::is_valid_ip( $ip ) ) {
            return self::normalize_cloudflare_header_ip( $header, $ip );
        }

        return '';
    }

    /** @param int $index 0-based position among valid addresses, right to left. */
    private static function extract_ip_at_index( string $header, int $index ): string {
        $addresses = self::chain_addresses( $header );

        if ( $index < 0 || $index >= count( $addresses ) ) {
            return '';
        }

        return $addresses[ $index ];
    }

    /** @return string[] Valid addresses, ordered right to left. */
    private static function chain_addresses( string $header ): array {
        $raw = self::get_server_value( $header );
        if ( '' === $raw ) {
            return [];
        }

        if ( 'HTTP_FORWARDED' === $header ) {
            if ( ! preg_match_all( '/for=["\']?\[?([a-f0-9.:]+)\]?["\']?/i', $raw, $matches ) ) {
                return [];
            }
            $parts = $matches[1];
        } else {
            $parts = explode( ',', $raw );
        }

        $addresses = [];

        for ( $i = count( $parts ) - 1; $i >= 0; $i-- ) {
            $ip = self::sanitize_ip( trim( (string) $parts[ $i ] ) );
            if ( self::is_valid_ip( $ip ) ) {
                $addresses[] = self::normalize_ip( $ip );
            }
        }

        return $addresses;
    }

    private static function normalize_cloudflare_header_ip( string $header, string $ip ): string {
        if ( 'HTTP_CF_CONNECTING_IP' !== $header || ! self::is_cloudflare_pseudo_ipv4( $ip ) ) {
            return $ip;
        }

        $ipv6 = self::sanitize_ip( self::get_server_value( 'HTTP_CF_CONNECTING_IPV6' ) );
        if ( ! self::is_valid_ip( $ipv6 ) || ! str_contains( $ipv6, ':' ) ) {
            return $ip;
        }

        return $ipv6;
    }

    /**
     * Parse a comma-separated IP chain (X-Forwarded-For style).
     *
     * Iterates RIGHT-to-LEFT. Skips IPs that match the trusted proxies list.
     * Returns the first (rightmost) non-trusted, valid, public IP. If no
     * public IP is found, falls back to the first valid private IP.
     *
     * @param string $value    Raw header value.
     * @param array  $settings Firewall settings.
     * @param array|null $metadata Optional parsing signals populated by reference.
     * @return string Best IP found, or ''.
     */
    private static function parse_chain( string $value, array $settings, ?array &$metadata = null ): string {
        if ( null === $metadata ) {
            $metadata = [];
        }
        $metadata['public_over_private'] = false;

        $parts            = array_map( 'trim', explode( ',', $value ) );
        $trusted          = self::get_effective_trusted_proxies( $settings );
        $fallback_private = '';

        // Walk right-to-left (proxy closest to server first).
        for ( $i = count( $parts ) - 1; $i >= 0; $i-- ) {
            $ip = self::sanitize_ip( $parts[ $i ] );

            if ( ! self::is_valid_ip( $ip ) ) {
                continue;
            }

            // Skip if this IP is one of our trusted proxies (it's infrastructure).
            if ( ! empty( $trusted ) && self::ip_matches_list( $ip, $trusted ) ) {
                continue;
            }

            if ( self::is_public_ip( $ip ) ) {
                $metadata['public_over_private'] = '' !== $fallback_private;
                return $ip;
            }

            // Remember the first valid private IP as fallback.
            if ( '' === $fallback_private ) {
                $fallback_private = $ip;
            }
        }

        return $fallback_private;
    }

    /**
     * Parse RFC 7239 Forwarded header.
     *
     * Example: Forwarded: for=192.0.2.60;proto=https, for="[2001:db8::1]"
     *
     * Extracts all 'for=' values and processes them right-to-left,
     * same as X-Forwarded-For chain parsing.
     *
     * @param string $value    Raw Forwarded header value.
     * @param array  $settings Firewall settings.
     * @param array|null $metadata Optional parsing signals populated by reference.
     * @return string Best IP found, or ''.
     */
    private static function parse_rfc7239( string $value, array $settings, ?array &$metadata = null ): string {
        // Extract all for= directives. Handles quoted, bracketed IPv6, and plain.
        if ( ! preg_match_all( '/for=["\']?\[?([a-f0-9.:]+)\]?["\']?/i', $value, $matches ) ) {
            return '';
        }

        // Rebuild as comma-separated for unified chain parsing.
        return self::parse_chain( implode( ',', $matches[1] ), $settings, $metadata );
    }

    // ------------------------------------------------------------------
    // IP validation and normalization
    // ------------------------------------------------------------------

    /**
     * Sanitize a raw IP string: strip port, trim whitespace.
     *
     * Some proxies append a port (e.g. "192.168.1.1:8080"). PHP's
     * filter_var(FILTER_VALIDATE_IP) rejects IPs with ports, so we
     * must strip them first. IPv6 addresses with ports use bracket
     * notation ([::1]:8080) which is also handled.
     *
     * @param string $ip Raw IP string.
     * @return string Cleaned IP.
     */
    private static function sanitize_ip( string $ip ): string {
        $ip = trim( $ip );

        if ( '' === $ip ) {
            return '';
        }

        // IPv6 in brackets: [::1]:port or [::1]
        if ( str_starts_with( $ip, '[' ) ) {
            $close = strpos( $ip, ']' );
            if ( false !== $close ) {
                $ip = substr( $ip, 1, $close - 1 );
            }
        } elseif (
            // IPv4 with port: only strip if it looks like IPv4 (has dots, single colon).
            // Avoids mangling IPv6 addresses which use colons extensively.
            strpos( $ip, '.' ) !== false
            && substr_count( $ip, ':' ) === 1
        ) {
            $ip = explode( ':', $ip, 2 )[0];
        }

        return $ip;
    }

    /**
     * Normalize a validated IP address.
     *
     * Converts IPv6-mapped-IPv4 addresses (::ffff:192.168.1.1) to plain
     * IPv4 for consistent matching across blocklists and audit logs.
     * Uses inet_pton/inet_ntop for canonical formatting.
     *
     * @param string $ip Validated IP address.
     * @return string Normalized IP.
     */
    private static function normalize_ip( string $ip ): string {
        if ( '' === $ip ) {
            return '';
        }

        // Convert IPv6-mapped-IPv4 to plain IPv4.
        // Pattern: ::ffff:x.x.x.x or 0:0:0:0:0:ffff:x.x.x.x
        $lower = strtolower( $ip );
        if ( str_contains( $lower, '::ffff:' ) || str_contains( $lower, ':ffff:' ) ) {
            $packed = @inet_pton( $ip );
            if ( false !== $packed && 16 === strlen( $packed ) ) {
                // Check if the first 12 bytes are the IPv4-mapped prefix.
                $prefix = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff";
                if ( str_starts_with( $packed, $prefix ) ) {
                    $ipv4 = inet_ntop( substr( $packed, 12 ) );
                    if ( false !== $ipv4 ) {
                        return $ipv4;
                    }
                }
            }
        }

        return $ip;
    }

    /**
     * Validate an IP address (IPv4 or IPv6).
     *
     * @param string $ip The IP to validate.
     * @return bool
     */
    private static function is_valid_ip( string $ip ): bool {
        if ( '' === $ip ) {
            return false;
        }
        return false !== filter_var( $ip, FILTER_VALIDATE_IP );
    }

    /**
     * Check if an IP is public (not private, not reserved).
     *
     * @param string $ip The IP to check.
     * @return bool
     */
    private static function is_public_ip( string $ip ): bool {
        if ( '' === $ip ) {
            return false;
        }
        return false !== filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        );
    }

    private static function is_cloudflare_pseudo_ipv4( string $ip ): bool {
        return false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 )
            && IpUtils::ip_in_range( $ip, '240.0.0.0/4' );
    }

    // ------------------------------------------------------------------
    // Trusted proxy management
    // ------------------------------------------------------------------

    /**
     * Preset ranges, custom entries, and the wp-config constant.
     *
     * @param array $settings Firewall settings.
     * @return string[]
     */
    public static function resolve_trusted_proxies( array $settings ): array {
        $preset = $settings['trusted_proxy_preset'] ?? 'none';
        $trusted = [];

        // Load preset ranges.
        if ( $preset !== 'none' && $preset !== 'custom' ) {
            if ( ! class_exists( 'SiteFort\\Includes\\ProxyPresets' ) ) {
                require_once __DIR__ . '/ProxyPresets.php';
            }
            $trusted = ProxyPresets::get_ranges( $preset );
        }

        // Merge user-supplied custom proxies.
        $custom = $settings['trusted_proxies'] ?? '';
        if ( is_array( $custom ) ) {
            $custom_list = $custom;
        } elseif ( is_string( $custom ) && '' !== trim( $custom ) ) {
            $custom_list = preg_split( '/[\r\n,]+/', $custom, -1, PREG_SPLIT_NO_EMPTY );
            $custom_list = array_map( 'trim', $custom_list );
        } else {
            $custom_list = [];
        }

        if ( ! empty( $custom_list ) ) {
            $trusted = array_merge( $trusted, $custom_list );
        }

        // Fallback to wp-config.php constant (useful for environments where
        // the database may not be available yet, or for host-level config).
        if ( empty( $trusted ) && defined( 'SITEFORT_TRUSTED_PROXIES' ) ) {
            $trusted = (array) SITEFORT_TRUSTED_PROXIES;
        }

        return $trusted;
    }

    /**
     * Configured trusted proxies plus the hops that need no configuration.
     *
     * Also written into the WAF config so both enforcement layers resolve alike.
     *
     * @param array<string,mixed> $settings
     * @return string[]
     */
    public static function get_effective_trusted_proxies( array $settings ): array {
        $configured = self::resolve_trusted_proxies( $settings );
        $cache_key  = md5( implode( '|', $configured ) );

        if ( isset( self::$effective_trusted_cache[ $cache_key ] ) ) {
            return self::$effective_trusted_cache[ $cache_key ];
        }

        $trusted = array_merge( $configured, self::LOOPBACK_RANGES );

        if ( ! class_exists( 'SiteFort\\Includes\\IpProbe' ) ) {
            require_once __DIR__ . '/IpProbe.php';
        }
        $probe = IpProbe::get_recommendation();
        $probe_valid = IpProbe::is_evidence_valid( $probe );

        // Under origin restore the recorded hop is the prober, not a shared hop.
        if ( $probe_valid && 'proxy' === ( $probe['status'] ?? '' ) && empty( $probe['origin_restored'] ) ) {
            $hop = self::normalize_ip( (string) ( $probe['remote_addr'] ?? '' ) );
            if ( '' !== $hop && self::is_valid_ip( $hop ) ) {
                $trusted[] = $hop;
            }
        }

        foreach ( self::proven_providers( $probe_valid ? $probe : null ) as $provider ) {
            $trusted = array_merge( $trusted, ProxyProviders::get_ranges( $provider ) );
        }

        $trusted = array_values( array_unique( array_filter( $trusted ) ) );

        self::$effective_trusted_cache[ $cache_key ] = $trusted;

        return $trusted;
    }

    /**
     * This request plus what an earlier one recorded, so a config write from
     * cron still carries the edge ranges.
     *
     * @param array<string,mixed>|null $probe
     * @return string[]
     */
    private static function proven_providers( ?array $probe ): array {
        $providers = [];

        $verified = ProxyProviders::identify_verified_peer(
            self::edge_peer( self::get_remote_addr() ),
            static fn( string $header ): string => self::get_server_value( $header )
        );
        if ( null !== $verified ) {
            $providers[] = $verified['provider'];
        }

        if ( null !== $probe ) {
            $owner = ProxyProviders::header_owner( (string) ( $probe['header'] ?? '' ) );
            if ( '' !== $owner ) {
                $providers[] = $owner;
            }
        }

        $persisted = self::persisted_provider();
        if ( '' !== $persisted ) {
            $providers[] = $persisted;
        }

        return array_values( array_unique( array_filter( $providers ) ) );
    }

    /**
     * Null when this request cannot observe a visitor; empty header means undecided.
     *
     * @param array<string,mixed>|null $settings_override
     * @return array{header: string, chain_index: int, confidence: string, basis: string}|null
     */
    private static function measured_decision( ?array $settings_override ): ?array {
        if ( ! RequestContext::is_measurable() ) {
            return null;
        }

        $resolution = self::resolve( $settings_override );
        $peer       = (string) $resolution['peer'];
        $confidence = (string) $resolution['confidence'];

        if ( '' === $peer || self::CONFIDENCE_UNKNOWN === $confidence ) {
            return null;
        }

        if (
            self::CONFIDENCE_CONNECTION === $confidence
            && ! self::is_public_ip( $peer )
            && self::BASIS_OPERATOR_OVERRIDE !== (string) ( $resolution['basis'] ?? '' )
        ) {
            return null;
        }

        $enforceable = self::is_enforceable( $resolution );

        return [
            'header'      => $enforceable ? (string) $resolution['header'] : '',
            'chain_index' => $enforceable ? (int) $resolution['chain_index'] : -1,
            'confidence'  => $confidence,
            'basis'       => $enforceable ? (string) $resolution['basis'] : '',
        ];
    }

    /** @param array<string,mixed>|null $settings_override */
    public static function sync_resolution_snapshot( ?array $settings_override = null ): void {
        if ( ! function_exists( 'update_option' ) ) {
            return;
        }

        $decision = self::measured_decision( $settings_override );
        if ( null === $decision ) {
            return;
        }

        $decision['signature'] = self::get_readiness_signature( $settings_override );
        $stored = get_option( self::RESOLUTION_OPTION, [] );

        if (
            is_array( $stored )
            && (string) ( $stored['header'] ?? '' ) === $decision['header']
            && (int) ( $stored['chain_index'] ?? -1 ) === $decision['chain_index']
            && (string) ( $stored['confidence'] ?? '' ) === $decision['confidence']
            && (string) ( $stored['basis'] ?? '' ) === $decision['basis']
            && (string) ( $stored['signature'] ?? '' ) === $decision['signature']
        ) {
            return;
        }

        if ( ! self::may_record_decision( $decision ) ) {
            return;
        }

        $decision['measured_at'] = time();
        update_option( self::RESOLUTION_OPTION, $decision, false );
    }

    /**
     * admin_init runs before admin-ajax.php authenticates; the caller picks its headers.
     *
     * @param array<string,mixed> $decision
     */
    private static function may_record_decision( array $decision ): bool {
        return self::CONFIDENCE_VERIFIED === $decision['confidence'] || self::is_administrator_context();
    }

    /**
     * Reads only what was recorded, never the request doing the writing.
     *
     * A legacy snapshot has an empty basis and retains the old WAF replay.
     *
     * @param array<string,mixed>|null $settings
     * @return array{header: string, chain_index: int, basis: string, peer_validation: string, measured_at: int}|null
     */
    public static function get_config_resolution( ?array $settings = null ): ?array {
        if ( ! function_exists( 'get_option' ) ) {
            return null;
        }

        $stored = get_option( self::RESOLUTION_OPTION, [] );

        if ( ! is_array( $stored ) || ! isset( $stored['signature'] ) ) {
            return null;
        }

        if ( ! hash_equals( self::get_readiness_signature( $settings ), (string) $stored['signature'] ) ) {
            return null;
        }

        if ( '' === (string) ( $stored['header'] ?? '' ) ) {
            return null;
        }

        $basis = (string) ( $stored['basis'] ?? '' );
        if ( '' !== $basis && ! in_array( $basis, self::resolution_bases(), true ) ) {
            return null;
        }

        return [
            'header'      => (string) $stored['header'],
            'chain_index' => (int) ( $stored['chain_index'] ?? -1 ),
            'basis'       => $basis,
            'peer_validation' => self::peer_validation_for_basis( $basis ),
            'measured_at' => max( 0, (int) ( $stored['measured_at'] ?? 0 ) ),
        ];
    }

    private static function peer_validation_for_basis( string $basis ): string {
        if ( self::BASIS_CONFIGURED_TRUSTED_PEER === $basis ) {
            return self::PEER_VALIDATION_TRUSTED_PROXY;
        }

        if ( self::BASIS_PROVIDER_NETWORK === $basis ) {
            return self::PEER_VALIDATION_PROVIDER_NETWORK;
        }

        return '';
    }

    /** @return string[] */
    private static function resolution_bases(): array {
        return [
            self::BASIS_RUNTIME_OVERRIDE,
            self::BASIS_OPERATOR_OVERRIDE,
            self::BASIS_PROBE_VERIFIED,
            self::BASIS_PROVIDER_NETWORK,
            self::BASIS_CONFIGURED_TRUSTED_PEER,
            self::BASIS_DIRECT_CONNECTION,
        ];
    }

    /** Provider recorded by the last readiness computation. */
    private static function persisted_provider(): string {
        if ( ! function_exists( 'get_option' ) ) {
            return '';
        }

        $stored = get_option( self::PROVIDER_OPTION, '' );

        return is_string( $stored ) && in_array( $stored, ProxyProviders::ids(), true ) ? $stored : '';
    }

    /**
     * Whether a connection address is an internal hop trusted without configuration.
     *
     * Loopback only; other private addresses need a probe that recorded that hop.
     * Public addresses are never trusted implicitly.
     */
    public static function is_internal_hop( string $ip ): bool {
        if ( isset( self::$internal_hop_cache[ $ip ] ) ) {
            return self::$internal_hop_cache[ $ip ];
        }

        $trusted = false;

        if ( '' !== $ip && self::is_valid_ip( $ip ) && ! self::is_public_ip( $ip ) ) {
            $trusted = self::is_loopback( $ip ) || self::is_probe_verified_hop( $ip );
        }

        // Return false to require explicit configuration.
        $trusted = (bool) apply_filters( 'sitefort_trust_internal_hop', $trusted, $ip );

        self::$internal_hop_cache[ $ip ] = $trusted;

        return $trusted;
    }

    private static function is_loopback( string $ip ): bool {
        return self::ip_matches_list( $ip, self::LOOPBACK_RANGES );
    }

    /** Whether a fresh external probe arrived through this exact hop. */
    private static function is_probe_verified_hop( string $ip ): bool {
        if ( ! class_exists( 'SiteFort\\Includes\\IpProbe' ) ) {
            require_once __DIR__ . '/IpProbe.php';
        }

        $probe = IpProbe::get_recommendation();
        if ( ! IpProbe::is_evidence_valid( $probe ) || 'proxy' !== ( $probe['status'] ?? '' ) ) {
            return false;
        }

        $hop = self::normalize_ip( (string) ( $probe['remote_addr'] ?? '' ) );

        return '' !== $hop && $hop === self::normalize_ip( $ip );
    }

    /** The public address that reached the internal hop. */
    private static function forwarded_peer_address(): string {
        $raw = self::get_server_value( 'HTTP_X_FORWARDED_FOR' );
        if ( '' === $raw ) {
            return '';
        }

        $parts = array_map( 'trim', explode( ',', $raw ) );

        for ( $i = count( $parts ) - 1; $i >= 0; $i-- ) {
            $ip = self::sanitize_ip( $parts[ $i ] );
            if ( self::is_valid_ip( $ip ) && self::is_public_ip( $ip ) ) {
                return $ip;
            }
        }

        return '';
    }

    /**
     * Determine whether the current request is a verified Cloudflare edge hop.
     *
     * Public for configuration flows that need to normalize trusted-proxy
     * state from the real admin request context without re-implementing the
     * Cloudflare CIDR check.
     */
    public static function is_current_request_cloudflare_connection(): bool {
        if ( ! class_exists( 'SiteFort\\Includes\\RequestProvenance' ) ) {
            require_once __DIR__ . '/RequestProvenance.php';
        }

        $provenance = RequestProvenance::resolve_current_request( null, [
            'cloudflare_ranges' => ProxyPresets::get_ranges( ProxyPresets::PRESET_CLOUDFLARE ),
        ] );

        return ! empty( $provenance['cloudflare_peer_verified'] );
    }

    /**
     * Format an internal source key for admin-facing labels.
     */
    private static function format_source_label( string $source_key ): string {
        if ( 'REMOTE_ADDR' === $source_key ) {
            return 'REMOTE_ADDR';
        }

        return str_replace( '_', '-', str_replace( 'HTTP_', '', $source_key ) );
    }

    /**
     * Check if an IP matches any entry in a list of IPs/CIDRs.
     *
     * @param string $ip   The IP to check.
     * @param array  $list Array of IPs or CIDR ranges.
     * @return bool
     */
    private static function ip_matches_list( string $ip, array $list ): bool {
        foreach ( $list as $entry ) {
            $entry = trim( (string) $entry );
            if ( '' === $entry ) {
                continue;
            }
            if ( IpUtils::ip_in_range( $ip, $entry ) ) {
                return true;
            }
        }
        return false;
    }

    // ------------------------------------------------------------------
    // Settings and REMOTE_ADDR helpers
    // ------------------------------------------------------------------

    /**
     * Load firewall settings (cached per-request).
     *
     * @return array
     */
    private static function get_settings(): array {
        if ( null !== self::$cached_settings ) {
            return self::$cached_settings;
        }

        // In the WAF bootstrap context, WordPress may not be loaded yet.
        if ( ! function_exists( 'get_option' ) ) {
            self::$cached_settings = [];
            return self::$cached_settings;
        }

        self::$cached_settings = \SiteFort\Modules\Firewall\FirewallSettings::get();
        return self::$cached_settings;
    }

    /**
     * Get the raw REMOTE_ADDR value (TCP connection IP).
     *
     * @return string
     */
    private static function get_remote_addr(): string {
        $addr = self::sanitize_ip( self::get_server_value( 'REMOTE_ADDR' ) );
        return self::is_valid_ip( $addr ) ? $addr : '';
    }

    /**
     * Compute readiness in the current real HTTP context and persist it.
     *
     * In cron contexts, returns the cached readiness instead of recomputing,
     * because REMOTE_ADDR would usually be loopback and produce a false result.
     *
     * @return array{ready: bool, severity: string, reason: string, action: string, detected_ip: string, remote_addr: string, probe_status?: string, probe_refresh_recommended?: bool}
     */
    public static function refresh_readiness( ?array $settings_override = null ): array {
        if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
            return self::get_readiness( $settings_override );
        }

        self::reset_cache();
        $result = self::compute_readiness( $settings_override );

        // admin_init also fires for unauthenticated admin-ajax, so a downgrade
        // needs an admin request. Upgrades need evidence and cannot be forged.
        if ( empty( $result['ready'] ) && ! self::is_administrator_context() ) {
            $cached = get_transient( self::READINESS_TRANSIENT );
            if ( is_array( $cached ) && self::is_readiness_signature_compatible( $cached, $settings_override ) ) {
                return $cached;
            }
        }

        $result['cached_at'] = time();
        $result['settings_signature'] = self::get_readiness_signature( $settings_override );

        self::persist_provider( $result );
        self::sync_resolution_snapshot( $settings_override );

        $recorded = self::get_config_resolution( $settings_override );
        if ( is_array( $recorded ) ) {
            $measured_at = max( 0, (int) ( $recorded['measured_at'] ?? 0 ) );
            $result['decision_measured_at'] = $measured_at;
        }

        set_transient( self::READINESS_TRANSIENT, $result, DAY_IN_SECONDS );

        return $result;
    }

    /** Trust signal for changing the enforcement verdict, not access control. */
    private static function is_administrator_context(): bool {
        return function_exists( 'current_user_can' ) && current_user_can( 'manage_options' );
    }

    /** @param array<string,mixed> $readiness */
    private static function persist_provider( array $readiness ): void {
        if ( ! function_exists( 'update_option' ) ) {
            return;
        }

        $provider = (string) ( $readiness['provider'] ?? '' );
        $current  = self::persisted_provider();

        if ( '' === $provider ) {
            // Probe and manual resolutions name no provider even when one is
            // present, so only 'connection' means nothing is in front.
            if ( '' !== $current && self::CONFIDENCE_CONNECTION === (string) ( $readiness['confidence'] ?? '' ) ) {
                delete_option( self::PROVIDER_OPTION );
                self::$effective_trusted_cache = [];
            }

            return;
        }

        if ( $provider === $current || ! in_array( $provider, ProxyProviders::ids(), true ) ) {
            return;
        }

        update_option( self::PROVIDER_OPTION, $provider, false );
        self::$effective_trusted_cache = [];
    }

    /**
     * Evaluate whether IP detection is correctly configured for firewall use.
     *
     * In WP-Cron / Action Scheduler contexts, returns the last cached result
     * (computed during a real admin HTTP request) rather than computing fresh,
     * because REMOTE_ADDR in those contexts is the loopback IP and would
     * always produce a false "misconfigured" result.
     *
     * @return array{ready: bool, severity: string, reason: string, action: string, detected_ip: string, remote_addr: string, probe_status?: string, probe_refresh_recommended?: bool}
     */
    public static function get_readiness( ?array $settings_override = null ): array {
        if ( is_array( $settings_override ) ) {
            self::reset_cache();
            return self::compute_readiness( $settings_override );
        }

        if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
            $cached = get_transient( self::READINESS_TRANSIENT );
            if ( self::is_readiness_signature_compatible( is_array( $cached ) ? $cached : null, $settings_override ) ) {
                return $cached;
            }
            return [
                'ready'       => false,
                'severity'    => 'unknown',
                'reason'      => '',
                'action'      => '',
                'detected_ip' => '',
                'remote_addr' => '',
            ];
        }

        return self::compute_readiness();
    }

    /**
     * Readiness is a function of resolution confidence and nothing else.
     *
     * @return array{ready: bool, severity: string, reason: string, action: string, detected_ip: string, remote_addr: string, confidence: string, probe_status?: string, probe_refresh_recommended?: bool, fix?: array{type: string, proxy: string, header: string, ip: string}}
     */
    private static function compute_readiness( ?array $settings_override = null ): array {
        $settings   = is_array( $settings_override ) ? $settings_override : self::get_settings();
        $resolution = self::resolve( $settings );

        if ( ! class_exists( 'SiteFort\\Includes\\IpProbe' ) ) {
            require_once __DIR__ . '/IpProbe.php';
        }
        $probe         = IpProbe::get_recommendation();
        $probe_valid   = IpProbe::is_evidence_valid( $probe );
        // A fresh record from a different topology does not verify this result.
        $probe_current = $probe_valid
            && ! IpProbe::needs_refresh( $probe )
            && self::CONFIDENCE_VERIFIED === (string) $resolution['confidence'];
        $recorded_resolution = self::get_config_resolution( $settings );
        $decision_measured_at = is_array( $recorded_resolution )
            ? max( 0, (int) ( $recorded_resolution['measured_at'] ?? 0 ) )
            : 0;

        $base = [
            'detected_ip'   => (string) $resolution['ip'],
            'remote_addr'   => (string) $resolution['peer'],
            'confidence'    => (string) $resolution['confidence'],
            'provider'      => (string) $resolution['provider'],
            'probe_status'  => $probe_valid ? (string) ( $probe['status'] ?? 'pending' ) : 'pending',
            'probe_header'  => $probe_valid ? (string) ( $probe['header'] ?? '' ) : '',
            'decision_measured_at' => $decision_measured_at,
        ];

        // A probe that measured this configuration and disagreed outranks any
        // local conclusion, including a favourable one. An unreadable selection
        // is the exception: it is why the probe failed.
        if (
            'failed' === self::probe_verification_state( $settings_override )
            && self::CONFIDENCE_SELECTION_UNREADABLE !== (string) $resolution['confidence']
        ) {
            return $base + [
                'ready'    => false,
                'severity' => 'error',
                'reason'   => sprintf(
                    'A test request sent from %s reached this site as %s, so visitor IPs are read incorrectly and nothing is being blocked.',
                    (string) ( $probe['ie_ip'] ?? 'an external address' ),
                    (string) ( $probe['resolved_ip'] ?? $resolution['ip'] )
                ),
                'action'   => __( 'Approve the CDN or load balancer in front of this site under Trusted Proxy Configuration, or select a different Proxy Header.', 'sitefort' ),
                'fix'      => [
                    'type'   => 'configure_trusted_proxies',
                    'proxy'  => (string) ( $probe['resolved_ip'] ?? $resolution['peer'] ),
                    'header' => (string) ( $probe['header'] ?? '' ),
                    'ip'     => (string) ( $probe['ie_ip'] ?? '' ),
                ],
            ];
        }

        return $base
            + self::verdict_for( $resolution, $probe_current, $settings )
            + self::readiness_notice( $resolution, $settings );
    }

    /** @return array<string,mixed> */
    private static function readiness_notice( array $resolution, array $settings ): array {
        $notice = self::spoofable_selection_notice( $resolution, $settings );
        if ( [] !== $notice ) {
            return $notice;
        }

        $notice = self::connection_override_notice( $resolution, $settings );

        return [] !== $notice ? $notice : self::chain_assurance_notice( $resolution );
    }

    /**
     * @param array<string,mixed> $resolution
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function spoofable_selection_notice( array $resolution, array $settings ): array {
        if ( 'manual' !== (string) ( $settings['proxy_detection'] ?? '' ) ) {
            return [];
        }

        $header = (string) ( $settings['proxy_header'] ?? '' );

        // Verified means a probe proved something upstream sets it.
        if (
            '' === $header
            || $header !== (string) $resolution['header']
            || self::CONFIDENCE_DECLARED !== (string) $resolution['confidence']
        ) {
            return [];
        }

        if ( ! class_exists( 'SiteFort\\Includes\\IpProbe' ) ) {
            require_once __DIR__ . '/IpProbe.php';
        }

        $probe = IpProbe::get_recommendation();
        if (
            IpProbe::is_evidence_valid( $probe )
            && ! empty( $probe['origin_restored'] )
            && $header === (string) ( $probe['header'] ?? '' )
        ) {
            $label = self::format_source_label( $header );

            return [
                'notice_code'   => 'operator_header_origin_restored',
                'notice'        => sprintf(
                    /* translators: %s: HTTP header name; keep it unchanged. */ __('The server already restores the visitor IP before WordPress runs, so SiteFort cannot validate %s against the CDN connection address on each request.', 'sitefort'),
                    $label
                ),
                'notice_action' => __('Automatic is recommended and will use the restored visitor IP. Keep this manual selection only if the origin accepts traffic solely from the CDN or load balancer.', 'sitefort'),
            ];
        }

        $peer = (string) $resolution['peer'];
        if (
            '' === $peer
            || ! self::is_public_ip( $peer )
            || self::ip_matches_list( $peer, self::get_effective_trusted_proxies( $settings ) )
        ) {
            return [];
        }

        // A selection skips the vendor gate, so a vendor header proves nothing
        // unless that vendor's own network is answering.
        if (
            '' !== ProxyProviders::header_owner( $header )
            && ProxyProviders::header_allowed_from_peer( $header, self::edge_peer( $peer ) )
        ) {
            return [];
        }

        $label = self::format_source_label( $header );

        return [
            'notice_code'   => 'operator_header_unverified',
            'notice'        => sprintf(
                /* translators: %s: HTTP header name; keep it unchanged. */ __('No CDN or load balancer is approved in front of this site, so %s can be set by any visitor and the IP read from it may be false.', 'sitefort'),
                $label
            ),
            'notice_action' => sprintf(
                /* translators: %s: HTTP header name; keep it unchanged. */ __('Keep this selection only if a service in front of this site sets %s. Automatic uses the connection IP, which a visitor cannot set.', 'sitefort'),
                $label
            ),
        ];
    }

    /** @return array<string,mixed> */
    private static function connection_override_notice( array $resolution, array $settings ): array {
        $mode = (string) ( $settings['proxy_detection'] ?? 'automatic' );
        if (
            self::BASIS_OPERATOR_OVERRIDE !== (string) ( $resolution['basis'] ?? '' )
            || (
                'disabled' !== $mode
                && ! ( 'manual' === $mode && '' === (string) ( $settings['proxy_header'] ?? '' ) )
            )
        ) {
            return [];
        }

        if ( ! class_exists( 'SiteFort\\Includes\\IpProbe' ) ) {
            require_once __DIR__ . '/IpProbe.php';
        }

        $probe = IpProbe::get_recommendation();
        if ( IpProbe::is_evidence_valid( $probe ) && ! empty( $probe['origin_restored'] ) ) {
            return [];
        }

        $candidate = self::find_public_header_candidate();
        if (
            null === $candidate
            || self::normalize_ip( (string) $candidate['ip'] ) === self::normalize_ip( (string) $resolution['ip'] )
        ) {
            return [];
        }

        return [
            'notice_code' => 'connection_override_proxy_evidence',
            'notice'      => sprintf(
                /* translators: 1: HTTP header name, 2: reported visitor IP, 3: connection IP. */ __('%1$s reports %2$s as the visitor, but Direct connection is selected. SiteFort is continuing to use the connection IP (%3$s) as requested.', 'sitefort'),
                self::format_source_label( (string) $candidate['header'] ),
                (string) $candidate['ip'],
                (string) $resolution['ip']
            ),
            'notice_action' => __('Keep this setting only when the connection IP is already the real visitor. Otherwise use Automatic or select the proxy header.', 'sitefort'),
        ];
    }

    /** @param array<string,mixed> $resolution */
    private static function chain_assurance_notice( array $resolution ): array {
        if ( self::CHAIN_ASSURANCE_PUBLIC_OVER_PRIVATE !== (string) ( $resolution['chain_assurance'] ?? '' ) ) {
            return [];
        }

        return [
            'notice_code' => 'public_over_private_chain',
            'notice'      => __('The visitor address was selected ahead of an unlisted private hop in the forwarding chain. This is common with layered reverse proxies, but the chain should be externally verified.', 'sitefort'),
            'notice_action' => __( 'SiteFort will keep operating with the current result and automatically retry external verification. Add the private proxy range only if it is part of your infrastructure.', 'sitefort' ),
        ];
    }

    /**
     * Whether the last probe confirmed the effective configuration.
     *
     * 'ok', 'failed', or 'none'. The stored signature discards verdicts measured
     * under different detection settings.
     */
    private static function probe_verification_state( ?array $settings_override = null ): string {
        if ( ! class_exists( 'SiteFort\\Includes\\IpProbe' ) ) {
            require_once __DIR__ . '/IpProbe.php';
        }

        $probe = IpProbe::get_recommendation();

        if ( ! IpProbe::is_evidence_valid( $probe ) || ! isset( $probe['resolves_correctly'] ) ) {
            return 'none';
        }

        $signature = (string) ( $probe['settings_signature'] ?? '' );

        if ( '' === $signature || ! hash_equals( self::get_readiness_signature( $settings_override ), $signature ) ) {
            return 'none';
        }

        return $probe['resolves_correctly'] ? 'ok' : 'failed';
    }

    /**
     * Confidence to enforcement verdict. A new hosting shape belongs in the
     * conformance matrix, not as a branch here.
     *
     * @param array<string,mixed> $resolution
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function verdict_for( array $resolution, bool $probe_current, array $settings ): array {
        $ready = [
            'ready'    => true,
            'severity' => 'ok',
            'reason'   => '',
            'action'   => '',
        ];

        switch ( (string) $resolution['confidence'] ) {
            case self::CONFIDENCE_VERIFIED:
                // Keep valid evidence while scheduling its renewal.
                return $ready + [ 'probe_refresh_recommended' => ! $probe_current ];

            case self::CONFIDENCE_DECLARED:
            case self::CONFIDENCE_CONNECTION:
                // Re-verify: a CDN added later changes this answer silently.
                return $ready + [ 'probe_refresh_recommended' => ! $probe_current ];

            case self::CONFIDENCE_INFERRED:
                return self::inferred_verdict( $resolution );

            case self::CONFIDENCE_AMBIGUOUS:
                return self::ambiguous_verdict( $resolution );

            case self::CONFIDENCE_SELECTION_UNREADABLE:
                return self::unreadable_selection_verdict( $settings );

            case self::CONFIDENCE_UNKNOWN:
            default:
                return [
                    'ready'    => false,
                    'severity' => 'unknown',
                    'reason'   => __('Checking how visitor IPs reach this site. Blocking starts once the check completes.', 'sitefort'),
                    'action'   => __( 'If a CDN or another server sits in front of this site, approve it under Trusted Proxy Configuration.', 'sitefort' ),
                    'probe_refresh_recommended' => true,
                ];
        }
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function unreadable_selection_verdict( array $settings ): array {
        $header    = (string) ( $settings['proxy_header'] ?? '' );
        $selected  = self::format_source_label( $header );
        $candidate = self::find_public_header_candidate();

        return [
            'ready'    => false,
            'severity' => 'error',
            'reason'   => '' !== self::get_server_value( $header )
                ? sprintf( /* translators: %s: HTTP header name; keep it unchanged. */ __('%s is selected under Proxy Header but does not contain a valid IP address, so nothing is being blocked.', 'sitefort'), $selected )
                : sprintf( /* translators: %s: HTTP header name; keep it unchanged. */ __('No visitor IP arrives in %s, the header selected under Proxy Header, so nothing is being blocked.', 'sitefort'), $selected ),
            'action'   => null !== $candidate
                ? sprintf(
                    /* translators: %s: HTTP header name; keep it unchanged. */ __( 'Switch to Automatic, or select %s, which requests to this site include.', 'sitefort' ),
                    self::format_source_label( $candidate['header'] )
                )
                : __( 'Switch to Automatic, or select Direct connection if nothing sits in front of this site.', 'sitefort' ),
        ];
    }

    /**
     * @param array<string,mixed> $resolution
     * @return array<string,mixed>
     */
    private static function inferred_verdict( array $resolution ): array {
        $peer      = (string) $resolution['peer'];
        $candidate = self::find_public_header_candidate();

        if ( null === $candidate ) {
            return [
                'ready'    => false,
                'severity' => 'error',
                'reason'   => __('Every visitor appears as the same internal IP address, so nothing is being blocked. Blocking that IP would stop all traffic to this site.', 'sitefort'),
                'action'   => __( 'Approve the web server, load balancer or CDN in front of this site under Trusted Proxy Configuration.', 'sitefort' ),
                'probe_refresh_recommended' => true,
            ];
        }

        return [
            'ready'    => false,
            'severity' => 'error',
            'reason'   => sprintf(
                /* translators: 1: proxy IP, 2: visitor IP, 3: proxy IP to approve. */ __('Every visitor appears as %1$s, an internal IP address, so nothing is being blocked. The real visitor IP (%2$s) already arrives with each request and is used once %3$s is approved.', 'sitefort'),
                $peer,
                $candidate['ip'],
                $peer
            ),
            'action'   => __( 'Approve this only if traffic reaches this site through a web server, load balancer or CDN in front of it.', 'sitefort' ),
            'fix'      => [
                'type'   => 'trust_connection',
                'proxy'  => $peer,
                'header' => $candidate['header'],
                'ip'     => $candidate['ip'],
            ],
        ];
    }

    /**
     * @param array<string,mixed> $resolution
     * @return array<string,mixed>
     */
    private static function ambiguous_verdict( array $resolution ): array {
        $detected  = (string) $resolution['ip'];
        $candidate = (string) $resolution['candidate'];
        $header    = (string) $resolution['header'];

        if ( self::BASIS_HEADER_CONFLICT === (string) ( $resolution['basis'] ?? '' ) ) {
            $candidate_header = (string) ( $resolution['candidate_header'] ?? '' );

            return [
                'ready'    => false,
                'severity' => 'error',
                'reason'   => sprintf(
                    /* translators: 1: selected HTTP header, 2: its reported IP, 3: alternate HTTP header, 4: its reported IP. */ __('%1$s reports %2$s as the visitor while %3$s reports %4$s. The forwarding headers disagree, so nothing is being blocked.', 'sitefort'),
                    self::format_source_label( $header ),
                    $detected,
                    self::format_source_label( $candidate_header ),
                    $candidate
                ),
                'action'   => __( 'Verify which proxy writes these headers, then use external verification or explicitly select the authoritative Proxy Header.', 'sitefort' ),
                'probe_refresh_recommended' => true,
            ];
        }

        if ( '' === $header || 'REMOTE_ADDR' === $header ) {
            $candidate_header = self::find_public_header_candidate();
            $header           = null !== $candidate_header ? $candidate_header['header'] : 'HTTP_X_FORWARDED_FOR';
        }

        return [
            'ready'    => false,
            'severity' => 'error',
            'reason'   => sprintf(
                /* translators: 1: connection IP, 2: forwarded visitor IP. */ __('Requests arrive from %1$s while %2$s is reported as the visitor. Only one of them is the real visitor and this cannot be determined here, so nothing is being blocked.', 'sitefort'),
                $detected,
                $candidate
            ),
            'action'   => sprintf(
                /* translators: 1: forwarded visitor IP, 2: connection IP. */ __( 'If a CDN, load balancer or reverse proxy sits in front of this site, the visitor is %1$s. If nothing sits in front, it is %2$s.', 'sitefort' ),
                $candidate,
                $detected
            ),
            'probe_refresh_recommended' => true,
            'fix'      => [
                'type'   => 'choose_visitor_ip',
                'proxy'  => $detected,
                'header' => $header,
                'ip'     => $candidate,
            ],
        ];
    }

    /**
     * With two public addresses in a chain, the rightmost is as likely to be a
     * CDN as the visitor.
     *
     * @param string[] $trusted
     */
    private static function unidentified_chain_address( string $detected_ip, array $trusted, string $header ): string {
        $addresses = self::chain_addresses( $header );
        if ( count( $addresses ) < 2 ) {
            return '';
        }

        $detected = self::normalize_ip( $detected_ip );

        foreach ( $addresses as $ip ) {
            if ( '' === $ip || ! self::is_public_ip( $ip ) || $ip === $detected ) {
                continue;
            }

            if ( ! empty( $trusted ) && self::ip_matches_list( $ip, $trusted ) ) {
                continue;
            }

            return $ip;
        }

        return '';
    }

    /**
     * Guidance only, never resolution.
     *
     * @return array{header: string, ip: string}|null
     */
    private static function find_public_header_candidate(): ?array {
        foreach ( self::PROXY_HEADERS as $header ) {
            if ( '' === self::get_server_value( $header ) ) {
                continue;
            }

            $ip = self::extract_ip_from_header( $header, [] );
            if ( '' !== $ip && self::is_public_ip( $ip ) ) {
                return [
                    'header' => $header,
                    'ip'     => $ip,
                ];
            }
        }

        return null;
    }
}
