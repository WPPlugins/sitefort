<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Service;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class FindingFingerprint {

	public const VERSION = 2;

	public static function apply( array $issue ): array {
		$original_hash = self::valid_hash( (string) ( $issue['hash'] ?? '' ) );
		$legacy_hash   = self::valid_hash( (string) ( $issue['legacy_issue_hash'] ?? '' ) );
		$fingerprint   = self::from_issue( $issue );

		if ( null === $fingerprint ) {
			if ( '' !== $original_hash ) {
				$issue['hash'] = $original_hash;
			}
			$issue['identity_version'] = max( 1, (int) ( $issue['identity_version'] ?? 1 ) );
			return $issue;
		}

		$issue['hash']             = $fingerprint;
		$issue['identity_version'] = self::VERSION;

		if ( '' === $legacy_hash && '' !== $original_hash && $original_hash !== $fingerprint ) {
			$legacy_hash = $original_hash;
		}
		if ( '' !== $legacy_hash && $legacy_hash !== $fingerprint ) {
			$issue['legacy_issue_hash'] = $legacy_hash;
		}

		return $issue;
	}

	public static function apply_to_row( array $row ): array {
		$data = $row['data'] ?? $row['evidence'] ?? [];
		if ( is_string( $data ) && '' !== $data ) {
			$decoded = json_decode( $data, true );
			$data    = is_array( $decoded ) ? $decoded : [];
		}

		return self::apply(
			[
				'hash'              => (string) ( $row['issue_hash'] ?? '' ),
				'legacy_issue_hash' => (string) ( $row['legacy_issue_hash'] ?? '' ),
				'identity_version'  => (int) ( $row['identity_version'] ?? 1 ),
				'type'              => (string) ( $row['type'] ?? '' ),
				'file'              => $row['file_path'] ?? null,
				'message'           => $row['message'] ?? null,
				'data'              => is_array( $data ) ? $data : [],
			]
		);
	}

	private static function from_issue( array $issue ): ?string {
		$type = strtolower( trim( (string) ( $issue['type'] ?? '' ) ) );
		$data = isset( $issue['data'] ) && is_array( $issue['data'] ) ? $issue['data'] : [];
		$path = self::normalize_path( (string) ( $issue['file'] ?? $issue['file_path'] ?? '' ) );

		switch ( $type ) {
			case 'malware':
				$evidence = self::first_hash( [ $data['file_hash'] ?? '', $data['content_hash'] ?? '', $data['sha256'] ?? '' ] );
				return ( '' !== $path && '' !== $evidence ) ? self::make( $type, [ 'path' => $path, 'evidence' => $evidence ] ) : null;

			case 'integrity':
			case 'modified':
			case 'fake_image':
				$actual = self::first_hash( [ $data['file_hash'] ?? '', $data['actual_hash'] ?? '', $data['sha256'] ?? '' ] );
				if ( '' === $path || '' === $actual ) {
					return null;
				}
				return self::make(
					$type,
					[
						'path'       => $path,
						'actual'     => $actual,
						'expected'   => strtolower( trim( (string) ( $data['expected_hash'] ?? $data['baseline_hash'] ?? '' ) ) ),
						'component'  => sanitize_key( (string) ( $data['component_type'] ?? '' ) ),
						'slug'       => sanitize_key( (string) ( $data['slug'] ?? '' ) ),
						'version'    => trim( (string) ( $data['version'] ?? '' ) ),
						'detection'  => sanitize_key( (string) ( $data['detection_type'] ?? '' ) ),
					]
				);

			case 'vulnerability':
				$advisory = self::advisory_id( $data );
				$component = sanitize_key( (string) ( $data['component_type'] ?? $data['type'] ?? '' ) );
				$slug      = sanitize_key( (string) ( $data['slug'] ?? $data['component_slug'] ?? '' ) );
				return ( '' !== $advisory && '' !== $slug ) ? self::make( $type, [ 'component' => $component, 'slug' => $slug, 'advisory' => $advisory ] ) : null;

			case 'content':
				$content_hash = self::first_hash( [ $data['match_hash'] ?? '' ] );
				if ( '' === $content_hash && ! empty( $data['match_snippet'] ) ) {
					$content_hash = hash( 'sha256', (string) $data['match_snippet'] );
				}
				$table  = sanitize_key( (string) ( $data['table'] ?? '' ) );
				$row_id = (string) ( $data['row_id'] ?? '' );
				return ( '' !== $table && '' !== $row_id && '' !== $content_hash )
					? self::make( $type, [ 'blog' => self::blog_id( $data ), 'table' => $table, 'row' => $row_id, 'content' => $content_hash ] )
					: null;

			case 'user':
				$user_id = (int) ( $data['user_id'] ?? 0 );
				return $user_id > 0 ? self::make( $type, [ 'blog' => self::blog_id( $data ), 'user' => $user_id, 'risk' => self::user_risk_family( (string) ( $data['reason'] ?? '' ) ) ] ) : null;

			case 'blocklist':
				return self::blocklist_fingerprint( $data );

			case 'sensitive_data':
				return '' !== $path ? self::make( $type, [ 'path' => $path, 'exposure' => sanitize_key( (string) ( $data['exposure_type'] ?? 'sensitive_data' ) ) ] ) : null;

			case 'skipped':
				return '' !== $path ? self::make( $type, [ 'path' => $path, 'reason' => sanitize_key( (string) ( $data['reason'] ?? $issue['status'] ?? 'skipped' ) ) ] ) : null;

			case 'system_error':
				$component = sanitize_key( (string) ( $data['component'] ?? $data['task_type'] ?? $path ) );
				$reason    = sanitize_key( (string) ( $data['error_code'] ?? $data['reason'] ?? $issue['status'] ?? 'error' ) );
				return '' !== $component ? self::make( $type, [ 'component' => $component, 'reason' => $reason ] ) : null;

			case 'other':
				return '' !== $path ? self::make( $type, [ 'path' => $path, 'reason' => sanitize_key( (string) ( $data['reason'] ?? 'other' ) ) ] ) : null;

			case 'site_health':
				$subject = sanitize_key( (string) ( $data['test'] ?? $data['id'] ?? $path ) );
				return '' !== $subject ? self::make( $type, [ 'subject' => $subject ] ) : null;
		}

		return null;
	}

	private static function make( string $type, array $identity ): string {
		$payload = [ 'version' => self::VERSION, 'type' => $type, 'identity' => self::canonicalize( $identity ) ];
		$json    = function_exists( 'wp_json_encode' ) ? wp_json_encode( $payload, JSON_UNESCAPED_SLASHES ) : json_encode( $payload, JSON_UNESCAPED_SLASHES );
		return hash( 'sha256', is_string( $json ) ? $json : serialize( $payload ) );
	}

	private static function canonicalize( array $value ): array {
		foreach ( $value as $key => $item ) {
			if ( is_array( $item ) ) {
				$value[ $key ] = self::canonicalize( $item );
			}
		}
		ksort( $value, SORT_STRING );
		return $value;
	}

	private static function normalize_path( string $path ): string {
		$path = trim( str_replace( '\\', '/', $path ) );
		if ( '' === $path || false !== strpos( $path, "\0" ) ) {
			return '';
		}
		if ( defined( 'ABSPATH' ) ) {
			$root = rtrim( str_replace( '\\', '/', (string) ABSPATH ), '/' ) . '/';
			if ( 0 === strpos( $path, $root ) ) {
				$path = substr( $path, strlen( $root ) );
			}
		}
		$path = ltrim( preg_replace( '#/+#', '/', $path ) ?: '', '/' );
		return false !== strpos( '/' . $path . '/', '/../' ) ? '' : $path;
	}

	private static function valid_hash( string $hash ): string {
		$hash = strtolower( trim( $hash ) );
		return 1 === preg_match( '/^[a-f0-9]{64}$/', $hash ) ? $hash : '';
	}

	private static function first_hash( array $candidates ): string {
		foreach ( $candidates as $candidate ) {
			$hash = self::valid_hash( (string) $candidate );
			if ( '' !== $hash ) {
				return $hash;
			}
		}
		return '';
	}

	private static function advisory_id( array $data ): string {
		foreach ( [ $data['cve'] ?? '', $data['ghsa'] ?? '', $data['vulnerability_id'] ?? '', $data['id'] ?? '' ] as $candidate ) {
			if ( is_array( $candidate ) ) {
				$candidate = reset( $candidate );
			}
			$value = strtoupper( trim( (string) $candidate ) );
			if ( '' !== $value ) {
				return $value;
			}
		}
		return '';
	}

	private static function blog_id( array $data ): int {
		if ( isset( $data['blog_id'] ) ) {
			return max( 0, (int) $data['blog_id'] );
		}
		return function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 0;
	}

	private static function user_risk_family( string $reason ): string {
		$reason = sanitize_key( $reason );
		if ( 'weak_password' === $reason ) {
			return 'weak_password';
		}
		if ( 'privileged_creation_event_anomaly' === $reason ) {
			return 'creation_anomaly';
		}
		if ( in_array( $reason, [ 'hidden_privileged_user', 'shadow_manage_capability', 'malformed_privileged_capability_meta', 'inconsistent_privileged_user_level' ], true ) ) {
			return 'privilege_anomaly';
		}
		return 'account_integrity';
	}

	private static function blocklist_fingerprint( array $data ): ?string {
		$subtype = sanitize_key( (string) ( $data['subtype'] ?? '' ) );
		if ( isset( $data['ip'] ) && '' !== trim( (string) $data['ip'] ) ) {
			return self::make( 'blocklist', [ 'kind' => 'ip', 'ip' => strtolower( trim( (string) $data['ip'] ) ) ] );
		}
		if ( isset( $data['domain'] ) && '' !== trim( (string) $data['domain'] ) ) {
			return self::make( 'blocklist', [ 'kind' => 'domain', 'domain' => strtolower( rtrim( trim( (string) $data['domain'] ), '.' ) ) ] );
		}
		if ( 'database_external_domain' === $subtype && ! empty( $data['entity_key'] ) ) {
			$domains = isset( $data['domains'] ) && is_array( $data['domains'] ) ? $data['domains'] : [];
			$domains = array_values( array_unique( array_map( static fn( $domain ): string => strtolower( rtrim( trim( (string) $domain ), '.' ) ), $domains ) ) );
			sort( $domains, SORT_STRING );
			return self::make( 'blocklist', [ 'kind' => $subtype, 'blog' => self::blog_id( $data ), 'entity' => (string) $data['entity_key'], 'domains' => $domains ] );
		}
		return null;
	}
}
