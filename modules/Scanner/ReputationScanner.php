<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner;

use SiteFort\Modules\Cloud\Services\CloudScanner;
use SiteFort\Modules\Cloud\Services\DestinationLookup;
use SiteFort\Modules\Scanner\Repository\IssueRepository;
use SiteFort\Modules\Scanner\Repository\ReputationRepository;
use SiteFort\Modules\Scanner\Service\DatabaseDomainDiscovery;
use SiteFort\Modules\Scanner\Service\DomainScanState;
use SiteFort\Modules\Scanner\Service\ExternalDestinationPresenter;
use SiteFort\Modules\Scanner\Service\SiteReputationPresenter;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Resumable reputation check: extract external destinations, look them up, carry forward
 * unverifiable earlier findings, then report the protected site and listed destinations.
 */
class ReputationScanner {

	// Cumulative work-time budgets (waits between slices do not count).
	private const EXTRACTION_BUDGET_SECONDS = 600;
	private const LOOKUP_BUDGET_SECONDS     = 900;
	private const REPORT_BUDGET_SECONDS     = 1800;
	private const LOOKUP_SLICE_SECONDS      = 8.0;
	private const GENERATION_RESTARTS       = 2;
	// Transient lookup failures are retried with backoff for this long before the check gives up.
	private const LOOKUP_RETRY_WINDOW       = 900;
	private const MAX_RETRY_DELAY           = 300;
	private const SITE_CHECK_ATTEMPTS       = 2;
	private const SITE_RETRY_DELAY          = 30;
	private const PERMANENT_HTTP_ERRORS     = [ 400, 401, 403, 404, 413, 422 ];

	private $service;
	private $scan_id = '';
	private $execution_guard;
	private $slice_started_at = 0.0;

	public function __construct() {
		$this->service = new CloudScanner();
	}

	public function get_title() {
		return __('Reputation & Blocklist', 'sitefort');
	}

	public function set_scan_context( $scan_id = null ): void {
		$this->scan_id = (string) $scan_id;
	}

	public function set_execution_guard( callable $guard ): void {
		$this->execution_guard = $guard;
	}

	public function run() {
		if ( ! InstallationScope::is_owner() ) {
			return InstallationScope::on_owner( [ $this, 'run' ] );
		}
		if ( $this->scan_id === '' || ! ReputationRepository::is_schema_current() ) {
			return [ 'issues' => [], 'complete' => true, 'failed' => true ];
		}
		if ( ! $this->is_current_worker() ) {
			return $this->superseded();
		}

		$this->slice_started_at = microtime( true );
		$repository = new ReputationRepository( $this->scan_id );
		$state = DomainScanState::read( $this->scan_id );
		if ( is_array( $state ) && (int) ( $state['schema'] ?? 0 ) !== DomainScanState::SCHEMA_VERSION ) {
			return $this->restart( $repository );
		}
		$state = $state ?? self::initial_state();

		switch ( $state['phase'] ) {
			case 'extract':
				return $this->extract( $state );
			case 'lookup':
				return $this->lookup( $state, $repository );
			case 'reconcile':
				return $this->reconcile( $state, $repository );
			case 'report':
				return $this->report( $state, $repository );
			case 'cleanup':
				return $this->cleanup( $state, $repository );
		}
		return [ 'issues' => [], 'complete' => true, 'limited' => ! empty( $state['gaps'] ) ];
	}

	private static function initial_state(): array {
		return [
			'schema'                => DomainScanState::SCHEMA_VERSION,
			'phase'                 => 'extract',
			'gaps'                  => [],
			'work_seconds'          => 0,
			'inventory_complete'    => false,
			'generation'            => '',
			'lookup_cursor'         => '',
			'confirm_after'         => '',
			'lookup_complete'       => false,
			'coverage'              => 'complete',
			'generation_restarts'   => 0,
			'lookup_failures'       => 0,
			'failing_since'         => 0,
			'previous_cursor'       => 0,
			'previous_match_cursor' => 0,
			'retention_failed'      => false,
			'external_reconciled'   => false,
			'report_cursor'         => '',
			'site_checked'          => false,
			'site_attempts'         => 0,
			'site_host'             => '',
			'site_ip'               => '',
			'site_ip_checked'       => false,
		];
	}

	/** Progress saved by another plugin version: drop it and start this check again. */
	private function restart( ReputationRepository $repository ): array {
		$deadline = microtime( true ) + 2.0;
		do {
			$clean = $repository->cleanup_batch();
		} while ( ! $clean && microtime( true ) < $deadline );
		if ( ! $this->is_current_worker() ) {
			return $this->superseded();
		}
		if ( $clean ) {
			DatabaseDomainDiscovery::reset( $this->scan_id );
			DomainScanState::clear( $this->scan_id );
		}
		return $this->retry_after( 1 );
	}

	private function extract( array $state ): array {
		if ( $this->elapsed_seconds( $state ) >= self::EXTRACTION_BUDGET_SECONDS ) {
			$state['gaps']['extraction_time_limit'] = __('External-domain extraction reached its scan-time budget; remaining content was not inspected.', 'sitefort');
			return $this->advance( $state, 'lookup' );
		}
		$slice = DatabaseDomainDiscovery::quick( $this->scan_id, $this->execution_guard );
		if ( ! empty( $slice['superseded'] ) || ! $this->is_current_worker() ) {
			return $this->superseded();
		}
		$state['gaps'] = array_replace( $state['gaps'], (array) ( $slice['gaps'] ?? [] ) );
		if ( empty( $slice['index_complete'] ) ) {
			return $this->persist( $state );
		}
		$state['inventory_complete'] = empty( $slice['gaps'] );
		return $this->advance( $state, 'lookup' );
	}

	private function lookup( array $state, ReputationRepository $repository ): array {
		$lookup = new DestinationLookup( $this->scan_id );
		$deadline = microtime( true ) + self::LOOKUP_SLICE_SECONDS;
		$screened = [];
		do {
			if ( $this->elapsed_seconds( $state ) >= self::LOOKUP_BUDGET_SECONDS ) {
				$state['gaps']['lookup_time_limit'] = __('External-domain intelligence checks reached their scan-time budget; unchecked findings were preserved.', 'sitefort');
				return $this->advance( $state, 'reconcile' );
			}
			$page = $repository->get_destination_page( $state['lookup_cursor'] );

			$unknown = [];
			foreach ( $page['destinations'] as $destination ) {
				foreach ( $destination['hashes'] as $hash => $scope ) {
					$prefix = substr( $hash, 0, 8 );
					if ( ! isset( $screened[ $prefix ] ) ) {
						$unknown[ $prefix ] = true;
					}
				}
			}
			if ( $unknown ) {
				$screen = $lookup->screen( array_keys( $unknown ), $state['generation'] );
				if ( ! $this->is_current_worker() ) {
					return $this->superseded();
				}
				if ( is_wp_error( $screen ) ) {
					return $this->lookup_failed( $state, $repository, $screen );
				}
				$state['generation'] = $screen['generation'];
				$state['coverage'] = $screen['coverage'] === 'limited' ? 'limited' : $state['coverage'];
				foreach ( $unknown as $prefix => $unused ) {
					$screened[ $prefix ] = isset( $screen['matches'][ $prefix ] );
				}
			}

			// Only hashes whose prefix matched can resolve to a listing; the rest stay local.
			$possible = [];
			foreach ( $page['destinations'] as $destination ) {
				if ( $state['confirm_after'] !== '' && strcmp( $destination['id'], $state['confirm_after'] ) <= 0 ) {
					continue;
				}
				$matched = [];
				foreach ( $destination['hashes'] as $hash => $scope ) {
					if ( $screened[ substr( $hash, 0, 8 ) ] ) {
						$matched[ $hash ] = $scope;
					}
				}
				if ( $matched ) {
					$possible[] = [ 'id' => $destination['id'], 'hashes' => $matched ];
				}
			}
			foreach ( array_chunk( $possible, DestinationLookup::CONFIRM_GROUPS ) as $chunk ) {
				$confirmed = $lookup->confirm( $chunk, $state['generation'] );
				if ( ! $this->is_current_worker() ) {
					return $this->superseded();
				}
				if ( is_wp_error( $confirmed ) ) {
					return $this->lookup_failed( $state, $repository, $confirmed );
				}
				$repository->store_results( $confirmed['results'] );
				$state['coverage'] = $confirmed['coverage'] === 'limited' ? 'limited' : $state['coverage'];
				$state['confirm_after'] = $chunk[ count( $chunk ) - 1 ]['id'];
				$state['lookup_failures'] = 0;
				$state['failing_since'] = 0;
				if ( ! $this->save_state( $state ) ) {
					return $this->superseded();
				}
			}

			$state['lookup_cursor'] = $page['next_cursor'];
			$state['confirm_after'] = '';
			$state['lookup_failures'] = 0;
			$state['failing_since'] = 0;
			if ( $page['done'] ) {
				$state['lookup_complete'] = true;
				return $this->advance( $state, 'reconcile' );
			}
			if ( ! $this->save_state( $state ) ) {
				return $this->superseded();
			}
		} while ( microtime( true ) < $deadline );

		return $this->retry_after( 1 );
	}

	private function lookup_failed( array $state, ReputationRepository $repository, \WP_Error $error ): array {
		$data = (array) $error->get_error_data();
		$status = (int) ( $data['status'] ?? 0 );
		$code = (string) ( $data['response']['detail']['code'] ?? '' );
		$generation_lost = in_array( $code, [ 'generation_expired', 'generation_unavailable' ], true );

		if ( $generation_lost && $state['generation_restarts'] < self::GENERATION_RESTARTS ) {
			// Results from one intelligence generation must not be mixed with another.
			$repository->reset_results();
			$state = array_merge( $state, [
				'generation'          => '',
				'lookup_cursor'       => '',
				'confirm_after'       => '',
				'coverage'            => 'complete',
				'generation_restarts' => $state['generation_restarts'] + 1,
				'lookup_failures'     => 0,
				'failing_since'       => 0,
			] );
			return $this->persist( $state );
		}

		$now = time();
		$state['failing_since'] = $state['failing_since'] ?: $now;
		$state['lookup_failures']++;
		// Busy, rate-limited, unavailable and network errors are transient.
		$permanent = $generation_lost || in_array( $status, self::PERMANENT_HTTP_ERRORS, true );
		if ( ! $permanent && $now - $state['failing_since'] < self::LOOKUP_RETRY_WINDOW ) {
			$delay = max( (int) ( $data['retry_after'] ?? 0 ), 5 * 2 ** min( 6, $state['lookup_failures'] - 1 ) );
			// Jitter spreads retries from sites that failed together.
			$delay += random_int( 0, (int) ceil( $delay / 5 ) );
			return $this->persist( $state, min( self::MAX_RETRY_DELAY, $delay ) );
		}

		$state['gaps']['intelligence'] = __('External destination intelligence was unavailable; previously active findings were preserved.', 'sitefort');
		return $this->advance( $state, 'reconcile' );
	}

	private function reconcile( array $state, ReputationRepository $repository ): array {
		if ( $state['coverage'] !== 'complete' ) {
			$state['gaps']['source_health'] = __('External destination intelligence coverage was incomplete; previous findings were preserved.', 'sitefort');
		}
		if ( $this->elapsed_seconds( $state ) >= self::REPORT_BUDGET_SECONDS ) {
			$state['retention_failed'] = true;
			$state['gaps']['previous_findings'] = __('Some earlier external findings could not be re-verified and were kept.', 'sitefort');
			return $this->advance( $state, 'report' );
		}
		$page = $repository->reconcile_previous_page( $state['previous_cursor'], $state['previous_match_cursor'], [
			'inventory_complete' => (bool) $state['inventory_complete'],
			'coverage_complete'  => $state['coverage'] === 'complete',
			'lookup_complete'    => (bool) $state['lookup_complete'],
			// Pages up to this cursor were fully checked even if the lookup stopped later.
			'checked_through'    => $state['lookup_complete'] ? '' : $state['lookup_cursor'],
		] );
		$state['previous_cursor'] = $page['cursor'];
		$state['previous_match_cursor'] = $page['match_cursor'];
		$state['retention_failed'] = $state['retention_failed'] || ! $page['retained'];
		if ( $page['unverified'] || $state['retention_failed'] ) {
			$state['gaps']['previous_findings'] = __('Some earlier external findings could not be re-verified and were kept.', 'sitefort');
		}
		if ( ! $page['done'] ) {
			return $this->persist( $state );
		}
		$state['external_reconciled'] = ! $state['retention_failed'];
		return $this->advance( $state, 'report' );
	}

	private function report( array $state, ReputationRepository $repository ): array {
		$issues = [];
		if ( ! $state['site_checked'] ) {
			$site_issues = $this->check_site( $state );
			if ( ! $this->is_current_worker() ) {
				return $this->superseded();
			}
			if ( $site_issues === null ) {
				return $this->persist( $state, self::SITE_RETRY_DELAY );
			}
			$issues = $site_issues;
		}
		if ( $this->elapsed_seconds( $state ) >= self::REPORT_BUDGET_SECONDS ) {
			$state['external_reconciled'] = false;
			$state['gaps']['report_time_limit'] = __('External-domain reporting reached its scan-time budget; previously active findings were preserved.', 'sitefort');
			$page = [ 'items' => [], 'next_cursor' => $state['report_cursor'], 'done' => true ];
		} else {
			$page = $repository->get_listed_entity_page( $state['report_cursor'] );
		}
		if ( ! $this->is_current_worker( true ) ) {
			return $this->superseded();
		}
		$deadline = microtime( true ) + 5.0;
		foreach ( $page['items'] as $entry ) {
			$issues[] = $this->build_external_entity_issue( $this->with_urls( $entry, $deadline ) );
		}
		foreach ( $issues as $issue ) {
			$issue['scan_id'] = $this->scan_id;
			if ( false === IssueRepository::stage( $issue ) ) {
				throw new \RuntimeException( 'Unable to persist a domain reputation finding.' );
			}
		}
		$state['report_cursor'] = $page['next_cursor'];
		if ( $page['done'] ) {
			$state['phase'] = 'cleanup';
		}
		if ( ! $this->save_state( $state ) ) {
			return $this->superseded();
		}
		return [ 'issues' => $issues, 'issues_staged' => true, 'complete' => false, 'retry_at' => time() + 1 ];
	}

	/** @return array|null Site findings, or null when the check should be retried. */
	private function check_site( array &$state ): ?array {
		$host = (string) wp_parse_url( get_site_url(), PHP_URL_HOST );
		$state['site_attempts']++;
		$result = $this->service->check_site_reputation( $host );
		if ( is_wp_error( $result ) ) {
			if ( $state['site_attempts'] < self::SITE_CHECK_ATTEMPTS ) {
				return null;
			}
			$state['site_checked'] = true;
			$state['gaps']['site_reputation'] = __('Site reputation could not be verified.', 'sitefort');
			return [];
		}

		$issues = [];
		$state['site_checked'] = true;
		$state['site_host'] = $host;
		$ip_reputation = $result['ip_reputation'];
		$ip = in_array( $ip_reputation['status'], [ 'available', 'limited' ], true ) ? (string) ( $ip_reputation['ip'] ?? '' ) : '';
		$state['site_ip'] = $ip;
		$state['site_ip_checked'] = $ip !== '' && $ip_reputation['status'] === 'available';
		if ( $ip_reputation['status'] !== 'available' && ! empty( $ip_reputation['ip'] ) ) {
			$state['gaps']['site_ip'] = __('Some protected-site IP reputation providers were unavailable. Previous findings were preserved.', 'sitefort');
		}
		if ( $ip !== '' ) {
			$ip_issue = $this->build_ip_reputation_issue( $ip_reputation, $ip );
			if ( $ip_issue !== null ) {
				$issues[] = $ip_issue;
			}
		}
		if ( $result['domain_status'] !== 'available' ) {
			$state['gaps']['site_reputation'] = __('Some protected-site domain reputation providers were unavailable. Previous findings were preserved.', 'sitefort');
		}
		if ( ! empty( $result['domain_reputation'] ) ) {
			$issues[] = $this->build_domain_reputation_issue( $result['domain_reputation'], $host );
		}
		return $issues;
	}

	private function cleanup( array $state, ReputationRepository $repository ): array {
		$deadline = microtime( true ) + 2.0;
		do {
			$clean = $repository->cleanup_batch();
			if ( ! $this->is_current_worker() ) {
				return $this->superseded();
			}
		} while ( ! $clean && microtime( true ) < $deadline );
		if ( ! $clean ) {
			return $this->retry_after( 1 );
		}
		DatabaseDomainDiscovery::reset( $this->scan_id );
		$state['phase'] = 'done';
		if ( ! $this->save_state( $state ) ) {
			return $this->superseded();
		}
		return [ 'issues' => [], 'complete' => true, 'limited' => ! empty( $state['gaps'] ) ];
	}

	private function advance( array $state, string $phase ): array {
		$state['phase'] = $phase;
		return $this->persist( $state );
	}

	private function persist( array $state, int $delay = 1 ): array {
		return $this->save_state( $state ) ? $this->retry_after( $delay ) : $this->superseded();
	}

	private function retry_after( int $delay ): array {
		return [ 'issues' => [], 'complete' => false, 'retry_at' => time() + $delay ];
	}

	private function save_state( array &$state ): bool {
		if ( ! $this->is_current_worker() ) {
			return false;
		}
		$state['work_seconds'] = (float) $state['work_seconds'] + max( 0.0, microtime( true ) - $this->slice_started_at );
		if ( ! DomainScanState::save( $this->scan_id, $state ) ) {
			return false;
		}
		$saved = $state;
		unset( $saved['_raw'] );
		$state['_raw'] = wp_json_encode( $saved );
		$this->slice_started_at = microtime( true );
		return true;
	}

	private function elapsed_seconds( array $state ): float {
		return max( 0.0, (float) $state['work_seconds'] );
	}

	private function is_current_worker( bool $force = false ): bool {
		return ! $this->execution_guard || (bool) call_user_func( $this->execution_guard, $force );
	}

	private function superseded(): array {
		return [ 'issues' => [], 'complete' => true, 'superseded' => true ];
	}

	/** Attach the referenced URL to URL-level matches so the card never names a whole shared host. */
	private function with_urls( array $entry, float $deadline ): array {
		$pending = [];
		foreach ( (array) ( $entry['matches'] ?? [] ) as $index => $match ) {
			if ( is_array( $match ) && empty( $match['url'] ) && is_string( $match['id'] ?? null )
				&& ! in_array( $match['match_scope'] ?? '', [ 'exact_host', 'host_subtree' ], true ) ) {
				$pending[ $index ] = $match['id'];
			}
		}
		if ( ! $pending || microtime( true ) >= $deadline ) {
			return $entry;
		}
		$urls = DatabaseDomainDiscovery::resolve_urls( (string) ( $entry['entity_key'] ?? '' ), array_values( $pending ), $deadline );
		foreach ( $pending as $index => $id ) {
			if ( isset( $urls[ $id ] ) ) {
				$entry['matches'][ $index ]['url'] = $urls[ $id ];
			}
		}
		return $entry;
	}

	private function build_external_entity_issue( array $entry ): array {
		global $wpdb;

		$entity_key  = trim( (string) ( $entry['entity_key'] ?? '' ) );
		$entity_type = (string) ( $entry['entity_type'] ?? '' );
		$domains     = array_values( array_unique( array_filter( array_map( 'strval', (array) ( $entry['domains'] ?? [] ) ) ) ) );
		if ( $entity_key === '' || ! in_array( $entity_type, [ 'post', 'option' ], true ) || empty( $domains ) ) {
			throw new \RuntimeException( 'Invalid domain reputation report entry.' );
		}

		$post_id = $entity_type === 'post' ? (int) ( $entry['post_id'] ?? 0 ) : 0;
		$option_id = $entity_type === 'option' ? (int) ( $entry['option_id'] ?? 0 ) : 0;
		$option_name = $entity_type === 'option' ? trim( (string) ( $entry['option_name'] ?? '' ) ) : '';
		if ( $entity_type === 'option' && ( $option_id <= 0 || $option_name === '' ) ) {
			throw new \RuntimeException( 'Invalid domain reputation option entry.' );
		}

		$matches = array_values( array_filter( (array) ( $entry['matches'] ?? [] ), 'is_array' ) );
		$data = [
			'subtype'           => 'database_external_domain',
			'blog_id'           => (int) ( $entry['blog_id'] ?? get_current_blog_id() ),
			'matches'           => $matches,
			'matches_truncated' => ! empty( $entry['matches_truncated'] ),
			'entity_key'        => $entity_key,
			'entity_type'       => $entity_type,
			'post_id'           => $post_id,
			'option_id'         => $option_id,
			'option_name'       => $option_name,
			'domains'           => $domains,
			'domain_count'      => max( count( $domains ), (int) ( $entry['domain_count'] ?? 0 ) ),
		];
		$blog_scope = (string) $data['blog_id'];
		return $this->build_issue(
			'external_entity_' . hash( 'sha256', $blog_scope . '|database_external_domain|' . $entity_key ),
			'suspicious',
			(string) ( $entry['severity'] ?? 'high' ),
			ExternalDestinationPresenter::present( $data )['description'],
			( is_multisite() ? 'Site #' . $blog_scope . ' / ' : '' ) . ( $entity_type === 'post' ? 'Post/Page #' . $post_id : $wpdb->get_blog_prefix( (int) $blog_scope ) . 'options / ' . $option_name ),
			$data
		);
	}

	private function build_ip_reputation_issue( array $ip_rep, string $server_ip ): ?array {
		$listed_on = is_array( $ip_rep['listed_on'] ?? null )
			? array_values( array_filter( $ip_rep['listed_on'], 'is_string' ) )
			: [];
		if ( is_array( $ip_rep['abuseipdb'] ?? null ) && ! empty( $ip_rep['abuseipdb']['is_blacklisted'] ) ) {
			$listed_on[] = 'AbuseIPDB';
		}
		$listed_on = array_values( array_unique( $listed_on ) );
		if ( empty( $listed_on ) ) {
			return null;
		}

		// Intel checks the address it observes on the site's outbound request.
		$data = [ 'ip' => $server_ip, 'listed_on' => $listed_on ];
		return $this->build_issue( 'ip_dnsbl', 'suspicious', 'high', SiteReputationPresenter::ip( $data )['description'], 'IP Reputation', $data );
	}

	private function build_domain_reputation_issue( array $domain_rep, string $domain ): array {
		$severity = in_array( $domain_rep['severity'] ?? '', [ 'low', 'medium', 'high', 'critical' ], true )
			? $domain_rep['severity']
			: 'critical';
		$data = [ 'domain' => $domain, 'proof' => is_array( $domain_rep['proof'] ?? null ) ? $domain_rep['proof'] : [] ];
		return $this->build_issue( 'domain_blacklist', 'infected', $severity, SiteReputationPresenter::domain( $data )['description'], 'Domain Blacklist', $data );
	}

	private function build_issue( string $stable_key, string $status, string $severity, string $message, string $source, array $data ): array {
		return [
			'id'       => $stable_key,
			'hash'     => IssueRepository::generateHash( 'blocklist', $stable_key ),
			'type'     => 'blocklist',
			'status'   => $status,
			'severity' => $severity,
			'message'  => $message,
			'file'     => $source,
			'data'     => $data,
		];
	}
}
