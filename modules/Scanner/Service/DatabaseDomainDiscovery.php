<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner\Service;

use SiteFort\Modules\Scanner\Repository\ReputationRepository;
use SiteFort\Includes\InstallationScope;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class DatabaseDomainDiscovery {

	private const STATE_OPTION_PREFIX = 'sitefort_reputation_index_state_';
	private const STATE_SCHEMA        = 3;
	private const CHUNK               = 65536;
	private const MAX_FIELD           = 8388608;
	private const MAX_TOKENS          = 1000000;
	private const QUICK_TIME_LIMIT    = 8.0;
	private const QUICK_MAX_UNITS     = 100000;
	private const QUICK_MAX_BYTES     = 33554432;
	private const SOURCES             = [
		'posts'   => [ 'pk' => 'ID', 'columns' => [ 'post_content', 'post_excerpt' ] ],
		'elementor' => [ 'table' => 'postmeta', 'pk' => 'meta_id', 'columns' => [ 'meta_value' ], 'owner' => 'post_id', 'key' => '_elementor_data' ],
		'beaver' => [ 'table' => 'postmeta', 'pk' => 'meta_id', 'columns' => [ 'meta_value' ], 'owner' => 'post_id', 'key' => '_fl_builder_data' ],
		'options' => [ 'pk' => 'option_id', 'columns' => [ 'option_value' ] ],
	];

	private static function state_option( string $scan_id ): string {
		if ( $scan_id === '' ) {
			throw new \InvalidArgumentException( 'A scan identifier is required for domain discovery.' );
		}
		return self::STATE_OPTION_PREFIX . hash( 'sha256', $scan_id );
	}

	private static function read_progress( string $option ): array {
		global $wpdb;
		$sitefort_options_table = InstallationScope::options_table();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Compare-and-swap progress needs a fresh option value.
		$raw = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$sitefort_options_table} WHERE option_name = %s", $option ) );
		if ( $wpdb->last_error !== '' ) {
			throw new \RuntimeException( 'Unable to read database domain index progress.' );
		}
		if ( $raw === null ) {
			return [ null, null ];
		}
		$state = json_decode( (string) $raw, true );
		return [ is_array( $state ) ? $state : null, (string) $raw ];
	}

	private static function save_progress( string $option, array $state, ?string $previous ): bool {
		global $wpdb;
		$sitefort_options_table = InstallationScope::options_table();

		$raw = wp_json_encode( $state );
		if ( ! is_string( $raw ) || strlen( $raw ) > 1048576 ) {
			throw new \RuntimeException( 'Database domain index progress exceeded its storage budget.' );
		}

		if ( $previous === null ) {
			$added = InstallationScope::add_option( $option, $raw, '', false );
			if ( ! $added && $wpdb->last_error !== '' ) {
				throw new \RuntimeException( 'Unable to initialize database domain index progress.' );
			}
			return $added;
		}

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Prepared compare-and-swap update protects concurrent workers.
		$changed = $wpdb->query( $wpdb->prepare(
			"UPDATE {$sitefort_options_table} SET option_value = %s WHERE option_name = %s AND BINARY option_value = BINARY %s",
			$raw,
			$option,
			$previous
		) );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		if ( $changed === false ) {
			throw new \RuntimeException( 'Unable to save database domain index progress.' );
		}
		InstallationScope::invalidate_option_cache( $option );
		return $changed === 1;
	}

	public static function reset( string $scan_id ): void {
		InstallationScope::delete_option( self::state_option( $scan_id ) );
	}

	public static function initial(): array {
		global $wpdb;
		$sources = [];
		foreach ( self::SOURCES as $name => $config ) {
			$table = self::identifier( $wpdb->{$config['table'] ?? $name} );
			$pk = self::identifier( $config['pk'] );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Table and primary key come from fixed SOURCES and pass identifier().
			$max = $wpdb->get_var( "SELECT MAX({$pk}) FROM {$table}" );
			if ( $wpdb->last_error !== '' ) {
				throw new \RuntimeException( 'Unable to initialize database domain discovery.' );
			}
			$sources[$name] = [ 'after' => 0, 'max' => (int) $max, 'row' => 0, 'column' => 0, 'offset' => 0, 'done' => !$max ];
		}
		$internal = [];
		foreach ( [ home_url(), site_url() ] as $url ) {
			$host = DestinationProtocol::normalize_host( (string) wp_parse_url( $url, PHP_URL_HOST ) );
			if ( $host !== '' ) {
				$internal[] = $host;
			}
		}
		return [ 'schema' => self::STATE_SCHEMA, 'phase' => 'discover', 'sources' => $sources,
			'base_scheme' => wp_parse_url( home_url(), PHP_URL_SCHEME ) === 'http' ? 'http' : 'https',
			'turn' => 0, 'internal' => array_unique( $internal ), 'rows' => 0, 'bytes' => 0,
			'tokens' => 0, 'gaps' => [], 'completed_at' => 0 ];
	}

	public static function quick( string $scan_id, ?callable $execution_guard = null ): array {
		if ( ! ReputationRepository::is_schema_current() ) {
			return [ 'schema' => self::STATE_SCHEMA, 'phase' => 'lookup', 'rows' => 0, 'bytes' => 0,
				'tokens' => 0, 'gaps' => [ 'schema' => __('The local reputation index is not ready.', 'sitefort') ], 'index_complete' => false ];
		}
		$option = self::state_option( $scan_id );
		[ $stored, $stored_raw ] = self::read_progress( $option );
		$state = is_array( $stored ) && (int) ( $stored['schema'] ?? 0 ) === self::STATE_SCHEMA ? $stored : ( InstallationScope::is_network_installation() ? self::initial_installation() : self::initial() );
		if ( ( $state['phase'] ?? '' ) === 'complete' ) {
			$state['index_complete'] = true;
			return $state;
		}
		$deadline = microtime( true ) + self::QUICK_TIME_LIMIT;
		$repository = new ReputationRepository( $scan_id );
		if ( InstallationScope::is_network_installation() ) {
			self::step_installation( $state, $repository, $deadline, $execution_guard );
		} else {
			self::step( $state, $repository, self::QUICK_MAX_UNITS, $deadline, self::QUICK_MAX_BYTES, $execution_guard );
		}
		if ( $execution_guard && ! $execution_guard() ) {
			return [ 'superseded' => true ];
		}
		$repository->flush();
		if ( $repository->capacity_exhausted() ) {
			$state['gaps']['index_limit'] = __('The local reputation index reached its 100,000-destination or 500,000 entity-relationship safety limit.', 'sitefort');
			$state['phase'] = 'complete';
			$state['completed_at'] = time();
		}
		if ( isset( $state['sources'] ) ) {
			foreach ( $state['sources'] as &$source_state ) {
				unset( $source_state['pending'], $source_state['prefetch'] );
			}
			unset( $source_state );
		}
		if ( ! self::save_progress( $option, $state, $stored_raw ) ) {
			return [ 'superseded' => true ];
		}
		$state['index_complete'] = ( $state['phase'] ?? '' ) === 'complete';
		return $state;
	}

	private static function initial_installation(): array {
		$window = InstallationScope::content_site_window();
		return [ 'schema' => self::STATE_SCHEMA, 'phase' => 'discover', 'rows' => 0, 'bytes' => 0, 'tokens' => 0, 'gaps' => [],
			'watermark' => $window['watermark'], 'sites_total' => $window['total'], 'sites_completed' => 0, 'sites_failed' => 0,
			'after_site' => 0, 'current_site' => 0, 'site_state' => null, 'completed_at' => 0 ];
	}

	/** One resumable site at a time; memory is independent of the number of sites. */
	private static function step_installation( array &$state, ReputationRepository $repository, float $deadline, ?callable $guard ): void {
		$bytes_before = (int) $state['bytes'];
		while ( microtime( true ) < $deadline && (int) $state['bytes'] - $bytes_before < self::QUICK_MAX_BYTES ) {
			if ( $guard && ! $guard() ) {
				return;
			}
			if ( ! $state['current_site'] ) {
				$window = InstallationScope::content_site_window( (int) $state['after_site'], (int) $state['watermark'] );
				$state['current_site'] = $window['ids'][0] ?? 0;
				if ( ! $state['current_site'] ) {
					if ( $state['sites_completed'] + $state['sites_failed'] !== $state['sites_total'] ) {
						$state['gaps']['membership_changed'] = __( 'Site membership changed during inspection. Run another scan to reconcile coverage.', 'sitefort' );
					}
					$state['phase'] = 'complete';
					$state['completed_at'] = time();
					return;
				}
			}
			$site = get_site( (int) $state['current_site'] );
			$active_plugins = $site ? get_network_option( (int) $site->site_id, 'active_sitewide_plugins', [] ) : [];
			if ( ! $site || $site->deleted || $site->archived || $site->spam || ! isset( $active_plugins[ plugin_basename( SITEFORT_PLUGIN_FILE ) ] ) ) {
				$state['gaps']['membership_changed'] = __( 'Site membership changed during inspection. Run another scan to reconcile coverage.', 'sitefort' );
				$state['sites_failed']++;
				$state['after_site'] = $state['current_site'];
				$state['current_site'] = 0;
				$state['site_state'] = null;
				continue;
			}
			switch_to_blog( (int) $site->blog_id );
			try {
				$local = is_array( $state['site_state'] ) ? $state['site_state'] : self::initial();
				$before = [ $local['rows'], $local['bytes'], $local['tokens'] ];
				self::step( $local, $repository, 1000, $deadline, self::QUICK_MAX_BYTES, $guard );
				foreach ( [ 'rows', 'bytes', 'tokens' ] as $index => $name ) {
					$state[ $name ] += $local[ $name ] - $before[ $index ];
				}
				foreach ( $local['sources'] as &$source ) {
					unset( $source['pending'], $source['prefetch'] );
				}
				unset( $source );
				$state['site_state'] = $local;
				$state['gaps'] = array_replace( $state['gaps'], $local['gaps'] );
				$done = $local['phase'] === 'complete';
				if ( $done ) {
					$state['sites_completed']++;
				}
			} catch ( \Throwable $error ) {
				$state['gaps']['site_storage'] = __( 'Some site content could not be inspected because its database storage was unavailable.', 'sitefort' );
				$state['sites_failed']++;
				$done = true;
			} finally {
				restore_current_blog();
			}
			if ( $done ) {
				$state['after_site'] = $state['current_site'];
				$state['current_site'] = 0;
				$state['site_state'] = null;
			}
			if ( $state['tokens'] >= self::MAX_TOKENS ) {
				$state['gaps']['token_limit'] = __( 'The installation content inspection budget was reached; remaining sites were not inspected.', 'sitefort' );
				$state['phase'] = 'complete';
				return;
			}
		}
	}

	public static function step( array &$state, ReputationRepository $repository, int $max_units = 12, ?float $deadline = null, ?int $max_bytes = null, ?callable $execution_guard = null ): void {
		global $wpdb;
		$deadline = $deadline ?? ( microtime( true ) + 2.0 );
		$max_units = max( 1, $max_units );
		$starting_bytes = (int) ( $state['bytes'] ?? 0 );
		$names = array_keys( self::SOURCES );
		for ( $units = 0; $units < $max_units && microtime( true ) < $deadline; $units++ ) {
			if ( $execution_guard && ! $execution_guard() ) {
				return;
			}
			$memory_limit = function_exists( 'wp_convert_hr_to_bytes' ) ? wp_convert_hr_to_bytes( ini_get( 'memory_limit' ) ) : -1;
			if ( $memory_limit > 0 && memory_get_usage( true ) + 16777216 > $memory_limit ) {
				$state['gaps']['memory'] = __('Available PHP memory was insufficient to finish domain extraction.', 'sitefort');
				$state['phase'] = 'complete';
				$state['completed_at'] = time();
				return;
			}
			if ( $max_bytes !== null && ( (int) $state['bytes'] - $starting_bytes ) >= $max_bytes ) {
				return;
			}
			if ( $state['tokens'] >= self::MAX_TOKENS ) {
				$state['gaps']['token_limit'] = __('The one-million-reference extraction budget was reached; remaining content was not inspected.', 'sitefort');
				$state['phase'] = 'complete';
				$state['completed_at'] = time();
				return;
			}
			$remaining = array_filter( $state['sources'], static function ( $source ) {
				return ! $source['done'];
			} );
			if ( empty( $remaining ) ) {
				$state['phase'] = 'complete';
				$state['completed_at'] = time();
				return;
			}
			$name = $names[ $state['turn']++ % count( $names ) ];
			$s = &$state['sources'][$name];
			if ( $s['done'] ) {
				unset( $s );
				continue;
			}
			$config = self::SOURCES[$name];
			$table = self::identifier( $wpdb->{$config['table'] ?? $name} );
			$pk = self::identifier( $config['pk'] );
			if ( ! $s['row'] ) {
				if ( empty( $s['pending'] ) ) {
					[ $scope, $scope_args ] = self::scope( $name );
					$prefetch = isset( $config['owner'] ) ? ', ' . self::identifier( $config['owner'] ) . ' AS sf_owner' : '';
					foreach ( $config['columns'] as $index => $source_column ) {
						$source_column = self::identifier( $source_column );
						$prefetch .= ", SUBSTRING(CAST({$source_column} AS BINARY), 1, " . self::CHUNK . ") AS sf_chunk_{$index}";
						$prefetch .= ", OCTET_LENGTH({$source_column}) AS sf_size_{$index}";
					}
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Identifiers come from fixed SOURCES; scope fragments are fixed SQL and values are bound.
					$s['pending'] = $wpdb->get_results( $wpdb->prepare( "SELECT {$pk} AS row_id {$prefetch} FROM {$table} WHERE {$pk} > %d AND {$pk} <= %d {$scope} ORDER BY {$pk} LIMIT 50", ...array_merge( [ $s['after'], $s['max'] ], $scope_args ) ), ARRAY_A );
					if ( $wpdb->last_error !== '' ) {
						throw new \RuntimeException( 'Database domain discovery query failed.' );
					}
					if ( ! $s['pending'] ) {
						$s['done'] = true;
						unset( $s );
						continue;
					}
				}
				$row = array_shift( $s['pending'] );
				$s['row'] = (int) $row['row_id'];
				$s['owner'] = isset( $row['sf_owner'] ) ? (string) $row['sf_owner'] : (string) $s['row'];
				$s['prefetch'] = $row;
				$state['rows']++;
			}
			$column = $config['columns'][$s['column']];
			$col = self::identifier( $column );
			$prefetch_key = 'sf_chunk_' . (int) $s['column'];
			$prefetch_size = 'sf_size_' . (int) $s['column'];
			$overlap = min( DestinationProtocol::CHUNK_OVERLAP, (int) $s['offset'] );
			if ( (int) $s['offset'] === 0 && isset( $s['prefetch'][ $prefetch_key ], $s['prefetch'][ $prefetch_size ] ) ) {
				$row = [ 'chunk' => $s['prefetch'][ $prefetch_key ], 'size' => $s['prefetch'][ $prefetch_size ] ];
			} else {
				$read_start = (int) $s['offset'] - $overlap + 1;
				$read_length = self::CHUNK + $overlap;
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Fixed source identifiers pass identifier(); offsets and row ID are bound.
				$row = $wpdb->get_row( $wpdb->prepare( "SELECT SUBSTRING(CAST({$col} AS BINARY), %d, %d) AS chunk, OCTET_LENGTH({$col}) AS size FROM {$table} WHERE {$pk} = %d", $read_start, $read_length, $s['row'] ), ARRAY_A );
			}
			if ( $wpdb->last_error !== '' ) {
				throw new \RuntimeException( 'Unable to read database content for domain discovery.' );
			}
			if ( ! is_array( $row ) ) {
				$s['after'] = $s['row'];
				$s['row'] = 0;
				$s['column'] = 0;
				$s['offset'] = 0;
				unset( $s );
				continue;
			}
			$chunk = (string) ( $row['chunk'] ?? '' );
			$size = (int) ( $row['size'] ?? 0 );
			if ( $s['offset'] > 0 && isset( $s['size'] ) && $s['size'] !== $size ) {
				$state['gaps']['changed'] = __('Some database values changed during inspection.', 'sitefort');
			}
			$s['size'] = $size;
			$new_bytes = max( 0, strlen( $chunk ) - $overlap );
			$final = $s['offset'] + $new_bytes >= $size;
			$extracted = DestinationProtocol::extract( $chunk, $final, $overlap, (string) ( $state['base_scheme'] ?? 'https' ) );
			$references = $extracted['urls'];
			$identities = array_keys( $references );
			if ( $extracted['unsupported'] ) {
				$state['gaps']['unsupported'] = __('Some internationalized external hostnames could not be checked because the PHP intl extension is unavailable.', 'sitefort');
			}
			$match_index = (int) ( $s['match_index'] ?? 0 );
			if ( $match_index === 0 ) {
				$state['bytes'] += $new_bytes;
			}
			$processed_tokens = 0;
			$observed = [];
			for ( $count = count( $identities ); $match_index < $count; ) {
				$identity = $identities[ $match_index++ ];
				$state['tokens']++;
				$processed_tokens++;
				if ( ! self::is_internal_host( trim( (string) wp_parse_url( $identity, PHP_URL_HOST ), '[]' ), (array) $state['internal'] ) ) {
					$observed[ $identity ] = $references[ $identity ];
				}
				if ( $processed_tokens >= 200 || $state['tokens'] >= self::MAX_TOKENS ) {
					break;
				}
			}
			if ( $observed ) {
				$repository->observe( isset( $config['owner'] ) ? 'posts' : $name, (string) $s['owner'], $observed );
			}
			if ( $match_index < count( $identities ) ) {
				$s['match_index'] = $match_index;
				unset( $s );
				continue;
			}
			unset( $s['match_index'] );
			$s['offset'] += $new_bytes;
			if ( $s['offset'] >= self::MAX_FIELD && ! $final ) {
				$state['gaps']['large_value'] = __('Some database values exceeded the 8 MiB inspection limit.', 'sitefort');
				$final = true;
			}
			if ( $final ) {
				$s['column']++;
				$s['offset'] = 0;
				unset( $s['size'] );
				if ( $s['column'] >= count( $config['columns'] ) ) {
					$s['after'] = $s['row'];
					$s['row'] = 0;
					$s['column'] = 0;
					unset( $s['prefetch'] );
				}
			}
			unset( $s );
		}
	}

	/**
	 * Map listed destination IDs back to the referenced URLs in one post or option.
	 *
	 * @param string[] $ids sha256 of the destination identity.
	 * @return array<string,string> ID => URL without query or fragment.
	 */
	public static function resolve_urls( string $entity, array $ids, float $deadline ): array {
		$parsed = ReputationRepository::parse_entity( $entity );
		if ( $parsed && is_multisite() && (int) get_current_blog_id() !== $parsed['blog_id'] ) {
			if ( ! get_site( $parsed['blog_id'] ) ) {
				return [];
			}
			switch_to_blog( $parsed['blog_id'] );
			try {
				return self::resolve_urls( $parsed['local_key'], $ids, $deadline );
			} finally {
				restore_current_blog();
			}
		}
		if ( $parsed ) {
			$entity = $parsed['local_key'];
		}
		global $wpdb;
		if ( ! preg_match( '/^(post|option):([0-9]{20})$/D', $entity, $parts ) ) {
			return [];
		}
		$targets = array_fill_keys( array_filter( $ids, static function ( $id ) {
			return is_string( $id ) && preg_match( '/^[0-9a-f]{64}$/D', $id );
		} ), true );
		$found = [];
		$budget = self::MAX_FIELD;
		$scheme = wp_parse_url( home_url(), PHP_URL_SCHEME ) === 'http' ? 'http' : 'https';
		foreach ( self::SOURCES as $name => $config ) {
			if ( ( $parts[1] === 'option' ) !== ( $name === 'options' ) ) {
				continue;
			}
			$table = self::identifier( $wpdb->{$config['table'] ?? $name} );
			$pk = self::identifier( $config['pk'] );
			foreach ( $config['columns'] as $field ) {
				$column = self::identifier( $field );
				if ( isset( $config['owner'] ) ) {
					$owner = self::identifier( $config['owner'] );
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Identifiers come from fixed SOURCES; values are bound.
					$rows = $wpdb->get_results( $wpdb->prepare( "SELECT {$pk} AS row_id, OCTET_LENGTH({$column}) AS size FROM {$table} WHERE {$owner} = %d AND meta_key = %s ORDER BY {$pk} LIMIT 50", (int) $parts[2], $config['key'] ), ARRAY_A );
				} else {
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Identifiers come from fixed SOURCES; values are bound.
					$size = $wpdb->get_var( $wpdb->prepare( "SELECT OCTET_LENGTH({$column}) FROM {$table} WHERE {$pk} = %d", (int) $parts[2] ) );
					$rows = $size === null ? [] : [ [ 'row_id' => (int) $parts[2], 'size' => (int) $size ] ];
				}
				if ( $wpdb->last_error !== '' ) {
					return $found;
				}
				foreach ( (array) $rows as $row ) {
					$size = min( (int) $row['size'], self::MAX_FIELD );
					for ( $offset = 0; $offset < $size; $offset += self::CHUNK ) {
						if ( count( $found ) === count( $targets ) || $budget <= 0 || microtime( true ) >= $deadline ) {
							return $found;
						}
						$overlap = min( DestinationProtocol::CHUNK_OVERLAP, $offset );
						$length = min( $size - $offset, self::CHUNK, $budget );
						// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Identifiers come from fixed SOURCES; values are bound.
						$chunk = (string) $wpdb->get_var( $wpdb->prepare( "SELECT SUBSTRING(CAST({$column} AS BINARY), %d, %d) FROM {$table} WHERE {$pk} = %d", $offset - $overlap + 1, $length + $overlap, (int) $row['row_id'] ) );
						if ( $wpdb->last_error !== '' ) {
							return $found;
						}
						$budget -= $length;
						foreach ( array_keys( DestinationProtocol::extract( $chunk, $offset + $length >= $size, $overlap, $scheme )['urls'] ) as $identity ) {
							$id = hash( 'sha256', (string) $identity );
							if ( isset( $targets[ $id ] ) && ! isset( $found[ $id ] ) && substr( (string) $identity, -7 ) !== '#origin' ) {
								$found[ $id ] = substr( explode( '?', explode( '#', (string) $identity, 2 )[0], 2 )[0], 0, 500 );
							}
						}
					}
				}
			}
		}
		return $found;
	}

	private static function scope( string $name ): array {
		global $wpdb;
		if ( $name === 'posts' ) {
			return [ " AND post_type <> 'revision' AND post_status NOT IN ('trash','auto-draft')", [] ];
		}
		if ( isset( self::SOURCES[$name]['key'] ) ) {
			$posts = self::identifier( $wpdb->posts );
			return [ " AND meta_key = %s AND EXISTS (SELECT 1 FROM {$posts} p WHERE p.ID = post_id AND p.post_type <> 'revision' AND p.post_status NOT IN ('trash','auto-draft'))", [ self::SOURCES[$name]['key'] ] ];
		}
		if ( $name === 'options' ) {
			return [
				" AND option_name NOT LIKE %s AND option_name NOT LIKE %s AND option_name NOT LIKE %s AND option_name <> 'cron'",
				[
					$wpdb->esc_like( '_transient_' ) . '%',
					$wpdb->esc_like( '_site_transient_' ) . '%',
					$wpdb->esc_like( 'sitefort_' ) . '%',
				],
			];
		}
		return [ '', [] ];
	}

	private static function is_internal_host( string $host, array $internal_hosts ): bool {
		foreach ( $internal_hosts as $internal ) {
			$internal = (string) $internal;
			if ( $internal === '' ) {
				continue;
			}
			$suffix = '.' . $internal;
			if ( $host === $internal || ( strlen( $host ) > strlen( $suffix ) && substr( $host, -strlen( $suffix ) ) === $suffix ) ) {
				return true;
			}
		}
		return false;
	}

	private static function identifier( string $name ): string {
		if ( ! preg_match( '/^[A-Za-z0-9_]+$/D', $name ) ) {
			throw new \RuntimeException( 'Invalid database identifier.' );
		}
		return '`' . $name . '`';
	}
}
