<?php

declare(strict_types=1);

namespace SiteFort\Modules\Scanner;

use SiteFort\Modules\Cloud\Services\IntelFeedStore;
use SiteFort\Modules\Scanner\Queue\ScanQueue;
use SiteFort\Modules\Scanner\Repository\IssueRepository;

if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Database Content Scanner
 *
 * Scans WordPress database tables for malicious content using SQL-condition-based
 * signatures from the Intel DB-pattern feed. Signatures are pure SQL WHERE clauses
 * executed directly by MySQL for performance.
 */
class ContentScanner {

	private const TIME_LIMIT      = 15;
	// Rows carry full content columns; cap broad matches to keep memory flat.
	private const MAX_ROWS_PER_SIGNATURE = 100;

	private const TABLE_MAP = [
		'options'  => [ 'prop' => 'options',  'pk' => 'option_id',  'type' => 'option' ],
		'posts'    => [ 'prop' => 'posts',    'pk' => 'ID',         'type' => 'post' ],
		'comments' => [ 'prop' => 'comments', 'pk' => 'comment_ID', 'type' => 'comment' ],
		'postmeta' => [ 'prop' => 'postmeta', 'pk' => 'meta_id',   'type' => 'postmeta' ],
		'usermeta' => [ 'prop' => 'usermeta', 'pk' => 'umeta_id',  'type' => 'usermeta' ],
		'termmeta' => [ 'prop' => 'termmeta', 'pk' => 'meta_id',   'type' => 'termmeta' ],
	];

	private const ALLOWED_COLUMNS = [
		'options'  => [ 'option_name', 'option_value' ],
		'posts'    => [ 'post_content', 'post_title', 'post_excerpt', 'post_author', 'post_name', 'post_type', 'post_status', 'post_date' ],
		'comments' => [ 'comment_content', 'comment_author', 'comment_author_url', 'comment_author_email' ],
		'postmeta' => [ 'meta_key', 'meta_value' ],
		'usermeta' => [ 'meta_key', 'meta_value' ],
		'termmeta' => [ 'meta_key', 'meta_value' ],
	];

	/** @var string */
	private $scan_id = '';

	/** @var string Feed version the current run is matching against. */
	private $feed_version = '';

	/** @var bool */
	private $intelligence_unavailable = false;

	public function set_scan_context( $scan_id = null ): void {
		$this->scan_id = (string) $scan_id;
	}

	public function get_title(): string {
		return __('Database Security', 'sitefort');
	}

	public function run(): array {
		if ( ! class_exists( 'SiteFort\\Modules\\Scanner\\Repository\\IssueRepository' ) ) {
			require_once __DIR__ . '/Repository/IssueRepository.php';
		}

		$this->intelligence_unavailable = false;
		$issues = $this->scan_database();
		return [ 'issues' => $issues, 'failed' => $this->intelligence_unavailable ];
	}

	/**
	 * Execute all signatures grouped by target table.
	 */
	private function scan_database(): array {
		$feed = IntelFeedStore::resolve(
			IntelFeedStore::DB_PATTERNS,
			ScanQueue::get_pinned_feed_version( $this->scan_id, IntelFeedStore::DB_PATTERNS )
		);
		if ( is_wp_error( $feed ) ) {
			sitefort_log( 'SiteFort: Database intelligence sync failed: ' . $feed->get_error_message() );
			$this->intelligence_unavailable = true;
			return [];
		}

		$this->feed_version = $feed['version'];
		$signatures         = $feed['data'];
		if ( empty( $signatures ) ) {
			return [];
		}

		$by_table = [];
		foreach ( $signatures as $sig ) {
			$tables = $sig['tables'] ?? [ 'options' ];
			if ( ! is_array( $tables ) ) {
				$tables = [ $tables ];
			}
			foreach ( $tables as $t ) {
				$t = (string) $t;
				if ( isset( self::TABLE_MAP[ $t ] ) ) {
					$by_table[ $t ][] = $sig;
				}
			}
		}

		global $wpdb;
		$issues     = [];
		$start_time = microtime( true );

		foreach ( $by_table as $table_key => $table_sigs ) {
			if ( ( microtime( true ) - $start_time ) > self::TIME_LIMIT ) {
				break;
			}

			$config         = self::TABLE_MAP[ $table_key ];
			$prefixed_table = $wpdb->{$config['prop']};
			$pk             = $config['pk'];

			foreach ( $table_sigs as $sig ) {
				if ( ( microtime( true ) - $start_time ) > self::TIME_LIMIT ) {
					break 2;
				}

				$condition = $sig['condition'] ?? '';
				if ( ! $this->validate_condition( $condition, $table_key ) ) {
					continue;
				}

				$select           = $this->build_select_list( $table_key, $pk );
				$scope            = $this->get_table_scope( $table_key );
				$table_identifier = $this->table_identifier( $prefixed_table );
				$row_limit        = (int) self::MAX_ROWS_PER_SIGNATURE;

				// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Table name, column list, and condition fragments are constrained to static allowlists before execution; row cap is a cast integer.
				$rows = $wpdb->get_results(
					"SELECT {$select} FROM {$table_identifier} WHERE ({$condition}){$scope} LIMIT {$row_limit}",
					ARRAY_A
				);
				// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter

				if ( empty( $rows ) || ! is_array( $rows ) ) {
					continue;
				}

				foreach ( $rows as $row ) {
					$row_id     = $row[ $pk ] ?? 'unknown';
					$stable_key = "{$table_key}_{$row_id}_{$sig['id']}";
					$label      = $this->build_location_label( $table_key, $row, $row_id );
					$issue_data = $this->build_issue_data( $table_key, $row, $row_id, $sig );

					$issues[] = [
						'id'       => $stable_key,
						'hash'     => IssueRepository::generateHash( 'content', $stable_key ),
						'type'     => 'content',
						'status'   => 'infected',
						'severity' => $sig['severity'] ?? 'high',
						'file'     => $label,
						'message'  => $this->signature_title( $sig, $table_key ),
						'data'     => $issue_data,
					];
				}
			}
		}

		return $issues;
	}

	/**
	 * Resolve the short title shown on a finding card.
	 *
	 * @param array  $signature Database pattern from Intel Engine.
	 * @param string $table_key WordPress table category.
	 * @return string
	 */
	private function signature_title( array $signature, string $table_key ): string {
		return trim( (string) ( $signature['title'] ?? $signature['name'] ?? $signature['id'] ?? '' ) );
	}

	/**
	 * Validate a SQL WHERE condition fragment.
	 *
	 * Rejects anything that could be used for SQL injection. Only allows
	 * LIKE comparisons, equality checks, boolean operators, LOWER(), and
	 * string/numeric literals referencing known columns.
	 */
	private function validate_condition( string $condition, string $table_key ): bool {
		if ( empty( $condition ) || strlen( $condition ) > 5000 ) {
			return false;
		}

		// Strip string literals before all checks so quoted content
		// (e.g. '%display:none;%') does not trigger false rejections.
		// Consume backslash-escaped quotes so a literal cannot leak past the strip.
		$stripped = preg_replace( "/'(?:[^'\\\\]|\\\\.)*'/", "''", $condition );

		// Block dangerous SQL keywords (checked on stripped content).
		$forbidden = '/\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|UNION|INTO|EXEC|EXECUTE|CALL|GRANT|REVOKE|LOAD|OUTFILE|DUMPFILE|INFORMATION_SCHEMA|SLEEP|BENCHMARK|GET_LOCK|RELEASE_LOCK|EXTRACTVALUE|UPDATEXML)\b/i';
		if ( preg_match( $forbidden, $stripped ) ) {
			return false;
		}

		// Block semicolons, comments, and stacked queries.
		if ( preg_match( '/[;]|--|\\/\\*|#/', $stripped ) ) {
			return false;
		}

		// Block subqueries and parenthesized SELECT.
		if ( preg_match( '/\(\s*SELECT\b/i', $stripped ) ) {
			return false;
		}

		// Block assignment operators.
		if ( preg_match( '/:=|SET\s/i', $stripped ) ) {
			return false;
		}

		// Verify all column references are from the allowed set for this table.
		$allowed_cols = self::ALLOWED_COLUMNS[ $table_key ] ?? [];
		if ( empty( $allowed_cols ) ) {
			return false;
		}

		// Find bare identifiers (word chars, possibly with backticks).
		preg_match_all( '/`?([a-zA-Z_][a-zA-Z0-9_]*)`?/', $stripped, $matches );
		$identifiers = array_unique( $matches[1] );

		// Known SQL keywords and functions that are not column names.
		$sql_keywords = [
			'like', 'and', 'or', 'not', 'in', 'is', 'null', 'lower', 'upper',
			'between', 'true', 'false',
		];

		$col_refs = 0;
		foreach ( $identifiers as $id ) {
			if ( in_array( strtolower( $id ), $sql_keywords, true ) ) {
				continue;
			}
			if ( ! in_array( $id, $allowed_cols, true ) ) {
				return false;
			}
			$col_refs++;
		}

		// Require at least one column reference to prevent tautology conditions
		// (e.g. 'a' OR 'b'='b') that match every row.
		return $col_refs > 0;
	}

	/**
	 * Additional WHERE scope to exclude internal/non-content rows.
	 */
	private function get_table_scope( string $table_key ): string {
		switch ( $table_key ) {
			// Exclude transients, SiteFort internals, and cron.
			case 'options':
				return " AND option_name NOT LIKE '_transient_%' AND option_name NOT LIKE '_site_transient_%' AND option_name NOT LIKE 'sitefort_%' AND option_name != 'cron'";
			// Only scan real content types, not nav menus, revisions, etc.
			case 'posts':
				return " AND post_type IN ('post', 'page', 'wp_block') AND post_status != 'trash'";
			// Only approved comments.
			case 'comments':
				return " AND comment_approved = '1'";
			default:
				return '';
		}
	}

	/**
	 * Extra SELECT columns for context in issue labels.
	 */
	private function get_context_columns( string $table_key ): array {
		switch ( $table_key ) {
			case 'options':
				return [ 'option_name', 'option_value' ];
			case 'posts':
				return [ 'post_title', 'post_content' ];
			case 'comments':
				return [ 'comment_author', 'comment_content' ];
			case 'postmeta':
				return [ 'meta_key', 'meta_value', 'post_id' ];
			case 'usermeta':
				return [ 'meta_key', 'meta_value', 'user_id' ];
			case 'termmeta':
				return [ 'meta_key', 'meta_value', 'term_id' ];
			default:
				return [];
		}
	}

	/**
	 * Build a SELECT list from allowed column names only.
	 */
	private function build_select_list( string $table_key, string $primary_key ): string {
		$allowed_columns = self::ALLOWED_COLUMNS[ $table_key ] ?? [];
		$columns         = [ $primary_key ];

		foreach ( $this->get_context_columns( $table_key ) as $column ) {
			if ( in_array( $column, $allowed_columns, true ) ) {
				$columns[] = $column;
			}
		}

		$columns = array_values( array_unique( $columns ) );
		return implode( ', ', array_map( [ $this, 'quote_identifier' ], $columns ) );
	}

	/**
	 * Quote an identifier after validating its shape.
	 */
	private function quote_identifier( string $identifier ): string {
		if ( $identifier === '' || strlen( $identifier ) > 64 || ! preg_match( '/^[A-Za-z0-9_]+$/', $identifier ) ) {
			throw new \InvalidArgumentException( 'Invalid SQL identifier.' );
		}

		return '`' . $identifier . '`';
	}

	/**
	 * Quote a validated table name.
	 */
	private function table_identifier( string $table ): string {
		return $this->quote_identifier( $table );
	}

	/**
	 * Primary content column per table (used for match snippet extraction).
	 */
	private function get_content_column( string $table_key ): string {
		switch ( $table_key ) {
			case 'options':
				return 'option_value';
			case 'posts':
				return 'post_content';
			case 'comments':
				return 'comment_content';
			case 'postmeta':
			case 'usermeta':
			case 'termmeta':
				return 'meta_value';
			default:
				return '';
		}
	}

	/**
	 * Extract search terms from a SQL condition and find first matching snippet.
	 *
	 * Returns a ~200 char window around the first matched term, or empty string.
	 */
	private function extract_match_snippet( string $content, string $condition ): string {
		if ( empty( $content ) || empty( $condition ) ) {
			return '';
		}

		// Pull LIKE '%term%' values from the condition.
		if ( ! preg_match_all( "/LIKE\s+'%([^%']+)%'/i", $condition, $matches ) ) {
			return '';
		}

		$lower = strtolower( $content );
		foreach ( $matches[1] as $term ) {
			$pos = strpos( $lower, strtolower( $term ) );
			if ( $pos !== false ) {
				$start  = max( 0, $pos - 80 );
				$snippet = substr( $content, $start, 200 );
				if ( $start > 0 ) {
					$snippet = '...' . $snippet;
				}
				if ( $start + 200 < strlen( $content ) ) {
					$snippet .= '...';
				}
				return $snippet;
			}
		}

		return '';
	}

	/**
	 * Build a human-readable location label for the issue.
	 */
	private function build_location_label( string $table_key, array $row, $row_id ): string {
		switch ( $table_key ) {
			case 'options':
				return sprintf( /* translators: %1$s: option name or row ID. */ __('Option: %1$s', 'sitefort'), $row['option_name'] ?? $row_id);
			case 'posts':
				return sprintf( /* translators: 1: post title, 2: post ID. */ __('Post: %1$s (ID: %2$s)', 'sitefort'), $row['post_title'] ?? '', $row_id);
			case 'comments':
				return sprintf( /* translators: 1: comment author name, 2: comment ID. */ __('Comment by %1$s (ID: %2$s)', 'sitefort'), $row['comment_author'] ?? 'unknown', $row_id);
			case 'postmeta':
				return sprintf( /* translators: 1: metadata key, 2: post ID. */ __('Post meta: %1$s (post %2$s)', 'sitefort'), $row['meta_key'] ?? '', $row['post_id'] ?? '?');
			case 'usermeta':
				return sprintf( /* translators: 1: metadata key, 2: user ID. */ __('User meta: %1$s (user %2$s)', 'sitefort'), $row['meta_key'] ?? '', $row['user_id'] ?? '?');
			case 'termmeta':
				return sprintf( /* translators: 1: metadata key, 2: term ID. */ __('Term meta: %1$s (term %2$s)', 'sitefort'), $row['meta_key'] ?? '', $row['term_id'] ?? '?');
			default:
				return "DB: {$table_key} (ID: {$row_id})";
		}
	}

	/**
	 * Build enriched data payload for an issue.
	 */
	private function build_issue_data( string $table_key, array $row, $row_id, array $sig ): array {
		$content_col = $this->get_content_column( $table_key );
		$content_raw = $content_col ? ( $row[ $content_col ] ?? '' ) : '';
		$snippet     = $this->extract_match_snippet( $content_raw, $sig['condition'] ?? '' );

		$data = [
			'table'          => $table_key,
			'row_id'         => $row_id,
			'signature_id'   => $sig['stable_id'] ?? $sig['id'] ?? '',
			'signature_desc' => $sig['description'] ?? '',
			'feed_version'   => $this->feed_version,
			'match_snippet'  => $snippet,
			'match_hash'     => hash( 'sha256', (string) $snippet ),
		];

		switch ( $table_key ) {
			case 'posts':
				$data['post_id']    = (int) $row_id;
				$data['post_title'] = $row['post_title'] ?? '';
				$data['edit_url']   = admin_url( "post.php?post={$row_id}&action=edit" );
				if ( function_exists( 'get_permalink' ) ) {
					$post_url = get_permalink( (int) $row_id );
					if ( is_string( $post_url ) && $post_url !== '' ) {
						$data['post_url'] = $post_url;
					}
				}
				break;

			case 'comments':
				$data['comment_id']     = (int) $row_id;
				$data['comment_author'] = $row['comment_author'] ?? '';
				$data['edit_url']       = admin_url( "comment.php?action=editcomment&c={$row_id}" );
				break;

			case 'options':
				$data['option_name'] = $row['option_name'] ?? '';
				break;

				case 'postmeta':
					// phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- This is a result payload field, not a database WHERE/ORDER clause.
					$data['meta_key'] = $row['meta_key'] ?? '';
					$data['post_id']  = (int) ( $row['post_id'] ?? 0 );
				if ( $data['post_id'] > 0 ) {
					$data['edit_url'] = admin_url( "post.php?post={$data['post_id']}&action=edit" );
					if ( function_exists( 'get_permalink' ) ) {
						$post_url = get_permalink( (int) $data['post_id'] );
						if ( is_string( $post_url ) && $post_url !== '' ) {
							$data['post_url'] = $post_url;
						}
					}
				}
				break;

				case 'usermeta':
					// phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- This is a result payload field, not a database WHERE/ORDER clause.
					$data['meta_key'] = $row['meta_key'] ?? '';
					$data['user_id']  = (int) ( $row['user_id'] ?? 0 );
				if ( $data['user_id'] > 0 ) {
					$data['edit_url'] = admin_url( "user-edit.php?user_id={$data['user_id']}" );
				}
				break;

				case 'termmeta':
					// phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- This is a result payload field, not a database WHERE/ORDER clause.
					$data['meta_key'] = $row['meta_key'] ?? '';
					$data['term_id']  = (int) ( $row['term_id'] ?? 0 );
				break;
		}

		return $data;
	}
}
