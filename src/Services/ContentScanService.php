<?php
/**
 * Content scan for injected links, embeds and spam.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Services;

use WpAuditReader\ContentAnalyzer;
use WpAuditReader\Cursor;
use WpAuditReader\Finding;
use WpAuditReader\Settings;

/**
 * Scans posts, comments, widgets, theme settings and custom fields as untrusted text, in batches.
 */
final class ContentScanService implements Service {

	private const DEFAULT_BATCH = 100;
	private const MAX_BATCH     = 500;
	private const SOURCES       = array( 'posts', 'comments', 'options', 'postmeta' );

	/**
	 * Locale prefixes of languages that do not use the Latin alphabet.
	 */
	private const NON_LATIN = array( 'ru', 'uk', 'bg', 'ar', 'zh', 'ja', 'ko', 'th', 'he', 'el', 'fa', 'sr', 'mk', 'be', 'kk' );

	/**
	 * Analyzer, built lazily from site settings when not injected.
	 *
	 * @var ContentAnalyzer|null
	 */
	private $analyzer;

	/**
	 * Creates the service.
	 *
	 * @param ContentAnalyzer|null $analyzer Analyzer; defaults to one configured from the site and settings.
	 */
	public function __construct( ?ContentAnalyzer $analyzer = null ) {
		$this->analyzer = $analyzer;
	}

	/**
	 * {@inheritDoc}
	 */
	public function name(): string {
		return 'content-scan';
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return 'Scans posts, pages, excerpts, comments, widgets, theme settings, menus and custom fields for foreign links, script/iframe/object/embed tags, meta refresh, hidden blocks with links and spam words, treating all content as untrusted text. Runs in batches: call again with next_cursor while truncated is true. Findings are warn or critical; plain external links are listed in data only.';
	}

	/**
	 * {@inheritDoc}
	 */
	public function input_schema(): array {
		return array(
			'type'                 => 'object',
			'properties'           => array(
				'cursor' => array(
					'type'        => 'string',
					'description' => 'next_cursor of the previous call.',
				),
				'batch'  => array(
					'type'        => 'integer',
					'minimum'     => 1,
					'maximum'     => self::MAX_BATCH,
					'description' => 'Rows per call.',
				),
			),
			'additionalProperties' => false,
		);
	}

	/**
	 * {@inheritDoc}
	 */
	public function data_schema(): string {
		return 'data/content-scan.schema.json';
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param array<string,mixed> $input Input.
	 */
	public function run( array $input ): array {
		$limit    = min( self::MAX_BATCH, max( 1, (int) ( $input['batch'] ?? self::DEFAULT_BATCH ) ) );
		$state    = $this->decode( isset( $input['cursor'] ) ? (string) $input['cursor'] : null );
		$source   = self::SOURCES[ $state['s'] ];
		$analyzer = $this->analyzer ?? self::site_analyzer();

		$rows = $this->rows( $source, $state['i'], $limit );

		$items    = array();
		$findings = array();
		$last_id  = $state['i'];

		foreach ( $rows as $row ) {
			$last_id = max( $last_id, (int) $row['cursor_id'] );
			$hits    = array();
			foreach ( $row['texts'] as $field => $text ) {
				foreach ( $analyzer->analyze( (string) $text ) as $hit ) {
					$hit['field'] = $field;
					$hits[]       = $hit;
				}
			}
			if ( array() === $hits ) {
				continue;
			}

			$items[] = array(
				'type'     => $row['type'],
				'id'       => (string) $row['id'],
				'status'   => (string) $row['status'],
				'modified' => (string) $row['modified'],
				'author'   => (string) $row['author'],
				'hits'     => array_map(
					static function ( array $hit ): array {
						return array(
							'rule'     => $hit['rule'],
							'severity' => $hit['severity'],
							'field'    => $hit['field'],
							'domain'   => $hit['domain'],
							'count'    => $hit['count'],
							'context'  => $hit['context'],
						);
					},
					$hits
				),
			);

			foreach ( $hits as $hit ) {
				if ( 'info' === $hit['severity'] ) {
					continue;
				}
				$findings[] = Finding::make(
					'content/' . Finding::slug( $hit['rule'] . '-' . $row['type'] . '-' . $row['id'] ),
					$hit['severity'],
					self::title( $hit['rule'], $hit['domain'] ),
					$hit['context'],
					array( 'id' => $row['type'] . ':' . $row['id'] )
				);
			}
		}

		$exhausted = count( $rows ) < $limit;
		$next      = null;
		if ( ! $exhausted ) {
			$next = array(
				's' => $state['s'],
				'i' => $last_id,
			);
		} elseif ( $state['s'] + 1 < count( self::SOURCES ) ) {
			$next = array(
				's' => $state['s'] + 1,
				'i' => 0,
			);
		}

		return array(
			'data'        => array(
				'source'  => $source,
				'scanned' => count( $rows ),
				'items'   => $items,
			),
			'findings'    => $findings,
			'warnings'    => array(),
			'next_cursor' => null === $next ? null : Cursor::encode( self::state_json( $next ) ),
		);
	}

	/**
	 * Reads one batch of rows from a source as texts to analyze.
	 *
	 * @param string $source Source name.
	 * @param int    $after  Last processed id.
	 * @param int    $limit  Batch size.
	 * @return array<int,array<string,mixed>>
	 */
	private function rows( string $source, int $after, int $limit ): array {
		global $wpdb;

		$out = array();

		if ( 'posts' === $source ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb, values prepared.
			$sql = $wpdb->prepare( "SELECT ID, post_type, post_status, post_modified_gmt, post_author, LEFT(post_content, 200000) AS content, LEFT(post_excerpt, 20000) AS excerpt FROM {$wpdb->posts} WHERE ID > %d AND post_status <> 'auto-draft' AND post_type <> 'revision' ORDER BY ID ASC LIMIT %d", $after, $limit );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared -- read-only audit query, prepared above.
			foreach ( (array) $wpdb->get_results( (string) $sql, ARRAY_A ) as $row ) {
				$out[] = array(
					'cursor_id' => $row['ID'],
					'type'      => 'post',
					'id'        => $row['ID'],
					'status'    => $row['post_status'],
					'modified'  => $row['post_modified_gmt'],
					'author'    => $row['post_author'],
					'texts'     => array(
						'content' => $row['content'],
						'excerpt' => $row['excerpt'],
					),
				);
			}
		} elseif ( 'comments' === $source ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb, values prepared.
			$sql = $wpdb->prepare( "SELECT comment_ID, comment_approved, comment_date_gmt, user_id, comment_author_url, LEFT(comment_content, 50000) AS content FROM {$wpdb->comments} WHERE comment_ID > %d ORDER BY comment_ID ASC LIMIT %d", $after, $limit );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared -- read-only audit query, prepared above.
			foreach ( (array) $wpdb->get_results( (string) $sql, ARRAY_A ) as $row ) {
				$out[] = array(
					'cursor_id' => $row['comment_ID'],
					'type'      => 'comment',
					'id'        => $row['comment_ID'],
					'status'    => $row['comment_approved'],
					'modified'  => $row['comment_date_gmt'],
					'author'    => $row['user_id'],
					'texts'     => array(
						'content'    => $row['content'],
						'author_url' => $row['comment_author_url'],
					),
				);
			}
		} elseif ( 'options' === $source ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb, values prepared.
			$sql = $wpdb->prepare( "SELECT option_id, option_name, LEFT(option_value, 200000) AS value FROM {$wpdb->options} WHERE option_id > %d AND (option_name LIKE %s OR option_name LIKE %s) ORDER BY option_id ASC LIMIT %d", $after, $wpdb->esc_like( 'widget_' ) . '%', $wpdb->esc_like( 'theme_mods_' ) . '%', $limit );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared -- read-only audit query, prepared above.
			foreach ( (array) $wpdb->get_results( (string) $sql, ARRAY_A ) as $row ) {
				$out[] = array(
					'cursor_id' => $row['option_id'],
					'type'      => 'option',
					'id'        => $row['option_name'],
					'status'    => '',
					'modified'  => '',
					'author'    => '',
					'texts'     => array( 'value' => $row['value'] ),
				);
			}
		} else {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb, values prepared.
			$sql = $wpdb->prepare( "SELECT meta_id, post_id, meta_key, LEFT(meta_value, 50000) AS value FROM {$wpdb->postmeta} WHERE meta_id > %d AND (meta_value LIKE %s OR meta_value LIKE %s) ORDER BY meta_id ASC LIMIT %d", $after, '%//%', '%<%', $limit );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared -- read-only audit query, prepared above.
			foreach ( (array) $wpdb->get_results( (string) $sql, ARRAY_A ) as $row ) {
				$out[] = array(
					'cursor_id' => $row['meta_id'],
					'type'      => 'meta',
					'id'        => $row['post_id'] . ':' . $row['meta_key'],
					'status'    => '',
					'modified'  => '',
					'author'    => '',
					'texts'     => array( 'value' => $row['value'] ),
				);
			}
		}

		return $out;
	}

	/**
	 * Builds the analyzer for the running site.
	 */
	private static function site_analyzer(): ContentAnalyzer {
		$hosts = array();
		foreach ( array( home_url(), site_url() ) as $url ) {
			$host = wp_parse_url( $url, PHP_URL_HOST );
			if ( is_string( $host ) ) {
				$hosts[] = $host;
			}
		}

		$settings = Settings::all();
		$locale   = strtolower( substr( get_locale(), 0, 2 ) );

		return new ContentAnalyzer( $hosts, $settings['allowed_domains'], $settings['suspicious_words'], ! in_array( $locale, self::NON_LATIN, true ) );
	}

	/**
	 * Human readable title of a rule.
	 *
	 * @param string      $rule   Rule slug.
	 * @param string|null $domain Domain involved.
	 */
	private static function title( string $rule, ?string $domain ): string {
		$subject = null === $domain ? '' : ' (' . $domain . ')';
		$titles  = array(
			'hidden-content'   => 'Hidden block with foreign links or embeds',
			'foreign-script'   => 'Script loaded from a foreign domain',
			'foreign-frame'    => 'Frame or object from a foreign domain',
			'meta-refresh'     => 'Meta refresh redirect to a foreign domain',
			'inline-script'    => 'Inline script in content',
			'spam-link'        => 'Link with spam words',
			'link-farm'        => 'Many links to one foreign domain',
			'foreign-language' => 'Text mostly in a foreign alphabet',
		);

		return ( $titles[ $rule ] ?? 'Suspicious content' ) . $subject;
	}

	/**
	 * Decodes the cursor into source index and last id; anything invalid starts over.
	 *
	 * @param string|null $cursor Cursor.
	 * @return array{s:int,i:int}
	 */
	private function decode( ?string $cursor ): array {
		$decoded = null === $cursor ? null : Cursor::decode( $cursor );
		$state   = null === $decoded ? null : json_decode( $decoded, true );

		if ( ! is_array( $state ) || ! isset( $state['s'], $state['i'] ) ) {
			return array(
				's' => 0,
				'i' => 0,
			);
		}

		return array(
			's' => min( count( self::SOURCES ) - 1, max( 0, (int) $state['s'] ) ),
			'i' => max( 0, (int) $state['i'] ),
		);
	}

	/**
	 * JSON of a cursor state.
	 *
	 * @param array<string,int> $state State.
	 */
	private static function state_json( array $state ): string {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- small internal cursor state.
		return (string) json_encode( $state );
	}
}
