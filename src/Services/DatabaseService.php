<?php
/**
 * Database size and bloat audit.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Services;

use WpAuditReader\Finding;

/**
 * Reports table sizes, tables outside the WordPress prefix, revision and transient counts and the size of autoloaded
 * options. Runs SELECT statements only and returns names and sizes, never option values or row content.
 */
final class DatabaseService implements Service {

	public const AUTOLOAD_WARN_BYTES = 800000;
	public const OPTION_WARN_BYTES   = 100000;
	public const REVISIONS_INFO      = 5000;
	public const TRANSIENTS_INFO     = 5000;

	private const LARGEST     = 10;
	private const MAX_FOREIGN = 20;

	/**
	 * {@inheritDoc}
	 */
	public function name(): string {
		return 'database';
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return 'Returns database size, the ten largest tables, tables outside the WordPress prefix, the number of post revisions and transients (and how many transients expired), the total size of autoloaded options and the ten largest autoloaded options by name and size only. Findings: oversized autoload, a single huge option, many revisions or transients, foreign tables. Never returns option values or row content and never changes anything.';
	}

	/**
	 * {@inheritDoc}
	 */
	public function input_schema(): array {
		return array(
			'type'                 => 'object',
			'properties'           => array(),
			'additionalProperties' => false,
		);
	}

	/**
	 * {@inheritDoc}
	 */
	public function data_schema(): string {
		return 'data/database.schema.json';
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param array<string,mixed> $input Unused.
	 */
	public function run( array $input ): array {
		unset( $input );
		$facts  = $this->collect();
		$result = self::analyze( $facts );

		return array(
			'data'        => $result['data'],
			'findings'    => $result['findings'],
			'warnings'    => $result['warnings'],
			'next_cursor' => null,
		);
	}

	/**
	 * Gathers facts with read-only queries.
	 *
	 * @return array{prefix:string,tables:?array<int,array{name:string,bytes:int,rows:int}>,revisions:?int,transients:?int,expired_transients:?int,autoload_count:?int,autoload_bytes:?int,autoload_largest:array<int,array{name:string,bytes:int}>}
	 */
	public function collect(): array {
		global $wpdb;

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- read-only statistics; table names come from $wpdb.
		$tables_raw = $wpdb->get_results( 'SELECT TABLE_NAME AS name, (DATA_LENGTH + INDEX_LENGTH) AS bytes, TABLE_ROWS AS row_count FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()', ARRAY_A );
		$tables     = null;

		if ( is_array( $tables_raw ) ) {
			$tables = array();
			foreach ( $tables_raw as $row ) {
				$tables[] = array(
					'name'  => (string) $row['name'],
					'bytes' => (int) $row['bytes'],
					'rows'  => (int) $row['row_count'],
				);
			}
		}

		$revisions  = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type = %s", 'revision' ) );
		$transients = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s AND option_name NOT LIKE %s", $wpdb->esc_like( '_transient_' ) . '%', $wpdb->esc_like( '_transient_timeout_' ) . '%' ) );
		$expired    = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s AND CAST(option_value AS UNSIGNED) < %d", $wpdb->esc_like( '_transient_timeout_' ) . '%', time() ) );

		$values       = function_exists( 'wp_autoload_values_to_autoload' ) ? wp_autoload_values_to_autoload() : array( 'yes' );
		$placeholders = implode( ',', array_fill( 0, count( $values ), '%s' ) );
		$totals       = $wpdb->get_row( $wpdb->prepare( "SELECT COUNT(*) AS option_count, COALESCE(SUM(LENGTH(option_value)), 0) AS total_bytes FROM {$wpdb->options} WHERE autoload IN ($placeholders)", $values ), ARRAY_A );
		$largest      = $wpdb->get_results( $wpdb->prepare( "SELECT option_name AS name, LENGTH(option_value) AS bytes FROM {$wpdb->options} WHERE autoload IN ($placeholders) ORDER BY bytes DESC LIMIT %d", array_merge( $values, array( self::LARGEST ) ) ), ARRAY_A );
		// phpcs:enable

		$top = array();
		foreach ( is_array( $largest ) ? $largest : array() as $row ) {
			$top[] = array(
				'name'  => (string) $row['name'],
				'bytes' => (int) $row['bytes'],
			);
		}

		return array(
			'prefix'             => (string) $wpdb->base_prefix,
			'tables'             => $tables,
			'revisions'          => null === $revisions ? null : (int) $revisions,
			'transients'         => null === $transients ? null : (int) $transients,
			'expired_transients' => null === $expired ? null : (int) $expired,
			'autoload_count'     => is_array( $totals ) ? (int) $totals['option_count'] : null,
			'autoload_bytes'     => is_array( $totals ) ? (int) $totals['total_bytes'] : null,
			'autoload_largest'   => $top,
		);
	}

	/**
	 * Turns facts into data and findings.
	 *
	 * @param array<string,mixed> $facts Facts from collect().
	 * @return array{data:array<string,mixed>,findings:array<int,array<string,string>>,warnings:string[]}
	 */
	public static function analyze( array $facts ): array {
		$findings = array();
		$warnings = array();
		$tables   = $facts['tables'];
		$prefix   = (string) $facts['prefix'];

		$size        = null;
		$table_count = null;
		$largest     = array();
		$foreign     = array();

		if ( is_array( $tables ) ) {
			$size        = array_sum( array_column( $tables, 'bytes' ) );
			$table_count = count( $tables );

			usort(
				$tables,
				static function ( array $a, array $b ): int {
					return $b['bytes'] <=> $a['bytes'];
				}
			);
			$largest = array_slice( $tables, 0, self::LARGEST );

			foreach ( $tables as $table ) {
				if ( 0 !== strpos( $table['name'], $prefix ) ) {
					$foreign[] = $table['name'];
				}
			}
			sort( $foreign );

			if ( array() !== $foreign ) {
				$findings[] = Finding::make( 'database/foreign-tables', Finding::INFO, 'The database holds tables that do not start with the WordPress prefix', count( $foreign ) . ': ' . implode( ', ', array_slice( $foreign, 0, 5 ) ) );
			}
		} else {
			$warnings[] = 'Table sizes are not available to the database user.';
		}

		$autoload = $facts['autoload_bytes'];
		if ( is_int( $autoload ) && $autoload >= self::AUTOLOAD_WARN_BYTES ) {
			$findings[] = Finding::make( 'database/autoload-large', Finding::WARN, 'Autoloaded options are large and are read on every request', $autoload . ' bytes in ' . (int) $facts['autoload_count'] . ' options' );
		}

		foreach ( $facts['autoload_largest'] as $option ) {
			if ( $option['bytes'] >= self::OPTION_WARN_BYTES ) {
				$findings[] = Finding::make( 'database/autoload-option-large', Finding::WARN, 'A single autoloaded option is very large', $option['name'] . ' ' . $option['bytes'] . ' bytes', array( 'id' => Finding::slug( $option['name'] ) ) );
			}
		}

		if ( is_int( $facts['revisions'] ) && $facts['revisions'] >= self::REVISIONS_INFO ) {
			$findings[] = Finding::make( 'database/revisions-many', Finding::INFO, 'Many post revisions are stored', (string) $facts['revisions'] );
		}

		if ( is_int( $facts['transients'] ) && $facts['transients'] >= self::TRANSIENTS_INFO ) {
			$findings[] = Finding::make( 'database/transients-many', Finding::INFO, 'Many transients are stored in the options table', $facts['transients'] . ' (' . (int) $facts['expired_transients'] . ' expired)' );
		}

		return array(
			'data'     => array(
				'size_bytes'            => $size,
				'table_count'           => $table_count,
				'largest_tables'        => $largest,
				'tables_outside_prefix' => array_slice( $foreign, 0, self::MAX_FOREIGN ),
				'revisions'             => $facts['revisions'],
				'transients'            => array(
					'total'   => $facts['transients'],
					'expired' => $facts['expired_transients'],
				),
				'autoload'              => array(
					'count'   => $facts['autoload_count'],
					'bytes'   => $facts['autoload_bytes'],
					'largest' => $facts['autoload_largest'],
				),
			),
			'findings' => $findings,
			'warnings' => $warnings,
		);
	}
}
