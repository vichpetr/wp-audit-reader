<?php
/**
 * Tests for the database analysis.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Services\DatabaseService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * DatabaseService analysis tests.
 */
final class DatabaseServiceTest extends TestCase {

	use SchemaAssertions;

	/**
	 * Healthy facts that can be overridden.
	 *
	 * @param array<string,mixed> $override Overrides.
	 * @return array<string,mixed>
	 */
	private function facts( array $override = array() ): array {
		return array_merge(
			array(
				'prefix'             => 'wp_',
				'tables'             => array(
					array(
						'name'  => 'wp_posts',
						'bytes' => 5000000,
						'rows'  => 900,
					),
					array(
						'name'  => 'wp_options',
						'bytes' => 800000,
						'rows'  => 300,
					),
				),
				'revisions'          => 20,
				'transients'         => 30,
				'expired_transients' => 4,
				'autoload_count'     => 250,
				'autoload_bytes'     => 300000,
				'autoload_largest'   => array(
					array(
						'name'  => 'active_plugins',
						'bytes' => 2000,
					),
				),
			),
			$override
		);
	}

	/**
	 * Keys of the findings.
	 *
	 * @param array<string,mixed> $result Result of analyze().
	 * @return string[]
	 */
	private function keys( array $result ): array {
		return array_column( $result['findings'], 'finding_key' );
	}

	/**
	 * A healthy database has no findings, and the data matches the schema.
	 */
	public function test_healthy_database(): void {
		$result = DatabaseService::analyze( $this->facts() );

		$this->assertSame( array(), $result['findings'] );
		$this->assertSame( 5800000, $result['data']['size_bytes'] );
		$this->assertSame( 'wp_posts', $result['data']['largest_tables'][0]['name'] );
		$this->assert_matches_schema( $result['data'], 'data/database.schema.json' );
	}

	/**
	 * Bloat is reported.
	 */
	public function test_bloat_findings(): void {
		$result = DatabaseService::analyze(
			$this->facts(
				array(
					'autoload_bytes'   => 900000,
					'autoload_largest' => array(
						array(
							'name'  => 'huge_option',
							'bytes' => 250000,
						),
					),
					'revisions'        => 6000,
					'transients'       => 7000,
				)
			)
		);

		$this->assertEqualsCanonicalizing( array( 'database/autoload-large', 'database/autoload-option-large', 'database/revisions-many', 'database/transients-many' ), $this->keys( $result ) );
	}

	/**
	 * Tables outside the prefix are listed and reported.
	 */
	public function test_tables_outside_prefix(): void {
		$facts             = $this->facts();
		$facts['tables'][] = array(
			'name'  => 'other_app_users',
			'bytes' => 10,
			'rows'  => 1,
		);
		$result            = DatabaseService::analyze( $facts );

		$this->assertSame( array( 'other_app_users' ), $result['data']['tables_outside_prefix'] );
		$this->assertSame( array( 'database/foreign-tables' ), $this->keys( $result ) );
	}

	/**
	 * When the table statistics are unavailable the rest still works and a warning explains.
	 */
	public function test_unavailable_table_statistics(): void {
		$result = DatabaseService::analyze( $this->facts( array( 'tables' => null ) ) );

		$this->assertNull( $result['data']['size_bytes'] );
		$this->assertNull( $result['data']['table_count'] );
		$this->assertNotEmpty( $result['warnings'] );
		$this->assert_matches_schema( $result['data'], 'data/database.schema.json' );
	}

	/**
	 * Option names and sizes are returned, never values.
	 */
	public function test_output_carries_no_option_values(): void {
		$encoded = (string) json_encode( DatabaseService::analyze( $this->facts() )['data'] );

		$this->assertStringContainsString( 'active_plugins', $encoded );
		$this->assertStringNotContainsString( 'option_value', $encoded );
	}
}
