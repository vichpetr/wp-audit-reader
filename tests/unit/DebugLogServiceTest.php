<?php
/**
 * Tests for the debug log analysis.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Redactor;
use WpAuditReader\SafeFs;
use WpAuditReader\Services\DebugLogService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * DebugLogService analysis tests.
 */
final class DebugLogServiceTest extends TestCase {

	use SchemaAssertions;

	/**
	 * Facts of an existing log.
	 *
	 * @param string              $text     Tail of the log.
	 * @param array<string,mixed> $override Overrides.
	 * @return array<string,mixed>
	 */
	private function facts( string $text, array $override = array() ): array {
		return array_merge(
			array(
				'path'      => 'wp-content/debug.log',
				'status'    => SafeFs::OK,
				'text'      => $text,
				'size'      => strlen( $text ),
				'modified'  => 1795000000,
				'truncated' => false,
			),
			$override
		);
	}

	/**
	 * Redactor rooted at a fake WordPress directory.
	 */
	private function redactor(): Redactor {
		return new Redactor( '/var/www/html' );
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
	 * A password, a hash and an absolute path in a log line never come back.
	 */
	public function test_secrets_and_paths_are_masked(): void {
		$text = "[18-Nov-2026 10:00:00 UTC] PHP Warning: login failed password=hunter2hunter2 in /var/www/html/wp-content/plugins/x/x.php on line 4\n"
			. "[18-Nov-2026 10:00:01 UTC] hash \$P\$B7yPzTQe1xX9oR8dWjFZk0aU2cE3gH1\n";

		$result  = DebugLogService::analyze( $this->facts( $text ), 50, $this->redactor() );
		$encoded = (string) json_encode( $result );

		$this->assertStringNotContainsString( 'hunter2hunter2', $encoded );
		$this->assertStringNotContainsString( '$P$B7yPzTQe', $encoded );
		$this->assertStringNotContainsString( '/var/www/html/', $encoded );
		$this->assertCount( 2, $result['data']['lines'] );
		$this->assert_matches_schema( $result['data'], 'data/debug-log.schema.json' );
	}

	/**
	 * Only the last lines are returned, and a partial first line of a truncated tail is dropped.
	 */
	public function test_tail_lines(): void {
		$text   = "partial line\nl1\nl2\nl3\nl4\n";
		$result = DebugLogService::analyze( $this->facts( $text, array( 'truncated' => true ) ), 2, $this->redactor() );

		$this->assertSame( array( 'l3', 'l4' ), $result['data']['lines'] );
		$this->assertTrue( $result['data']['lines_truncated'] );

		$all = DebugLogService::analyze( $this->facts( $text, array( 'truncated' => true ) ), 50, $this->redactor() );
		$this->assertNotContains( 'partial line', $all['data']['lines'] );
	}

	/**
	 * Very long lines are cut.
	 */
	public function test_long_lines_are_cut(): void {
		$result = DebugLogService::analyze( $this->facts( str_repeat( 'a', 5000 ) . "\n" ), 50, $this->redactor() );

		$this->assertLessThanOrEqual( 300, strlen( $result['data']['lines'][0] ) );
	}

	/**
	 * A present log is a finding, a large one and fatal errors add more.
	 */
	public function test_findings(): void {
		$plain = DebugLogService::analyze( $this->facts( "ok\n" ), 50, $this->redactor() );
		$this->assertSame( array( 'debug-log/present' ), $this->keys( $plain ) );

		$bad = DebugLogService::analyze( $this->facts( "PHP Fatal error: x\nUncaught Error: y\n", array( 'size' => 20000000 ) ), 50, $this->redactor() );
		$this->assertEqualsCanonicalizing( array( 'debug-log/present', 'debug-log/large', 'debug-log/fatal-errors' ), $this->keys( $bad ) );
		$this->assertSame( 2, $bad['data']['fatal_errors'] );
	}

	/**
	 * A missing log is not a finding; an unreadable one is a warning, not a finding.
	 */
	public function test_missing_and_unreadable_logs(): void {
		$missing = DebugLogService::analyze( $this->facts( '', array( 'status' => SafeFs::NOT_FOUND ) ), 50, $this->redactor() );
		$this->assertFalse( $missing['data']['exists'] );
		$this->assertSame( array(), $missing['findings'] );
		$this->assertSame( array(), $missing['warnings'] );
		$this->assert_matches_schema( $missing['data'], 'data/debug-log.schema.json' );

		$unreadable = DebugLogService::analyze( $this->facts( '', array( 'status' => SafeFs::UNREADABLE ) ), 50, $this->redactor() );
		$this->assertNotEmpty( $unreadable['warnings'] );
		$this->assertSame( array(), $unreadable['findings'] );

		$outside = DebugLogService::analyze(
			$this->facts(
				'',
				array(
					'status' => SafeFs::OUTSIDE_ROOT,
					'path'   => null,
				)
			),
			50,
			$this->redactor()
		);
		$this->assertFalse( $outside['data']['exists'] );
		$this->assertSame( array(), $outside['warnings'] );
	}

	/**
	 * An empty log exists, has no lines and still counts as present.
	 */
	public function test_empty_log(): void {
		$result = DebugLogService::analyze( $this->facts( '', array( 'size' => 0 ) ), 50, $this->redactor() );

		$this->assertTrue( $result['data']['exists'] );
		$this->assertSame( array(), $result['data']['lines'] );
	}
}
