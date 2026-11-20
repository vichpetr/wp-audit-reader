<?php
/**
 * Tests for the WP-Cron analysis.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Services\CronService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * CronService analysis tests.
 */
final class CronServiceTest extends TestCase {

	use SchemaAssertions;

	private const NOW = 1795000000;

	/**
	 * An event.
	 *
	 * @param string              $hook     Hook.
	 * @param array<string,mixed> $override Overrides.
	 * @return array<string,mixed>
	 */
	private function event( string $hook, array $override = array() ): array {
		return array_merge(
			array(
				'hook'     => $hook,
				'next_run' => self::NOW + 600,
				'schedule' => 'hourly',
				'interval' => 3600,
				'args'     => 0,
				'source'   => 'registered',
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
	 * Healthy schedules produce no findings and match the schema.
	 */
	public function test_healthy_schedule(): void {
		$result = CronService::analyze(
			array(
				'cron_disabled' => false,
				'events'        => array( $this->event( 'wp_version_check', array( 'source' => 'core' ) ), $this->event( 'my_plugin_sync' ) ),
			),
			self::NOW
		);

		$this->assertSame( array(), $result['findings'] );
		$this->assertSame( 2, $result['data']['total_events'] );
		$this->assertSame( 2, $result['data']['recurring'] );
		$this->assert_matches_schema( $result['data'], 'data/cron.schema.json' );
	}

	/**
	 * Orphaned hooks, short intervals, overdue events and a disabled scheduler are reported.
	 */
	public function test_findings(): void {
		$result = CronService::analyze(
			array(
				'cron_disabled' => true,
				'events'        => array(
					$this->event( 'ghost_hook', array( 'source' => 'none' ) ),
					$this->event(
						'every_minute',
						array(
							'interval' => 60,
							'schedule' => 'minutely',
						)
					),
					$this->event( 'late', array( 'next_run' => self::NOW - 7200 ) ),
				),
			),
			self::NOW
		);

		$this->assertEqualsCanonicalizing( array( 'cron/orphaned-hook', 'cron/short-interval', 'cron/overdue', 'cron/wp-cron-disabled' ), $this->keys( $result ) );
		$this->assertSame( 1, $result['data']['overdue'] );
		$this->assertSame( 1, $result['data']['orphaned'] );
	}

	/**
	 * Single events have no interval and are not short-interval findings.
	 */
	public function test_single_events(): void {
		$result = CronService::analyze(
			array(
				'cron_disabled' => false,
				'events'        => array(
					$this->event(
						'once',
						array(
							'schedule' => '',
							'interval' => null,
						)
					),
				),
			),
			self::NOW
		);

		$this->assertSame( array(), $result['findings'] );
		$this->assertSame( 'single', $result['data']['events'][0]['schedule'] );
		$this->assertNull( $result['data']['events'][0]['interval_seconds'] );
		$this->assertSame( 0, $result['data']['recurring'] );
	}

	/**
	 * Events are ordered by next run, paged by cursor, and findings appear on the first page only.
	 */
	public function test_pagination(): void {
		$events = array();
		for ( $i = 0; $i < 5; $i++ ) {
			$events[] = $this->event(
				'hook_' . $i,
				array(
					'next_run' => self::NOW + ( 5 - $i ) * 100,
					'source'   => 'none',
				)
			);
		}
		$facts = array(
			'cron_disabled' => false,
			'events'        => $events,
		);

		$first = CronService::analyze( $facts, self::NOW, null, 2 );
		$this->assertSame( array( 'hook_4', 'hook_3' ), array_column( $first['data']['events'], 'hook' ) );
		$this->assertNotNull( $first['next_cursor'] );
		$this->assertTrue( $first['data']['truncated'] );
		$this->assertNotEmpty( $first['findings'] );

		$second = CronService::analyze( $facts, self::NOW, $first['next_cursor'], 2 );
		$this->assertSame( array( 'hook_2', 'hook_1' ), array_column( $second['data']['events'], 'hook' ) );
		$this->assertSame( array(), $second['findings'] );
	}

	/**
	 * The number of per-event findings is capped.
	 */
	public function test_findings_are_capped(): void {
		$events = array();
		for ( $i = 0; $i < 100; $i++ ) {
			$events[] = $this->event( 'orphan_' . $i, array( 'source' => 'none' ) );
		}

		$result = CronService::analyze(
			array(
				'cron_disabled' => false,
				'events'        => $events,
			),
			self::NOW
		);

		$this->assertCount( CronService::MAX_FINDINGS, $result['findings'] );
		$this->assertSame( 100, $result['data']['orphaned'] );
	}
}
