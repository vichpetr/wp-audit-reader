<?php
/**
 * Cron, database and debug log services against a real WordPress.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Envelope;
use WpAuditReader\Services\CronService;
use WpAuditReader\Services\DatabaseService;
use WpAuditReader\Services\DebugLogService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * Integration tests for the cron, database and debug log services.
 */
final class OperationsServicesIntegrationTest extends WP_UnitTestCase {

	use SchemaAssertions;

	/**
	 * Path of the debug log fixture.
	 *
	 * @var string
	 */
	private $log;

	/**
	 * Remembers the log path and makes sure no log is left over.
	 */
	public function set_up(): void {
		parent::set_up();
		$this->log = WP_CONTENT_DIR . '/debug.log';
		if ( file_exists( $this->log ) ) {
			unlink( $this->log );
		}
	}

	/**
	 * Removes the fixture and the scheduled test events.
	 */
	public function tear_down(): void {
		if ( file_exists( $this->log ) ) {
			unlink( $this->log );
		}
		wp_unschedule_hook( 'wpar_test_ghost' );
		wp_unschedule_hook( 'wpar_test_fast' );
		parent::tear_down();
	}

	/**
	 * Wraps a service result the way the ability does.
	 *
	 * @param array<string,mixed> $result Result of run().
	 * @return array<string,mixed>
	 */
	private function envelope( array $result ): array {
		return Envelope::for_site()->build( $result['data'], $result['findings'], $result['warnings'], $result['next_cursor'] );
	}

	/**
	 * Events without a callback and with a short interval are reported, and arguments never leave the site.
	 */
	public function test_cron_reports_events_without_arguments(): void {
		wp_schedule_single_event( time() + 3600, 'wpar_test_ghost', array( 'argument-that-must-stay-private' ) );
		// phpcs:disable WordPress.WP.CronInterval.CronSchedulesInterval -- a deliberately short interval to exercise the finding.
		add_filter(
			'cron_schedules',
			static function ( array $schedules ): array {
				$schedules['every_minute_test'] = array(
					'interval' => 60,
					'display'  => 'Every minute',
				);

				return $schedules;
			}
		);
		wp_schedule_event( time() + 60, 'every_minute_test', 'wpar_test_fast' );
		// phpcs:enable WordPress.WP.CronInterval.CronSchedulesInterval
		add_action( 'wpar_test_fast', '__return_true' );

		$service  = new CronService();
		$response = $this->envelope( $service->run( array() ) );
		$keys     = array_column( $response['findings'], 'finding_key' );

		$this->assert_matches_schema( $response );
		$this->assert_matches_schema( $response['data'], $service->data_schema() );
		$this->assertContains( 'cron/orphaned-hook', $keys );
		$this->assertContains( 'cron/short-interval', $keys );
		$this->assertStringNotContainsString( 'argument-that-must-stay-private', (string) wp_json_encode( $response ) );

		$hooks = array_column( $response['data']['events'], 'hook' );
		$this->assertContains( 'wpar_test_ghost', $hooks );
	}

	/**
	 * The database service returns names and sizes that match its schema.
	 */
	public function test_database_output_matches_schema(): void {
		global $wpdb;

		$service  = new DatabaseService();
		$response = $this->envelope( $service->run( array() ) );

		$this->assert_matches_schema( $response );
		$this->assert_matches_schema( $response['data'], $service->data_schema() );
		$this->assertGreaterThan( 0, $response['data']['table_count'] );
		$this->assertGreaterThan( 0, $response['data']['autoload']['count'] );
		$this->assertNotNull( $response['data']['revisions'] );

		$encoded = (string) wp_json_encode( $response );
		$this->assertStringNotContainsString( (string) get_option( 'admin_email' ), $encoded, 'option values are never returned' );
		$this->assertStringNotContainsString( $wpdb->dbpassword ?? 'no-such-password', $encoded );
	}

	/**
	 * A debug log with a password in a line returns the mask, not the password.
	 */
	public function test_debug_log_is_redacted(): void {
		file_put_contents( $this->log, '[18-Nov-2026 10:00:00 UTC] PHP Warning: connect failed password=hunter2hunter2 in ' . ABSPATH . "wp-content/plugins/x/x.php on line 4\n[18-Nov-2026 10:00:01 UTC] PHP Fatal error: Uncaught Error\n" );

		$service  = new DebugLogService();
		$response = $this->envelope( $service->run( array( 'lines' => 10 ) ) );
		$encoded  = (string) wp_json_encode( $response );

		$this->assert_matches_schema( $response );
		$this->assert_matches_schema( $response['data'], $service->data_schema() );
		$this->assertTrue( $response['data']['exists'] );
		$this->assertCount( 2, $response['data']['lines'] );
		$this->assertStringNotContainsString( 'hunter2hunter2', $encoded );
		$this->assertStringNotContainsString( ABSPATH, $encoded );
		$this->assertContains( 'debug-log/present', array_column( $response['findings'], 'finding_key' ) );
		$this->assertContains( 'debug-log/fatal-errors', array_column( $response['findings'], 'finding_key' ) );
	}

	/**
	 * Without a log the service says so and reports nothing.
	 */
	public function test_missing_debug_log(): void {
		$result = ( new DebugLogService() )->run( array() );

		$this->assertFalse( $result['data']['exists'] );
		$this->assertSame( array(), $result['findings'] );
	}
}
