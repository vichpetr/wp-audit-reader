<?php
/**
 * Large sites must neither exhaust time nor memory.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Envelope;
use WpAuditReader\Services\ContentScanService;

/**
 * Limits tests.
 */
final class LimitsTest extends WP_UnitTestCase {

	/**
	 * Ten thousand posts are scanned in batches within a bounded time and memory.
	 */
	public function test_ten_thousand_posts(): void {
		global $wpdb;

		// phpcs:disable WordPress.DB -- bulk fixture insert.
		$digits = '(SELECT 0 AS d UNION SELECT 1 UNION SELECT 2 UNION SELECT 3 UNION SELECT 4 UNION SELECT 5 UNION SELECT 6 UNION SELECT 7 UNION SELECT 8 UNION SELECT 9)';
		$wpdb->query(
			"INSERT INTO {$wpdb->posts} (post_author, post_date, post_date_gmt, post_content, post_title, post_excerpt, post_status, comment_status, ping_status, post_name, post_modified, post_modified_gmt, post_type, to_ping, pinged, post_content_filtered)
			SELECT 1, NOW(), NOW(), CONCAT('Paragraph ', n, ' with <a href=\"/kontakt\">a link</a> and some ordinary text.'), CONCAT('Post ', n), '', 'publish', 'closed', 'closed', CONCAT('post-', n), NOW(), NOW(), 'post', '', '', ''
			FROM (SELECT a.d + b.d * 10 + c.d * 100 + e.d * 1000 + 1 AS n FROM {$digits} a, {$digits} b, {$digits} c, {$digits} e) numbers"
		);
		$count = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_name LIKE 'post-%'" );
		// phpcs:enable

		$this->assertGreaterThanOrEqual( 10000, $count );

		$service = new ContentScanService();
		$started = microtime( true );
		$memory  = memory_get_peak_usage( true );
		$cursor  = null;
		$calls   = 0;
		$scanned = 0;

		do {
			$input = array( 'batch' => 500 );
			if ( null !== $cursor ) {
				$input['cursor'] = $cursor;
			}
			$result   = $service->run( $input );
			$response = Envelope::for_site()->build( $result['data'], $result['findings'], $result['warnings'], $result['next_cursor'] );
			$scanned += $result['data']['scanned'];
			$cursor   = $result['next_cursor'];
			++$calls;

			$this->assertLessThanOrEqual( Envelope::MAX_BYTES, strlen( (string) wp_json_encode( $response ) ) );
		} while ( null !== $cursor && $calls < 200 );

		$this->assertGreaterThanOrEqual( 10000, $scanned );
		$this->assertLessThan( 90, microtime( true ) - $started, 'The scan must finish in bounded time' );
		$this->assertLessThan( 96 * 1024 * 1024, memory_get_peak_usage( true ) - $memory, 'Memory growth must stay bounded' );
	}
}
