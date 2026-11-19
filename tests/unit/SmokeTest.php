<?php
/**
 * Smoke test proving the test runner is wired up.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;

/**
 * Smoke test.
 */
final class SmokeTest extends TestCase {

	/**
	 * The plugin entry file declares the expected text domain.
	 */
	public function test_plugin_header_declares_text_domain(): void {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file.
		$source = (string) file_get_contents( dirname( __DIR__, 2 ) . '/wp-audit-reader.php' );

		$this->assertStringContainsString( 'Text Domain:       wp-audit-reader', $source );
	}
}
