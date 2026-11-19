<?php
/**
 * Tests for the PSR-4 autoloader.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Autoloader;

/**
 * Autoloader tests.
 */
final class AutoloaderTest extends TestCase {

	/**
	 * Classes of the plugin namespace are resolved from the source directory.
	 */
	public function test_plugin_classes_are_autoloaded(): void {
		Autoloader::register( dirname( __DIR__, 2 ) . '/src' );

		$this->assertTrue( class_exists( 'WpAuditReader\Requirements' ) );
	}

	/**
	 * Foreign classes are left alone.
	 */
	public function test_foreign_classes_are_ignored(): void {
		Autoloader::register( dirname( __DIR__, 2 ) . '/src' );

		$this->assertFalse( class_exists( 'Other\Thing', true ) );
	}
}
