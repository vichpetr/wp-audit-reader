<?php
/**
 * Tests for settings sanitization.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Settings;

/**
 * Settings tests.
 */
final class SettingsTest extends TestCase {

	/**
	 * Access is off by default.
	 */
	public function test_defaults_keep_access_disabled(): void {
		$defaults = Settings::defaults();

		$this->assertFalse( $defaults['enabled'] );
		$this->assertSame( 60, $defaults['rate_limit'] );
		$this->assertSame( $defaults, Settings::sanitize( array() ) );
	}

	/**
	 * Only a truthy value enables access.
	 */
	public function test_enabled_flag(): void {
		$this->assertTrue( Settings::sanitize( array( 'enabled' => '1' ) )['enabled'] );
		$this->assertTrue( Settings::sanitize( array( 'enabled' => true ) )['enabled'] );
		$this->assertFalse( Settings::sanitize( array( 'enabled' => '' ) )['enabled'] );
		$this->assertFalse( Settings::sanitize( array( 'enabled' => 0 ) )['enabled'] );
	}

	/**
	 * The rate limit is clamped to a sane range.
	 */
	public function test_rate_limit_is_clamped(): void {
		$this->assertSame( 1, Settings::sanitize( array( 'rate_limit' => 0 ) )['rate_limit'] );
		$this->assertSame( 1, Settings::sanitize( array( 'rate_limit' => -5 ) )['rate_limit'] );
		$this->assertSame( 600, Settings::sanitize( array( 'rate_limit' => 100000 ) )['rate_limit'] );
		$this->assertSame( 120, Settings::sanitize( array( 'rate_limit' => '120' ) )['rate_limit'] );
	}

	/**
	 * The allowlist keeps only valid, unique entries and accepts a newline separated string.
	 */
	public function test_ip_allowlist_is_validated(): void {
		$out = Settings::sanitize( array( 'ip_allowlist' => "203.0.113.7\n198.51.100.0/24\nnot-an-ip\n203.0.113.7\n\n300.1.1.1" ) );

		$this->assertSame( array( '203.0.113.7', '198.51.100.0/24' ), $out['ip_allowlist'] );
	}

	/**
	 * Extra redaction patterns must be valid regular expressions.
	 */
	public function test_extra_patterns_are_validated(): void {
		$out = Settings::sanitize( array( 'extra_patterns' => array( '~INTERNAL-\d+~', '~(broken~', 5, '' ) ) );

		$this->assertSame( array( '~INTERNAL-\d+~' ), $out['extra_patterns'] );
	}
}
