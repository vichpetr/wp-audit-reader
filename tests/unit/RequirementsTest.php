<?php
/**
 * Tests for version and component requirement checks.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Requirements;

/**
 * Requirements tests.
 */
final class RequirementsTest extends TestCase {

	/**
	 * Supported versions pass.
	 */
	public function test_supported_versions_have_no_blocking_problem(): void {
		$this->assertSame( array(), Requirements::blocking( '8.2.0', '6.9' ) );
		$this->assertSame( array(), Requirements::blocking( '7.4.0', '7.1.5' ) );
	}

	/**
	 * Old PHP and WordPress are reported separately.
	 */
	public function test_old_versions_are_blocking(): void {
		$this->assertSame( array( Requirements::PHP_TOO_OLD ), Requirements::blocking( '7.3.9', '6.9' ) );
		$this->assertSame( array( Requirements::WP_TOO_OLD ), Requirements::blocking( '8.2.0', '6.8.3' ) );
		$this->assertSame(
			array( Requirements::PHP_TOO_OLD, Requirements::WP_TOO_OLD ),
			Requirements::blocking( '5.6.0', '5.0' )
		);
	}

	/**
	 * A pre-release of the minimum version is accepted.
	 */
	public function test_prerelease_of_minimum_wordpress_is_accepted(): void {
		$this->assertSame( array(), Requirements::blocking( '8.2.0', '6.9-beta1' ) );
		$this->assertSame( array( Requirements::WP_TOO_OLD ), Requirements::blocking( '8.2.0', '6.8-RC2' ) );
	}

	/**
	 * Missing components are listed.
	 */
	public function test_missing_components(): void {
		$this->assertSame( array(), Requirements::missing_components( true, true ) );
		$this->assertSame( array( Requirements::NO_ABILITIES ), Requirements::missing_components( false, true ) );
		$this->assertSame( array( Requirements::NO_MCP_ADAPTER ), Requirements::missing_components( true, false ) );
	}
}
