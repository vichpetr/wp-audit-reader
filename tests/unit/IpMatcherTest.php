<?php
/**
 * Tests for IP allowlist matching.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\IpMatcher;

/**
 * IpMatcher tests.
 */
final class IpMatcherTest extends TestCase {

	/**
	 * Cases: address, entries, expected.
	 *
	 * @return array<string,array{string,string[],bool}>
	 */
	public function cases(): array {
		return array(
			'exact ipv4'            => array( '203.0.113.7', array( '203.0.113.7' ), true ),
			'other ipv4'            => array( '203.0.113.8', array( '203.0.113.7' ), false ),
			'cidr /24 inside'       => array( '198.51.100.200', array( '198.51.100.0/24' ), true ),
			'cidr /24 outside'      => array( '198.51.101.1', array( '198.51.100.0/24' ), false ),
			'cidr /20 partial byte' => array( '10.0.15.255', array( '10.0.0.0/20' ), true ),
			'cidr /20 outside'      => array( '10.0.16.0', array( '10.0.0.0/20' ), false ),
			'cidr /32'              => array( '192.0.2.1', array( '192.0.2.1/32' ), true ),
			'cidr /0 matches all'   => array( '192.0.2.1', array( '0.0.0.0/0' ), true ),
			'exact ipv6'            => array( '2001:db8::1', array( '2001:0db8:0000:0000:0000:0000:0000:0001' ), true ),
			'ipv6 cidr inside'      => array( '2001:db8:abcd::5', array( '2001:db8::/32' ), true ),
			'ipv6 cidr outside'     => array( '2001:db9::1', array( '2001:db8::/32' ), false ),
			'ipv4 vs ipv6 entry'    => array( '203.0.113.7', array( '2001:db8::/32' ), false ),
			'mapped ipv6 client'    => array( '::ffff:203.0.113.7', array( '203.0.113.0/24' ), true ),
			'second entry matches'  => array( '203.0.113.7', array( '10.0.0.1', '203.0.113.0/24' ), true ),
			'empty list'            => array( '203.0.113.7', array(), false ),
			'invalid client'        => array( 'not-an-ip', array( '0.0.0.0/0' ), false ),
			'invalid entry ignored' => array( '203.0.113.7', array( 'garbage', '203.0.113.7/99' ), false ),
		);
	}

	/**
	 * Matching behaves as expected.
	 *
	 * @dataProvider cases
	 *
	 * @param string   $ip       Client address.
	 * @param string[] $entries  Allowlist.
	 * @param bool     $expected Expected result.
	 */
	public function test_matches( string $ip, array $entries, bool $expected ): void {
		$this->assertSame( $expected, IpMatcher::matches( $ip, $entries ) );
	}

	/**
	 * Entry validation.
	 */
	public function test_is_valid_entry(): void {
		$this->assertTrue( IpMatcher::is_valid_entry( '203.0.113.7' ) );
		$this->assertTrue( IpMatcher::is_valid_entry( '203.0.113.0/24' ) );
		$this->assertTrue( IpMatcher::is_valid_entry( '2001:db8::/32' ) );
		$this->assertFalse( IpMatcher::is_valid_entry( '203.0.113.0/33' ) );
		$this->assertFalse( IpMatcher::is_valid_entry( '2001:db8::/129' ) );
		$this->assertFalse( IpMatcher::is_valid_entry( '203.0.113.0/-1' ) );
		$this->assertFalse( IpMatcher::is_valid_entry( 'example.org' ) );
		$this->assertFalse( IpMatcher::is_valid_entry( '' ) );
	}
}
