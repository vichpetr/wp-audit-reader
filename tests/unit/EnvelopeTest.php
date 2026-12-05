<?php
/**
 * Tests for Finding, Cursor, Paginator and Envelope.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Cursor;
use WpAuditReader\Envelope;
use WpAuditReader\Finding;
use WpAuditReader\Paginator;
use WpAuditReader\Redactor;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * Envelope tests.
 */
final class EnvelopeTest extends TestCase {

	use SchemaAssertions;

	/**
	 * Builds an envelope builder for a fake site.
	 */
	private function envelope(): Envelope {
		return new Envelope(
			new Redactor( '/var/www/html' ),
			array(
				'url'            => 'https://example.org',
				'plugin_version' => '0.1.0',
				'wp_version'     => '7.1.5',
			)
		);
	}

	/**
	 * A minimal response matches the schema.
	 */
	public function test_minimal_response_matches_schema(): void {
		$response = $this->envelope()->build( array( 'ok' => true ), array(), array(), null, 1700000000 );

		$this->assert_matches_schema( $response );
		$this->assertSame( '1.0', $response['schema_version'] );
		$this->assertSame( '2023-11-14T22:13:20Z', $response['generated_at'] );
		$this->assertFalse( $response['truncated'] );
		$this->assertNull( $response['next_cursor'] );
	}

	/**
	 * Findings, warnings and cursor appear in the response and still match the schema.
	 */
	public function test_full_response_matches_schema(): void {
		$finding  = Finding::make( 'plugins/outdated-hello-dolly', Finding::WARN, 'Plugin is outdated', 'version 1.0', array( 'path' => 'wp-content/plugins/hello.php' ) );
		$response = $this->envelope()->build( array( 'items' => array( 1, 2 ) ), array( $finding ), array( 'cannot_verify' ), Cursor::encode( '2' ) );

		$this->assert_matches_schema( $response );
		$this->assertTrue( $response['truncated'] );
		$this->assertSame( array( $finding ), $response['findings'] );
	}

	/**
	 * Empty data is allowed.
	 */
	public function test_empty_data_matches_schema(): void {
		$this->assert_matches_schema( $this->envelope()->build( array() ) );
	}

	/**
	 * A response that violates the schema is detected by the helper.
	 */
	public function test_schema_helper_rejects_bad_output(): void {
		$response                = $this->envelope()->build( array() );
		$response['findings']    = array(
			array(
				'finding_key'   => 'Bad Key',
				'severity_hint' => 'severe',
				'title'         => 't',
				'evidence'      => '',
			),
		);
		$response['extra_field'] = 1;

		$this->expectException( \PHPUnit\Framework\AssertionFailedError::class );
		$this->assert_matches_schema( $response );
	}

	/**
	 * Everything in the envelope passes through the Redactor.
	 */
	public function test_output_is_redacted(): void {
		$finding  = Finding::make( 'secrets/leak', Finding::CRITICAL, 'Found /var/www/html/wp-config.php', 'password=Sup3rS3cretPw' );
		$response = $this->envelope()->build(
			array(
				'path'        => '/var/www/html/wp-content/a.php',
				'db_password' => 'hunter2',
			),
			array( $finding )
		);

		$this->assertSame( 'wp-content/a.php', $response['data']['path'] );
		$this->assertSame( Redactor::MASK, $response['data']['db_password'] );
		$this->assertStringNotContainsString( 'Sup3rS3cretPw', $response['findings'][0]['evidence'] );
		$this->assertSame( 'Found wp-config.php', $response['findings'][0]['title'] );
		$this->assert_matches_schema( $response );
	}

	/**
	 * A known secret that happens to occur in a finding key does not rewrite the key.
	 */
	public function test_finding_key_survives_known_secret_literal(): void {
		$envelope = new Envelope(
			new Redactor( '/var/www/html', array( 'rootuser' ) ),
			array(
				'url'            => 'https://example.org',
				'plugin_version' => '0.1.0',
				'wp_version'     => '7.1.5',
			)
		);

		$finding  = Finding::make( 'files/world-writable-record-rootuser.php', Finding::WARN, 'Writable rootuser.php', 'rootuser.php' );
		$response = $envelope->build( array(), array( $finding ) );

		$this->assertSame( 'files/world-writable-record-rootuser.php', $response['findings'][0]['finding_key'] );
		$this->assertStringNotContainsString( 'rootuser', $response['findings'][0]['title'] );
		$this->assert_matches_schema( $response );
	}

	/**
	 * An oversized response is cut down, flagged and still valid.
	 */
	public function test_oversized_response_is_truncated(): void {
		$findings = array();
		for ( $i = 0; $i < 4000; $i++ ) {
			$findings[] = Finding::make( 'content/hit-' . $i, Finding::INFO, str_repeat( 'x', 150 ), str_repeat( 'y', 150 ) );
		}

		$response = $this->envelope()->build( array( 'n' => 1 ), $findings );

		$this->assertTrue( $response['truncated'] );
		$this->assertContains( 'output_size_limit', $response['warnings'] );
		$this->assertLessThan( count( $findings ), count( $response['findings'] ) );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- tests run without WordPress loaded.
		$this->assertLessThanOrEqual( Envelope::MAX_BYTES, strlen( (string) json_encode( $response ) ) );
		$this->assert_matches_schema( $response );
	}

	/**
	 * When findings have to be cut, a critical one survives even if it comes last.
	 */
	public function test_truncation_keeps_the_most_severe_findings(): void {
		$findings = array();
		for ( $i = 0; $i < 4000; $i++ ) {
			$findings[] = Finding::make( 'content/hit-' . $i, Finding::WARN, str_repeat( 'x', 150 ), str_repeat( 'y', 150 ) );
		}
		$findings[] = Finding::make( 'content/critical', Finding::CRITICAL, 'c' );

		$response = $this->envelope()->build( array( 'n' => 1 ), $findings );

		$this->assertSame( 'content/critical', $response['findings'][0]['finding_key'] );
		$this->assertSame( 'content/hit-0', $response['findings'][1]['finding_key'] );
	}

	/**
	 * Data that alone exceeds the limit is dropped.
	 */
	public function test_oversized_data_is_dropped(): void {
		$response = $this->envelope()->build( array( 'blob' => array_fill( 0, 20000, str_repeat( 'z', 50 ) ) ) );

		$this->assertSame( array(), $response['data'] );
		$this->assertTrue( $response['truncated'] );
	}

	/**
	 * Finding keys and severities are validated.
	 */
	public function test_finding_validation(): void {
		$this->assertSame( 'info', Finding::make( 'core/checksum', 'info', 't' )['severity_hint'] );

		foreach ( array( 'nokey', 'Mod/Slug', 'a/b/c', 'a/', '/b', 'mod/sl ug' ) as $bad ) {
			try {
				Finding::make( $bad, 'info', 't' );
				$this->fail( "Key $bad must be rejected" );
			} catch ( InvalidArgumentException $e ) {
				$this->assertStringContainsString( 'finding_key', $e->getMessage() );
			}
		}

		$this->expectException( InvalidArgumentException::class );
		Finding::make( 'a/b', 'severe', 't' );
	}

	/**
	 * Evidence is shortened and locators are restricted.
	 */
	public function test_finding_evidence_and_locator(): void {
		$finding = Finding::make( 'a/b', 'warn', 't', str_repeat( 'e', 500 ), array( 'id' => '42' ) );

		$this->assertSame( Finding::MAX_EVIDENCE, strlen( $finding['evidence'] ) );
		$this->assertSame( '42', $finding['id'] );

		$this->expectException( InvalidArgumentException::class );
		Finding::make( 'a/b', 'warn', 't', '', array( 'secret' => 'x' ) );
	}

	/**
	 * Different texts never share a slug, and a text always gets the same one.
	 */
	public function test_slug_is_unique_and_stable(): void {
		$dir   = 'wp-content/plugins/contact-form-7/vendor/rocklobsterinc/form-data-tree/src/';
		$long  = str_repeat( 'a', 81 );
		$texts = array(
			$dir . 'class-form-data-tree.php',
			$dir . 'class-form-data-tree-interface.php',
			$long,
			$long . 'b',
			substr( $long, 0, 80 ),
			'dir/file.php',
			'dir-file.php',
			'Dir/File.php',
			'dir/File.php',
			'dir file.php',
			'dir//file.php',
			'.htaccess',
			'htaccess',
			'###',
			'***',
			'item',
			'',
		);
		// A file name equal to the hashed slug of another path must not collide with it.
		$texts[] = Finding::slug( 'dir/file.php' );

		$slugs = array_map( array( Finding::class, 'slug' ), $texts );

		$this->assertSame( $slugs, array_values( array_unique( $slugs ) ) );
		$this->assertSame( $slugs, array_map( array( Finding::class, 'slug' ), $texts ) );
		foreach ( $slugs as $slug ) {
			$this->assertMatchesRegularExpression( '~^[a-z0-9._-]{1,80}$~', $slug );
		}
		$this->assertStringStartsWith( 'wp-content-plugins-contact-form-7-vendor-', $slugs[0] );
		// Pinned: tickets are matched by key across runs and releases.
		$this->assertSame( 'dir-file.php--' . substr( hash( 'sha256', 'dir/file.php' ), 0, 12 ), Finding::slug( 'dir/file.php' ) );
	}

	/**
	 * Slugs are safe keys.
	 */
	public function test_slug(): void {
		$this->assertMatchesRegularExpression( '~^hello-dolly--[0-9a-f]{12}$~', Finding::slug( 'Hello Dolly' ) );
		$this->assertSame( 'wp_cron.hook-1', Finding::slug( 'wp_cron.hook-1' ) );
		$this->assertMatchesRegularExpression( '~^item--[0-9a-f]{12}$~', Finding::slug( '###' ) );
		$this->assertSame( 1, preg_match( '~^[a-z0-9._-]+$~', Finding::slug( 'Žluťoučký kůň/..\\x' ) ) );
	}

	/**
	 * Cursors round trip and reject garbage.
	 */
	public function test_cursor_round_trip(): void {
		foreach ( array( '0', '1500', 'wp-content/plugins/a b/c.php', 'ünï/cødé.php' ) as $position ) {
			$this->assertSame( $position, Cursor::decode( Cursor::encode( $position ) ) );
		}

		$this->assertMatchesRegularExpression( '~^[A-Za-z0-9_-]+$~', Cursor::encode( 'a/b?c=d+e' ) );
		$this->assertNull( Cursor::decode( '' ) );
		$this->assertNull( Cursor::decode( 'not base64!' ) );
		$this->assertNull( Cursor::decode( str_repeat( 'A', 2000 ) ) );
		$this->assertNull( Cursor::decode( Cursor::encode( "a\0b" ) ) );
	}

	/**
	 * Pagination covers all items without duplicates and flags truncation.
	 */
	public function test_paginator_walks_all_items(): void {
		$items  = range( 1, 25 );
		$seen   = array();
		$cursor = null;

		do {
			$page   = Paginator::page( $items, $cursor, 10 );
			$seen   = array_merge( $seen, $page['items'] );
			$cursor = $page['next_cursor'];
		} while ( $page['truncated'] );

		$this->assertSame( $items, $seen );
		$this->assertNull( $cursor );
	}

	/**
	 * Limits are clamped and bad cursors restart.
	 */
	public function test_paginator_limits_and_bad_cursor(): void {
		$items = range( 1, 1000 );

		$this->assertCount( Paginator::MAX_LIMIT, Paginator::page( $items, null, 99999 )['items'] );
		$this->assertCount( 1, Paginator::page( $items, null, 0 )['items'] );
		$this->assertCount( Paginator::DEFAULT_LIMIT, Paginator::page( $items )['items'] );
		$this->assertSame( 1, Paginator::page( $items, 'garbage!!', 2 )['items'][0] );
		$this->assertSame( array(), Paginator::page( $items, Cursor::encode( '5000' ), 10 )['items'] );
		$this->assertFalse( Paginator::page( array( 1, 2 ), null, 10 )['truncated'] );
	}
}
