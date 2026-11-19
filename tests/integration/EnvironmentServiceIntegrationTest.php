<?php
/**
 * Environment service against a real WordPress.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Envelope;
use WpAuditReader\Services\EnvironmentService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * Integration tests for the environment service.
 */
final class EnvironmentServiceIntegrationTest extends WP_UnitTestCase {

	use SchemaAssertions;

	/**
	 * Output and data match their schemas and leak no wp-config secret.
	 */
	public function test_output_matches_schema_and_leaks_nothing(): void {
		$result   = ( new EnvironmentService() )->run( array() );
		$response = Envelope::for_site()->build( $result['data'], $result['findings'], $result['warnings'], $result['next_cursor'] );

		$this->assert_matches_schema( $response );
		$this->assert_matches_schema( $result['data'], 'data/environment.schema.json' );
		$this->assertSame( get_bloginfo( 'version' ), $result['data']['wordpress']['version'] );

		$json = wp_json_encode( $response );
		foreach ( array( 'DB_PASSWORD', 'DB_USER', 'AUTH_KEY', 'NONCE_SALT' ) as $name ) {
			if ( defined( $name ) && strlen( (string) constant( $name ) ) >= 4 ) {
				$this->assertStringNotContainsString( (string) constant( $name ), (string) $json, "$name leaked" );
			}
		}
	}
}
