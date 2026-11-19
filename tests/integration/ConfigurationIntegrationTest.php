<?php
/**
 * Configuration service against a real WordPress.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Envelope;
use WpAuditReader\Services\ConfigurationService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * Integration tests for the configuration service.
 */
final class ConfigurationIntegrationTest extends WP_UnitTestCase {

	use SchemaAssertions;

	/**
	 * Runs the service and validates the output.
	 *
	 * @return array{data:array<string,mixed>,findings:array<int,array<string,string>>}
	 */
	private function run_service(): array {
		$result = ( new ConfigurationService() )->run( array() );

		$this->assert_matches_schema( $result['data'], 'data/configuration.schema.json' );
		$this->assert_matches_schema( Envelope::for_site()->build( $result['data'], $result['findings'], $result['warnings'], $result['next_cursor'] ) );

		return $result;
	}

	/**
	 * Output is valid, REST namespaces are listed and wp-config.php content is never returned.
	 */
	public function test_output_and_no_wp_config_content(): void {
		$result = $this->run_service();
		$json   = (string) wp_json_encode( $result );

		$this->assertContains( 'wp/v2', $result['data']['rest']['namespaces'] );
		$this->assertNotEmpty( $result['data']['site_health'] );
		$this->assertStringNotContainsString( 'DB_PASSWORD', $json );
		$this->assertStringNotContainsString( '<?php', $json );
	}

	/**
	 * A readme.html in the root is reported, and gone once removed.
	 */
	public function test_readme_html_presence(): void {
		$file   = ABSPATH . 'readme.html';
		$backup = ABSPATH . 'readme.html.wpar-test';
		$exists = file_exists( $file );

		if ( ! $exists ) {
			file_put_contents( $file, '<html></html>' );
		}

		try {
			$keys = array_column( $this->run_service()['findings'], 'finding_key' );
			$this->assertContains( 'config/readme-html-present', $keys );

			rename( $file, $backup );
			$keys = array_column( $this->run_service()['findings'], 'finding_key' );
			$this->assertNotContains( 'config/readme-html-present', $keys );
		} finally {
			if ( file_exists( $backup ) ) {
				rename( $backup, $file );
			}
			if ( ! $exists && file_exists( $file ) ) {
				unlink( $file );
			}
		}
	}
}
