<?php
/**
 * Plugin integrity and suspicious files against the real installation.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Envelope;
use WpAuditReader\Services\PluginIntegrityService;
use WpAuditReader\Services\SuspiciousFilesService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * Integration tests for the file services.
 */
final class FileServicesIntegrationTest extends WP_UnitTestCase {

	use SchemaAssertions;

	/**
	 * Runs a service to completion.
	 *
	 * @param \WpAuditReader\Services\Service $service Service.
	 * @param array<string,mixed>             $input   Input.
	 * @return array{findings:array<int,array<string,string>>,items:array<int,array<string,mixed>>}
	 */
	private function run_all( $service, array $input ): array {
		$out    = array(
			'findings' => array(),
			'items'    => array(),
		);
		$cursor = null;
		$calls  = 0;

		do {
			if ( null !== $cursor ) {
				$input['cursor'] = $cursor;
			}
			$result = $service->run( $input );
			$this->assert_matches_schema( $result['data'], $service->data_schema() );
			$response = Envelope::for_site()->build( $result['data'], $result['findings'], $result['warnings'], $result['next_cursor'] );
			foreach ( $result['findings'] as $index => $finding ) {
				$this->assertSame( $finding['finding_key'], $response['findings'][ $index ]['finding_key'] ?? null, 'Redactor must not alter finding keys' );
			}
			$this->assert_matches_schema( $response );

			$out['findings'] = array_merge( $out['findings'], $result['findings'] );
			$out['items'][]  = $result['data'];
			$cursor          = $result['next_cursor'];
			++$calls;
		} while ( null !== $cursor && $calls < 300 );

		return $out;
	}

	/**
	 * The installed plugins and themes are inventoried; none is critical without checksums.
	 */
	public function test_plugin_integrity_on_real_install(): void {
		$service = new PluginIntegrityService(
			null,
			static function () {
				return null;
			}
		);

		$out = $this->run_all( $service, array( 'batch' => 5 ) );

		$this->assertNotSame( array(), $out['items'][0]['items'] );
		foreach ( $out['findings'] as $finding ) {
			$this->assertSame( 'info', $finding['severity_hint'] );
		}
	}

	/**
	 * A clean installation has no critical file findings.
	 */
	public function test_suspicious_files_on_real_install(): void {
		$out = $this->run_all( new SuspiciousFilesService(), array( 'batch' => 400 ) );

		$critical = array_filter(
			$out['findings'],
			static function ( array $finding ): bool {
				return 'critical' === $finding['severity_hint'];
			}
		);
		$this->assertSame( array(), array_values( $critical ), 'Critical: ' . implode( ', ', array_column( $critical, 'finding_key' ) ) );
	}
}
