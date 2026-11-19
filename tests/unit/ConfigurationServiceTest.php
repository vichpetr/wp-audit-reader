<?php
/**
 * Tests for the configuration analysis.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Services\ConfigurationService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * ConfigurationService analysis tests.
 */
final class ConfigurationServiceTest extends TestCase {

	use SchemaAssertions;

	/**
	 * Healthy facts that can be overridden.
	 *
	 * @param array<string,mixed> $override Overrides.
	 * @return array<string,mixed>
	 */
	private function facts( array $override = array() ): array {
		return array_merge(
			array(
				'htaccess'    => array(
					'status'    => 'ok',
					'text'      => '# BEGIN WordPress',
					'truncated' => false,
				),
				'robots'      => array(
					'status'    => 'not_found',
					'text'      => '',
					'truncated' => false,
				),
				'wp_config'   => array( 'perms' => '0640' ),
				'uploads'     => array( 'perms' => '0755' ),
				'readme_html' => false,
				'license_txt' => false,
				'git'         => false,
				'leftovers'   => array(),
				'rest'        => array( 'oembed/1.0', 'wp/v2' ),
				'xmlrpc'      => false,
				'health'      => array(
					array(
						'test'   => 'php_version',
						'status' => 'good',
						'label'  => 'PHP is up to date',
					),
				),
				'consent'     => array( 'complianz-gdpr' ),
				'scripts'     => array(),
			),
			$override
		);
	}

	/**
	 * Finding keys with severities.
	 *
	 * @param array<string,mixed> $facts Facts.
	 * @return array<string,string>
	 */
	private function findings( array $facts ): array {
		return array_column( ConfigurationService::analyze( $facts )['findings'], 'severity_hint', 'finding_key' );
	}

	/**
	 * A healthy configuration has no findings and valid data.
	 */
	public function test_healthy(): void {
		$result = ConfigurationService::analyze( $this->facts() );

		$this->assertSame( array(), $result['findings'] );
		$this->assert_matches_schema( $result['data'], 'data/configuration.schema.json' );
		$this->assertFalse( $result['data']['files']['robots']['exists'] );
		$this->assertNull( $result['data']['files']['robots']['text'] );
	}

	/**
	 * Exposed leftovers and version disclosure files.
	 */
	public function test_exposed_files(): void {
		$found = $this->findings(
			$this->facts(
				array(
					'readme_html' => true,
					'license_txt' => true,
					'git'         => true,
					'leftovers'   => array( 'dump.sql', 'backup.zip', 'wp-config.php.bak', 'debug.log' ),
				)
			)
		);

		$this->assertSame( 'info', $found['config/readme-html-present'] );
		$this->assertSame( 'info', $found['config/license-txt-present'] );
		$this->assertSame( 'critical', $found['config/git-directory-exposed'] );
		$this->assertSame( 'critical', $found['config/leftover-dump.sql'] );
		$this->assertSame( 'critical', $found['config/leftover-wp-config.php.bak'] );
		$this->assertSame( 'warn', $found['config/leftover-backup.zip'] );
		$this->assertSame( 'warn', $found['config/leftover-debug.log'] );
	}

	/**
	 * Permissions are reported as numbers and risky ones are flagged.
	 */
	public function test_permissions(): void {
		$found = $this->findings(
			$this->facts(
				array(
					'wp_config' => array( 'perms' => '0666' ),
					'uploads'   => array( 'perms' => '0777' ),
				)
			)
		);

		$this->assertArrayHasKey( 'config/wp-config.php-world-writable', $found );
		$this->assertArrayHasKey( 'config/uploads-world-writable', $found );
		$this->assertSame( array(), $this->findings( $this->facts( array( 'wp_config' => array( 'perms' => '0644' ) ) ) ) );
	}

	/**
	 * Site Health results that are not good become findings.
	 */
	public function test_site_health_and_xmlrpc(): void {
		$found = $this->findings(
			$this->facts(
				array(
					'xmlrpc' => true,
					'health' => array(
						array(
							'test'   => 'php_version',
							'status' => 'critical',
							'label'  => 'PHP is outdated',
						),
						array(
							'test'   => 'sql_server',
							'status' => 'recommended',
							'label'  => 'Database could be updated',
						),
					),
				)
			)
		);

		$this->assertSame( 'warn', $found['config/site-health-php_version'] );
		$this->assertSame( 'info', $found['config/site-health-sql_server'] );
		$this->assertSame( 'info', $found['config/xmlrpc-enabled'] );
	}
}
