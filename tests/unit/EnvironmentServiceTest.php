<?php
/**
 * Tests for the environment analysis.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Services\EnvironmentService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * EnvironmentService analysis tests.
 */
final class EnvironmentServiceTest extends TestCase {

	use SchemaAssertions;

	private const NOW = 1795000000; // 2026-11-18.

	/**
	 * Healthy facts that can be overridden.
	 *
	 * @param array<string,mixed> $override Overrides.
	 * @return array<string,mixed>
	 */
	private function facts( array $override = array() ): array {
		return array_replace_recursive(
			array(
				'wp_version'       => '7.1.5',
				'php_version'      => '8.4.1',
				'db_server'        => 'MariaDB',
				'db_version'       => '11.4.2',
				'web_server'       => 'nginx/1.27',
				'multisite'        => false,
				'locale'           => 'cs_CZ',
				'timezone'         => 'Europe/Prague',
				'environment_type' => 'production',
				'ini'              => array(
					'memory_limit'        => '256M',
					'display_errors'      => '0',
					'allow_url_fopen'     => '1',
					'disable_functions'   => '',
					'open_basedir'        => '',
					'upload_max_filesize' => '64M',
					'max_execution_time'  => '30',
				),
				'constants'        => array(
					'WP_DEBUG'            => false,
					'WP_DEBUG_DISPLAY'    => false,
					'DISALLOW_FILE_EDIT'  => true,
					'DISALLOW_FILE_MODS'  => false,
					'FORCE_SSL_ADMIN'     => true,
					'WP_AUTO_UPDATE_CORE' => true,
				),
				'latest_core'      => null,
			),
			$override
		);
	}

	/**
	 * Finding keys of an analysis.
	 *
	 * @param array<string,mixed> $facts Facts.
	 * @return string[]
	 */
	private function keys( array $facts ): array {
		return array_column( EnvironmentService::analyze( $facts, self::NOW )['findings'], 'finding_key' );
	}

	/**
	 * A healthy site has no findings and valid data.
	 */
	public function test_healthy_site(): void {
		$result = EnvironmentService::analyze( $this->facts(), self::NOW );

		$this->assertSame( array(), $result['findings'] );
		$this->assertTrue( $result['data']['php']['supported'] );
		$this->assert_matches_schema( $result['data'], 'data/environment.schema.json' );
	}

	/**
	 * PHP past end of support is critical; near the end is informational.
	 */
	public function test_php_support(): void {
		$old = EnvironmentService::analyze( $this->facts( array( 'php_version' => '7.4.33' ) ), self::NOW );
		$this->assertSame( array( 'environment/php-unsupported' ), array_column( $old['findings'], 'finding_key' ) );
		$this->assertSame( 'critical', $old['findings'][0]['severity_hint'] );
		$this->assertFalse( $old['data']['php']['supported'] );

		$this->assertSame( array( 'environment/php-eol-soon' ), $this->keys( $this->facts( array( 'php_version' => '8.2.20' ) ) ) );
		$this->assertSame( array(), $this->keys( $this->facts( array( 'php_version' => '8.3.9' ) ) ) );
		$this->assertSame( array( 'environment/php-unsupported' ), $this->keys( $this->facts( array( 'php_version' => '5.6.40' ) ) ) );
	}

	/**
	 * Configuration findings.
	 */
	public function test_configuration_findings(): void {
		$this->assertContains( 'environment/display-errors-on', $this->keys( $this->facts( array( 'ini' => array( 'display_errors' => 'On' ) ) ) ) );
		$this->assertContains( 'environment/file-editor-enabled', $this->keys( $this->facts( array( 'constants' => array( 'DISALLOW_FILE_EDIT' => false ) ) ) ) );
		$this->assertContains( 'environment/debug-on-production', $this->keys( $this->facts( array( 'constants' => array( 'WP_DEBUG' => true ) ) ) ) );
		$this->assertNotContains(
			'environment/debug-on-production',
			$this->keys(
				$this->facts(
					array(
						'constants'        => array( 'WP_DEBUG' => true ),
						'environment_type' => 'local',
					)
				)
			)
		);
	}

	/**
	 * Core updates: same branch is a security release.
	 */
	public function test_core_update(): void {
		$minor = EnvironmentService::analyze( $this->facts( array( 'latest_core' => '7.1.6' ) ), self::NOW );
		$this->assertSame( 'critical', $minor['findings'][0]['severity_hint'] );
		$this->assertTrue( $minor['data']['updates']['core_available'] );

		$major = EnvironmentService::analyze( $this->facts( array( 'latest_core' => '7.2' ) ), self::NOW );
		$this->assertSame( 'warn', $major['findings'][0]['severity_hint'] );

		$this->assertSame( array(), $this->keys( $this->facts( array( 'latest_core' => '7.1.5' ) ) ) );
	}

	/**
	 * Only whitelisted constants appear, as booleans.
	 */
	public function test_constants_are_booleans_only(): void {
		$data = EnvironmentService::analyze( $this->facts(), self::NOW )['data'];

		foreach ( $data['constants'] as $value ) {
			$this->assertIsBool( $value );
		}
		$this->assertArrayNotHasKey( 'DB_PASSWORD', $data['constants'] );
	}
}
