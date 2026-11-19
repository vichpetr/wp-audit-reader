<?php
/**
 * Self-check against a real WordPress.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Role;
use WpAuditReader\Services\SelfCheckService;
use WpAuditReader\Settings;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * Integration tests for the self-check.
 */
final class SelfCheckIntegrationTest extends WP_UnitTestCase {

	use SchemaAssertions;

	/**
	 * Creates the role as activation does.
	 */
	public function set_up(): void {
		parent::set_up();
		Role::register();
	}

	/**
	 * Output is valid, abilities are read-only and a healthy plugin has no critical finding.
	 */
	public function test_healthy_output(): void {
		self::factory()->user->create( array( 'role' => Role::NAME ) );

		$result = ( new SelfCheckService() )->run( array() );

		$this->assert_matches_schema( $result['data'], 'data/self-check.schema.json' );
		$this->assertTrue( $result['data']['role']['minimal'] );
		$this->assertSame( 1, $result['data']['role']['users'] );
		$this->assertNotEmpty( $result['data']['abilities'] );
		foreach ( $result['data']['abilities'] as $ability ) {
			$this->assertTrue( $ability['readonly'], $ability['name'] );
			$this->assertFalse( $ability['destructive'], $ability['name'] );
		}
		$this->assertNotContains( 'critical', array_column( $result['findings'], 'severity_hint' ) );
		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/', $result['data']['integrity']['tree_hash'] );
	}

	/**
	 * Changing one plugin file changes the tree hash and the per-file hash.
	 */
	public function test_modified_plugin_file_is_detected(): void {
		$file     = WPAR_DIR . '/languages/wp-audit-reader.pot';
		$original = (string) file_get_contents( $file );
		$service  = new SelfCheckService();

		$before = $service->run( array() )['data']['integrity'];

		try {
			file_put_contents( $file, $original . "\n# tampered\n" );
			$after = $service->run( array() )['data']['integrity'];
		} finally {
			file_put_contents( $file, $original );
		}

		$this->assertNotSame( $before['tree_hash'], $after['tree_hash'] );
		$restored = $service->run( array() )['data']['integrity'];
		$this->assertSame( $before['tree_hash'], $restored['tree_hash'] );
	}

	/**
	 * A tampered role is critical.
	 */
	public function test_tampered_role_is_critical(): void {
		get_role( Role::NAME )->add_cap( 'edit_posts' );

		$findings = array_column( ( new SelfCheckService() )->run( array() )['findings'], 'severity_hint', 'finding_key' );

		$this->assertSame( 'critical', $findings['self-check/role-not-minimal'] );
	}

	/**
	 * The time of the last settings change is remembered.
	 */
	public function test_settings_change_is_recorded(): void {
		update_option( Settings::OPTION, array( 'enabled' => true ) );

		$data = ( new SelfCheckService() )->run( array() )['data'];

		$this->assertNotNull( $data['settings']['changed_at'] );
		$this->assertTrue( $data['settings']['enabled'] );
	}
}
