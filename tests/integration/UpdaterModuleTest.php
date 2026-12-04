<?php
/**
 * The GitHub updater stays inert and leaves foreign packages alone.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Plugin;
use WpAuditReader\Settings;
use WpAuditReader\Updater\Module;

/**
 * Tests for the updater module.
 */
final class UpdaterModuleTest extends WP_UnitTestCase {

	/**
	 * Resets settings and cached release data.
	 */
	public function set_up(): void {
		parent::set_up();
		delete_option( Settings::OPTION );
		delete_transient( 'wpar_update_latest' );
	}

	/**
	 * Package url is built from a fixed release address.
	 */
	public function test_package_url_is_built_from_a_fixed_release_address(): void {
		$this->assertSame(
			'https://github.com/vichpetr/wp-audit-reader/releases/download/v1.2.3/wp-audit-reader-1.2.3.zip',
			Module::package_url( '1.2.3' )
		);
	}

	/**
	 * The setting is off by default and the module is inactive.
	 */
	public function test_the_setting_is_off_by_default_and_the_module_is_inactive(): void {
		$this->assertFalse( Settings::all()['github_updates'] );
		$this->assertFalse( Module::active() );
	}

	/**
	 * With the setting off the module makes no request and offers nothing.
	 */
	public function test_an_inactive_module_makes_no_request_and_offers_nothing(): void {
		$calls = 0;
		add_filter(
			'pre_http_request',
			static function () use ( &$calls ) {
				++$calls;
				return new WP_Error( 'blocked' );
			}
		);

		$transient = (object) array( 'response' => array() );

		$this->assertSame( $transient, Module::offer( $transient ) );
		$this->assertSame( array(), $transient->response );
		$this->assertSame( 0, $calls );
	}

	/**
	 * Foreign packages pass through and ours is refused while inactive.
	 */
	public function test_foreign_packages_pass_through_and_ours_is_refused_while_inactive(): void {
		$this->assertFalse( Module::download( false, 'https://example.com/other.zip' ) );
		$this->assertSame( '/tmp/earlier.zip', Module::download( '/tmp/earlier.zip', Module::package_url( '1.2.3' ) ) );
		$this->assertFalse( Module::download( false, 'https://github.com/vichpetr/wp-audit-reader/releases/download/v1.2.3/other.zip' ) );

		$result = Module::download( false, Module::package_url( '1.2.3' ) );

		$this->assertWPError( $result );
		$this->assertSame( 'wpar_update_disabled', $result->get_error_code() );
	}

	/**
	 * A newer release without a valid signature is not offered.
	 *
	 * @dataProvider unverifiable_manifests
	 *
	 * @param int    $status   Status of the manifest requests.
	 * @param string $manifest Body of the manifest requests.
	 */
	public function test_a_release_without_a_valid_signature_is_not_offered( int $status, string $manifest ): void {
		update_option( Settings::OPTION, array( 'github_updates' => true ) );
		$limits = array();
		add_filter(
			'pre_http_request',
			static function ( $reply, $args, $url ) use ( &$limits, $status, $manifest ) {
				$limits[ $url ] = $args['limit_response_size'];
				$is_api         = 0 === strpos( $url, 'https://api.github.com/' );

				return array(
					'response' => array( 'code' => $is_api ? 200 : $status ),
					'body'     => $is_api ? wp_json_encode(
						array(
							'tag_name' => 'v999.0.0',
							'body'     => str_repeat( 'x', 20000 ),
						)
					) : $manifest,
				);
			},
			10,
			3
		);

		$transient = Module::offer( (object) array( 'response' => array() ) );

		$this->assertSame( array(), $transient->response );
		$this->assertGreaterThan( 20000, $limits['https://api.github.com/repos/vichpetr/wp-audit-reader/releases/latest'] );
		$this->assertArrayHasKey( 'https://github.com/vichpetr/wp-audit-reader/releases/download/v999.0.0/release.json.sig', $limits );
	}

	/**
	 * Manifest responses that must not lead to an offer.
	 *
	 * @return array<string,array{int,string}>
	 */
	public function unverifiable_manifests(): array {
		return array(
			'missing'  => array( 404, '' ),
			'unsigned' => array( 200, '{"version":"999.0.0"}' ),
		);
	}

	/**
	 * This plugin is never updated automatically.
	 */
	public function test_this_plugin_is_never_updated_automatically(): void {
		$item = (object) array( 'plugin' => plugin_basename( WPAR_FILE ) );

		$this->assertFalse( Module::never_automatic( true, $item ) );
		$this->assertTrue( Module::never_automatic( true, (object) array( 'plugin' => 'other/other.php' ) ) );
	}

	/**
	 * This build carries the updater.
	 */
	public function test_this_build_carries_the_updater(): void {
		$this->assertTrue( Plugin::has_updater() );
	}
}
