<?php
/**
 * Plugin and theme inventory against a real WordPress.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Envelope;
use WpAuditReader\Services\PluginsThemesService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * Integration tests for the inventory service.
 */
final class PluginsThemesIntegrationTest extends WP_UnitTestCase {

	use SchemaAssertions;

	/**
	 * Runs the service to completion with the given directory provider.
	 *
	 * @param callable|null $directory Provider.
	 * @return array{findings:array<int,array<string,string>>,items:array<int,array<string,mixed>>}
	 */
	private function run_all( ?callable $directory ): array {
		$service = new PluginsThemesService( $directory );
		$out     = array(
			'findings' => array(),
			'items'    => array(),
		);
		$cursor  = null;
		$calls   = 0;

		do {
			$input = array( 'batch' => 4 );
			if ( null !== $cursor ) {
				$input['cursor'] = $cursor;
			}
			$result = $service->run( $input );
			$this->assert_matches_schema( $result['data'], 'data/plugins-themes.schema.json' );
			$this->assert_matches_schema( Envelope::for_site()->build( $result['data'], $result['findings'], $result['warnings'], $result['next_cursor'] ) );

			$out['findings'] = array_merge( $out['findings'], $result['findings'] );
			$out['items']    = array_merge( $out['items'], $result['data']['items'] );
			$cursor          = $result['next_cursor'];
			++$calls;
		} while ( null !== $cursor && $calls < 100 );

		return $out;
	}

	/**
	 * The real inventory is listed and a not-on-WordPress.org answer is reported for every plugin and theme.
	 */
	public function test_inventory_with_404(): void {
		$out = $this->run_all(
			static function () {
				return null;
			}
		);

		$types = array_unique( array_column( $out['items'], 'type' ) );
		$this->assertContains( 'plugin', $types );
		$this->assertContains( 'theme', $types );
		$this->assertContains( 'plugins/not-on-wporg-mcp-adapter', array_column( $out['findings'], 'finding_key' ) );
	}

	/**
	 * A drop-in, as installed by caching plugins, is listed instead of breaking the inventory.
	 */
	public function test_a_drop_in_is_listed(): void {
		$dropin = WP_CONTENT_DIR . '/maintenance.php';
		$this->assertFileDoesNotExist( $dropin );
		file_put_contents( $dropin, "<?php\n" );

		try {
			$out = $this->run_all(
				static function () {
					return null;
				}
			);
		} finally {
			unlink( $dropin );
		}

		$dropins = array_values(
			array_filter(
				$out['items'],
				static function ( array $item ): bool {
					return 'drop-in' === $item['type'] && 'maintenance' === $item['slug'];
				}
			)
		);
		$this->assertCount( 1, $dropins );
		$this->assertNotSame( '', $dropins[0]['name'] );
	}

	/**
	 * A network error never breaks the output.
	 */
	public function test_inventory_with_error(): void {
		$out = $this->run_all(
			static function () {
				return false;
			}
		);

		$this->assertContains( 'plugins/cannot-verify-mcp-adapter', array_column( $out['findings'], 'finding_key' ) );
	}

	/**
	 * A success answer is shown.
	 */
	public function test_inventory_with_success(): void {
		$out = $this->run_all(
			static function () {
				return array(
					'closed'          => false,
					'last_updated'    => gmdate( 'Y-m-d H:i:s' ),
					'active_installs' => 1000,
					'tested'          => get_bloginfo( 'version' ),
				);
			}
		);

		$found = array_filter(
			$out['items'],
			static function ( array $item ): bool {
				return 'found' === $item['wporg']['status'];
			}
		);
		$this->assertNotEmpty( $found );
	}

	/**
	 * Through the default, cached WordPress.org client an unreachable network is "cannot verify", not an error.
	 */
	public function test_default_client_offline(): void {
		add_filter(
			'pre_http_request',
			static function () {
				return new WP_Error( 'offline', 'Offline in tests.' );
			}
		);

		$out = $this->run_all( null );

		$this->assertNotEmpty( $out['items'] );
		$this->assertContains( 'unknown', array_column( array_column( $out['items'], 'wporg' ), 'status' ) );
	}
}
