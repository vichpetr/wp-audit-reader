<?php
/**
 * Administration page, settings, kill switch and request log.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Abilities;
use WpAuditReader\Admin;
use WpAuditReader\QueryLog;
use WpAuditReader\Role;
use WpAuditReader\Settings;

/**
 * Admin tests.
 */
final class AdminTest extends WP_UnitTestCase {

	/**
	 * Server variables restored after each test.
	 *
	 * @var array<string,mixed>
	 */
	private $server;

	/**
	 * Prevents redirects from ending the test run.
	 */
	public function set_up(): void {
		parent::set_up();
		$this->server = $_SERVER;
		add_filter( 'wp_redirect', '__return_false' );
		delete_option( QueryLog::OPTION );
	}

	/**
	 * Restores state.
	 */
	public function tear_down(): void {
		$_SERVER  = $this->server;
		$_POST    = array();
		$_REQUEST = array();
		parent::tear_down();
	}

	/**
	 * Signs in an administrator.
	 */
	private function admin(): void {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
	}

	/**
	 * Fills the request for an admin-post action.
	 *
	 * @param string              $action Action.
	 * @param array<string,mixed> $data   Extra data.
	 * @param bool                $nonce  Whether to include a valid nonce.
	 */
	private function request( string $action, array $data, bool $nonce = true ): void {
		$_POST    = array_merge( $data, $nonce ? array( '_wpnonce' => wp_create_nonce( $action ) ) : array() );
		$_REQUEST = $_POST; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- test helper builds the request, nonce included.
	}

	/**
	 * Saving stores sanitized settings, and loading shows them again.
	 */
	public function test_save_and_load(): void {
		$this->admin();
		$this->request(
			Admin::ACTION_SAVE,
			array(
				'wpar' => array(
					'enabled'          => '1',
					'rate_limit'       => '9999',
					'ip_allowlist'     => "203.0.113.7\nbogus",
					'suspicious_words' => "zlatá rybka\n",
					'allowed_domains'  => 'Partner.Example',
				),
			)
		);

		Admin::handle_save();
		$settings = Settings::all();

		$this->assertTrue( $settings['enabled'] );
		$this->assertSame( Settings::MAX_RATE_LIMIT, $settings['rate_limit'] );
		$this->assertSame( array( '203.0.113.7' ), $settings['ip_allowlist'] );
		$this->assertSame( array( 'zlatá rybka' ), $settings['suspicious_words'] );
		$this->assertSame( array( 'partner.example' ), $settings['allowed_domains'] );

		ob_start();
		Admin::render();
		$html = (string) ob_get_clean();

		$this->assertStringContainsString( 'Access is ON', $html );
		$this->assertStringContainsString( '203.0.113.7', $html );
		$this->assertStringContainsString( 'wp-audit-reader/environment', $html );
		$this->assertStringContainsString( '_wpnonce', $html );
	}

	/**
	 * Without a valid nonce nothing is saved.
	 */
	public function test_nonce_is_required(): void {
		$this->admin();
		$this->request( Admin::ACTION_SAVE, array( 'wpar' => array( 'enabled' => '1' ) ), false );

		$this->expectException( WPDieException::class );
		try {
			Admin::handle_save();
		} finally {
			$this->assertFalse( Settings::all()['enabled'] );
		}
	}

	/**
	 * Users without manage_options can neither save, toggle nor view.
	 */
	public function test_capability_is_required(): void {
		foreach ( array( 'editor', 'subscriber', Role::NAME ) as $role ) {
			wp_set_current_user( self::factory()->user->create( array( 'role' => $role ) ) );
			$this->request( Admin::ACTION_TOGGLE, array( 'enable' => '1' ) );

			foreach ( array( array( Admin::class, 'handle_toggle' ), array( Admin::class, 'handle_save' ), array( Admin::class, 'render' ) ) as $callback ) {
				try {
					call_user_func( $callback );
					$this->fail( "$role must not reach {$callback[1]}" );
				} catch ( WPDieException $e ) {
					$this->assertStringContainsString( 'permission', $e->getMessage() );
				}
			}
		}
		$this->assertFalse( Settings::all()['enabled'] );
	}

	/**
	 * The kill switch takes effect at once.
	 */
	public function test_kill_switch(): void {
		$this->admin();
		$_SERVER['HTTPS']       = 'on';
		$_SERVER['REMOTE_ADDR'] = '203.0.113.9';

		$this->request( Admin::ACTION_TOGGLE, array( 'enable' => '1' ) );
		Admin::handle_toggle();
		$this->assertTrue( Settings::all()['enabled'] );

		$this->request( Admin::ACTION_TOGGLE, array( 'enable' => '0' ) );
		Admin::handle_toggle();
		$this->assertFalse( Settings::all()['enabled'] );

		$result = ( new \WpAuditReader\AccessGuard() )->check();
		$this->assertWPError( $result );
		$this->assertSame( \WpAuditReader\AccessGuard::DISABLED, $result->get_error_code() );
	}

	/**
	 * The log keeps the last 200 entries, with no data or addresses, and prunes old ones.
	 */
	public function test_query_log(): void {
		$_SERVER['REMOTE_ADDR'] = '203.0.113.77';

		for ( $i = 0; $i < 230; $i++ ) {
			QueryLog::record( 'environment', 'ok', $i, 1900000000 + $i );
		}
		$entries = QueryLog::all( 1900000300 );

		$this->assertCount( QueryLog::MAX_ITEMS, $entries );
		$this->assertSame( 229, $entries[ QueryLog::MAX_ITEMS - 1 ]['duration_ms'] );
		$this->assertNotContains( '203.0.113.77', array_merge( ...array_map( 'array_values', $entries ) ) );
		$this->assertSame( array( 'time', 'ability', 'result', 'duration_ms' ), array_keys( $entries[0] ) );

		$this->assertSame( array(), QueryLog::all( 1900000300 + QueryLog::RETENTION + 1000 ) );
		$this->assertContains( $GLOBALS['wpdb']->get_var( $GLOBALS['wpdb']->prepare( "SELECT autoload FROM {$GLOBALS['wpdb']->options} WHERE option_name = %s", QueryLog::OPTION ) ), array( 'no', 'off' ) ); // phpcs:ignore WordPress.DB
	}

	/**
	 * Abilities log each call.
	 */
	public function test_abilities_write_the_log(): void {
		$result = Abilities::execute( new \WpAuditReader\Services\EnvironmentService(), array() );

		$this->assertIsArray( $result );
		$entries = QueryLog::all();
		$this->assertSame( 'environment', $entries[0]['ability'] );
		$this->assertSame( 'ok', $entries[0]['result'] );
	}
}
