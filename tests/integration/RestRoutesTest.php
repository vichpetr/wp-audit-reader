<?php
/**
 * Integration tests for the optional read-only REST routes.
 *
 * @package WpAuditReader
 */

use WpAuditReader\AccessGuard;
use WpAuditReader\Abilities;
use WpAuditReader\Role;
use WpAuditReader\RestRoutes;
use WpAuditReader\Settings;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * REST route tests.
 */
final class RestRoutesTest extends WP_UnitTestCase {

	use SchemaAssertions;

	/**
	 * Server variables restored after each test.
	 *
	 * @var array<string,mixed>
	 */
	private $server;

	/**
	 * Prepares an HTTPS request context.
	 */
	public function set_up(): void {
		parent::set_up();
		Role::register();
		AccessGuard::reset();
		$this->server           = $_SERVER;
		$_SERVER['HTTPS']       = 'on';
		$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
	}

	/**
	 * Restores the request.
	 */
	public function tear_down(): void {
		$_SERVER                   = $this->server;
		$GLOBALS['wp_rest_server'] = null;
		AccessGuard::reset();
		parent::tear_down();
	}

	/**
	 * Stores settings and rebuilds the REST server so the routes follow them.
	 *
	 * @param array<string,mixed> $settings Settings.
	 */
	private function configure( array $settings ): void {
		update_option( Settings::OPTION, $settings );
		$GLOBALS['wp_rest_server'] = null;
		rest_get_server();
	}

	/**
	 * Signs in as the audit reader with an Application Password.
	 */
	private function sign_in_as_reader(): int {
		$user_id = self::factory()->user->create( array( 'role' => Role::NAME ) );
		wp_set_current_user( $user_id );
		AccessGuard::remember_app_password_user( get_user_by( 'id', $user_id ) );

		return $user_id;
	}

	/**
	 * Dispatches a request.
	 *
	 * @param string              $method Method.
	 * @param string              $tool   Tool name.
	 * @param array<string,mixed> $query  Query parameters.
	 */
	private function call( string $method, string $tool, array $query = array() ): WP_REST_Response {
		$request = new WP_REST_Request( $method, '/audit-reader/v1/' . $tool );
		$request->set_query_params( $query );

		return rest_do_request( $request );
	}

	/**
	 * The plugin's routes other than the OAuth ones.
	 *
	 * @return string[]
	 */
	private function plugin_routes(): array {
		$routes = array_keys( rest_get_server()->get_routes() );

		return array_values(
			array_filter(
				$routes,
				static function ( string $route ): bool {
					return 0 === strpos( $route, '/audit-reader' ) && false === strpos( $route, '/audit-reader/oauth/' );
				}
			)
		);
	}

	/**
	 * The routes do not exist until the setting is on, and the MCP route is the only other one.
	 */
	public function test_no_routes_by_default(): void {
		$this->configure( array( 'enabled' => true ) );
		$this->sign_in_as_reader();

		foreach ( $this->plugin_routes() as $route ) {
			$this->assertStringNotContainsString( '/v1', $route );
		}
		$this->assertSame( 404, $this->call( 'GET', 'environment' )->get_status() );
	}

	/**
	 * With the setting on there is exactly one route per service, and each accepts GET and HEAD only.
	 */
	public function test_exactly_one_route_per_service(): void {
		$this->configure(
			array(
				'enabled'      => true,
				'rest_enabled' => true,
			)
		);

		$expected = array();
		foreach ( Abilities::services() as $service ) {
			$expected[] = '/' . RestRoutes::NAMESPACE_SLUG . '/' . $service->name();
		}

		$v1 = array_values(
			array_filter(
				$this->plugin_routes(),
				static function ( string $route ): bool {
					return false !== strpos( $route, '/v1/' );
				}
			)
		);
		sort( $expected );
		sort( $v1 );

		$this->assertSame( $expected, $v1 );
	}

	/**
	 * Every route returns the envelope of its service for the audit reader.
	 */
	public function test_every_route_returns_a_valid_envelope(): void {
		$this->configure(
			array(
				'enabled'      => true,
				'rest_enabled' => true,
				'rate_limit'   => 600,
			)
		);
		$this->sign_in_as_reader();

		foreach ( Abilities::services() as $service ) {
			$response = $this->call( 'GET', $service->name() );

			$this->assertSame( 200, $response->get_status(), $service->name() );
			$this->assert_matches_schema( $response->get_data() );
			$this->assert_matches_schema( $response->get_data()['data'], $service->data_schema() );
		}
	}

	/**
	 * Any method but GET answers 405 and names the allowed ones, even for a valid user.
	 */
	public function test_other_methods_are_refused(): void {
		$this->configure(
			array(
				'enabled'      => true,
				'rest_enabled' => true,
			)
		);
		$this->sign_in_as_reader();

		foreach ( Abilities::services() as $service ) {
			foreach ( array( 'POST', 'PUT', 'PATCH', 'DELETE' ) as $method ) {
				$response = rest_get_server()->dispatch( new WP_REST_Request( $method, '/audit-reader/v1/' . $service->name() ) );
				$response = apply_filters( 'rest_post_dispatch', rest_ensure_response( $response ), rest_get_server(), new WP_REST_Request( $method, '/audit-reader/v1/' . $service->name() ) );

				$this->assertSame( 405, $response->get_status(), $method . ' ' . $service->name() );
				$this->assertSame( 'GET, HEAD', $response->get_headers()['Allow'] ?? '' );
			}
		}
	}

	/**
	 * Authentication, role and kill switch apply as for MCP; HTTPS and address checks share the same guard (see AccessGuardTest).
	 */
	public function test_access_guard_applies(): void {
		$this->configure(
			array(
				'enabled'      => true,
				'rest_enabled' => true,
			)
		);

		wp_set_current_user( 0 );
		$this->assertSame( 401, $this->call( 'GET', 'environment' )->get_status(), 'anonymous' );

		$admin = self::factory()->user->create( array( 'role' => 'administrator' ) );
		wp_set_current_user( $admin );
		$this->assertSame( 403, $this->call( 'GET', 'environment' )->get_status(), 'a cookie session of an administrator' );

		$this->sign_in_as_reader();
		$this->assertSame( 200, $this->call( 'GET', 'environment' )->get_status() );

		$this->configure( array( 'rest_enabled' => true ) );
		$this->sign_in_as_reader();
		$this->assertSame( 403, $this->call( 'GET', 'environment' )->get_status(), 'kill switch' );
	}

	/**
	 * An OAuth access token does not open these routes; they accept Application Passwords only.
	 */
	public function test_oauth_token_is_not_accepted(): void {
		$this->configure(
			array(
				'enabled'       => true,
				'rest_enabled'  => true,
				'oauth_enabled' => true,
			)
		);
		$user_id = self::factory()->user->create( array( 'role' => Role::NAME ) );
		$token   = ( new \WpAuditReader\OAuth\TokenStore() )->issue( \WpAuditReader\OAuth\TokenStore::ACCESS, $user_id, 'client', 'grant', 3600 );

		$_SERVER['REQUEST_URI']        = '/wp-json/audit-reader/v1/environment';
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;

		$this->assertFalse( AccessGuard::authenticate_bearer( false ) );
	}

	/**
	 * Query parameters follow the tool's input schema and are validated.
	 */
	public function test_query_parameters_are_validated(): void {
		$this->configure(
			array(
				'enabled'      => true,
				'rest_enabled' => true,
				'rate_limit'   => 600,
			)
		);
		$this->sign_in_as_reader();

		$this->assertSame( 200, $this->call( 'GET', 'debug-log', array( 'lines' => '5' ) )->get_status() );
		$this->assertSame( 400, $this->call( 'GET', 'debug-log', array( 'lines' => 'many' ) )->get_status() );
		$this->assertSame( 400, $this->call( 'GET', 'debug-log', array( 'lines' => '9999' ) )->get_status() );
		$this->assertSame( 200, $this->call( 'GET', 'environment', array( 'unknown' => 'x' ) )->get_status(), 'unknown parameters are ignored' );
	}

	/**
	 * Building the Allow header calls the permission callbacks again; the request still counts once.
	 */
	public function test_a_request_counts_once_towards_the_rate_limit(): void {
		$this->configure(
			array(
				'enabled'      => true,
				'rest_enabled' => true,
				'rate_limit'   => 3,
			)
		);
		$this->sign_in_as_reader();

		$statuses = array();
		for ( $i = 0; $i < 4; $i++ ) {
			$request    = new WP_REST_Request( 'GET', '/audit-reader/v1/environment' );
			$response   = rest_get_server()->dispatch( $request );
			$response   = apply_filters( 'rest_post_dispatch', $response, rest_get_server(), $request );
			$statuses[] = $response->get_status();
		}

		$this->assertSame( array( 200, 200, 200, 429 ), $statuses );
	}

	/**
	 * The MCP transport permission counts one request object once, and every new one again.
	 */
	public function test_transport_permission_counts_a_request_once(): void {
		$this->configure(
			array(
				'enabled'    => true,
				'rate_limit' => 2,
			)
		);
		$this->sign_in_as_reader();

		foreach ( array( true, true, false ) as $expected ) {
			$request = new WP_REST_Request( 'POST', '/audit-reader/mcp' );

			for ( $call = 0; $call < 4; $call++ ) {
				$this->assertSame( $expected, Abilities::transport_permission( $request ) );
			}
		}
	}

	/**
	 * The setting is part of the sanitized settings and off by default.
	 */
	public function test_setting_defaults_off(): void {
		$this->assertFalse( Settings::defaults()['rest_enabled'] );
		$this->assertTrue( Settings::sanitize( array( 'rest_enabled' => '1' ) )['rest_enabled'] );
	}
}
