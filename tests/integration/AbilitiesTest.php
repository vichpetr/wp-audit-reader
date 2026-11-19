<?php
/**
 * Abilities and the dedicated MCP server against a real WordPress with the MCP Adapter.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Abilities;
use WpAuditReader\AccessGuard;
use WpAuditReader\Role;
use WpAuditReader\Settings;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * Abilities and MCP tests.
 */
final class AbilitiesTest extends WP_UnitTestCase {

	use SchemaAssertions;

	/**
	 * Server variables restored after each test.
	 *
	 * @var array<string,mixed>
	 */
	private $server;

	/**
	 * Enables access over HTTPS, offline, and starts a fresh REST server.
	 */
	public function set_up(): void {
		parent::set_up();
		Role::register();
		AccessGuard::reset();
		$this->server = $_SERVER;

		$_SERVER['HTTPS']       = 'on';
		$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
		update_option( Settings::OPTION, array( 'enabled' => true ) );
		add_filter(
			'pre_http_request',
			static function () {
				return new WP_Error( 'offline', 'Offline in tests.' );
			}
		);

		$this->reset_adapter();
		$GLOBALS['wp_rest_server'] = null;
		rest_get_server();
	}

	/**
	 * The adapter initializes once per process, but the WordPress test suite restores hooks after every test;
	 * resetting it makes each test start like a fresh request.
	 */
	private function reset_adapter(): void {
		$class = new ReflectionClass( \WP\MCP\Core\McpAdapter::class );

		$initialized = $class->getProperty( 'initialized' );
		$initialized->setAccessible( true );
		$initialized->setValue( null, false );

		$servers = $class->getProperty( 'servers' );
		$servers->setAccessible( true );
		$servers->setValue( \WP\MCP\Core\McpAdapter::instance(), array() );
	}

	/**
	 * Restores state.
	 */
	public function tear_down(): void {
		$_SERVER                   = $this->server;
		$GLOBALS['wp_rest_server'] = null;
		AccessGuard::reset();
		parent::tear_down();
	}

	/**
	 * Signs in the audit reader as an Application Password user would be.
	 *
	 * @param string $role Role.
	 */
	private function sign_in( string $role = Role::NAME ): int {
		$user_id = self::factory()->user->create( array( 'role' => $role ) );
		wp_set_current_user( $user_id );
		AccessGuard::remember_app_password_user( get_user_by( 'id', $user_id ) );

		return $user_id;
	}

	/**
	 * Sends a JSON-RPC request to the plugin's MCP endpoint.
	 *
	 * @param string              $method  JSON-RPC method.
	 * @param array<string,mixed> $params  Params.
	 * @param string|null         $session Session id for requests after initialize.
	 * @return WP_REST_Response
	 */
	private function mcp( string $method, array $params = array(), ?string $session = null ) {
		$request = new WP_REST_Request( 'POST', '/' . Abilities::REST_NAMESPACE . '/' . Abilities::REST_ROUTE );
		$request->set_header( 'Content-Type', 'application/json' );
		if ( null !== $session ) {
			$request->set_header( 'Mcp-Session-Id', $session );
			$request->set_header( 'MCP-Protocol-Version', '2025-06-18' );
		}
		$request->set_body(
			(string) wp_json_encode(
				array(
					'jsonrpc' => '2.0',
					'id'      => 1,
					'method'  => $method,
					'params'  => (object) $params,
				)
			)
		);

		return rest_do_request( $request );
	}

	/**
	 * Response body as a plain array.
	 *
	 * @param WP_REST_Response $response Response.
	 * @return array<string,mixed>
	 */
	private function body( $response ): array {
		return (array) json_decode( (string) wp_json_encode( $response->get_data() ), true );
	}

	/**
	 * Initializes an MCP session and returns its id.
	 */
	private function start_session(): string {
		$response = $this->mcp(
			'initialize',
			array(
				'protocolVersion' => '2025-06-18',
				'capabilities'    => (object) array(),
				'clientInfo'      => array(
					'name'    => 'phpunit',
					'version' => '1',
				),
			)
		);
		$headers  = array_change_key_case( $response->get_headers(), CASE_LOWER );

		$this->assertSame( 200, $response->get_status(), (string) wp_json_encode( $response->get_data() ) );
		$this->assertArrayHasKey( 'mcp-session-id', $headers, 'initialize must return a session id' );

		return (string) $headers['mcp-session-id'];
	}

	/**
	 * Exactly the fixed list of abilities is registered, all read-only and flagged for MCP.
	 */
	public function test_fixed_ability_list(): void {
		$names = array();
		foreach ( wp_get_abilities() as $ability ) {
			if ( 0 === strpos( $ability->get_name(), Abilities::NAMESPACE_SLUG . '/' ) ) {
				$names[] = $ability->get_name();
				$meta    = $ability->get_meta();

				$this->assertTrue( $meta['annotations']['readonly'], $ability->get_name() );
				$this->assertFalse( $meta['annotations']['destructive'], $ability->get_name() );
				$this->assertTrue( $meta['mcp']['public'], $ability->get_name() );
				$this->assertNotEmpty( $ability->get_description() );
			}
		}
		sort( $names );
		$expected = Abilities::ability_names();
		sort( $expected );

		$this->assertSame( $expected, $names );
		$this->assertNotEmpty( $names );
	}

	/**
	 * Every ability runs for the audit reader and its output satisfies the schemas.
	 */
	public function test_every_ability_runs_and_matches_schema(): void {
		$this->sign_in();

		foreach ( Abilities::services() as $service ) {
			$ability = wp_get_ability( Abilities::NAMESPACE_SLUG . '/' . $service->name() );
			$this->assertNotNull( $ability, $service->name() );

			$output = $ability->execute( array() );

			$this->assertNotWPError( $output, $service->name() );
			$this->assert_matches_schema( $output );
			$this->assert_matches_schema( $output['data'], $service->data_schema() );
		}
	}

	/**
	 * Abilities refuse everyone but the audit reader.
	 */
	public function test_abilities_refuse_other_users(): void {
		$this->setExpectedIncorrectUsage( 'WP_Ability::execute' );
		$ability = wp_get_ability( 'wp-audit-reader/environment' );

		wp_set_current_user( 0 );
		$this->assertWPError( $ability->execute( array() ) );

		$this->sign_in( 'administrator' );
		$this->assertWPError( $ability->execute( array() ) );
	}

	/**
	 * The MCP tool list is exactly the code's list, with no tool that could write.
	 */
	public function test_mcp_tool_list_is_exact(): void {
		$this->sign_in();

		$response = $this->mcp( 'tools/list', array(), $this->start_session() );
		$data     = $this->body( $response );

		$this->assertSame( 200, $response->get_status(), (string) wp_json_encode( $data ) );
		$tools = array_column( $data['result']['tools'], null, 'name' );
		ksort( $tools );

		$expected = array_map(
			static function ( string $name ): string {
				return str_replace( '/', '-', $name );
			},
			Abilities::ability_names()
		);
		sort( $expected );

		$this->assertSame( $expected, array_keys( $tools ) );
		foreach ( $tools as $name => $tool ) {
			$hints = $tool['annotations'] ?? array();
			$this->assertTrue( $hints['readOnlyHint'] ?? false, "$name must be read-only" );
			$this->assertFalse( $hints['destructiveHint'] ?? true, "$name must not be destructive" );
		}
	}

	/**
	 * A tool call over MCP returns the envelope.
	 */
	public function test_mcp_tool_call(): void {
		$this->sign_in();

		$response = $this->mcp(
			'tools/call',
			array(
				'name'      => 'wp-audit-reader-environment',
				'arguments' => (object) array(),
			),
			$this->start_session()
		);
		$data     = $this->body( $response );

		$this->assertSame( 200, $response->get_status(), (string) wp_json_encode( $data ) );
		$this->assertArrayHasKey( 'result', $data, (string) wp_json_encode( $data ) );
		$payload = $data['result']['structuredContent'] ?? json_decode( (string) ( $data['result']['content'][0]['text'] ?? '' ), true );

		$this->assertIsArray( $payload, (string) wp_json_encode( $data ) );
		$this->assert_matches_schema( $payload );
	}

	/**
	 * The default adapter server is off, so no generic discovery or execution tool is offered.
	 */
	public function test_default_server_is_disabled(): void {
		$this->assertFalse( apply_filters( 'mcp_adapter_create_default_server', true ) );
		$this->assertNull( \WP\MCP\Core\McpAdapter::instance()->get_server( 'mcp-adapter-default-server' ) );
	}

	/**
	 * Denials keep their real status over HTTP.
	 */
	public function test_denials_keep_status_codes(): void {
		wp_set_current_user( 0 );
		$this->assertSame( 401, $this->mcp( 'tools/list' )->get_status() );

		AccessGuard::reset();
		$this->sign_in( 'subscriber' );
		$this->assertSame( 403, $this->mcp( 'tools/list' )->get_status() );

		AccessGuard::reset();
		$this->sign_in();
		update_option( Settings::OPTION, array( 'enabled' => false ) );
		$this->assertSame( 403, $this->mcp( 'tools/list' )->get_status() );

		AccessGuard::reset();
		update_option(
			Settings::OPTION,
			array(
				'enabled'    => true,
				'rate_limit' => 1,
			)
		);
		$this->sign_in();
		$this->mcp( 'tools/list' );
		$second = $this->mcp( 'tools/list' );
		$error  = AccessGuard::last_error();
		$this->assertSame( 429, $second->get_status(), (string) wp_json_encode( $second->get_data() ) . ' last=' . ( $error ? $error->get_error_code() : 'none' ) );
	}
}
