<?php
/**
 * Integration tests for OAuth discovery and client registration.
 *
 * @package WpAuditReader
 */

use WpAuditReader\OAuth\ClientStore;
use WpAuditReader\OAuth\Gate;
use WpAuditReader\OAuth\Metadata;
use WpAuditReader\OAuth\Module;
use WpAuditReader\OAuth\Policy;
use WpAuditReader\Settings;

/**
 * Discovery, registration and redirect rules.
 */
final class OAuthRegistrationTest extends WP_UnitTestCase {

	private const CHATGPT = 'https://chatgpt.com/connector_platform_oauth_redirect';

	/**
	 * Server variables restored after each test.
	 *
	 * @var array<string,mixed>
	 */
	private $server;

	/**
	 * Enables OAuth over HTTPS and starts a fresh REST server.
	 */
	public function set_up(): void {
		parent::set_up();
		$this->server           = $_SERVER;
		$_SERVER['HTTPS']       = 'on';
		$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
		update_option(
			Settings::OPTION,
			array(
				'enabled'       => true,
				'oauth_enabled' => true,
			)
		);
		$GLOBALS['wp_rest_server'] = null;
		rest_get_server();
	}

	/**
	 * Restores the request.
	 */
	public function tear_down(): void {
		$_SERVER = $this->server;
		parent::tear_down();
	}

	/**
	 * Posts a registration request.
	 *
	 * @param mixed $body Body, encoded as JSON unless it is a string.
	 */
	private function register( $body ): WP_REST_Response {
		$request = new WP_REST_Request( 'POST', '/audit-reader/oauth/register' );
		$request->set_header( 'Content-Type', 'application/json' );
		$request->set_body( is_string( $body ) ? $body : (string) wp_json_encode( $body ) );

		return rest_do_request( $request );
	}

	/**
	 * Redirect addresses a client may and may not register.
	 *
	 * @return array<string,array{0:mixed,1:bool}>
	 */
	public function redirect_uris(): array {
		return array(
			'chatgpt'            => array( self::CHATGPT, true ),
			'claude'             => array( 'https://claude.ai/api/mcp/auth_callback', true ),
			'loopback port'      => array( 'http://localhost:33418/callback', true ),
			'loopback ip'        => array( 'http://127.0.0.1:8080/cb', true ),
			'http on known host' => array( 'http://chatgpt.com/cb', false ),
			'foreign host'       => array( 'https://evil.example/cb', false ),
			'suffix trick'       => array( 'https://chatgpt.com.evil.example/cb', false ),
			'prefix trick'       => array( 'https://evilchatgpt.com/cb', false ),
			'userinfo'           => array( 'https://chatgpt.com@evil.example/cb', false ),
			'userinfo on known'  => array( 'https://user:pw@chatgpt.com/cb', false ),
			'fragment'           => array( 'https://chatgpt.com/cb#x', false ),
			'empty fragment'     => array( 'https://chatgpt.com/cb#', false ),
			'empty query'        => array( 'https://chatgpt.com/cb?', false ),
			'query'              => array( 'https://chatgpt.com/cb?x=1', false ),
			'odd port'           => array( 'https://chatgpt.com:8443/cb', false ),
			'no path'            => array( 'https://chatgpt.com', false ),
			'backslash'          => array( 'https://chatgpt.com\\@evil.example/cb', false ),
			'whitespace'         => array( "https://chatgpt.com/cb\n", false ),
			'javascript'         => array( 'javascript:alert(1)', false ),
			'custom scheme'      => array( 'myapp://callback', false ),
			'not a string'       => array( array( self::CHATGPT ), false ),
			'too long'           => array( 'https://chatgpt.com/' . str_repeat( 'a', 600 ), false ),
			'loopback lookalike' => array( 'http://localhost.evil.example/cb', false ),
			'private address'    => array( 'http://192.168.1.5/cb', false ),
		);
	}

	/**
	 * Redirect address rules.
	 *
	 * @dataProvider redirect_uris
	 *
	 * @param mixed $uri      Address.
	 * @param bool  $expected Whether it is acceptable.
	 */
	public function test_redirect_uri_policy( $uri, bool $expected ): void {
		$this->assertSame( $expected, Policy::valid_redirect_uri( $uri ) );
	}

	/**
	 * A redirect address must equal a registered one exactly.
	 */
	public function test_redirect_match_is_exact(): void {
		$registered = array( self::CHATGPT );

		$this->assertTrue( Policy::redirect_matches( $registered, self::CHATGPT ) );
		foreach ( array( self::CHATGPT . '/', self::CHATGPT . '?x=1', strtoupper( self::CHATGPT ), 'https://chatgpt.com/', '', null, array() ) as $other ) {
			$this->assertFalse( Policy::redirect_matches( $registered, $other ) );
		}
	}

	/**
	 * A valid registration returns a public client.
	 */
	public function test_registration(): void {
		$response = $this->register(
			array(
				'client_name'   => 'ChatGPT',
				'redirect_uris' => array( self::CHATGPT ),
			)
		);
		$data     = $response->get_data();

		$this->assertSame( 201, $response->get_status() );
		$this->assertMatchesRegularExpression( '/^wpar_c_[0-9a-f]{32}$/', $data['client_id'] );
		$this->assertSame( 'none', $data['token_endpoint_auth_method'] );
		$this->assertArrayNotHasKey( 'client_secret', $data );
		$this->assertSame( array( self::CHATGPT ), ( new ClientStore() )->get( $data['client_id'] )['redirect_uris'] );
	}

	/**
	 * Registering the same client twice does not create a second record.
	 */
	public function test_registration_is_idempotent(): void {
		$body  = array(
			'client_name'   => 'ChatGPT',
			'redirect_uris' => array( self::CHATGPT ),
		);
		$first = $this->register( $body )->get_data()['client_id'];

		$this->assertSame( $first, $this->register( $body )->get_data()['client_id'] );
		$this->assertSame( 1, ( new ClientStore() )->count() );
	}

	/**
	 * Malformed or unsupported registrations are refused with an OAuth error code.
	 */
	public function test_invalid_registrations(): void {
		$cases = array(
			'not json'           => array( 'nonsense', 'rest_invalid_json' ),
			'json list'          => array( '[1,2]', 'invalid_redirect_uri' ),
			'no uris'            => array( array( 'client_name' => 'x' ), 'invalid_redirect_uri' ),
			'empty uris'         => array( array( 'redirect_uris' => array() ), 'invalid_redirect_uri' ),
			'uris not a list'    => array( array( 'redirect_uris' => self::CHATGPT ), 'invalid_redirect_uri' ),
			'foreign uri'        => array( array( 'redirect_uris' => array( 'https://evil.example/cb' ) ), 'invalid_redirect_uri' ),
			'one bad among good' => array( array( 'redirect_uris' => array( self::CHATGPT, 'https://evil.example/cb' ) ), 'invalid_redirect_uri' ),
			'six uris'           => array( array( 'redirect_uris' => array_fill( 0, 6, self::CHATGPT ) ), 'invalid_redirect_uri' ),
			'secret method'      => array(
				array(
					'redirect_uris'              => array( self::CHATGPT ),
					'token_endpoint_auth_method' => 'client_secret_basic',
				),
				'invalid_client_metadata',
			),
			'implicit grant'     => array(
				array(
					'redirect_uris' => array( self::CHATGPT ),
					'grant_types'   => array( 'implicit' ),
				),
				'invalid_client_metadata',
			),
			'token response'     => array(
				array(
					'redirect_uris'  => array( self::CHATGPT ),
					'response_types' => array( 'token' ),
				),
				'invalid_client_metadata',
			),
		);

		foreach ( $cases as $label => $case ) {
			$response = $this->register( $case[0] );
			$this->assertSame( 400, $response->get_status(), $label );
			$this->assertSame( $case[1], $response->get_data()['error'] ?? $response->get_data()['code'], $label );
		}

		$this->assertSame( 0, ( new ClientStore() )->count(), 'Nothing is stored for refused requests.' );
	}

	/**
	 * Names are cleaned and shortened.
	 */
	public function test_client_name_is_sanitized(): void {
		$this->assertSame( 'scriptalert(1)/scriptName', Policy::client_name( "<script>alert(1)</script>\nName" ) );
		$this->assertStringNotContainsString( '<', Policy::client_name( '<b>x</b>' ) );
		$this->assertSame( Policy::MAX_NAME_LENGTH, strlen( Policy::client_name( str_repeat( 'a', 500 ) ) ) );
		$this->assertSame( '', Policy::client_name( array( 'x' ) ) );
	}

	/**
	 * The number of clients is capped and flooding is rate limited.
	 */
	public function test_limits(): void {
		$store = new ClientStore();
		for ( $i = 0; $i < Policy::MAX_CLIENTS; $i++ ) {
			$this->assertNotNull( $store->register( 'c' . $i, array( self::CHATGPT ) ) );
		}
		$this->assertNull( $store->register( 'one too many', array( self::CHATGPT ) ) );

		$response = $this->register(
			array(
				'client_name'   => 'late',
				'redirect_uris' => array( self::CHATGPT ),
			)
		);
		$this->assertSame( 503, $response->get_status() );
	}

	/**
	 * Clients that never obtained a token free their place after a day; a client with a live token keeps it.
	 */
	public function test_idle_clients_are_purged_when_the_cap_is_reached(): void {
		$store   = new ClientStore();
		$user_id = self::factory()->user->create();
		$kept    = null;

		for ( $i = 0; $i < Policy::MAX_CLIENTS; $i++ ) {
			$client = $store->register( 'c' . $i, array( self::CHATGPT ) );
			$option = 'wpar_cli_' . $client['client_id'];
			$record = get_option( $option );

			$record['created'] = time() - ClientStore::IDLE_TTL - 10;
			update_option( $option, $record );

			if ( 0 === $i ) {
				$kept = $client['client_id'];
				( new \WpAuditReader\OAuth\TokenStore() )->issue( 'access', $user_id, $kept, 'grant', 3600 );
			}
		}

		$this->assertNotNull( $store->register( 'fresh', array( self::CHATGPT ) ) );
		$this->assertNotNull( $store->get( $kept ) );
		$this->assertSame( 2, $store->count() );
	}

	/**
	 * A client registered a moment ago is not purged to make room.
	 */
	public function test_recent_clients_are_not_purged(): void {
		$store = new ClientStore();
		for ( $i = 0; $i < Policy::MAX_CLIENTS; $i++ ) {
			$store->register( 'c' . $i, array( self::CHATGPT ) );
		}

		$this->assertNull( $store->register( 'late', array( self::CHATGPT ) ) );
		$this->assertSame( Policy::MAX_CLIENTS, $store->count() );
	}

	/**
	 * Registrations from one address are rate limited.
	 */
	public function test_registration_rate_limit(): void {
		$statuses = array();
		for ( $i = 0; $i < 12; $i++ ) {
			$statuses[] = $this->register( array( 'redirect_uris' => array( 'https://evil.example/cb' ) ) )->get_status();
		}

		$this->assertSame( 429, end( $statuses ) );
		$this->assertSame( 400, $statuses[0] );
	}

	/**
	 * The endpoint does not exist while OAuth, or the kill switch, is off.
	 */
	public function test_registration_is_closed_when_disabled(): void {
		$body = array( 'redirect_uris' => array( self::CHATGPT ) );

		update_option( Settings::OPTION, array( 'enabled' => true ) );
		$this->assertSame( 404, $this->register( $body )->get_status() );

		update_option( Settings::OPTION, array( 'oauth_enabled' => true ) );
		$this->assertSame( 404, $this->register( $body )->get_status() );
		$this->assertSame( 0, ( new ClientStore() )->count() );
	}

	/**
	 * The gate needs HTTPS outside a local environment.
	 */
	public function test_gate_requires_https(): void {
		unset( $_SERVER['HTTPS'] );

		$production = static function (): string {
			return 'production';
		};
		$local      = static function (): string {
			return 'local';
		};

		$refused = ( new Gate( null, $production ) )->admit( 'test', 5 );
		$this->assertWPError( $refused );
		$this->assertSame( 403, $refused->get_error_data()['status'] );
		$this->assertTrue( ( new Gate( null, $local ) )->admit( 'test', 5 ) );
	}

	/**
	 * Discovery documents list only what the server implements and nothing secret.
	 */
	public function test_discovery_documents(): void {
		$server = Metadata::authorization_server();

		$this->assertSame( array( 'S256' ), $server['code_challenge_methods_supported'] );
		$this->assertSame( array( 'none' ), $server['token_endpoint_auth_methods_supported'] );
		$this->assertSame( array( 'none' ), $server['revocation_endpoint_auth_methods_supported'] );
		$this->assertTrue( $server['authorization_response_iss_parameter_supported'] );
		$this->assertSame( array( 'code' ), $server['response_types_supported'] );
		$this->assertSame( untrailingslashit( home_url() ), $server['issuer'] );
		$this->assertSame( array( Metadata::issuer() ), Metadata::protected_resource()['authorization_servers'] );
		$this->assertSame( rest_url( 'audit-reader/mcp' ), Metadata::protected_resource()['resource'] );
	}

	/**
	 * Only the documented well-known paths map to a document.
	 */
	public function test_well_known_paths(): void {
		$this->assertNotNull( Metadata::document_for( '/.well-known/oauth-authorization-server' ) );
		$this->assertNotNull( Metadata::document_for( '/.well-known/oauth-protected-resource' ) );
		$this->assertNotNull( Metadata::document_for( '/.well-known/oauth-protected-resource/wp-json/audit-reader/mcp' ) );

		foreach ( array( '/.well-known/openid-configuration', '/.well-known/oauth-authorization-server/x', '/.well-known/oauth-protected-resource/wp-json/other', '/.well-known/', '/wp-json/audit-reader/mcp' ) as $path ) {
			$this->assertNull( Metadata::document_for( $path ), $path );
		}
	}

	/**
	 * A 401 from the MCP endpoint points a client at the discovery document, a 401 elsewhere does not.
	 */
	public function test_challenge_header(): void {
		$mcp    = new WP_REST_Request( 'POST', '/audit-reader/mcp' );
		$other  = new WP_REST_Request( 'GET', '/wp/v2/users' );
		$server = rest_get_server();

		$response = Module::challenge( new WP_REST_Response( null, 401 ), $server, $mcp );
		$this->assertStringContainsString( 'resource_metadata="' . Metadata::resource_metadata_url() . '"', $response->get_headers()['WWW-Authenticate'] );

		$this->assertStringNotContainsString( 'invalid_token', $response->get_headers()['WWW-Authenticate'], 'no token was presented' );

		$presented = new WP_REST_Request( 'POST', '/audit-reader/mcp' );
		$presented->set_header( 'Authorization', 'Bearer wpar_at_expired' );
		$this->assertStringContainsString( 'error="invalid_token"', Module::challenge( new WP_REST_Response( null, 401 ), $server, $presented )->get_headers()['WWW-Authenticate'] );

		$this->assertArrayNotHasKey( 'WWW-Authenticate', Module::challenge( new WP_REST_Response( null, 401 ), $server, $other )->get_headers() );
		$this->assertArrayNotHasKey( 'WWW-Authenticate', Module::challenge( new WP_REST_Response( null, 200 ), $server, $mcp )->get_headers() );

		update_option( Settings::OPTION, array( 'enabled' => true ) );
		$this->assertArrayNotHasKey( 'WWW-Authenticate', Module::challenge( new WP_REST_Response( null, 401 ), $server, $mcp )->get_headers() );
	}
}
