<?php
/**
 * Integration tests for the token and revocation endpoints and the full OAuth flow.
 *
 * @package WpAuditReader
 */

use WpAuditReader\AccessGuard;
use WpAuditReader\OAuth\AuthCodes;
use WpAuditReader\OAuth\ClientStore;
use WpAuditReader\OAuth\Consent;
use WpAuditReader\OAuth\TokenStore;
use WpAuditReader\Role;
use WpAuditReader\Settings;

/**
 * Token endpoint tests.
 */
final class OAuthTokenTest extends WP_UnitTestCase {

	private const REDIRECT  = 'https://chatgpt.com/connector_platform_oauth_redirect';
	private const VERIFIER  = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
	private const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

	/**
	 * Server variables restored after each test.
	 *
	 * @var array<string,mixed>
	 */
	private $server;

	/**
	 * Registered client.
	 *
	 * @var array<string,mixed>
	 */
	private $client;

	/**
	 * Audit reader account the tokens act as.
	 *
	 * @var int
	 */
	private $reader;

	/**
	 * Enables OAuth over HTTPS and registers a client.
	 */
	public function set_up(): void {
		parent::set_up();
		Role::register();
		AccessGuard::reset();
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
		$this->client              = ( new ClientStore() )->register( 'ChatGPT', array( self::REDIRECT ) );
		$this->reader              = self::factory()->user->create( array( 'role' => Role::NAME ) );
		$GLOBALS['wp_rest_server'] = null;
		rest_get_server();
	}

	/**
	 * Restores the request.
	 */
	public function tear_down(): void {
		$_SERVER = $this->server;
		AccessGuard::reset();
		parent::tear_down();
	}

	/**
	 * Calls an OAuth endpoint.
	 *
	 * @param string              $route  Route below /audit-reader/oauth.
	 * @param array<string,mixed> $params Body parameters.
	 */
	private function post( string $route, array $params ): WP_REST_Response {
		$request = new WP_REST_Request( 'POST', '/audit-reader/oauth/' . $route );
		$request->set_header( 'Content-Type', 'application/x-www-form-urlencoded' );
		$request->set_body_params( $params );

		return rest_do_request( $request );
	}

	/**
	 * Issues an authorization code the way the consent screen does.
	 */
	private function code(): string {
		return ( new AuthCodes() )->issue(
			array(
				'client_id'      => $this->client['client_id'],
				'redirect_uri'   => self::REDIRECT,
				'code_challenge' => self::CHALLENGE,
				'user_id'        => $this->reader,
				'grant_id'       => 'grant-1',
			)
		);
	}

	/**
	 * Parameters of a valid code exchange.
	 *
	 * @param array<string,mixed> $override Values to replace.
	 * @return array<string,mixed>
	 */
	private function exchange( array $override = array() ): array {
		return array_merge(
			array(
				'grant_type'    => 'authorization_code',
				'client_id'     => $this->client['client_id'],
				'code'          => $this->code(),
				'redirect_uri'  => self::REDIRECT,
				'code_verifier' => self::VERIFIER,
			),
			$override
		);
	}

	/**
	 * Obtains a token pair.
	 *
	 * @return array<string,mixed>
	 */
	private function tokens(): array {
		$response = $this->post( 'token', $this->exchange() );
		$this->assertSame( 200, $response->get_status() );

		return $response->get_data();
	}

	/**
	 * Presents an access token to the guard and returns the authenticated user.
	 *
	 * @param string $token Access token.
	 * @return int|false
	 */
	private function bearer( string $token ) {
		AccessGuard::reset();
		$_SERVER['REQUEST_URI']        = '/wp-json/audit-reader/mcp';
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;

		return AccessGuard::authenticate_bearer( false );
	}

	/**
	 * The whole flow: register, consent, exchange, use, refresh, use again.
	 */
	public function test_full_flow(): void {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$form = array(
			'client_id'             => $this->client['client_id'],
			'redirect_uri'          => self::REDIRECT,
			'response_type'         => 'code',
			'code_challenge'        => self::CHALLENGE,
			'code_challenge_method' => 'S256',
			'state'                 => 'xyz',
			'_wpnonce'              => wp_create_nonce( Consent::NONCE ),
			'decision'              => 'allow',
			'user_id'               => (string) $this->reader,
		);
		parse_str( (string) wp_parse_url( (string) Consent::decide( $form ), PHP_URL_QUERY ), $query );
		wp_set_current_user( 0 );

		$response = $this->post(
			'token',
			array(
				'grant_type'    => 'authorization_code',
				'client_id'     => $this->client['client_id'],
				'code'          => $query['code'],
				'redirect_uri'  => self::REDIRECT,
				'code_verifier' => self::VERIFIER,
			)
		);
		$tokens   = $response->get_data();

		$this->assertSame( 200, $response->get_status() );
		$this->assertSame( 'Bearer', $tokens['token_type'] );
		$this->assertSame( 'no-store', $response->get_headers()['Cache-Control'] );
		$this->assertSame( $this->reader, $this->bearer( $tokens['access_token'] ) );

		$refreshed = $this->post(
			'token',
			array(
				'grant_type'    => 'refresh_token',
				'client_id'     => $this->client['client_id'],
				'refresh_token' => $tokens['refresh_token'],
			)
		);
		$this->assertSame( 200, $refreshed->get_status() );
		$this->assertNotSame( $tokens['access_token'], $refreshed->get_data()['access_token'] );
		$this->assertSame( $this->reader, $this->bearer( $refreshed->get_data()['access_token'] ) );
	}

	/**
	 * Anything wrong with the code exchange gives invalid_grant, and the code is spent either way.
	 */
	public function test_code_exchange_failures(): void {
		$cases = array(
			'wrong verifier' => array( 'code_verifier' => str_repeat( 'a', 43 ) ),
			'no verifier'    => array( 'code_verifier' => null ),
			'wrong redirect' => array( 'redirect_uri' => 'https://chatgpt.com/other' ),
			'no redirect'    => array( 'redirect_uri' => null ),
			'unknown code'   => array( 'code' => 'wpar_ac_' . str_repeat( '0', 64 ) ),
			'malformed code' => array( 'code' => "x' OR 1=1" ),
			'no code'        => array( 'code' => null ),
			'array code'     => array( 'code' => array( 'x' ) ),
		);

		foreach ( $cases as $label => $override ) {
			$params   = $this->exchange( $override );
			$response = $this->post( 'token', $params );

			$this->assertSame( 400, $response->get_status(), $label );
			$this->assertSame( 'invalid_grant', $response->get_data()['error'], $label );
			$this->assertArrayNotHasKey( 'access_token', $response->get_data(), $label );

			if ( is_string( $params['code'] ?? null ) && 0 === strpos( $params['code'], 'wpar_ac_' ) ) {
				$this->assertNull( ( new AuthCodes() )->redeem( $params['code'] ), $label . ': the code is spent' );
			}
		}
	}

	/**
	 * A code given to one client cannot be used by another.
	 */
	public function test_code_is_bound_to_the_client(): void {
		$other = ( new ClientStore() )->register( 'Other', array( 'https://claude.ai/api/mcp/auth_callback' ) );

		$response = $this->post( 'token', $this->exchange( array( 'client_id' => $other['client_id'] ) ) );

		$this->assertSame( 'invalid_grant', $response->get_data()['error'] );
	}

	/**
	 * A code is single use over HTTP too.
	 */
	public function test_code_replay(): void {
		$params = $this->exchange();

		$this->assertSame( 200, $this->post( 'token', $params )->get_status() );
		$this->assertSame( 400, $this->post( 'token', $params )->get_status() );
	}

	/**
	 * Presenting a used code again revokes what it produced, but only for the client it was issued to.
	 */
	public function test_code_replay_revokes_the_tokens_it_produced(): void {
		$params = $this->exchange();
		$tokens = $this->post( 'token', $params )->get_data();
		$other  = ( new ClientStore() )->register( 'Other', array( self::REDIRECT, 'https://claude.ai/api/mcp/auth_callback' ) );

		$this->post( 'token', array_merge( $params, array( 'client_id' => $other['client_id'] ) ) );
		$this->assertSame( $this->reader, $this->bearer( $tokens['access_token'] ), 'another client cannot revoke it' );

		$this->assertSame( 400, $this->post( 'token', $params )->get_status() );
		$this->assertFalse( $this->bearer( $tokens['access_token'] ), 'the access token is revoked' );
		$this->assertSame(
			'invalid_grant',
			$this->post(
				'token',
				array(
					'grant_type'    => 'refresh_token',
					'client_id'     => $this->client['client_id'],
					'refresh_token' => $tokens['refresh_token'],
				)
			)->get_data()['error']
		);
	}

	/**
	 * The grant type must match exactly; loosely equal values are not grants.
	 */
	public function test_grant_type_is_compared_strictly(): void {
		foreach ( array( true, 0, 1, array( 'authorization_code' ) ) as $value ) {
			$request = new WP_REST_Request( 'POST', '/audit-reader/oauth/token' );
			$request->set_header( 'Content-Type', 'application/json' );
			$request->set_body(
				(string) wp_json_encode(
					array(
						'client_id'  => $this->client['client_id'],
						'grant_type' => $value,
					)
				)
			);

			$this->assertSame( 'unsupported_grant_type', rest_do_request( $request )->get_data()['error'], wp_json_encode( $value ) );
		}
	}

	/**
	 * An authorization cannot be refreshed forever: it ends at an absolute lifetime and never outlives it.
	 */
	public function test_authorization_has_an_absolute_lifetime(): void {
		$store   = new TokenStore();
		$args    = static function ( string $client, string $token ): array {
			return array(
				'grant_type'    => 'refresh_token',
				'client_id'     => $client,
				'refresh_token' => $token,
			);
		};
		$expired = $store->issue( TokenStore::REFRESH, $this->reader, $this->client['client_id'], 'old-grant', 3600, time() - TokenStore::MAX_GRANT_TTL - 10 );
		$this->assertSame( 'invalid_grant', $this->post( 'token', $args( $this->client['client_id'], $expired ) )->get_data()['error'] );

		$ending = $store->issue( TokenStore::REFRESH, $this->reader, $this->client['client_id'], 'ending-grant', 3600, time() - TokenStore::MAX_GRANT_TTL + 100 );
		$data   = $this->post( 'token', $args( $this->client['client_id'], $ending ) )->get_data();
		$record = $store->record( $data['refresh_token'] );

		$this->assertLessThanOrEqual( time() + 100, $record['expires'] );
		$this->assertEqualsWithDelta( time() - TokenStore::MAX_GRANT_TTL + 100, $record['origin'], 5, 'rotation keeps the original grant time' );
	}

	/**
	 * A token minted for a grant after its revocation does not work.
	 */
	public function test_revoked_grant_rejects_tokens_issued_afterwards(): void {
		$store = new TokenStore();
		$store->revoke_grant( 'late-grant' );

		$late = $store->issue( TokenStore::ACCESS, $this->reader, $this->client['client_id'], 'late-grant', 3600 );

		$this->assertNull( $store->find( $late, TokenStore::ACCESS ) );
		$this->assertFalse( $this->bearer( $late ) );
	}

	/**
	 * A code of an account that lost the role is refused.
	 */
	public function test_code_of_demoted_account(): void {
		$params = $this->exchange();
		( new WP_User( $this->reader ) )->set_role( 'subscriber' );

		$this->assertSame( 'invalid_grant', $this->post( 'token', $params )->get_data()['error'] );
	}

	/**
	 * Unknown clients, unknown grant types and missing parameters.
	 */
	public function test_request_errors(): void {
		$this->assertSame( 401, $this->post( 'token', $this->exchange( array( 'client_id' => 'nope' ) ) )->get_status() );
		$this->assertSame( 'invalid_client', $this->post( 'token', array( 'grant_type' => 'authorization_code' ) )->get_data()['error'] );

		foreach ( array( 'password', 'client_credentials', 'implicit', '', null ) as $type ) {
			$response = $this->post(
				'token',
				array(
					'grant_type' => $type,
					'client_id'  => $this->client['client_id'],
				)
			);
			$this->assertSame( 'unsupported_grant_type', $response->get_data()['error'] );
		}
	}

	/**
	 * Credentials in a query string are not accepted.
	 */
	public function test_query_string_credentials_are_ignored(): void {
		$request = new WP_REST_Request( 'POST', '/audit-reader/oauth/token' );
		$request->set_query_params( $this->exchange() );

		$this->assertSame( 401, rest_do_request( $request )->get_status() );
	}

	/**
	 * A refresh token works once; presenting it again revokes the whole authorization.
	 */
	public function test_refresh_token_reuse_revokes_the_grant(): void {
		$first = $this->tokens();
		$args  = array(
			'grant_type'    => 'refresh_token',
			'client_id'     => $this->client['client_id'],
			'refresh_token' => $first['refresh_token'],
		);

		$second = $this->post( 'token', $args );
		$this->assertSame( 200, $second->get_status() );
		$this->assertSame( $this->reader, $this->bearer( $second->get_data()['access_token'] ) );

		$replay = $this->post( 'token', $args );
		$this->assertSame( 'invalid_grant', $replay->get_data()['error'] );

		$this->assertFalse( $this->bearer( $first['access_token'] ), 'the original access token is revoked' );
		$this->assertFalse( $this->bearer( $second->get_data()['access_token'] ), 'the rotated access token is revoked' );
		$this->assertSame( 'invalid_grant', $this->post( 'token', array_merge( $args, array( 'refresh_token' => $second->get_data()['refresh_token'] ) ) )->get_data()['error'], 'the rotated refresh token is revoked' );
	}

	/**
	 * Refresh tokens belong to their client, and access tokens are not refresh tokens.
	 */
	public function test_refresh_token_checks(): void {
		$tokens = $this->tokens();
		$other  = ( new ClientStore() )->register( 'Other', array( 'https://claude.ai/api/mcp/auth_callback' ) );
		$args   = array(
			'grant_type'    => 'refresh_token',
			'client_id'     => $this->client['client_id'],
			'refresh_token' => $tokens['refresh_token'],
		);

		$this->assertSame( 'invalid_grant', $this->post( 'token', array_merge( $args, array( 'client_id' => $other['client_id'] ) ) )->get_data()['error'] );
		$this->assertSame( 'invalid_grant', $this->post( 'token', array_merge( $args, array( 'refresh_token' => $tokens['access_token'] ) ) )->get_data()['error'] );

		foreach ( array( '', 'wpar_rt_' . str_repeat( 'A', 43 ), null, array( 'x' ) ) as $value ) {
			$this->assertSame( 'invalid_grant', $this->post( 'token', array_merge( $args, array( 'refresh_token' => $value ) ) )->get_data()['error'] );
		}

		$this->assertSame( 200, $this->post( 'token', $args )->get_status(), 'failed attempts by others do not spend the token' );
	}

	/**
	 * An account that lost the role cannot refresh, and its tokens are revoked.
	 */
	public function test_refresh_of_demoted_account(): void {
		$tokens = $this->tokens();
		( new WP_User( $this->reader ) )->set_role( 'subscriber' );

		$response = $this->post(
			'token',
			array(
				'grant_type'    => 'refresh_token',
				'client_id'     => $this->client['client_id'],
				'refresh_token' => $tokens['refresh_token'],
			)
		);

		$this->assertSame( 'invalid_grant', $response->get_data()['error'] );
		$this->assertFalse( $this->bearer( $tokens['access_token'] ) );
	}

	/**
	 * Revocation kills the whole authorization, only for the owning client, and never reveals whether a token exists.
	 */
	public function test_revocation(): void {
		$tokens = $this->tokens();
		$other  = ( new ClientStore() )->register( 'Other', array( 'https://claude.ai/api/mcp/auth_callback' ) );

		$this->assertSame(
			200,
			$this->post(
				'revoke',
				array(
					'token'     => 'wpar_at_' . str_repeat( 'A', 43 ),
					'client_id' => $this->client['client_id'],
				)
			)->get_status()
		);
		$this->assertSame(
			200,
			$this->post(
				'revoke',
				array(
					'token'     => $tokens['access_token'],
					'client_id' => $other['client_id'],
				)
			)->get_status()
		);
		$this->assertSame( $this->reader, $this->bearer( $tokens['access_token'] ), 'another client cannot revoke' );

		$this->assertSame(
			200,
			$this->post(
				'revoke',
				array(
					'token'     => $tokens['refresh_token'],
					'client_id' => $this->client['client_id'],
				)
			)->get_status()
		);
		$this->assertFalse( $this->bearer( $tokens['access_token'] ) );
		$this->assertSame(
			400,
			$this->post(
				'token',
				array(
					'grant_type'    => 'refresh_token',
					'client_id'     => $this->client['client_id'],
					'refresh_token' => $tokens['refresh_token'],
				)
			)->get_status()
		);
	}

	/**
	 * Switching OAuth or the whole plugin off revokes everything.
	 */
	public function test_switching_off_revokes_tokens(): void {
		$tokens = $this->tokens();
		update_option( Settings::OPTION, array( 'enabled' => true ) );
		update_option(
			Settings::OPTION,
			array(
				'enabled'       => true,
				'oauth_enabled' => true,
			)
		);
		$this->assertFalse( $this->bearer( $tokens['access_token'] ), 'switching OAuth off dropped the token' );

		$tokens = $this->tokens();
		update_option( Settings::OPTION, array( 'oauth_enabled' => true ) );
		update_option(
			Settings::OPTION,
			array(
				'enabled'       => true,
				'oauth_enabled' => true,
			)
		);
		$this->assertFalse( $this->bearer( $tokens['access_token'] ), 'the kill switch dropped the token' );
	}

	/**
	 * Deleting the account revokes its tokens.
	 */
	public function test_deleting_the_account_revokes_tokens(): void {
		$tokens = $this->tokens();
		wp_delete_user( $this->reader );

		$this->assertSame( 0, ( new TokenStore() )->revoke_user( $this->reader ) );
		$this->assertFalse( $this->bearer( $tokens['access_token'] ) );
	}

	/**
	 * The endpoints are closed when OAuth is off, need HTTPS and are rate limited.
	 */
	public function test_gate(): void {
		$params = $this->exchange();

		$statuses = array();
		for ( $i = 0; $i < 32; $i++ ) {
			$statuses[] = $this->post( 'token', array( 'grant_type' => 'password' ) )->get_status();
		}
		$this->assertSame( 429, end( $statuses ) );

		update_option( Settings::OPTION, array( 'enabled' => true ) );
		$this->assertSame( 404, $this->post( 'token', $params )->get_status() );
		$this->assertSame( 404, $this->post( 'revoke', array( 'token' => 'x' ) )->get_status() );
	}

	/**
	 * Responses never contain secrets beyond the issued tokens, and refusals say nothing about the cause.
	 */
	public function test_errors_are_uniform(): void {
		$responses = array(
			$this->post( 'token', $this->exchange( array( 'code_verifier' => str_repeat( 'a', 43 ) ) ) )->get_data(),
			$this->post( 'token', $this->exchange( array( 'code' => 'wpar_ac_' . str_repeat( '1', 64 ) ) ) )->get_data(),
			$this->post( 'token', $this->exchange( array( 'redirect_uri' => 'https://chatgpt.com/x' ) ) )->get_data(),
		);

		$this->assertCount( 1, array_unique( array_map( 'wp_json_encode', $responses ) ) );
	}
}
