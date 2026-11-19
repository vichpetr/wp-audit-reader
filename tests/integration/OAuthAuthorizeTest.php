<?php
/**
 * Integration tests for the authorization endpoint, consent screen and codes.
 *
 * @package WpAuditReader
 */

use WpAuditReader\OAuth\AuthCodes;
use WpAuditReader\OAuth\AuthorizationRequest;
use WpAuditReader\OAuth\ClientStore;
use WpAuditReader\OAuth\Consent;
use WpAuditReader\OAuth\Metadata;
use WpAuditReader\OAuth\Pkce;
use WpAuditReader\Role;
use WpAuditReader\Settings;

/**
 * Authorization tests.
 */
final class OAuthAuthorizeTest extends WP_UnitTestCase {

	private const REDIRECT  = 'https://chatgpt.com/connector_platform_oauth_redirect';
	private const VERIFIER  = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
	private const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

	/**
	 * Registered client.
	 *
	 * @var array<string,mixed>
	 */
	private $client;

	/**
	 * Enables OAuth, registers a client and signs in an administrator.
	 */
	public function set_up(): void {
		parent::set_up();
		Role::register();
		update_option(
			Settings::OPTION,
			array(
				'enabled'       => true,
				'oauth_enabled' => true,
			)
		);
		$this->client = ( new ClientStore() )->register( 'ChatGPT', array( self::REDIRECT ) );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
	}

	/**
	 * A complete, valid set of query parameters.
	 *
	 * @param array<string,mixed> $override Values to replace.
	 * @return array<string,mixed>
	 */
	private function params( array $override = array() ): array {
		return array_merge(
			array(
				'client_id'             => $this->client['client_id'],
				'redirect_uri'          => self::REDIRECT,
				'response_type'         => 'code',
				'code_challenge'        => self::CHALLENGE,
				'code_challenge_method' => 'S256',
				'state'                 => 'abc 123/+',
			),
			$override
		);
	}

	/**
	 * A submitted consent form.
	 *
	 * @param array<string,mixed> $override Values to replace.
	 * @return array<string,mixed>
	 */
	private function form( array $override = array() ): array {
		return $this->params(
			array_merge(
				array(
					'_wpnonce' => wp_create_nonce( Consent::NONCE ),
					'decision' => 'allow',
					'user_id'  => (string) self::factory()->user->create( array( 'role' => Role::NAME ) ),
				),
				$override
			)
		);
	}

	/**
	 * Query parameters of a redirect address.
	 *
	 * @param string $url Address.
	 * @return array<string,string>
	 */
	private function query_of( string $url ): array {
		parse_str( (string) wp_parse_url( $url, PHP_URL_QUERY ), $query );

		return $query;
	}

	/**
	 * The RFC 7636 test vector verifies, and wrong or malformed verifiers do not.
	 */
	public function test_pkce(): void {
		$this->assertTrue( Pkce::valid_challenge( self::CHALLENGE ) );
		$this->assertTrue( Pkce::verify( self::VERIFIER, self::CHALLENGE ) );

		foreach ( array( 'short', str_repeat( 'a', 43 ), self::VERIFIER . 'x', '', null, array(), str_repeat( 'a', 129 ), self::CHALLENGE ) as $verifier ) {
			$this->assertFalse( Pkce::verify( $verifier, self::CHALLENGE ) );
		}
		foreach ( array( '', 'abc', self::CHALLENGE . '=', str_repeat( '+', 43 ), null, 5 ) as $challenge ) {
			$this->assertFalse( Pkce::valid_challenge( $challenge ) );
		}
	}

	/**
	 * A valid request is accepted.
	 */
	public function test_valid_request(): void {
		$request = AuthorizationRequest::parse( $this->params(), new ClientStore() );

		$this->assertTrue( $request['ok'] );
		$this->assertSame( self::REDIRECT, $request['redirect_uri'] );
	}

	/**
	 * Untrusted clients and redirect addresses are reported to the user, never to the address.
	 */
	public function test_fatal_errors(): void {
		$cases = array(
			array( 'client_id' => 'wpar_c_' . str_repeat( '0', 32 ) ),
			array( 'client_id' => null ),
			array( 'client_id' => array( 'x' ) ),
			array( 'redirect_uri' => 'https://chatgpt.com/other' ),
			array( 'redirect_uri' => self::REDIRECT . '/' ),
			array( 'redirect_uri' => 'https://evil.example/cb' ),
			array( 'redirect_uri' => null ),
			array( 'state' => str_repeat( 's', 600 ) ),
			array( 'state' => array( 'x' ) ),
		);

		foreach ( $cases as $override ) {
			$request = AuthorizationRequest::parse( $this->params( $override ), new ClientStore() );
			$this->assertFalse( $request['ok'], wp_json_encode( $override ) );
			$this->assertTrue( $request['fatal'], wp_json_encode( $override ) );
			$this->assertSame( '', $request['redirect_uri'], 'A fatal error carries no address to redirect to.' );
		}
	}

	/**
	 * Protocol errors go back to the registered address.
	 */
	public function test_protocol_errors(): void {
		$cases = array(
			'unsupported_response_type' => array( 'response_type' => 'token' ),
			'invalid_request'           => array( 'code_challenge_method' => 'plain' ),
			'invalid_scope'             => array( 'scope' => 'audit:read admin' ),
			'invalid_target'            => array( 'resource' => 'https://other.example/mcp' ),
		);

		foreach ( $cases as $error => $override ) {
			$request = AuthorizationRequest::parse( $this->params( $override ), new ClientStore() );
			$this->assertFalse( $request['ok'], $error );
			$this->assertFalse( $request['fatal'], $error );
			$this->assertSame( $error, $request['error'] );
			$this->assertSame( self::REDIRECT, $request['redirect_uri'] );
		}

		foreach ( array( array( 'code_challenge' => null ), array( 'code_challenge' => 'short' ), array( 'code_challenge_method' => null ) ) as $override ) {
			$this->assertSame( 'invalid_request', AuthorizationRequest::parse( $this->params( $override ), new ClientStore() )['error'] );
		}

		$this->assertTrue( AuthorizationRequest::parse( $this->params( array( 'resource' => Metadata::resource() . '/' ) ), new ClientStore() )['ok'] );
		$this->assertTrue( AuthorizationRequest::parse( $this->params( array( 'scope' => 'audit:read' ) ), new ClientStore() )['ok'] );
	}

	/**
	 * Approval returns a code bound to the request, and the state comes back untouched.
	 */
	public function test_approval_issues_a_code(): void {
		$form = $this->form();
		$url  = Consent::decide( $form );

		$this->assertIsString( $url );
		$this->assertStringStartsWith( self::REDIRECT . '?', $url );

		$query = $this->query_of( $url );
		$this->assertSame( 'abc 123/+', $query['state'] );
		$this->assertSame( untrailingslashit( home_url() ), $query['iss'] );

		$grant = ( new AuthCodes() )->redeem( $query['code'] );
		$this->assertSame( (int) $form['user_id'], $grant['user_id'] );
		$this->assertSame( $this->client['client_id'], $grant['client_id'] );
		$this->assertSame( self::CHALLENGE, $grant['code_challenge'] );
	}

	/**
	 * A code works exactly once.
	 */
	public function test_code_is_single_use(): void {
		$code  = $this->query_of( (string) Consent::decide( $this->form() ) )['code'];
		$codes = new AuthCodes();

		$this->assertNotNull( $codes->redeem( $code ) );
		$this->assertNull( $codes->redeem( $code ) );
	}

	/**
	 * A code expires and is not stored in plain text.
	 */
	public function test_code_expires_and_is_hashed(): void {
		global $wpdb;

		$code = $this->query_of( (string) Consent::decide( $this->form() ) )['code'];

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the test inspects the options table directly.
		$this->assertSame( 0, (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s OR option_value LIKE %s", '%' . $wpdb->esc_like( $code ) . '%', '%' . $wpdb->esc_like( $code ) . '%' ) ) );

		$name           = 'wpar_code_' . hash( 'sha256', $code );
		$row            = get_option( $name );
		$row['expires'] = time() - 1;
		update_option( $name, $row );

		$this->assertNull( ( new AuthCodes() )->redeem( $code ) );
	}

	/**
	 * Malformed codes never reach the database.
	 */
	public function test_malformed_codes(): void {
		$codes = new AuthCodes();

		foreach ( array( '', 'x', 'wpar_ac_', "wpar_ac_' OR 1=1", 'wpar_ac_' . str_repeat( 'g', 64 ), null, array(), 7 ) as $code ) {
			$this->assertNull( $codes->redeem( $code ) );
		}
	}

	/**
	 * Denial sends access_denied and no code.
	 */
	public function test_denial(): void {
		$query = $this->query_of( (string) Consent::decide( $this->form( array( 'decision' => 'deny' ) ) ) );

		$this->assertSame( 'access_denied', $query['error'] );
		$this->assertArrayNotHasKey( 'code', $query );
		$this->assertSame( 'abc 123/+', $query['state'] );
	}

	/**
	 * Only a real decision of "allow" approves.
	 */
	public function test_only_allow_approves(): void {
		foreach ( array( null, '', 'ALLOW', 'yes', array( 'allow' ) ) as $decision ) {
			$query = $this->query_of( (string) Consent::decide( $this->form( array( 'decision' => $decision ) ) ) );
			$this->assertArrayNotHasKey( 'code', $query );
		}
	}

	/**
	 * Without a valid nonce nothing is approved.
	 */
	public function test_nonce_is_required(): void {
		foreach ( array( 'bad', '', null, array( 'x' ) ) as $nonce ) {
			$result = Consent::decide( $this->form( array( '_wpnonce' => $nonce ) ) );
			$this->assertWPError( $result );
		}

		$form = $this->form();
		unset( $form['_wpnonce'] );
		$this->assertWPError( Consent::decide( $form ) );
	}

	/**
	 * A nonce of another user is no good.
	 */
	public function test_nonce_is_bound_to_the_user(): void {
		$form = $this->form();
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );

		$this->assertWPError( Consent::decide( $form ) );
	}

	/**
	 * Only an administrator approves; the audit reader cannot approve itself.
	 */
	public function test_only_administrators_approve(): void {
		$form = $this->form();

		foreach ( array( 'editor', 'subscriber', Role::NAME ) as $role ) {
			wp_set_current_user( self::factory()->user->create( array( 'role' => $role ) ) );
			$form['_wpnonce'] = wp_create_nonce( Consent::NONCE );
			$this->assertWPError( Consent::decide( $form ), $role );
		}

		wp_set_current_user( 0 );
		$form['_wpnonce'] = wp_create_nonce( Consent::NONCE );
		$this->assertWPError( Consent::decide( $form ) );
	}

	/**
	 * The token can only act as an account with the audit reader role.
	 */
	public function test_account_must_be_an_audit_reader(): void {
		$other = self::factory()->user->create( array( 'role' => 'administrator' ) );

		foreach ( array( (string) $other, '0', '-1', 'abc', '99999999', '', null ) as $user_id ) {
			$result = Consent::decide( $this->form( array( 'user_id' => $user_id ) ) );
			$this->assertWPError( $result, (string) $user_id );
			$this->assertSame( 'invalid_user', $result->get_error_code() );
		}
	}

	/**
	 * The request is validated again on submit: a tampered redirect address is refused, not followed.
	 */
	public function test_submitted_request_is_revalidated(): void {
		$result = Consent::decide( $this->form( array( 'redirect_uri' => 'https://evil.example/cb' ) ) );
		$this->assertWPError( $result );

		$result = Consent::decide( $this->form( array( 'code_challenge_method' => 'plain' ) ) );
		$this->assertStringStartsWith( self::REDIRECT, $result );
		$this->assertSame( 'invalid_request', $this->query_of( $result )['error'] );
	}

	/**
	 * Nothing works while OAuth or the kill switch is off.
	 */
	public function test_disabled(): void {
		$form = $this->form();

		update_option( Settings::OPTION, array( 'enabled' => true ) );
		$this->assertWPError( Consent::decide( $form ) );

		update_option( Settings::OPTION, array( 'oauth_enabled' => true ) );
		$this->assertWPError( Consent::decide( $form ) );
	}

	/**
	 * The page escapes everything an attacker controls and carries the nonce.
	 */
	public function test_render_escapes_client_input(): void {
		$client = ( new ClientStore() )->register( '"><script>alert(1)</script>', array( self::REDIRECT ) );
		$params = $this->params(
			array(
				'client_id' => $client['client_id'],
				'state'     => '"><img src=x onerror=alert(1)>',
			)
		);
		$html   = Consent::render(
			AuthorizationRequest::parse( $params, new ClientStore() ),
			array(
				array(
					'id'    => 5,
					'login' => '<b>reader</b>',
				),
			),
			$params
		);

		$this->assertStringNotContainsString( '<script>', $html );
		$this->assertStringNotContainsString( '<img', $html );
		$this->assertStringNotContainsString( '<b>reader', $html );
		$this->assertStringContainsString( 'name="_wpnonce"', $html );
		$this->assertStringContainsString( 'chatgpt.com', $html );
	}

	/**
	 * With no audit reader account the page asks for one instead of offering a form.
	 */
	public function test_render_without_accounts(): void {
		$html = Consent::render( AuthorizationRequest::parse( $this->params(), new ClientStore() ), array(), $this->params() );

		$this->assertStringNotContainsString( '<form', $html );
	}
}
