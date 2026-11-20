<?php
/**
 * Integration tests for the access guard.
 *
 * @package WpAuditReader
 */

use WpAuditReader\AccessGuard;
use WpAuditReader\OAuth\TokenStore;
use WpAuditReader\RateLimiter;
use WpAuditReader\Role;
use WpAuditReader\Settings;

/**
 * Access guard tests.
 */
final class AccessGuardTest extends WP_UnitTestCase {

	/**
	 * Server variables restored after each test.
	 *
	 * @var array<string,mixed>
	 */
	private $server;

	/**
	 * Prepares an enabled, HTTPS request.
	 */
	public function set_up(): void {
		parent::set_up();
		Role::register();
		AccessGuard::reset();
		$this->server = $_SERVER;

		$_SERVER['HTTPS']       = 'on';
		$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
		$this->configure( array( 'enabled' => true ) );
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
	 * Stores settings.
	 *
	 * @param array<string,mixed> $settings Settings.
	 */
	private function configure( array $settings ): void {
		update_option( Settings::OPTION, $settings );
	}

	/**
	 * Creates a user and marks them as authenticated by an Application Password.
	 *
	 * @param string $role Role.
	 */
	private function sign_in_with_application_password( string $role ): int {
		$user_id = self::factory()->user->create( array( 'role' => $role ) );
		wp_set_current_user( $user_id );
		AccessGuard::remember_app_password_user( get_user_by( 'id', $user_id ) );

		return $user_id;
	}

	/**
	 * Asserts a denial.
	 *
	 * @param mixed  $result Guard result.
	 * @param string $code   Expected error code.
	 * @param int    $status Expected HTTP status.
	 */
	private function assertDenied( $result, string $code, int $status ): void {
		$this->assertWPError( $result );
		$this->assertSame( $code, $result->get_error_code() );
		$this->assertSame( $status, $result->get_error_data()['status'] );
	}

	/**
	 * A correct request passes.
	 */
	public function test_audit_reader_with_application_password_is_allowed(): void {
		$this->sign_in_with_application_password( Role::NAME );

		$this->assertTrue( ( new AccessGuard() )->check() );
	}

	/**
	 * The kill switch is off by default and blocks everyone.
	 */
	public function test_disabled_by_default(): void {
		delete_option( Settings::OPTION );
		$this->sign_in_with_application_password( Role::NAME );

		$this->assertDenied( ( new AccessGuard() )->check(), AccessGuard::DISABLED, 403 );
	}

	/**
	 * Plain HTTP is refused outside a local environment.
	 */
	public function test_http_is_refused(): void {
		unset( $_SERVER['HTTPS'] );
		$this->sign_in_with_application_password( Role::NAME );

		$guard = new AccessGuard(
			null,
			static function (): string {
				return 'production';
			}
		);

		$this->assertDenied( $guard->check(), AccessGuard::HTTPS_REQUIRED, 403 );
	}

	/**
	 * Plain HTTP is accepted in a local environment.
	 */
	public function test_http_is_accepted_locally(): void {
		unset( $_SERVER['HTTPS'] );
		$this->sign_in_with_application_password( Role::NAME );

		$guard = new AccessGuard(
			null,
			static function (): string {
				return 'local';
			}
		);

		$this->assertTrue( $guard->check() );
	}

	/**
	 * Anonymous requests get 401.
	 */
	public function test_anonymous_is_unauthorized(): void {
		wp_set_current_user( 0 );

		$this->assertDenied( ( new AccessGuard() )->check(), AccessGuard::UNAUTHENTICATED, 401 );
	}

	/**
	 * A cookie session is not accepted, even for the right user.
	 */
	public function test_cookie_session_is_refused(): void {
		wp_set_current_user( self::factory()->user->create( array( 'role' => Role::NAME ) ) );

		$this->assertDenied( ( new AccessGuard() )->check(), AccessGuard::APP_PASSWORD, 403 );
	}

	/**
	 * Another user, even with an Application Password, gets 403.
	 */
	public function test_other_users_are_forbidden(): void {
		foreach ( array( 'subscriber', 'editor', 'administrator' ) as $role ) {
			AccessGuard::reset();
			$this->sign_in_with_application_password( $role );

			$this->assertDenied( ( new AccessGuard() )->check(), AccessGuard::FORBIDDEN, 403 );
		}
	}

	/**
	 * An administrator who was explicitly granted the capability is allowed.
	 */
	public function test_explicit_grant_to_administrator_is_allowed(): void {
		$this->sign_in_with_application_password( 'administrator' );
		wp_get_current_user()->add_cap( Role::CAP );

		$this->assertTrue( ( new AccessGuard() )->check() );
	}

	/**
	 * The address allowlist is enforced when set.
	 */
	public function test_ip_allowlist(): void {
		$this->sign_in_with_application_password( Role::NAME );
		$this->configure(
			array(
				'enabled'      => true,
				'ip_allowlist' => array( '198.51.100.0/24' ),
			)
		);

		$this->assertDenied( ( new AccessGuard() )->check(), AccessGuard::IP_FORBIDDEN, 403 );

		$_SERVER['REMOTE_ADDR'] = '198.51.100.20';
		$this->assertTrue( ( new AccessGuard() )->check() );
	}

	/**
	 * Proxy headers cannot spoof the address.
	 */
	public function test_forwarded_header_is_ignored(): void {
		$this->sign_in_with_application_password( Role::NAME );
		$this->configure(
			array(
				'enabled'      => true,
				'ip_allowlist' => array( '198.51.100.0/24' ),
			)
		);
		$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.20';

		$this->assertDenied( ( new AccessGuard() )->check(), AccessGuard::IP_FORBIDDEN, 403 );
	}

	/**
	 * Too many requests get 429, and the window resets.
	 */
	public function test_rate_limit(): void {
		$this->sign_in_with_application_password( Role::NAME );
		$this->configure(
			array(
				'enabled'    => true,
				'rate_limit' => 3,
			)
		);

		$now   = 1000000;
		$guard = new AccessGuard(
			new RateLimiter(
				static function () use ( &$now ): int {
					return $now;
				}
			)
		);

		for ( $i = 0; $i < 3; $i++ ) {
			$this->assertTrue( $guard->check(), "Request $i" );
		}
		$this->assertDenied( $guard->check(), AccessGuard::RATE_LIMITED, 429 );

		$now += 61;
		$this->assertTrue( $guard->check() );
	}

	/**
	 * Rate limiting applies to anonymous clients of one address too.
	 */
	public function test_rate_limit_applies_before_authentication(): void {
		wp_set_current_user( 0 );
		$this->configure(
			array(
				'enabled'    => true,
				'rate_limit' => 2,
			)
		);

		$guard = new AccessGuard(
			new RateLimiter(
				static function (): int {
					return 2000000;
				}
			)
		);

		$this->assertDenied( $guard->check(), AccessGuard::UNAUTHENTICATED, 401 );
		$this->assertDenied( $guard->check(), AccessGuard::UNAUTHENTICATED, 401 );
		$this->assertDenied( $guard->check(), AccessGuard::RATE_LIMITED, 429 );
	}

	/**
	 * Presents a Bearer token on a request and returns the user the guard authenticates.
	 *
	 * @param string $token Token.
	 * @param string $uri   Request URI.
	 * @return int|false
	 */
	private function bearer( string $token, string $uri = '/wp-json/audit-reader/mcp' ) {
		$_SERVER['REQUEST_URI']        = $uri;
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;

		return AccessGuard::authenticate_bearer( false );
	}

	/**
	 * Enables OAuth next to the kill switch.
	 */
	private function enable_oauth(): void {
		$this->configure(
			array(
				'enabled'       => true,
				'oauth_enabled' => true,
			)
		);
	}

	/**
	 * A valid access token authenticates the audit reader on the MCP endpoint.
	 */
	public function test_access_token_is_accepted(): void {
		$this->enable_oauth();
		$user_id = self::factory()->user->create( array( 'role' => Role::NAME ) );
		$token   = ( new TokenStore() )->issue( TokenStore::ACCESS, $user_id, 'client', 'grant', 3600 );

		$this->assertSame( $user_id, $this->bearer( $token ) );
		wp_set_current_user( $user_id );
		$this->assertTrue( ( new AccessGuard() )->check() );
	}

	/**
	 * Tokens do nothing while OAuth is off.
	 */
	public function test_access_token_is_ignored_when_oauth_is_off(): void {
		$this->configure( array( 'enabled' => true ) );
		$user_id = self::factory()->user->create( array( 'role' => Role::NAME ) );
		$token   = ( new TokenStore() )->issue( TokenStore::ACCESS, $user_id, 'client', 'grant', 3600 );

		$this->assertFalse( $this->bearer( $token ) );
	}

	/**
	 * A token works on the MCP endpoint only.
	 */
	public function test_access_token_is_ignored_on_other_routes(): void {
		$this->enable_oauth();
		$user_id = self::factory()->user->create( array( 'role' => Role::NAME ) );
		$token   = ( new TokenStore() )->issue( TokenStore::ACCESS, $user_id, 'client', 'grant', 3600 );

		foreach ( array( '/wp-json/wp/v2/users/me', '/wp-json/audit-reader/other', '/wp-json/audit-reader/mcp-evil', '/wp-admin/', '/', '/blog/wp-json/audit-reader/mcp', '/x/index.php/wp-json/audit-reader/mcp' ) as $uri ) {
			$this->assertFalse( $this->bearer( $token, $uri ), $uri );
		}
	}

	/**
	 * The rest_route query selects the endpoint only on the site entry point, never on another script.
	 */
	public function test_rest_route_query_counts_only_on_the_entry_point(): void {
		$this->enable_oauth();
		$user_id = self::factory()->user->create( array( 'role' => Role::NAME ) );
		$token   = ( new TokenStore() )->issue( TokenStore::ACCESS, $user_id, 'client', 'grant', 3600 );

		$_GET['rest_route'] = '/audit-reader/mcp';

		try {
			foreach ( array( '/wp-admin/admin-ajax.php', '/wp-admin/admin-post.php', '/some-page/', '/wp-login.php' ) as $uri ) {
				$this->assertFalse( $this->bearer( $token, $uri ), $uri );
			}
			foreach ( array( '/', '/index.php' ) as $uri ) {
				$this->assertSame( $user_id, $this->bearer( $token, $uri ), $uri );
			}
		} finally {
			unset( $_GET['rest_route'] );
		}
	}

	/**
	 * The pretty address is accepted with and without index.php.
	 */
	public function test_pretty_endpoint_variants_are_accepted(): void {
		$this->enable_oauth();
		$user_id = self::factory()->user->create( array( 'role' => Role::NAME ) );
		$token   = ( new TokenStore() )->issue( TokenStore::ACCESS, $user_id, 'client', 'grant', 3600 );

		foreach ( array( '/wp-json/audit-reader/mcp', '/wp-json/audit-reader/mcp/', '/index.php/wp-json/audit-reader/mcp' ) as $uri ) {
			$this->assertSame( $user_id, $this->bearer( $token, $uri ), $uri );
		}
	}

	/**
	 * The IP allowlist is applied before the token is looked up.
	 */
	public function test_token_from_a_disallowed_address_is_ignored(): void {
		$this->configure(
			array(
				'enabled'       => true,
				'oauth_enabled' => true,
				'ip_allowlist'  => array( '203.0.113.7' ),
			)
		);
		$user_id = self::factory()->user->create( array( 'role' => Role::NAME ) );
		$token   = ( new TokenStore() )->issue( TokenStore::ACCESS, $user_id, 'client', 'grant', 3600 );

		$_SERVER['REMOTE_ADDR'] = '198.51.100.9';
		$this->assertFalse( $this->bearer( $token ) );

		$_SERVER['REMOTE_ADDR'] = '203.0.113.7';
		$this->assertSame( $user_id, $this->bearer( $token ) );
	}

	/**
	 * A user who is no longer an audit reader is not authenticated by a token issued earlier.
	 */
	public function test_token_of_a_user_who_lost_the_role_is_ignored(): void {
		$this->enable_oauth();
		$user_id = self::factory()->user->create( array( 'role' => Role::NAME ) );
		$token   = ( new TokenStore() )->issue( TokenStore::ACCESS, $user_id, 'client', 'grant', 3600 );

		wp_update_user(
			array(
				'ID'   => $user_id,
				'role' => 'editor',
			)
		);

		$this->assertFalse( $this->bearer( $token ) );
	}

	/**
	 * Changing a user's role revokes their tokens.
	 */
	public function test_role_change_revokes_tokens(): void {
		$this->enable_oauth();
		$user_id = self::factory()->user->create( array( 'role' => Role::NAME ) );
		$token   = ( new TokenStore() )->issue( TokenStore::ACCESS, $user_id, 'client', 'grant', 3600 );

		( new \WP_User( $user_id ) )->set_role( 'editor' );

		$this->assertNull( ( new TokenStore() )->find( $token, TokenStore::ACCESS ) );
	}

	/**
	 * Refresh tokens, revoked, expired, malformed and invented tokens never authenticate.
	 */
	public function test_unusable_tokens_are_ignored(): void {
		$this->enable_oauth();
		$user_id = self::factory()->user->create( array( 'role' => Role::NAME ) );
		$store   = new TokenStore();

		$this->assertFalse( $this->bearer( $store->issue( TokenStore::REFRESH, $user_id, 'client', 'grant', 3600 ) ), 'refresh token' );
		$this->assertFalse( $this->bearer( $store->issue( TokenStore::ACCESS, $user_id, 'client', 'grant', -1 ) ), 'expired' );

		$revoked = $store->issue( TokenStore::ACCESS, $user_id, 'client', 'grant', 3600 );
		$store->revoke( $revoked );
		$this->assertFalse( $this->bearer( $revoked ), 'revoked' );

		$this->assertFalse( $this->bearer( 'wpar_at_' . str_repeat( 'A', 43 ) ), 'invented' );
		$this->assertFalse( $this->bearer( 'not-a-token' ), 'foreign' );
	}

	/**
	 * A token never overrides a user who is already authenticated.
	 */
	public function test_token_does_not_replace_existing_authentication(): void {
		$this->enable_oauth();
		$user_id = self::factory()->user->create( array( 'role' => Role::NAME ) );
		$token   = ( new TokenStore() )->issue( TokenStore::ACCESS, $user_id, 'client', 'grant', 3600 );

		$_SERVER['REQUEST_URI']        = '/wp-json/audit-reader/mcp';
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token;

		$this->assertSame( 99, AccessGuard::authenticate_bearer( 99 ) );
	}

	/**
	 * A token of a user who is not an audit reader authenticates nobody.
	 */
	public function test_token_of_user_without_the_role_is_ignored(): void {
		$this->enable_oauth();
		$user_id = self::factory()->user->create( array( 'role' => 'subscriber' ) );
		$token   = ( new TokenStore() )->issue( TokenStore::ACCESS, $user_id, 'client', 'grant', 3600 );

		$this->assertFalse( $this->bearer( $token ) );
	}

	/**
	 * The kill switch stops tokens too.
	 */
	public function test_kill_switch_stops_tokens(): void {
		$this->enable_oauth();
		$user_id = self::factory()->user->create( array( 'role' => Role::NAME ) );
		$token   = ( new TokenStore() )->issue( TokenStore::ACCESS, $user_id, 'client', 'grant', 3600 );
		$this->bearer( $token );
		wp_set_current_user( $user_id );

		$this->configure( array( 'oauth_enabled' => true ) );

		$this->assertDenied( ( new AccessGuard() )->check(), AccessGuard::DISABLED, 403 );
	}

	/**
	 * Proxy headers are believed only when the connection comes from a trusted proxy, and the client is the first
	 * address from the right that is not itself a trusted proxy.
	 */
	public function test_client_address_behind_a_trusted_proxy(): void {
		$_SERVER['REMOTE_ADDR']          = '198.51.100.20';
		$_SERVER['HTTP_X_FORWARDED_FOR'] = '1.2.3.4, 203.0.113.50, 10.0.0.2';

		$this->assertSame( '198.51.100.20', AccessGuard::client_ip(), 'no trusted proxies configured' );

		$this->configure( array( 'trusted_proxies' => array( '10.0.0.0/8' ) ) );
		$this->assertSame( '198.51.100.20', AccessGuard::client_ip(), 'the connection is not from a trusted proxy' );

		$_SERVER['REMOTE_ADDR'] = '10.0.0.1';
		$this->assertSame( '203.0.113.50', AccessGuard::client_ip(), 'a forged leftmost address is ignored' );

		$_SERVER['HTTP_X_FORWARDED_FOR'] = '1.2.3.4, not-an-address';
		$this->assertSame( '10.0.0.1', AccessGuard::client_ip(), 'a malformed chain is not trusted' );

		unset( $_SERVER['HTTP_X_FORWARDED_FOR'] );
		$this->assertSame( '10.0.0.1', AccessGuard::client_ip() );
	}

	/**
	 * An IPv6 client shares one allowance per /64; IPv4 and mapped addresses stay individual.
	 */
	public function test_rate_key_groups_ipv6_by_prefix(): void {
		$this->assertSame( AccessGuard::rate_key( '2001:db8:1:2::1' ), AccessGuard::rate_key( '2001:db8:1:2:ffff:ffff:ffff:ffff' ) );
		$this->assertNotSame( AccessGuard::rate_key( '2001:db8:1:2::1' ), AccessGuard::rate_key( '2001:db8:1:3::1' ) );
		$this->assertSame( '203.0.113.9', AccessGuard::rate_key( '203.0.113.9' ) );
		$this->assertSame( '203.0.113.9', AccessGuard::rate_key( '::ffff:203.0.113.9' ) );
	}
}
