<?php
/**
 * Integration tests for the access guard.
 *
 * @package WpAuditReader
 */

use WpAuditReader\AccessGuard;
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
}
