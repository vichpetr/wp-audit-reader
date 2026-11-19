<?php
/**
 * Tests for the users and access analysis.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Services\UsersAccessService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * UsersAccessService analysis tests.
 */
final class UsersAccessServiceTest extends TestCase {

	use SchemaAssertions;

	private const NOW = 1800000000;

	/**
	 * Builds a user fact.
	 *
	 * @param int                 $id       ID.
	 * @param array<string,mixed> $override Overrides.
	 * @return array<string,mixed>
	 */
	private function user( int $id, array $override = array() ): array {
		return array_merge(
			array(
				'id'            => $id,
				'login'         => 'user' . $id,
				'roles'         => array( 'editor' ),
				'registered'    => gmdate( 'Y-m-d\TH:i:s\Z', self::NOW - 800 * 86400 ),
				'last_login'    => null,
				'sessions'      => 0,
				'app_passwords' => array(),
				'email'         => 'user' . $id . '@school.example',
			),
			$override
		);
	}

	/**
	 * Facts for a healthy site.
	 *
	 * @param array<string,mixed> $override Overrides.
	 * @return array<string,mixed>
	 */
	private function facts( array $override = array() ): array {
		$admin = $this->user( 1, array( 'roles' => array( 'administrator' ) ) );

		return array_merge(
			array(
				'total'        => 1,
				'users'        => array( $admin ),
				'admins'       => array( $admin ),
				'known_roles'  => array( 'administrator', 'editor', 'subscriber' ),
				'mail_domains' => array( 'school.example' ),
				'rest_users'   => false,
				'xmlrpc'       => false,
				'two_factor'   => true,
				'login_limit'  => true,
			),
			$override
		);
	}

	/**
	 * Finding keys.
	 *
	 * @param array<string,mixed> $facts Facts.
	 * @return string[]
	 */
	private function keys( array $facts ): array {
		return array_column( UsersAccessService::analyze( $facts, self::NOW, 30 )['findings'], 'finding_key' );
	}

	/**
	 * A healthy site has no findings and valid data.
	 */
	public function test_healthy_site(): void {
		$result = UsersAccessService::analyze( $this->facts(), self::NOW, 30 );

		$this->assertSame( array(), $result['findings'] );
		$this->assert_matches_schema( $result['data'], 'data/users-access.schema.json' );
	}

	/**
	 * Administrator related findings.
	 */
	public function test_administrator_findings(): void {
		$admins = array(
			$this->user(
				1,
				array(
					'roles' => array( 'administrator' ),
					'login' => 'Admin',
				)
			),
			$this->user(
				2,
				array(
					'roles'      => array( 'administrator' ),
					'registered' => gmdate( 'Y-m-d\TH:i:s\Z', self::NOW - 2 * 86400 ),
				)
			),
			$this->user(
				3,
				array(
					'roles' => array( 'administrator' ),
					'email' => 'x@evil.example',
				)
			),
			$this->user(
				4,
				array(
					'roles' => array( 'administrator' ),
					'email' => 'x@mail.school.example',
				)
			),
		);
		$keys   = $this->keys(
			$this->facts(
				array(
					'admins' => $admins,
					'users'  => $admins,
				)
			)
		);

		$this->assertContains( 'users/admin-login-exists', $keys );
		$this->assertContains( 'users/many-administrators', $keys );
		$this->assertContains( 'users/new-administrator-2', $keys );
		$this->assertContains( 'users/administrator-foreign-email-3', $keys );
		$this->assertNotContains( 'users/administrator-foreign-email-4', $keys );
		$this->assertNotContains( 'users/new-administrator-1', $keys );
	}

	/**
	 * Roles, unused accounts and old Application Passwords.
	 */
	public function test_user_findings(): void {
		$users = array(
			$this->user( 5, array( 'roles' => array( 'backdoor' ) ) ),
			$this->user( 6, array( 'last_login' => gmdate( 'Y-m-d\TH:i:s\Z', self::NOW - 500 * 86400 ) ) ),
			$this->user(
				7,
				array(
					'app_passwords' => array(
						array(
							'created'   => self::NOW - 400 * 86400,
							'last_used' => null,
						),
					),
				)
			),
			$this->user( 8, array( 'last_login' => gmdate( 'Y-m-d\TH:i:s\Z', self::NOW - 5 * 86400 ) ) ),
		);
		$keys  = $this->keys( $this->facts( array( 'users' => $users ) ) );

		$this->assertContains( 'users/unknown-role-5', $keys );
		$this->assertContains( 'users/unused-account-6', $keys );
		$this->assertContains( 'users/old-application-password-7', $keys );
		$this->assertNotContains( 'users/unused-account-8', $keys );
	}

	/**
	 * Site level findings.
	 */
	public function test_site_findings(): void {
		$keys = $this->keys(
			$this->facts(
				array(
					'rest_users'  => true,
					'xmlrpc'      => true,
					'two_factor'  => false,
					'login_limit' => false,
				)
			)
		);

		foreach ( array( 'rest-users-exposed', 'xmlrpc-enabled', 'no-two-factor', 'no-login-limit' ) as $slug ) {
			$this->assertContains( "users/$slug", $keys );
		}
	}

	/**
	 * Application Passwords are summarized without values and e-mail stays out unless supplied.
	 */
	public function test_output_shape_has_no_secrets(): void {
		$user   = $this->user(
			9,
			array(
				'email'         => null,
				'app_passwords' => array(
					array(
						'created'   => self::NOW - 10 * 86400,
						'last_used' => null,
					),
				),
			)
		);
		$result = UsersAccessService::analyze( $this->facts( array( 'users' => array( $user ) ) ), self::NOW, 30 );

		$this->assertSame( 1, $result['data']['users'][0]['application_passwords']['count'] );
		$this->assertNull( $result['data']['users'][0]['email'] );
		$this->assertArrayNotHasKey( 'user_pass', $result['data']['users'][0] );
		$this->assert_matches_schema( $result['data'], 'data/users-access.schema.json' );
	}
}
