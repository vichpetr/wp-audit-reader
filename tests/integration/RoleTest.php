<?php
/**
 * Integration tests for the audit_reader role.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Role;

/**
 * Role tests against a real WordPress.
 */
final class RoleTest extends WP_UnitTestCase {

	/**
	 * Creates the role as activation does.
	 */
	public function set_up(): void {
		parent::set_up();
		Role::register();
	}

	/**
	 * The role carries exactly one capability.
	 */
	public function test_role_has_only_the_audit_capability(): void {
		$role = get_role( Role::NAME );

		$this->assertNotNull( $role );
		$this->assertSame( array( Role::CAP => true ), $role->capabilities );
		$this->assertTrue( Role::status()['minimal'] );
	}

	/**
	 * Registering again strips capabilities added in the meantime.
	 */
	public function test_register_resets_tampered_role(): void {
		$role = get_role( Role::NAME );
		$role->add_cap( 'read' );
		$role->add_cap( 'edit_posts' );
		$this->assertFalse( Role::status()['minimal'] );

		Role::register();

		$this->assertSame( array( Role::CAP => true ), get_role( Role::NAME )->capabilities );
	}

	/**
	 * A user with the role holds no capability of the administrator role, only the audit one.
	 */
	public function test_user_holds_no_other_capability(): void {
		$user_id = self::factory()->user->create( array( 'role' => Role::NAME ) );

		$this->assertTrue( user_can( $user_id, Role::CAP ) );

		foreach ( array_keys( get_role( 'administrator' )->capabilities ) as $capability ) {
			$this->assertFalse( user_can( $user_id, $capability ), "Must not hold $capability" );
		}
		foreach ( array( 'read', 'edit_posts', 'upload_files', 'list_users', 'edit_user', 'manage_options' ) as $capability ) {
			$this->assertFalse( user_can( $user_id, $capability ), "Must not hold $capability" );
		}
		$this->assertFalse( is_super_admin( $user_id ) );
	}

	/**
	 * Administrators do not see audit data unless the capability is granted explicitly.
	 */
	public function test_administrator_lacks_the_capability(): void {
		$admin_id = self::factory()->user->create( array( 'role' => 'administrator' ) );

		$this->assertFalse( user_can( $admin_id, Role::CAP ) );
	}

	/**
	 * The login form rejects the account while other users still log in.
	 */
	public function test_login_form_rejects_audit_reader(): void {
		Role::hooks();
		self::factory()->user->create(
			array(
				'role'       => Role::NAME,
				'user_login' => 'agent',
				'user_pass'  => 'correct-horse-123',
			)
		);
		self::factory()->user->create(
			array(
				'role'       => 'subscriber',
				'user_login' => 'regular',
				'user_pass'  => 'correct-horse-123',
			)
		);

		$blocked = wp_authenticate( 'agent', 'correct-horse-123' );
		$allowed = wp_authenticate( 'regular', 'correct-horse-123' );

		$this->assertWPError( $blocked );
		$this->assertSame( 'audit_reader_login_forbidden', $blocked->get_error_code() );
		$this->assertInstanceOf( WP_User::class, $allowed );
	}

	/**
	 * Administration requests of the account are denied.
	 */
	public function test_admin_is_denied(): void {
		Role::hooks();
		wp_set_current_user( self::factory()->user->create( array( 'role' => Role::NAME ) ) );

		$this->expectException( WPDieException::class );

		do_action( 'admin_init' );
	}

	/**
	 * Other users are not affected by the admin guard.
	 */
	public function test_admin_guard_ignores_other_users(): void {
		Role::hooks();
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );

		Role::block_admin();

		$this->assertTrue( true );
	}

	/**
	 * A missing role is created again when the administration or WP-CLI loads, e.g. after a plugin update.
	 */
	public function test_missing_role_is_recreated_in_admin(): void {
		remove_role( Role::NAME );
		$this->assertNull( get_role( Role::NAME ) );

		Role::ensure();
		$this->assertNull( get_role( Role::NAME ), 'Front-end requests must not create the role' );

		set_current_screen( 'dashboard' );
		Role::ensure();

		$this->assertSame( array( Role::CAP => true ), get_role( Role::NAME )->capabilities );
	}

	/**
	 * An existing role is never rewritten by ensure().
	 */
	public function test_existing_role_is_left_alone(): void {
		get_role( Role::NAME )->add_cap( 'edit_posts' );
		set_current_screen( 'dashboard' );

		Role::ensure();

		$this->assertArrayHasKey( 'edit_posts', get_role( Role::NAME )->capabilities );
	}
}
