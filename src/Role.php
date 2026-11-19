<?php
/**
 * The audit_reader role.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Role with exactly one capability, usable only through an Application Password.
 */
final class Role {

	public const NAME = 'audit_reader';
	public const CAP  = 'audit_reader_read';

	/**
	 * Creates the role, or resets an existing one to the single capability.
	 */
	public static function register(): void {
		$role = get_role( self::NAME );

		if ( null === $role ) {
			add_role( self::NAME, __( 'Audit Reader', 'wp-audit-reader' ), array( self::CAP => true ) );
			return;
		}

		foreach ( array_keys( $role->capabilities ) as $capability ) {
			if ( self::CAP !== $capability ) {
				$role->remove_cap( $capability );
			}
		}
		$role->add_cap( self::CAP );
	}

	/**
	 * Creates the role when it is missing, for example after the plugin files were replaced by an update
	 * (activation hooks do not run then). An existing role is left alone: tampering is reported by the self-check.
	 */
	public static function ensure(): void {
		if ( ( is_admin() || ( defined( 'WP_CLI' ) && WP_CLI ) ) && null === get_role( self::NAME ) ) {
			self::register();
		}
	}

	/**
	 * Registers the hooks that keep the account out of the admin and the login form.
	 */
	public static function hooks(): void {
		add_action( 'init', array( self::class, 'ensure' ), 20 );
		add_filter( 'authenticate', array( self::class, 'block_login' ), 100 );
		add_action( 'admin_init', array( self::class, 'block_admin' ), 0 );
	}

	/**
	 * Rejects an authenticated audit_reader user at the login form and XML-RPC.
	 *
	 * @param \WP_User|\WP_Error|null $user Authentication result so far.
	 * @return \WP_User|\WP_Error|null
	 */
	public static function block_login( $user ) {
		if ( $user instanceof \WP_User && self::has_role( $user ) ) {
			return new \WP_Error(
				'audit_reader_login_forbidden',
				__( 'This account can only be used with an Application Password.', 'wp-audit-reader' )
			);
		}

		return $user;
	}

	/**
	 * Denies the administration to an audit_reader user, whatever session they hold.
	 */
	public static function block_admin(): void {
		$user = wp_get_current_user();

		if ( $user->exists() && self::has_role( $user ) ) {
			wp_die(
				esc_html__( 'This account has no access to the administration.', 'wp-audit-reader' ),
				'',
				array( 'response' => 403 )
			);
		}
	}

	/**
	 * Role state for diagnostics.
	 *
	 * @return array{exists:bool,capabilities:string[],minimal:bool}
	 */
	public static function status(): array {
		$role = get_role( self::NAME );

		if ( null === $role ) {
			return array(
				'exists'       => false,
				'capabilities' => array(),
				'minimal'      => false,
			);
		}

		$capabilities = array_keys( array_filter( $role->capabilities ) );

		return array(
			'exists'       => true,
			'capabilities' => $capabilities,
			'minimal'      => array( self::CAP ) === $capabilities,
		);
	}

	/**
	 * Whether the user holds the audit_reader role.
	 *
	 * @param \WP_User $user User.
	 */
	private static function has_role( \WP_User $user ): bool {
		return in_array( self::NAME, (array) $user->roles, true );
	}
}
