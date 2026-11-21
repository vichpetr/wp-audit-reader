<?php
/**
 * Plugin bootstrap.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Wires the plugin into WordPress.
 */
final class Plugin {

	/**
	 * Refuses activation when the PHP or WordPress version is too old.
	 */
	public static function activate(): void {
		$problems = Requirements::blocking( PHP_VERSION, get_bloginfo( 'version' ) );

		if ( array() === $problems ) {
			Role::register();
			return;
		}

		deactivate_plugins( plugin_basename( WPAR_FILE ) );

		wp_die(
			esc_html( implode( ' ', array_map( array( self::class, 'message' ), $problems ) ) ),
			esc_html__( 'WP Audit Reader cannot be activated', 'wp-audit-reader' ),
			array( 'back_link' => true )
		);
	}

	/**
	 * Boots the plugin; stays idle and warns when required components are missing.
	 */
	public static function boot(): void {
		add_action( 'init', array( self::class, 'load_textdomain' ) );
		Role::hooks();
		AccessGuard::hooks();
		OAuth\Module::hooks();
		RestRoutes::hooks();
		if ( self::has_updater() ) {
			Updater\Module::hooks();
		}
		add_action( 'update_option_' . Settings::OPTION, array( self::class, 'remember_settings_change' ) );
		add_action( 'add_option_' . Settings::OPTION, array( self::class, 'remember_settings_change' ) );

		if ( is_admin() ) {
			Admin::hooks();
		}

		$missing = Requirements::missing_components(
			function_exists( 'wp_register_ability' ),
			class_exists( 'WP\MCP\Core\McpAdapter' )
		);

		if ( array() === $missing ) {
			Abilities::hooks();
		}

		if ( array() !== $missing ) {
			add_action(
				'admin_notices',
				static function () use ( $missing ): void {
					if ( ! current_user_can( 'activate_plugins' ) ) {
						return;
					}
					foreach ( $missing as $code ) {
						printf(
							'<div class="notice notice-warning"><p>%s</p></div>',
							esc_html( self::message( $code ) )
						);
					}
				}
			);
		}
	}

	/**
	 * Whether this build carries the GitHub updater; the wordpress.org package leaves it out.
	 */
	public static function has_updater(): bool {
		return is_file( WPAR_DIR . '/src/Updater/Module.php' );
	}

	/**
	 * Records when the settings last changed, for the self-check.
	 */
	public static function remember_settings_change(): void {
		update_option( Services\SelfCheckService::CHANGED_OPTION, time(), false );
	}

	/**
	 * Loads translations.
	 */
	public static function load_textdomain(): void {
		load_plugin_textdomain( 'wp-audit-reader', false, dirname( plugin_basename( WPAR_FILE ) ) . '/languages' );
	}

	/**
	 * Human readable text for a requirement problem code.
	 *
	 * @param string $code Problem code from Requirements.
	 */
	public static function message( string $code ): string {
		switch ( $code ) {
			case Requirements::PHP_TOO_OLD:
				/* translators: %s: minimum PHP version. */
				return sprintf( __( 'WP Audit Reader requires PHP %s or newer.', 'wp-audit-reader' ), Requirements::MIN_PHP );
			case Requirements::WP_TOO_OLD:
				/* translators: %s: minimum WordPress version. */
				return sprintf( __( 'WP Audit Reader requires WordPress %s or newer.', 'wp-audit-reader' ), Requirements::MIN_WP );
			case Requirements::NO_ABILITIES:
				return __( 'WP Audit Reader is inactive: the WordPress Abilities API is not available.', 'wp-audit-reader' );
			case Requirements::NO_MCP_ADAPTER:
				return __( 'WP Audit Reader is inactive: the MCP Adapter plugin is not active.', 'wp-audit-reader' );
			default:
				return '';
		}
	}
}
