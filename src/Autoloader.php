<?php
/**
 * Minimal PSR-4 autoloader so the plugin has no runtime dependency on Composer.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Maps the WpAuditReader namespace onto a source directory.
 */
final class Autoloader {

	private const PREFIX = 'WpAuditReader\\';

	/**
	 * Registers the autoloader.
	 *
	 * @param string $base_dir Directory holding the classes of the root namespace.
	 */
	public static function register( string $base_dir ): void {
		spl_autoload_register(
			static function ( string $class_name ) use ( $base_dir ): void {
				if ( 0 !== strpos( $class_name, self::PREFIX ) ) {
					return;
				}

				$relative = substr( $class_name, strlen( self::PREFIX ) );
				$file     = $base_dir . '/' . str_replace( '\\', '/', $relative ) . '.php';

				if ( is_file( $file ) ) {
					require_once $file;
				}
			}
		);
	}
}
