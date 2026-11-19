<?php
/**
 * PHPUnit bootstrap: loads the WordPress test suite when available (wp-env),
 * otherwise only the Composer autoloader so pure unit tests still run.
 *
 * @package WpAuditReader
 */

$wpar_tests_dir = getenv( 'WP_TESTS_DIR' );

require_once dirname( __DIR__ ) . '/vendor/autoload.php';

if ( $wpar_tests_dir && file_exists( $wpar_tests_dir . '/includes/functions.php' ) ) {
	require_once $wpar_tests_dir . '/includes/functions.php';

	tests_add_filter(
		'muplugins_loaded',
		static function () {
			$adapter = WP_PLUGIN_DIR . '/mcp-adapter/mcp-adapter.php';
			if ( file_exists( $adapter ) ) {
				require $adapter;
			}
			require dirname( __DIR__ ) . '/wp-audit-reader.php';
		}
	);

	require $wpar_tests_dir . '/includes/bootstrap.php';
}
