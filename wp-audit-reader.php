<?php
/**
 * Plugin Name:       WP Audit Reader
 * Description:       Read-only MCP audit of a WordPress site. Exposes no write capability.
 * Version:           0.1.0
 * Requires at least: 6.9
 * Requires PHP:      7.4
 * Author:            Petr Vích
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       wp-audit-reader
 * Domain Path:       /languages
 *
 * @package WpAuditReader
 */

defined( 'ABSPATH' ) || exit;

define( 'WPAR_VERSION', '0.1.0' );
define( 'WPAR_FILE', __FILE__ );
define( 'WPAR_DIR', __DIR__ );

require_once __DIR__ . '/src/Autoloader.php';

WpAuditReader\Autoloader::register( __DIR__ . '/src' );

register_activation_hook( __FILE__, array( WpAuditReader\Plugin::class, 'activate' ) );
add_action( 'plugins_loaded', array( WpAuditReader\Plugin::class, 'boot' ) );
