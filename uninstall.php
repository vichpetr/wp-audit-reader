<?php
/**
 * Removes everything the plugin stored: settings, query log, OAuth data and the audit_reader role.
 *
 * @package WpAuditReader
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'wpar_settings' );
delete_option( 'wpar_query_log' );

global $wpdb;
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- removes every OAuth token and client option on uninstall.
$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( 'wpar_tok_' ) . '%', $wpdb->esc_like( 'wpar_cli_' ) . '%' ) );

remove_role( 'audit_reader' );
