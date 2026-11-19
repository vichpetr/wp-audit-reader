<?php
/**
 * Removes everything the plugin stored: settings, query log and the audit_reader role.
 *
 * @package WpAuditReader
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'wpar_settings' );
delete_option( 'wpar_query_log' );
remove_role( 'audit_reader' );
