<?php
/**
 * Runtime requirement checks.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Pure checks for minimum versions and required components.
 */
final class Requirements {

	public const MIN_PHP = '7.4';
	public const MIN_WP  = '6.9';

	public const PHP_TOO_OLD    = 'php_too_old';
	public const WP_TOO_OLD     = 'wp_too_old';
	public const NO_ABILITIES   = 'no_abilities_api';
	public const NO_MCP_ADAPTER = 'no_mcp_adapter';

	/**
	 * Problems that must block activation.
	 *
	 * @param string $php_version PHP version.
	 * @param string $wp_version  WordPress version, pre-release suffix allowed.
	 * @return string[] Problem codes.
	 */
	public static function blocking( string $php_version, string $wp_version ): array {
		$problems = array();

		if ( version_compare( $php_version, self::MIN_PHP, '<' ) ) {
			$problems[] = self::PHP_TOO_OLD;
		}

		// A pre-release such as 6.9-beta1 compares lower than 6.9 but is acceptable.
		$wp_release = (string) preg_replace( '/-.*$/', '', $wp_version );
		if ( version_compare( $wp_release, self::MIN_WP, '<' ) ) {
			$problems[] = self::WP_TOO_OLD;
		}

		return $problems;
	}

	/**
	 * Missing components; the plugin stays idle while any is absent.
	 *
	 * @param bool $has_abilities_api Whether the Abilities API is available.
	 * @param bool $has_mcp_adapter   Whether the MCP Adapter is loaded.
	 * @return string[] Problem codes.
	 */
	public static function missing_components( bool $has_abilities_api, bool $has_mcp_adapter ): array {
		$problems = array();

		if ( ! $has_abilities_api ) {
			$problems[] = self::NO_ABILITIES;
		}
		if ( ! $has_mcp_adapter ) {
			$problems[] = self::NO_MCP_ADAPTER;
		}

		return $problems;
	}
}
