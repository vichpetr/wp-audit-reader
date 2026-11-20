<?php
/**
 * Chooses the configured vulnerability source.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Vulnerabilities;

use WpAuditReader\Settings;

/**
 * No key means no source: the inventory then reports "not configured" and sends nothing anywhere.
 */
final class Vulnerabilities {

	public const KEY_CONSTANT = 'WPAR_WPSCAN_API_KEY';

	/**
	 * Whether the key comes from wp-config.php.
	 */
	public static function key_from_constant(): bool {
		return defined( self::KEY_CONSTANT ) && is_string( constant( self::KEY_CONSTANT ) ) && '' !== constant( self::KEY_CONSTANT );
	}

	/**
	 * The API key: the constant wins over the setting.
	 */
	public static function api_key(): string {
		return self::key_from_constant() ? (string) constant( self::KEY_CONSTANT ) : Settings::all()['wpscan_api_key'];
	}

	/**
	 * The source to use, or null when none is configured.
	 */
	public static function configured(): ?Source {
		$key = self::api_key();

		return '' === $key ? null : new WpScanSource( $key );
	}
}
