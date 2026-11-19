<?php
/**
 * Opaque pagination cursors.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Encodes a position as a URL-safe token so callers treat it as opaque.
 */
final class Cursor {

	private const MAX_LENGTH = 1024;

	/**
	 * Encodes a position.
	 *
	 * @param string $position Position, for example an offset or a file path.
	 */
	public static function encode( string $position ): string {
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- cursor transport encoding, not obfuscation.
		return rtrim( strtr( base64_encode( $position ), '+/', '-_' ), '=' );
	}

	/**
	 * Decodes a cursor; returns null when it is malformed.
	 *
	 * @param string $cursor Token from encode().
	 */
	public static function decode( string $cursor ): ?string {
		if ( '' === $cursor || strlen( $cursor ) > self::MAX_LENGTH || 1 !== preg_match( '~^[A-Za-z0-9_-]+$~', $cursor ) ) {
			return null;
		}

		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- cursor transport encoding, not obfuscation.
		$decoded = base64_decode( strtr( $cursor, '-_', '+/' ), true );

		return false === $decoded || false !== strpos( $decoded, "\0" ) ? null : $decoded;
	}
}
