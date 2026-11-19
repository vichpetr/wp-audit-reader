<?php
/**
 * IP allowlist matching.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Matches an IPv4 or IPv6 address against exact addresses and CIDR ranges.
 */
final class IpMatcher {

	/**
	 * Whether the address is covered by any list entry.
	 *
	 * @param string   $ip      Client address.
	 * @param string[] $entries Addresses or CIDR ranges.
	 */
	public static function matches( string $ip, array $entries ): bool {
		$address = self::to_binary( $ip );
		if ( null === $address ) {
			return false;
		}

		foreach ( $entries as $entry ) {
			if ( self::entry_matches( $address, $entry ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Whether a string is a valid address or CIDR range.
	 *
	 * @param string $entry List entry.
	 */
	public static function is_valid_entry( string $entry ): bool {
		$parts = explode( '/', $entry, 2 );
		$net   = self::to_binary( $parts[0] );

		if ( null === $net ) {
			return false;
		}
		if ( 1 === count( $parts ) ) {
			return true;
		}

		return 1 === preg_match( '/^\d{1,3}$/', $parts[1] ) && (int) $parts[1] <= strlen( $net ) * 8;
	}

	/**
	 * Matches a binary address against one entry.
	 *
	 * @param string $address Binary address.
	 * @param string $entry   Address or CIDR range.
	 */
	private static function entry_matches( string $address, string $entry ): bool {
		if ( ! self::is_valid_entry( $entry ) ) {
			return false;
		}

		$parts = explode( '/', $entry, 2 );
		$net   = (string) self::to_binary( $parts[0] );

		if ( strlen( $net ) !== strlen( $address ) ) {
			return false;
		}

		$bits = isset( $parts[1] ) ? (int) $parts[1] : strlen( $net ) * 8;
		$full = intdiv( $bits, 8 );

		if ( substr( $address, 0, $full ) !== substr( $net, 0, $full ) ) {
			return false;
		}

		$rest = $bits % 8;
		if ( 0 === $rest ) {
			return true;
		}

		$mask = ( 0xFF << ( 8 - $rest ) ) & 0xFF;

		return ( ord( $address[ $full ] ) & $mask ) === ( ord( $net[ $full ] ) & $mask );
	}

	/**
	 * Packed binary form; IPv4-mapped IPv6 addresses collapse to IPv4.
	 *
	 * @param string $ip Address.
	 */
	private static function to_binary( string $ip ): ?string {
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return null;
		}

		$packed = inet_pton( $ip );
		if ( false === $packed ) {
			return null;
		}

		if ( 16 === strlen( $packed ) && str_repeat( "\0", 10 ) . "\xFF\xFF" === substr( $packed, 0, 12 ) ) {
			return substr( $packed, 12 );
		}

		return $packed;
	}
}
