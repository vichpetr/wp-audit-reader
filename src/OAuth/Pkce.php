<?php
/**
 * Proof Key for Code Exchange (RFC 7636), S256 only.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\OAuth;

/**
 * Format checks and verification of code challenges.
 */
final class Pkce {

	/**
	 * Whether a value is a well-formed S256 challenge: the unpadded base64url of a SHA-256 digest.
	 *
	 * @param mixed $challenge Candidate challenge.
	 */
	public static function valid_challenge( $challenge ): bool {
		return is_string( $challenge ) && 1 === preg_match( '/^[A-Za-z0-9_-]{43}$/', $challenge );
	}

	/**
	 * Whether a verifier answers a challenge.
	 *
	 * @param mixed  $verifier  Presented verifier.
	 * @param string $challenge Stored challenge.
	 */
	public static function verify( $verifier, string $challenge ): bool {
		if ( ! is_string( $verifier ) || 1 !== preg_match( '/^[A-Za-z0-9._~-]{43,128}$/', $verifier ) ) {
			return false;
		}

		$expected = rtrim( strtr( base64_encode( hash( 'sha256', $verifier, true ) ), '+/', '-_' ), '=' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- RFC 7636 base64url encoding, not obfuscation.

		return hash_equals( $expected, $challenge );
	}
}
