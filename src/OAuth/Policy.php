<?php
/**
 * Rules the OAuth server enforces on clients.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\OAuth;

/**
 * Pure validation, no WordPress state.
 */
final class Policy {

	public const SCOPE = 'audit:read';

	public const MAX_CLIENTS       = 25;
	public const MAX_REDIRECT_URIS = 5;
	public const MAX_URI_LENGTH    = 512;
	public const MAX_NAME_LENGTH   = 100;

	/**
	 * Hosts whose HTTPS redirect URIs a client may register.
	 */
	public const REDIRECT_HOSTS = array( 'chatgpt.com', 'chat.openai.com', 'platform.openai.com', 'claude.ai', 'claude.com' );

	private const LOOPBACK = array( 'localhost', '127.0.0.1', '[::1]' );

	/**
	 * Whether a redirect URI may be registered: HTTPS on a known host, or an HTTP loopback address for local clients.
	 *
	 * @param mixed $uri Candidate URI.
	 */
	public static function valid_redirect_uri( $uri ): bool {
		if ( ! is_string( $uri ) || '' === $uri || strlen( $uri ) > self::MAX_URI_LENGTH || 1 === preg_match( '/[\x00-\x20\x7f\\\\]/', $uri ) || false !== strpbrk( $uri, '?#' ) ) {
			return false;
		}

		$parts = wp_parse_url( $uri );

		if ( ! is_array( $parts ) || ! isset( $parts['scheme'], $parts['host'], $parts['path'] ) || '/' !== $parts['path'][0] ) {
			return false;
		}

		foreach ( array( 'fragment', 'user', 'pass', 'query' ) as $forbidden ) {
			if ( isset( $parts[ $forbidden ] ) ) {
				return false;
			}
		}

		$host = strtolower( $parts['host'] );

		if ( 'https' === $parts['scheme'] ) {
			return in_array( $host, self::REDIRECT_HOSTS, true ) && ( ! isset( $parts['port'] ) || 443 === $parts['port'] );
		}

		return 'http' === $parts['scheme'] && in_array( $host, self::LOOPBACK, true );
	}

	/**
	 * A well-formed client name, trimmed, or an empty string when none usable was given.
	 *
	 * @param mixed $name Candidate name.
	 */
	public static function client_name( $name ): string {
		if ( ! is_string( $name ) ) {
			return '';
		}

		$name = trim( preg_replace( '/[\x00-\x1f\x7f<>]/', '', $name ) ?? '' );

		return function_exists( 'mb_substr' ) ? mb_substr( $name, 0, self::MAX_NAME_LENGTH ) : substr( $name, 0, self::MAX_NAME_LENGTH );
	}

	/**
	 * Whether a presented redirect URI equals one registered for the client, byte for byte.
	 *
	 * @param string[] $registered Registered URIs.
	 * @param mixed    $presented  Presented URI.
	 */
	public static function redirect_matches( array $registered, $presented ): bool {
		return is_string( $presented ) && in_array( $presented, $registered, true );
	}
}
