<?php
/**
 * Plugin settings.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Reads and sanitizes the single settings option. Access is disabled until an administrator enables it.
 */
final class Settings {

	public const OPTION = 'wpar_settings';

	public const MIN_RATE_LIMIT     = 1;
	public const MAX_RATE_LIMIT     = 600;
	public const DEFAULT_RATE_LIMIT = 60;

	/**
	 * Default values.
	 *
	 * @return array{enabled:bool,oauth_enabled:bool,rest_enabled:bool,ip_allowlist:string[],trusted_proxies:string[],rate_limit:int,extra_patterns:string[],suspicious_words:string[],allowed_domains:string[],show_user_emails:bool,wpscan_api_key:string,github_updates:bool}
	 */
	public static function defaults(): array {
		return array(
			'enabled'          => false,
			'oauth_enabled'    => false,
			'rest_enabled'     => false,
			'ip_allowlist'     => array(),
			'trusted_proxies'  => array(),
			'rate_limit'       => self::DEFAULT_RATE_LIMIT,
			'extra_patterns'   => array(),
			'suspicious_words' => array(),
			'show_user_emails' => false,
			'allowed_domains'  => array(),
			'wpscan_api_key'   => '',
			'github_updates'   => false,
		);
	}

	/**
	 * Current settings with defaults filled in.
	 *
	 * @return array{enabled:bool,oauth_enabled:bool,rest_enabled:bool,ip_allowlist:string[],trusted_proxies:string[],rate_limit:int,extra_patterns:string[],suspicious_words:string[],allowed_domains:string[],show_user_emails:bool,wpscan_api_key:string,github_updates:bool}
	 */
	public static function all(): array {
		$stored = get_option( self::OPTION, array() );

		return self::sanitize( is_array( $stored ) ? $stored : array() );
	}

	/**
	 * Normalizes untrusted input into a complete, valid settings array.
	 *
	 * @param array<string,mixed> $input Raw settings.
	 * @return array{enabled:bool,oauth_enabled:bool,rest_enabled:bool,ip_allowlist:string[],trusted_proxies:string[],rate_limit:int,extra_patterns:string[],suspicious_words:string[],allowed_domains:string[],show_user_emails:bool,wpscan_api_key:string,github_updates:bool}
	 */
	public static function sanitize( array $input ): array {
		$defaults = self::defaults();

		$rate = isset( $input['rate_limit'] ) ? (int) $input['rate_limit'] : $defaults['rate_limit'];

		return array(
			'enabled'          => ! empty( $input['enabled'] ),
			'oauth_enabled'    => ! empty( $input['oauth_enabled'] ),
			'rest_enabled'     => ! empty( $input['rest_enabled'] ),
			'ip_allowlist'     => array_values(
				array_filter(
					self::to_list( $input['ip_allowlist'] ?? array() ),
					array( IpMatcher::class, 'is_valid_entry' )
				)
			),
			'trusted_proxies'  => array_values(
				array_filter(
					self::to_list( $input['trusted_proxies'] ?? array() ),
					array( IpMatcher::class, 'is_valid_entry' )
				)
			),
			'rate_limit'       => min( self::MAX_RATE_LIMIT, max( self::MIN_RATE_LIMIT, $rate ) ),
			'extra_patterns'   => array_values(
				array_filter(
					self::to_list( $input['extra_patterns'] ?? array() ),
					static function ( string $pattern ): bool {
						// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- probing pattern validity.
						return false !== @preg_match( $pattern, '' );
					}
				)
			),
			'suspicious_words' => self::to_list( $input['suspicious_words'] ?? array() ),
			'show_user_emails' => ! empty( $input['show_user_emails'] ),
			'allowed_domains'  => array_values(
				array_filter(
					array_map( 'strtolower', self::to_list( $input['allowed_domains'] ?? array() ) ),
					static function ( string $domain ): bool {
						return 1 === preg_match( '/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}$/', $domain );
					}
				)
			),
			'wpscan_api_key'   => isset( $input['wpscan_api_key'] ) && is_string( $input['wpscan_api_key'] ) && 1 === preg_match( '/^[A-Za-z0-9_-]{16,128}$/', trim( $input['wpscan_api_key'] ) ) ? trim( $input['wpscan_api_key'] ) : '',
			'github_updates'   => ! empty( $input['github_updates'] ),
		);
	}

	/**
	 * Accepts an array or a newline/comma separated string and returns trimmed non-empty strings.
	 *
	 * @param mixed $value Raw list.
	 * @return string[]
	 */
	private static function to_list( $value ): array {
		if ( is_string( $value ) ) {
			$value = preg_split( '/[\r\n]+/', $value );
		}
		if ( ! is_array( $value ) ) {
			return array();
		}

		$list = array();
		foreach ( $value as $item ) {
			if ( is_string( $item ) && '' !== trim( $item ) ) {
				$list[] = trim( $item );
			}
		}

		return array_values( array_unique( $list ) );
	}
}
