<?php
/**
 * Access control shared by every endpoint of the plugin.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Decides whether the current request may read audit data.
 *
 * Checks run in a fixed order: kill switch, HTTPS, IP allowlist, IP rate limit, authentication,
 * Application Password or OAuth access token, capability, user rate limit.
 */
final class AccessGuard {

	public const DISABLED        = 'audit_reader_disabled';
	public const HTTPS_REQUIRED  = 'audit_reader_https_required';
	public const IP_FORBIDDEN    = 'audit_reader_ip_forbidden';
	public const UNAUTHENTICATED = 'audit_reader_unauthenticated';
	public const APP_PASSWORD    = 'audit_reader_app_password_required';
	public const FORBIDDEN       = 'audit_reader_forbidden';
	public const RATE_LIMITED    = 'audit_reader_rate_limited';

	/**
	 * ID of the user authenticated by an Application Password in this request.
	 *
	 * @var int
	 */
	private static $app_password_user = 0;

	/**
	 * ID of the user authenticated by an OAuth access token in this request.
	 *
	 * @var int
	 */
	private static $oauth_user = 0;

	/**
	 * Last denial of this request, kept so the REST layer can answer with its real status.
	 *
	 * @var \WP_Error|null
	 */
	private static $last_error = null;

	/**
	 * Result of the first check of each request object.
	 *
	 * @var \SplObjectStorage<\WP_REST_Request<array<string,mixed>>,true|\WP_Error>|null
	 */
	private static $checked = null;

	/**
	 * Rate limiter.
	 *
	 * @var RateLimiter
	 */
	private $limiter;

	/**
	 * Returns the WordPress environment type.
	 *
	 * @var callable
	 */
	private $environment_type;

	/**
	 * Creates a guard.
	 *
	 * @param RateLimiter|null $limiter          Rate limiter.
	 * @param callable|null    $environment_type Returns the environment type; defaults to wp_get_environment_type().
	 */
	public function __construct( ?RateLimiter $limiter = null, ?callable $environment_type = null ) {
		$this->limiter          = $limiter ?? new RateLimiter();
		$this->environment_type = $environment_type ?? 'wp_get_environment_type';
	}

	/**
	 * Hooks that record how the request was authenticated.
	 */
	public static function hooks(): void {
		add_action( 'application_password_did_authenticate', array( self::class, 'remember_app_password_user' ) );
		add_filter( 'determine_current_user', array( self::class, 'authenticate_bearer' ), 30 );
	}

	/**
	 * Records the user authenticated by an Application Password.
	 *
	 * @param \WP_User|mixed $user Authenticated user.
	 */
	public static function remember_app_password_user( $user ): void {
		self::$app_password_user = $user instanceof \WP_User ? (int) $user->ID : 0;
	}

	/**
	 * Authenticates a request that presents an OAuth access token to the audit endpoint. Any other request, and any
	 * request already authenticated, is left untouched.
	 *
	 * @param int|false $user_id User determined so far.
	 * @return int|false
	 */
	public static function authenticate_bearer( $user_id ) {
		$settings = Settings::all();

		if ( $user_id || ! $settings['oauth_enabled'] || ! $settings['enabled'] || ! self::is_audit_request() ) {
			return $user_id;
		}

		$token = self::bearer_token();

		if ( null === $token || ( array() !== $settings['ip_allowlist'] && ! IpMatcher::matches( self::client_ip(), $settings['ip_allowlist'] ) ) ) {
			return $user_id;
		}

		$record = ( new OAuth\TokenStore() )->find( $token, OAuth\TokenStore::ACCESS );
		$user   = null === $record ? false : get_userdata( $record['user_id'] );

		if ( ! $user instanceof \WP_User || ! Role::has_role( $user ) ) {
			return $user_id;
		}

		self::$oauth_user = $user->ID;

		return $user->ID;
	}

	/**
	 * Whether the request is addressed to the MCP route of this plugin: the pretty REST URL, or the rest_route
	 * query on the site entry point. A look-alike path, or rest_route on any other script, does not count.
	 */
	private static function is_audit_request(): bool {
		$route = '/' . Abilities::REST_NAMESPACE . '/mcp';
		$uri   = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$path  = rtrim( (string) wp_parse_url( $uri, PHP_URL_PATH ), '/' );
		$base  = rtrim( (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH ), '/' );

		if ( in_array( $path, array( $base . '/' . rest_get_url_prefix() . $route, $base . '/index.php/' . rest_get_url_prefix() . $route ), true ) ) {
			return true;
		}

		$query = isset( $_GET['rest_route'] ) ? sanitize_text_field( wp_unslash( $_GET['rest_route'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- route detection only.

		return rtrim( $query, '/' ) === $route && in_array( $path, array( $base, $base . '/index.php' ), true );
	}

	/**
	 * The token of an Authorization: Bearer header, or null.
	 */
	private static function bearer_token(): ?string {
		$header = '';
		foreach ( array( 'HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION' ) as $key ) {
			if ( ! empty( $_SERVER[ $key ] ) ) {
				$header = sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) );
				break;
			}
		}

		if ( 1 !== preg_match( '/^Bearer ([A-Za-z0-9_-]{1,128})$/', $header, $match ) ) {
			return null;
		}

		return $match[1];
	}

	/**
	 * Forgets the recorded authentication.
	 */
	public static function reset(): void {
		self::$oauth_user        = 0;
		self::$app_password_user = 0;
		self::$last_error        = null;
		self::$checked           = null;
	}

	/**
	 * The most recent denial in this request.
	 */
	public static function last_error(): ?\WP_Error {
		return self::$last_error;
	}

	/**
	 * Whether check_request() has already seen this request.
	 *
	 * @param \WP_REST_Request<array<string,mixed>> $request Request.
	 */
	public static function was_checked( \WP_REST_Request $request ): bool {
		return null !== self::$checked && self::$checked->offsetExists( $request );
	}

	/**
	 * Checks a REST request, counting it towards the rate limits only once: WordPress calls a route's permission
	 * callback again for every method of the route to build the Allow header.
	 *
	 * @param \WP_REST_Request<array<string,mixed>> $request Request.
	 * @return true|\WP_Error
	 */
	public function check_request( \WP_REST_Request $request ) {
		if ( ! self::was_checked( $request ) ) {
			$result = $this->check( true );

			self::$checked             = self::$checked ?? new \SplObjectStorage();
			self::$checked[ $request ] = $result;

			return $result;
		}

		$first = self::$checked[ $request ];

		if ( true === $first ) {
			return $this->check( false );
		}

		self::$last_error = $first;

		return $first;
	}

	/**
	 * Checks the current request.
	 *
	 * @param bool $count_rate_limit Whether this check counts towards the rate limits; ability-level checks inside a request already admitted by the transport pass false.
	 * @return true|\WP_Error True when access is allowed, otherwise an error carrying the HTTP status.
	 */
	public function check( bool $count_rate_limit = true ) {
		$settings = Settings::all();

		if ( ! $settings['enabled'] ) {
			return $this->error( self::DISABLED, 403, __( 'Audit access is disabled.', 'wp-audit-reader' ) );
		}

		if ( ! is_ssl() && 'local' !== call_user_func( $this->environment_type ) ) {
			return $this->error( self::HTTPS_REQUIRED, 403, __( 'HTTPS is required.', 'wp-audit-reader' ) );
		}

		$ip = self::client_ip();

		if ( array() !== $settings['ip_allowlist'] && ! IpMatcher::matches( $ip, $settings['ip_allowlist'] ) ) {
			return $this->error( self::IP_FORBIDDEN, 403, __( 'This address is not allowed.', 'wp-audit-reader' ) );
		}

		if ( $count_rate_limit && ! $this->limiter->allow( 'ip:' . self::rate_key( $ip ), $settings['rate_limit'] ) ) {
			return $this->error( self::RATE_LIMITED, 429, __( 'Too many requests.', 'wp-audit-reader' ) );
		}

		$user_id = get_current_user_id();

		if ( 0 === $user_id ) {
			return $this->error( self::UNAUTHENTICATED, 401, __( 'Authentication is required.', 'wp-audit-reader' ) );
		}

		if ( self::$app_password_user !== $user_id && self::$oauth_user !== $user_id ) {
			return $this->error( self::APP_PASSWORD, 403, __( 'Only an Application Password or an OAuth access token is accepted.', 'wp-audit-reader' ) );
		}

		if ( ! current_user_can( Role::CAP ) ) {
			return $this->error( self::FORBIDDEN, 403, __( 'This user may not read audit data.', 'wp-audit-reader' ) );
		}

		if ( $count_rate_limit && ! $this->limiter->allow( 'user:' . $user_id, $settings['rate_limit'] ) ) {
			return $this->error( self::RATE_LIMITED, 429, __( 'Too many requests.', 'wp-audit-reader' ) );
		}

		return true;
	}

	/**
	 * Address of the client. The connecting address is used unless it belongs to a trusted proxy; then the
	 * X-Forwarded-For chain is read from the right and the first address that is not a trusted proxy is the client.
	 * A malformed chain falls back to the connecting address.
	 */
	public static function client_ip(): string {
		$address = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		$remote  = false !== filter_var( $address, FILTER_VALIDATE_IP ) ? $address : '0.0.0.0';
		$proxies = Settings::all()['trusted_proxies'];

		if ( array() === $proxies || ! IpMatcher::matches( $remote, $proxies ) ) {
			return $remote;
		}

		$chain = isset( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) : '';

		foreach ( array_reverse( array_map( 'trim', explode( ',', $chain ) ) ) as $hop ) {
			if ( false === filter_var( $hop, FILTER_VALIDATE_IP ) ) {
				return $remote;
			}

			if ( ! IpMatcher::matches( $hop, $proxies ) ) {
				return $hop;
			}
		}

		return $remote;
	}

	/**
	 * Rate limit bucket for an address: an IPv6 client is counted per /64, so rotating through its own prefix
	 * does not buy a fresh allowance.
	 *
	 * @param string $ip Client address.
	 */
	public static function rate_key( string $ip ): string {
		$binary = false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ? inet_pton( $ip ) : false;

		if ( false === $binary || 16 !== strlen( $binary ) ) {
			return $ip;
		}

		if ( str_repeat( "\0", 10 ) . "\xff\xff" === substr( $binary, 0, 12 ) ) {
			return implode( '.', array_map( 'ord', str_split( substr( $binary, 12 ) ) ) );
		}

		return 'v6:' . bin2hex( substr( $binary, 0, 8 ) );
	}

	/**
	 * Builds an error with an HTTP status.
	 *
	 * @param string $code    Error code.
	 * @param int    $status  HTTP status.
	 * @param string $message Message.
	 */
	private function error( string $code, int $status, string $message ): \WP_Error {
		self::$last_error = new \WP_Error( $code, $message, array( 'status' => $status ) );

		return self::$last_error;
	}
}
