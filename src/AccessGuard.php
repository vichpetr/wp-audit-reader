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
 * Application Password, capability, user rate limit.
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
	 * Last denial of this request, kept so the REST layer can answer with its real status.
	 *
	 * @var \WP_Error|null
	 */
	private static $last_error = null;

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
	 * Forgets the recorded Application Password user.
	 */
	public static function reset(): void {
		self::$app_password_user = 0;
		self::$last_error        = null;
	}

	/**
	 * The most recent denial in this request.
	 */
	public static function last_error(): ?\WP_Error {
		return self::$last_error;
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

		if ( $count_rate_limit && ! $this->limiter->allow( 'ip:' . $ip, $settings['rate_limit'] ) ) {
			return $this->error( self::RATE_LIMITED, 429, __( 'Too many requests.', 'wp-audit-reader' ) );
		}

		$user_id = get_current_user_id();

		if ( 0 === $user_id ) {
			return $this->error( self::UNAUTHENTICATED, 401, __( 'Authentication is required.', 'wp-audit-reader' ) );
		}

		if ( self::$app_password_user !== $user_id ) {
			return $this->error( self::APP_PASSWORD, 403, __( 'Only an Application Password is accepted.', 'wp-audit-reader' ) );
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
	 * Address of the client as seen by the web server. Proxy headers are ignored because they can be forged.
	 */
	public static function client_ip(): string {
		$address = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';

		return false !== filter_var( $address, FILTER_VALIDATE_IP ) ? $address : '0.0.0.0';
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
