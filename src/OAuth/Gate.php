<?php
/**
 * Checks shared by the unauthenticated OAuth endpoints.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\OAuth;

use WpAuditReader\AccessGuard;
use WpAuditReader\IpMatcher;
use WpAuditReader\RateLimiter;
use WpAuditReader\Settings;

/**
 * Kill switch, OAuth switch, HTTPS, IP allowlist and a per-address rate limit, in that order.
 */
final class Gate {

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
	 * Creates a gate.
	 *
	 * @param RateLimiter|null $limiter          Rate limiter.
	 * @param callable|null    $environment_type Returns the environment type; defaults to wp_get_environment_type().
	 */
	public function __construct( ?RateLimiter $limiter = null, ?callable $environment_type = null ) {
		$this->limiter          = $limiter ?? new RateLimiter();
		$this->environment_type = $environment_type ?? 'wp_get_environment_type';
	}

	/**
	 * Admits or refuses the current request.
	 *
	 * @param string $bucket Rate limit bucket, one per endpoint.
	 * @param int    $limit  Requests allowed per window.
	 * @param int    $window Window in seconds.
	 * @return true|\WP_Error
	 */
	public function admit( string $bucket, int $limit, int $window = 60 ) {
		$settings = Settings::all();

		if ( ! $settings['enabled'] || ! $settings['oauth_enabled'] ) {
			return $this->error( 'temporarily_unavailable', 404, 'Not available.' );
		}

		if ( ! is_ssl() && 'local' !== call_user_func( $this->environment_type ) ) {
			return $this->error( 'invalid_request', 403, 'HTTPS is required.' );
		}

		$ip = AccessGuard::client_ip();

		if ( array() !== $settings['ip_allowlist'] && ! IpMatcher::matches( $ip, $settings['ip_allowlist'] ) ) {
			return $this->error( 'access_denied', 403, 'This address is not allowed.' );
		}

		if ( ! $this->limiter->allow( $bucket . ':' . AccessGuard::rate_key( $ip ), $limit, $window ) ) {
			return $this->error( 'temporarily_unavailable', 429, 'Too many requests.' );
		}

		return true;
	}

	/**
	 * Renders an error in the OAuth wire format (RFC 6749 section 5.2).
	 *
	 * @param \WP_Error $error Error whose code is the OAuth error and whose data carries the HTTP status.
	 */
	public static function to_response( \WP_Error $error ): \WP_REST_Response {
		$data   = $error->get_error_data();
		$status = is_array( $data ) && isset( $data['status'] ) ? (int) $data['status'] : 400;

		$response = new \WP_REST_Response(
			array(
				'error'             => $error->get_error_code(),
				'error_description' => $error->get_error_message(),
			),
			$status
		);
		$response->header( 'Cache-Control', 'no-store' );

		return $response;
	}

	/**
	 * An OAuth style error: the code is the OAuth error, the status the HTTP one.
	 *
	 * @param string $code    OAuth error code.
	 * @param int    $status  HTTP status.
	 * @param string $message Description without internal detail.
	 */
	private function error( string $code, int $status, string $message ): \WP_Error {
		return new \WP_Error( $code, $message, array( 'status' => $status ) );
	}
}
