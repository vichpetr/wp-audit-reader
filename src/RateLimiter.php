<?php
/**
 * Fixed-window rate limiting.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Counts hits per bucket in short-lived transients owned by the plugin.
 */
final class RateLimiter {

	private const PREFIX = 'wpar_rl_';

	/**
	 * Returns the current time; replaceable in tests.
	 *
	 * @var callable
	 */
	private $clock;

	/**
	 * Creates a limiter.
	 *
	 * @param callable|null $clock Returns the Unix time; defaults to time().
	 */
	public function __construct( ?callable $clock = null ) {
		$this->clock = $clock ?? 'time';
	}

	/**
	 * Registers a hit and tells whether it is within the limit.
	 *
	 * @param string $bucket Bucket name, for example "user:5" or "ip:203.0.113.7".
	 * @param int    $limit  Hits allowed per window.
	 * @param int    $window Window length in seconds.
	 */
	public function allow( string $bucket, int $limit, int $window = 60 ): bool {
		$now = (int) call_user_func( $this->clock );
		$key = self::PREFIX . md5( $bucket );

		$state = get_transient( $key );
		if ( ! is_array( $state ) || ! isset( $state['start'], $state['count'] ) || $now - (int) $state['start'] >= $window ) {
			$state = array(
				'start' => $now,
				'count' => 0,
			);
		}

		++$state['count'];
		set_transient( $key, $state, $window * 2 );

		return $state['count'] <= $limit;
	}
}
