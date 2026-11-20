<?php
/**
 * WPScan vulnerability database adapter.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Vulnerabilities;

/**
 * Queries the WPScan API with the slug only. Answers are cached; any failure pauses all queries for an hour.
 */
final class WpScanSource implements Source {

	public const BACKOFF_KEY = 'wpar_vuln_backoff';
	public const CACHE_TTL   = 12 * HOUR_IN_SECONDS;
	public const BACKOFF_TTL = HOUR_IN_SECONDS;

	private const ENDPOINT   = 'https://wpscan.com/api/v3/';
	private const MAX_ISSUES = 100;

	/**
	 * API key.
	 *
	 * @var string
	 */
	private $key;

	/**
	 * Transport (url, headers): array{status:int,body:string} or null on a network error.
	 *
	 * @var callable|null
	 */
	private $http;

	/**
	 * Creates the adapter.
	 *
	 * @param string        $key  API key.
	 * @param callable|null $http Transport replacement for tests.
	 */
	public function __construct( string $key, ?callable $http = null ) {
		$this->key  = $key;
		$this->http = $http;
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param string $type    Plugin or theme.
	 * @param string $slug    Slug.
	 * @param string $version Installed version.
	 */
	public function lookup( string $type, string $slug, string $version ) {
		if ( '' === $version || ! in_array( $type, array( 'plugin', 'theme' ), true ) ) {
			return false;
		}
		if ( 1 !== preg_match( '~^[a-z0-9._-]{1,100}$~', $slug ) ) {
			return array();
		}

		$issues = $this->issues( $type, $slug );
		if ( false === $issues ) {
			return false;
		}

		$affecting = array();
		foreach ( $issues as $issue ) {
			if ( null === $issue['fixed_in'] || version_compare( $version, $issue['fixed_in'], '<' ) ) {
				$affecting[] = $issue;
			}
		}

		return $affecting;
	}

	/**
	 * All known issues of a slug, cached.
	 *
	 * @param string $type Plugin or theme.
	 * @param string $slug Slug.
	 * @return array<int,array{id:string,title:string,fixed_in:string|null}>|false
	 */
	private function issues( string $type, string $slug ) {
		$cache_key = 'wpar_vuln_' . md5( $type . '|' . $slug );
		$cached    = get_transient( $cache_key );
		if ( is_array( $cached ) ) {
			return $cached;
		}
		if ( false !== get_transient( self::BACKOFF_KEY ) ) {
			return false;
		}

		$response = $this->request( self::ENDPOINT . ( 'plugin' === $type ? 'plugins/' : 'themes/' ) . rawurlencode( $slug ) );

		if ( null === $response || ! in_array( $response['status'], array( 200, 404 ), true ) ) {
			set_transient( self::BACKOFF_KEY, 1, self::BACKOFF_TTL );
			return false;
		}

		$issues = 404 === $response['status'] ? array() : self::parse( $response['body'], $slug );
		if ( false === $issues ) {
			set_transient( self::BACKOFF_KEY, 1, self::BACKOFF_TTL );
			return false;
		}

		set_transient( $cache_key, $issues, self::CACHE_TTL );

		return $issues;
	}

	/**
	 * Extracts issues from an API answer.
	 *
	 * @param string $body Response body.
	 * @param string $slug Slug the answer is keyed by.
	 * @return array<int,array{id:string,title:string,fixed_in:string|null}>|false False for an unusable body.
	 */
	public static function parse( string $body, string $slug ) {
		$data = json_decode( $body, true );
		if ( ! is_array( $data ) || ! isset( $data[ $slug ] ) || ! is_array( $data[ $slug ] ) ) {
			return false;
		}

		$raw    = $data[ $slug ]['vulnerabilities'] ?? array();
		$issues = array();
		if ( ! is_array( $raw ) ) {
			return false;
		}

		foreach ( array_slice( $raw, 0, self::MAX_ISSUES ) as $entry ) {
			if ( ! is_array( $entry ) || ! isset( $entry['id'] ) ) {
				continue;
			}
			$fixed    = isset( $entry['fixed_in'] ) && is_string( $entry['fixed_in'] ) && 1 === preg_match( '~^[0-9][0-9A-Za-z.+_-]{0,31}$~', $entry['fixed_in'] ) ? $entry['fixed_in'] : null;
			$issues[] = array(
				'id'       => substr( (string) preg_replace( '~[^A-Za-z0-9._:-]~', '', (string) $entry['id'] ), 0, 64 ),
				'title'    => substr( wp_strip_all_tags( isset( $entry['title'] ) ? (string) $entry['title'] : '' ), 0, 200 ),
				'fixed_in' => $fixed,
			);
		}

		return $issues;
	}

	/**
	 * Sends one request. The user agent is fixed because the WordPress default carries the site address.
	 *
	 * @param string $url Address.
	 * @return array{status:int,body:string}|null
	 */
	private function request( string $url ): ?array {
		$headers = array(
			'Authorization' => 'Token token=' . $this->key,
			'Accept'        => 'application/json',
		);

		if ( null !== $this->http ) {
			return call_user_func( $this->http, $url, $headers );
		}

		$response = wp_remote_get(
			$url,
			array(
				'timeout'     => 5,
				'redirection' => 0,
				'user-agent'  => 'wp-audit-reader',
				'headers'     => $headers,
			)
		);
		if ( is_wp_error( $response ) ) {
			return null;
		}

		return array(
			'status' => (int) wp_remote_retrieve_response_code( $response ),
			'body'   => (string) wp_remote_retrieve_body( $response ),
		);
	}
}
