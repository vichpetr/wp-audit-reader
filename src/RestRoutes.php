<?php
/**
 * Optional read-only REST routes with the same services as the MCP tools.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

use WpAuditReader\Services\Service;

/**
 * One GET route per service under /wp-json/audit-reader/v1/, off by default. Every other method answers 405.
 * Authentication, capability, kill switch, address checks, rate limits, redaction and logging are those of the MCP tools.
 */
final class RestRoutes {

	public const NAMESPACE_SLUG = Abilities::REST_NAMESPACE . '/v1';

	private const READ_METHODS = array( 'GET', 'HEAD' );

	/**
	 * Registers the hooks.
	 */
	public static function hooks(): void {
		add_action( 'rest_api_init', array( self::class, 'register' ) );
		add_filter( 'rest_post_dispatch', array( self::class, 'announce_allowed_method' ), 10, 3 );
	}

	/**
	 * Registers one route per service when the setting is on.
	 */
	public static function register(): void {
		if ( ! Settings::all()['rest_enabled'] ) {
			return;
		}

		foreach ( Abilities::services() as $service ) {
			register_rest_route(
				self::NAMESPACE_SLUG,
				'/' . $service->name(),
				array(
					'methods'             => \WP_REST_Server::ALLMETHODS,
					'callback'            => static function ( \WP_REST_Request $request ) use ( $service ) {
						return self::handle( $service, $request );
					},
					'permission_callback' => array( self::class, 'permit' ),
					'args'                => self::args( $service ),
				)
			);
		}
	}

	/**
	 * Refuses every method but GET, then applies the full access guard once for this request.
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return true|\WP_Error
	 */
	public static function permit( \WP_REST_Request $request ) {
		if ( ! in_array( $request->get_method(), self::READ_METHODS, true ) ) {
			return new \WP_Error( 'audit_reader_method_not_allowed', __( 'Only GET is allowed.', 'wp-audit-reader' ), array( 'status' => 405 ) );
		}

		$repeated = AccessGuard::was_checked( $request );
		$result   = ( new AccessGuard() )->check_request( $request );

		if ( true !== $result && ! $repeated ) {
			QueryLog::record( 'rest', 'denied:' . $result->get_error_code(), 0 );
		}

		return $result;
	}

	/**
	 * Runs the service with the query parameters its input schema names.
	 *
	 * @param Service          $service Service.
	 * @param \WP_REST_Request $request Request.
	 * @return \WP_REST_Response|\WP_Error
	 */
	public static function handle( Service $service, \WP_REST_Request $request ) {
		$input      = array();
		$properties = $service->input_schema()['properties'] ?? array();

		foreach ( array_keys( is_array( $properties ) ? $properties : array() ) as $name ) {
			$value = $request->get_param( (string) $name );

			if ( null !== $value ) {
				$input[ $name ] = $value;
			}
		}

		$result = Abilities::execute( $service, $input );

		return is_wp_error( $result ) ? $result : rest_ensure_response( $result );
	}

	/**
	 * Names the allowed method on a 405 from this namespace.
	 *
	 * @param \WP_REST_Response|\WP_HTTP_Response|\WP_Error|mixed $response Response.
	 * @param \WP_REST_Server                                     $server   Server.
	 * @param \WP_REST_Request                                    $request  Request.
	 * @return mixed
	 */
	public static function announce_allowed_method( $response, $server, $request ) {
		unset( $server );

		if ( $response instanceof \WP_HTTP_Response && 405 === $response->get_status() && $request instanceof \WP_REST_Request && 0 === strpos( $request->get_route(), '/' . self::NAMESPACE_SLUG . '/' ) ) {
			$response->header( 'Allow', 'GET, HEAD' );
		}

		return $response;
	}

	/**
	 * Request arguments derived from the input schema, so WordPress validates and converts query strings.
	 *
	 * @param Service $service Service.
	 * @return array<string,array<string,mixed>>
	 */
	private static function args( Service $service ): array {
		$properties = $service->input_schema()['properties'] ?? array();
		$args       = array();

		foreach ( is_array( $properties ) ? $properties : array() as $name => $schema ) {
			$args[ (string) $name ] = array_intersect_key(
				is_array( $schema ) ? $schema : array(),
				array_flip( array( 'type', 'minimum', 'maximum', 'enum', 'maxLength' ) )
			);
		}

		return $args;
	}
}
