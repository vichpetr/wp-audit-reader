<?php
/**
 * Wires the OAuth server into WordPress.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\OAuth;

use WpAuditReader\Abilities;
use WpAuditReader\Settings;

/**
 * Discovery documents, client registration and the challenge sent with a 401. Everything is inert until an
 * administrator enables OAuth.
 */
final class Module {

	private const REGISTRATIONS_PER_HOUR = 10;

	/**
	 * Registers the hooks.
	 */
	public static function hooks(): void {
		add_action( 'init', array( self::class, 'serve_well_known' ), 0 );
		Consent::hooks();
		add_action( 'update_option_' . Settings::OPTION, array( self::class, 'revoke_when_switched_off' ), 10, 2 );
		add_action( 'delete_user', array( self::class, 'revoke_for_user' ) );
		add_action( 'set_user_role', array( self::class, 'revoke_for_user' ) );
		add_action( 'add_user_role', array( self::class, 'revoke_for_user' ) );
		add_action( 'remove_user_role', array( self::class, 'revoke_for_user' ) );
		add_action( 'rest_api_init', array( self::class, 'register_routes' ) );
		add_filter( 'rest_post_dispatch', array( self::class, 'challenge' ), 10, 3 );
	}

	/**
	 * Revokes every token as soon as OAuth, or the whole plugin, is switched off.
	 *
	 * @param mixed $old Previous settings.
	 * @param mixed $updated New settings.
	 */
	public static function revoke_when_switched_off( $old, $updated ): void {
		$before = Settings::sanitize( is_array( $old ) ? $old : array() );
		$after  = Settings::sanitize( is_array( $updated ) ? $updated : array() );

		if ( ( $before['oauth_enabled'] && ! $after['oauth_enabled'] ) || ( $before['enabled'] && ! $after['enabled'] ) ) {
			( new TokenStore() )->revoke_all();
		}
	}

	/**
	 * Revokes the tokens of a user who is being deleted.
	 *
	 * @param mixed $user_id User ID.
	 */
	public static function revoke_for_user( $user_id ): void {
		( new TokenStore() )->revoke_user( (int) $user_id );
	}

	/**
	 * Answers requests for the discovery documents and stops.
	 */
	public static function serve_well_known(): void {
		if ( ! Settings::all()['oauth_enabled'] || ! Settings::all()['enabled'] ) {
			return;
		}

		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$path = (string) wp_parse_url( $uri, PHP_URL_PATH );
		$base = (string) wp_parse_url( home_url(), PHP_URL_PATH );

		if ( '' !== $base && 0 === strpos( $path, $base . '/' ) ) {
			$path = substr( $path, strlen( $base ) );
		}

		if ( 0 !== strpos( $path, '/.well-known/' ) ) {
			return;
		}

		$document = Metadata::document_for( $path );

		if ( null === $document ) {
			return;
		}

		status_header( 200 );
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Access-Control-Allow-Origin: *' );
		header( 'Cache-Control: public, max-age=300' );
		echo wp_json_encode( $document, JSON_UNESCAPED_SLASHES ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON document.
		exit;
	}

	/**
	 * Registers the OAuth routes. They are public by design: access control happens inside the callbacks.
	 */
	public static function register_routes(): void {
		$endpoint = new TokenEndpoint();

		foreach ( array(
			'/oauth/register' => array( self::class, 'register_client' ),
			'/oauth/token'    => array( $endpoint, 'token' ),
			'/oauth/revoke'   => array( $endpoint, 'revoke' ),
		) as $route => $callback ) {
			register_rest_route(
				Abilities::REST_NAMESPACE,
				$route,
				array(
					'methods'             => 'POST',
					'callback'            => $callback,
					'permission_callback' => '__return_true',
				)
			);
		}
	}

	/**
	 * Registers a public client (RFC 7591).
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return \WP_REST_Response
	 */
	public static function register_client( \WP_REST_Request $request ) {
		$result = self::create_client( $request );

		return is_wp_error( $result ) ? Gate::to_response( $result ) : $result;
	}

	/**
	 * Validates a registration and stores the client.
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return \WP_REST_Response|\WP_Error
	 */
	private static function create_client( \WP_REST_Request $request ) {
		$admitted = ( new Gate() )->admit( 'oauth-register', self::REGISTRATIONS_PER_HOUR, HOUR_IN_SECONDS );

		if ( is_wp_error( $admitted ) ) {
			return $admitted;
		}

		$body = json_decode( $request->get_body(), true );

		if ( ! is_array( $body ) || strlen( $request->get_body() ) > 8192 ) {
			return new \WP_Error( 'invalid_client_metadata', 'The request body must be a JSON object.', array( 'status' => 400 ) );
		}

		$uris = $body['redirect_uris'] ?? null;

		if ( ! is_array( $uris ) || array() === $uris || count( $uris ) > Policy::MAX_REDIRECT_URIS ) {
			return new \WP_Error( 'invalid_redirect_uri', 'redirect_uris must list between one and five addresses.', array( 'status' => 400 ) );
		}

		foreach ( $uris as $uri ) {
			if ( ! Policy::valid_redirect_uri( $uri ) ) {
				return new \WP_Error( 'invalid_redirect_uri', 'A redirect address is not allowed.', array( 'status' => 400 ) );
			}
		}

		if ( isset( $body['token_endpoint_auth_method'] ) && 'none' !== $body['token_endpoint_auth_method'] ) {
			return new \WP_Error( 'invalid_client_metadata', 'Only public clients (token_endpoint_auth_method "none") are supported.', array( 'status' => 400 ) );
		}

		foreach ( array(
			'grant_types'    => array( 'authorization_code', 'refresh_token' ),
			'response_types' => array( 'code' ),
		) as $field => $allowed ) {
			if ( isset( $body[ $field ] ) && ( ! is_array( $body[ $field ] ) || array() !== array_diff( $body[ $field ], $allowed ) ) ) {
				return new \WP_Error( 'invalid_client_metadata', $field . ' contains an unsupported value.', array( 'status' => 400 ) );
			}
		}

		$client = ( new ClientStore() )->register( Policy::client_name( $body['client_name'] ?? '' ), array_values( array_unique( array_map( 'strval', $uris ) ) ) );

		if ( null === $client ) {
			return new \WP_Error( 'temporarily_unavailable', 'No more clients can be registered.', array( 'status' => 503 ) );
		}

		$response = new \WP_REST_Response(
			array(
				'client_id'                  => $client['client_id'],
				'client_id_issued_at'        => $client['created'],
				'client_name'                => $client['client_name'],
				'redirect_uris'              => $client['redirect_uris'],
				'token_endpoint_auth_method' => 'none',
				'grant_types'                => array( 'authorization_code', 'refresh_token' ),
				'response_types'             => array( 'code' ),
				'scope'                      => Policy::SCOPE,
			),
			201
		);
		$response->header( 'Cache-Control', 'no-store' );

		return $response;
	}

	/**
	 * Adds the discovery pointer to a 401 from the MCP endpoint, so a client can start the OAuth flow.
	 *
	 * @param \WP_HTTP_Response $response Response.
	 * @param \WP_REST_Server   $server   Server.
	 * @param \WP_REST_Request  $request  Request.
	 * @return \WP_HTTP_Response
	 */
	public static function challenge( $response, $server, $request ) {
		unset( $server );

		if ( $response instanceof \WP_HTTP_Response && $request instanceof \WP_REST_Request && 401 === $response->get_status()
			&& '/' . Abilities::REST_NAMESPACE . '/' . Abilities::REST_ROUTE === $request->get_route() && Settings::all()['oauth_enabled'] ) {
			$presented = 0 === stripos( (string) $request->get_header( 'authorization' ), 'bearer ' );
			$response->header( 'WWW-Authenticate', 'Bearer ' . ( $presented ? 'error="invalid_token", ' : '' ) . 'resource_metadata="' . Metadata::resource_metadata_url() . '"' );
		}

		return $response;
	}
}
