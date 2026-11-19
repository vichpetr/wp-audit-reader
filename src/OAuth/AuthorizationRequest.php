<?php
/**
 * Validation of an authorization request.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\OAuth;

/**
 * Turns raw query or form parameters into a vetted request, or an error that says where it may be reported.
 */
final class AuthorizationRequest {

	private const MAX_STATE = 512;

	/**
	 * Validates parameters.
	 *
	 * An error is "fatal" when the client or the redirect address cannot be trusted: it is shown to the user and
	 * never sent to the redirect address. Other errors are returned to the client at its registered address.
	 *
	 * @param array<string,mixed> $params Raw parameters.
	 * @param ClientStore         $clients Client registry.
	 * @return array{ok:true,client:array{client_id:string,client_name:string,redirect_uris:string[],created:int},redirect_uri:string,code_challenge:string,state:string}|array{ok:false,fatal:bool,error:string,description:string,redirect_uri:string,state:string}
	 */
	public static function parse( array $params, ClientStore $clients ): array {
		$client = $clients->get( $params['client_id'] ?? null );
		$uri    = $params['redirect_uri'] ?? null;

		if ( null === $client || ! Policy::redirect_matches( $client['redirect_uris'], $uri ) ) {
			return self::failure( true, 'invalid_request', 'The client or its redirect address is not recognised.', '', '' );
		}

		$state = $params['state'] ?? '';
		if ( ! is_string( $state ) || strlen( $state ) > self::MAX_STATE ) {
			return self::failure( true, 'invalid_request', 'The state parameter is invalid.', '', '' );
		}

		$uri = (string) $uri;

		if ( 'code' !== ( $params['response_type'] ?? null ) ) {
			return self::failure( false, 'unsupported_response_type', 'Only response_type=code is supported.', $uri, $state );
		}

		if ( ! Pkce::valid_challenge( $params['code_challenge'] ?? null ) || 'S256' !== ( $params['code_challenge_method'] ?? null ) ) {
			return self::failure( false, 'invalid_request', 'PKCE with code_challenge_method=S256 is required.', $uri, $state );
		}

		$scope  = $params['scope'] ?? '';
		$scopes = is_string( $scope ) ? preg_split( '/\s+/', trim( $scope ), -1, PREG_SPLIT_NO_EMPTY ) : false;
		if ( ! is_array( $scopes ) || array() !== array_diff( $scopes, array( Policy::SCOPE ) ) ) {
			return self::failure( false, 'invalid_scope', 'Only the scope ' . Policy::SCOPE . ' is available.', $uri, $state );
		}

		if ( isset( $params['resource'] ) && ( ! is_string( $params['resource'] ) || untrailingslashit( Metadata::resource() ) !== untrailingslashit( $params['resource'] ) ) ) {
			return self::failure( false, 'invalid_target', 'The resource is not this site.', $uri, $state );
		}

		return array(
			'ok'             => true,
			'client'         => $client,
			'redirect_uri'   => $uri,
			'code_challenge' => (string) $params['code_challenge'],
			'state'          => $state,
		);
	}

	/**
	 * Builds the address an error or a code is sent to.
	 *
	 * @param string               $redirect_uri Registered redirect address.
	 * @param array<string,string> $params       Parameters to append; empty values are dropped.
	 */
	public static function redirect_to( string $redirect_uri, array $params ): string {
		$params['iss'] = Metadata::issuer();

		return $redirect_uri . '?' . http_build_query(
			array_filter(
				$params,
				static function ( string $value ): bool {
					return '' !== $value;
				}
			),
			'',
			'&',
			PHP_QUERY_RFC3986
		);
	}

	/**
	 * Builds an error result.
	 *
	 * @param bool   $fatal        Whether it must not be reported to the redirect address.
	 * @param string $error        OAuth error code.
	 * @param string $description  Description.
	 * @param string $redirect_uri Redirect address, when trusted.
	 * @param string $state        State to echo.
	 * @return array{ok:false,fatal:bool,error:string,description:string,redirect_uri:string,state:string}
	 */
	private static function failure( bool $fatal, string $error, string $description, string $redirect_uri, string $state ): array {
		return array(
			'ok'           => false,
			'fatal'        => $fatal,
			'error'        => $error,
			'description'  => $description,
			'redirect_uri' => $redirect_uri,
			'state'        => $state,
		);
	}
}
