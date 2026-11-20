<?php
/**
 * OAuth discovery documents and endpoint addresses.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\OAuth;

use WpAuditReader\Abilities;

/**
 * Describes this site as a protected resource and as an authorization server (RFC 9728, RFC 8414).
 */
final class Metadata {

	public const PROTECTED_RESOURCE   = 'oauth-protected-resource';
	public const AUTHORIZATION_SERVER = 'oauth-authorization-server';

	/**
	 * Address of the MCP endpoint, which is the protected resource.
	 */
	public static function resource(): string {
		return rest_url( Abilities::REST_NAMESPACE . '/' . Abilities::REST_ROUTE );
	}

	/**
	 * Issuer identifier: the site address without a trailing slash.
	 */
	public static function issuer(): string {
		return untrailingslashit( home_url() );
	}

	/**
	 * Address of the registration endpoint.
	 */
	public static function registration_endpoint(): string {
		return rest_url( Abilities::REST_NAMESPACE . '/oauth/register' );
	}

	/**
	 * Address of the token endpoint.
	 */
	public static function token_endpoint(): string {
		return rest_url( Abilities::REST_NAMESPACE . '/oauth/token' );
	}

	/**
	 * Address of the revocation endpoint.
	 */
	public static function revocation_endpoint(): string {
		return rest_url( Abilities::REST_NAMESPACE . '/oauth/revoke' );
	}

	/**
	 * Address of the consent screen; WordPress sends a signed-out visitor to the login form first.
	 */
	public static function authorization_endpoint(): string {
		return admin_url( 'admin-post.php?action=wpar_oauth_authorize' );
	}

	/**
	 * Address of the protected resource metadata document.
	 */
	public static function resource_metadata_url(): string {
		return home_url( '/.well-known/' . self::PROTECTED_RESOURCE );
	}

	/**
	 * Protected resource metadata.
	 *
	 * @return array<string,mixed>
	 */
	public static function protected_resource(): array {
		return array(
			'resource'                 => self::resource(),
			'authorization_servers'    => array( self::issuer() ),
			'bearer_methods_supported' => array( 'header' ),
			'scopes_supported'         => array( Policy::SCOPE ),
		);
	}

	/**
	 * Authorization server metadata.
	 *
	 * @return array<string,mixed>
	 */
	public static function authorization_server(): array {
		return array(
			'issuer'                                     => self::issuer(),
			'authorization_endpoint'                     => self::authorization_endpoint(),
			'token_endpoint'                             => self::token_endpoint(),
			'registration_endpoint'                      => self::registration_endpoint(),
			'revocation_endpoint'                        => self::revocation_endpoint(),
			'scopes_supported'                           => array( Policy::SCOPE ),
			'response_types_supported'                   => array( 'code' ),
			'grant_types_supported'                      => array( 'authorization_code', 'refresh_token' ),
			'code_challenge_methods_supported'           => array( 'S256' ),
			'token_endpoint_auth_methods_supported'      => array( 'none' ),
			'revocation_endpoint_auth_methods_supported' => array( 'none' ),
			'authorization_response_iss_parameter_supported' => true,
		);
	}

	/**
	 * The document served at a well-known path, or null when the path is none of ours.
	 *
	 * @param string $path Request path relative to the site root.
	 * @return array<string,mixed>|null
	 */
	public static function document_for( string $path ): ?array {
		$path = rtrim( $path, '/' );

		if ( '/.well-known/' . self::AUTHORIZATION_SERVER === $path ) {
			return self::authorization_server();
		}

		$resource_path = '/' . rest_get_url_prefix() . '/' . Abilities::REST_NAMESPACE . '/' . Abilities::REST_ROUTE;

		if ( '/.well-known/' . self::PROTECTED_RESOURCE === $path || '/.well-known/' . self::PROTECTED_RESOURCE . $resource_path === $path ) {
			return self::protected_resource();
		}

		return null;
	}
}
