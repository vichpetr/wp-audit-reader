<?php
/**
 * The token and revocation endpoints.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\OAuth;

use WpAuditReader\Role;

/**
 * Exchanges authorization codes and refresh tokens for access tokens (RFC 6749, public clients with PKCE) and
 * revokes tokens (RFC 7009). Errors use OAuth codes and say nothing about why a credential was refused.
 */
final class TokenEndpoint {

	public const ACCESS_TTL  = 3600;
	public const REFRESH_TTL = 2592000;

	private const REQUESTS_PER_MINUTE = 30;

	/**
	 * Token storage.
	 *
	 * @var TokenStore
	 */
	private $tokens;

	/**
	 * Creates the endpoint.
	 *
	 * @param TokenStore|null $tokens Token storage.
	 */
	public function __construct( ?TokenStore $tokens = null ) {
		$this->tokens = $tokens ?? new TokenStore();
	}

	/**
	 * Handles a token request.
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return \WP_REST_Response
	 */
	public function token( \WP_REST_Request $request ) {
		$admitted = ( new Gate() )->admit( 'oauth-token', self::REQUESTS_PER_MINUTE );

		if ( is_wp_error( $admitted ) ) {
			return Gate::to_response( $admitted );
		}

		$params = $this->params( $request );
		$client = ( new ClientStore() )->get( $params['client_id'] ?? null );

		if ( null === $client ) {
			return Gate::to_response( $this->error( 'invalid_client', 401 ) );
		}

		$grant_type = $params['grant_type'] ?? null;

		if ( 'authorization_code' === $grant_type ) {
			$result = $this->from_code( $params, $client['client_id'] );
		} elseif ( 'refresh_token' === $grant_type ) {
			$result = $this->from_refresh_token( $params, $client['client_id'] );
		} else {
			return Gate::to_response( $this->error( 'unsupported_grant_type', 400 ) );
		}

		if ( is_wp_error( $result ) ) {
			return Gate::to_response( $result );
		}

		$this->purge_now_and_then();

		$response = new \WP_REST_Response(
			array(
				'access_token'  => $result['access_token'],
				'token_type'    => 'Bearer',
				'expires_in'    => self::ACCESS_TTL,
				'refresh_token' => $result['refresh_token'],
				'scope'         => Policy::SCOPE,
			)
		);
		$response->header( 'Cache-Control', 'no-store' );
		$response->header( 'Pragma', 'no-cache' );

		return $response;
	}

	/**
	 * Revokes a token and every other token of its authorization. Unknown tokens answer the same way.
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return \WP_REST_Response
	 */
	public function revoke( \WP_REST_Request $request ) {
		$admitted = ( new Gate() )->admit( 'oauth-revoke', self::REQUESTS_PER_MINUTE );

		if ( is_wp_error( $admitted ) ) {
			return Gate::to_response( $admitted );
		}

		$params = $this->params( $request );
		$token  = $params['token'] ?? null;
		$record = is_string( $token ) ? $this->tokens->record( $token ) : null;

		if ( null !== $record && isset( $params['client_id'] ) && $record['client_id'] === $params['client_id'] ) {
			$this->tokens->revoke_grant( $record['grant_id'] );
		}

		return new \WP_REST_Response( null, 200 );
	}

	/**
	 * Exchanges an authorization code.
	 *
	 * @param array<string,mixed> $params    Request parameters.
	 * @param string              $client_id Authenticated client.
	 * @return array{access_token:string,refresh_token:string}|\WP_Error
	 */
	private function from_code( array $params, string $client_id ) {
		$codes = new AuthCodes();
		$grant = $codes->redeem( $params['code'] ?? null );

		if ( null === $grant ) {
			$replayed = $codes->replayed_grant( $params['code'] ?? null, $client_id );

			if ( null !== $replayed ) {
				$this->tokens->revoke_grant( $replayed );
			}

			return $this->error( 'invalid_grant', 400 );
		}

		if ( $grant['client_id'] !== $client_id
			|| ! isset( $params['redirect_uri'] ) || $grant['redirect_uri'] !== $params['redirect_uri']
			|| ! Pkce::verify( $params['code_verifier'] ?? null, $grant['code_challenge'] )
			|| ! $this->is_audit_reader( $grant['user_id'] ) ) {
			return $this->error( 'invalid_grant', 400 );
		}

		return $this->issue( $grant['user_id'], $client_id, $grant['grant_id'], time() );
	}

	/**
	 * Exchanges a refresh token, which is single use: presenting a used one revokes the whole authorization.
	 *
	 * @param array<string,mixed> $params    Request parameters.
	 * @param string              $client_id Authenticated client.
	 * @return array{access_token:string,refresh_token:string}|\WP_Error
	 */
	private function from_refresh_token( array $params, string $client_id ) {
		$presented = $params['refresh_token'] ?? null;
		$record    = is_string( $presented ) ? $this->tokens->record( $presented ) : null;

		if ( null === $record || TokenStore::REFRESH !== $record['type'] || $record['client_id'] !== $client_id ) {
			return $this->error( 'invalid_grant', 400 );
		}

		if ( $record['used'] ) {
			$this->tokens->revoke_grant( $record['grant_id'] );

			return $this->error( 'invalid_grant', 400 );
		}

		if ( null === $this->tokens->find( (string) $presented, TokenStore::REFRESH ) ) {
			return $this->error( 'invalid_grant', 400 );
		}

		if ( ! $this->is_audit_reader( $record['user_id'] ) ) {
			$this->tokens->revoke_grant( $record['grant_id'] );

			return $this->error( 'invalid_grant', 400 );
		}

		if ( ! $this->tokens->consume( (string) $presented ) ) {
			return $this->error( 'invalid_grant', 400 );
		}

		return $this->issue( $record['user_id'], $client_id, $record['grant_id'], $record['origin'] );
	}

	/**
	 * Issues a fresh pair of tokens.
	 *
	 * @param int    $user_id   Account.
	 * @param string $client_id Client.
	 * @param string $grant_id  Authorization.
	 * @param int    $origin    When the authorization was first granted.
	 * @return array{access_token:string,refresh_token:string}|\WP_Error
	 */
	private function issue( int $user_id, string $client_id, string $grant_id, int $origin ) {
		$remaining = $origin + TokenStore::MAX_GRANT_TTL - time();

		if ( $remaining <= 0 ) {
			$this->tokens->revoke_grant( $grant_id );

			return $this->error( 'invalid_grant', 400 );
		}

		return array(
			'access_token'  => $this->tokens->issue( TokenStore::ACCESS, $user_id, $client_id, $grant_id, min( self::ACCESS_TTL, $remaining ), $origin ),
			'refresh_token' => $this->tokens->issue( TokenStore::REFRESH, $user_id, $client_id, $grant_id, min( self::REFRESH_TTL, $remaining ), $origin ),
		);
	}

	/**
	 * Whether an account still exists and still has the audit reader role.
	 *
	 * @param int $user_id Account.
	 */
	private function is_audit_reader( int $user_id ): bool {
		$user = get_userdata( $user_id );

		return $user instanceof \WP_User && in_array( Role::NAME, $user->roles, true );
	}

	/**
	 * Request parameters from the body only; credentials in a query string are not accepted.
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return array<string,mixed>
	 */
	private function params( \WP_REST_Request $request ): array {
		$json = $request->get_json_params();

		return array_merge( is_array( $json ) ? $json : array(), $request->get_body_params() );
	}

	/**
	 * Removes expired codes and tokens, at most once an hour.
	 */
	private function purge_now_and_then(): void {
		if ( false !== get_transient( 'wpar_oauth_purged' ) ) {
			return;
		}

		set_transient( 'wpar_oauth_purged', 1, HOUR_IN_SECONDS );
		$this->tokens->purge_expired();
		( new AuthCodes() )->purge_expired();
		( new ClientStore() )->purge_idle( $this->tokens->client_ids() );
	}

	/**
	 * An OAuth error.
	 *
	 * @param string $code   OAuth error code.
	 * @param int    $status HTTP status.
	 */
	private function error( string $code, int $status ): \WP_Error {
		return new \WP_Error( $code, 'The request was refused.', array( 'status' => $status ) );
	}
}
