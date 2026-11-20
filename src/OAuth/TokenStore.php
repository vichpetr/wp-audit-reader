<?php
/**
 * Storage of OAuth tokens.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\OAuth;

/**
 * Keeps one option per token, named after the SHA-256 hash of the token. The plaintext is returned once at issue
 * time and never stored, so a database read does not yield a usable token.
 */
final class TokenStore {

	public const ACCESS  = 'access';
	public const REFRESH = 'refresh';

	public const MAX_GRANT_TTL = 7776000;

	private const PREFIX         = 'wpar_tok_';
	private const REVOKED_PREFIX = 'wpar_rev_';

	private const PLAINTEXT_PREFIX = array(
		self::ACCESS  => 'wpar_at_',
		self::REFRESH => 'wpar_rt_',
	);

	/**
	 * Returns the current time; replaceable in tests.
	 *
	 * @var callable
	 */
	private $clock;

	/**
	 * Creates a store.
	 *
	 * @param callable|null $clock Returns the Unix time; defaults to time().
	 */
	public function __construct( ?callable $clock = null ) {
		$this->clock = $clock ?? 'time';
	}

	/**
	 * Issues a token and returns its plaintext.
	 *
	 * @param string $type      ACCESS or REFRESH.
	 * @param int    $user_id   Audit reader user the token acts as.
	 * @param string $client_id Registered client.
	 * @param string $grant_id  Identifier shared by every token of one authorization.
	 * @param int    $ttl       Lifetime in seconds.
	 * @param int    $origin    When the authorization was first granted; defaults to now.
	 */
	public function issue( string $type, int $user_id, string $client_id, string $grant_id, int $ttl, int $origin = 0 ): string {
		$plain = self::PLAINTEXT_PREFIX[ $type ] . rtrim( strtr( base64_encode( random_bytes( 32 ) ), '+/', '-_' ), '=' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- URL-safe random token, not obfuscation.
		$now   = (int) call_user_func( $this->clock );

		add_option(
			self::PREFIX . self::hash( $plain ),
			array(
				'type'      => $type,
				'user_id'   => $user_id,
				'client_id' => $client_id,
				'grant_id'  => $grant_id,
				'created'   => $now,
				'expires'   => $now + $ttl,
				'origin'    => $origin > 0 ? $origin : $now,
			),
			'',
			false
		);

		return $plain;
	}

	/**
	 * Finds a live token of the given type.
	 *
	 * @param string $plain Presented token.
	 * @param string $type  Expected type.
	 * @return array{type:string,user_id:int,client_id:string,grant_id:string,created:int,expires:int,used:bool,origin:int}|null
	 */
	public function find( string $plain, string $type ): ?array {
		$record = $this->record( $plain );

		if ( null === $record || $record['type'] !== $type || $record['used'] || $this->is_revoked( $record['grant_id'] ) ) {
			return null;
		}

		return $record['expires'] > (int) call_user_func( $this->clock ) ? $record : null;
	}

	/**
	 * Looks a token up regardless of expiry; used to detect reuse of a rotated refresh token.
	 *
	 * @param string $plain Presented token.
	 * @return array{type:string,user_id:int,client_id:string,grant_id:string,created:int,expires:int,used:bool,origin:int}|null
	 */
	public function record( string $plain ): ?array {
		$type = self::type_of( $plain );

		if ( null === $type ) {
			return null;
		}

		$value = get_option( self::PREFIX . self::hash( $plain ), null );

		if ( ! is_array( $value ) || ! isset( $value['type'], $value['user_id'], $value['client_id'], $value['grant_id'], $value['created'], $value['expires'] ) || $value['type'] !== $type ) {
			return null;
		}

		return array(
			'type'      => (string) $value['type'],
			'user_id'   => (int) $value['user_id'],
			'client_id' => (string) $value['client_id'],
			'grant_id'  => (string) $value['grant_id'],
			'created'   => (int) $value['created'],
			'expires'   => (int) $value['expires'],
			'used'      => ! empty( $value['used'] ),
			'origin'    => (int) ( $value['origin'] ?? $value['created'] ),
		);
	}

	/**
	 * Marks a refresh token as used. Exactly one caller wins: the stored record is deleted first and only the
	 * request that removed it leaves the tombstone, so a second presentation is recognised as reuse.
	 *
	 * @param string $plain Refresh token.
	 * @return bool Whether this call consumed the token.
	 */
	public function consume( string $plain ): bool {
		$record = $this->record( $plain );

		if ( null === $record || self::REFRESH !== $record['type'] || $record['used'] ) {
			return false;
		}

		$name = self::PREFIX . self::hash( $plain );

		if ( ! delete_option( $name ) ) {
			return false;
		}

		$record['used'] = true;
		add_option( $name, $record, '', false );

		return true;
	}

	/**
	 * Revokes one token.
	 *
	 * @param string $plain Token.
	 */
	public function revoke( string $plain ): void {
		if ( null !== self::type_of( $plain ) ) {
			delete_option( self::PREFIX . self::hash( $plain ) );
		}
	}

	/**
	 * Revokes every token of one authorization.
	 *
	 * @param string $grant_id Grant identifier.
	 */
	public function revoke_grant( string $grant_id ): int {
		$now = (int) call_user_func( $this->clock );

		update_option( self::REVOKED_PREFIX . hash( 'sha256', $grant_id ), $now + self::MAX_GRANT_TTL, false );

		return $this->revoke_where(
			static function ( array $token ) use ( $grant_id ): bool {
				return $token['grant_id'] === $grant_id;
			}
		);
	}

	/**
	 * Whether an authorization was revoked. The marker outlives every token the grant could still hold, so a refresh
	 * that was in flight while the revocation ran cannot leave a working token behind.
	 *
	 * @param string $grant_id Grant identifier.
	 */
	private function is_revoked( string $grant_id ): bool {
		$until = get_option( self::REVOKED_PREFIX . hash( 'sha256', $grant_id ), 0 );

		return (int) $until > (int) call_user_func( $this->clock );
	}

	/**
	 * Revokes every token that acts as a user.
	 *
	 * @param int $user_id User.
	 */
	public function revoke_user( int $user_id ): int {
		return $this->revoke_where(
			static function ( array $token ) use ( $user_id ): bool {
				return $token['user_id'] === $user_id;
			}
		);
	}

	/**
	 * Revokes every token.
	 */
	public function revoke_all(): int {
		return $this->revoke_where(
			static function (): bool {
				return true;
			}
		);
	}

	/**
	 * Removes expired tokens.
	 */
	public function purge_expired(): int {
		global $wpdb;

		$now = (int) call_user_func( $this->clock );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- revocation markers are enumerated by their option name prefix.
		$markers = $wpdb->get_col( $wpdb->prepare( "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( self::REVOKED_PREFIX ) . '%' ) );

		foreach ( (array) $markers as $name ) {
			if ( (int) get_option( (string) $name, 0 ) <= $now ) {
				delete_option( (string) $name );
			}
		}

		return $this->revoke_where(
			static function ( array $token ) use ( $now ): bool {
				return $token['expires'] <= $now;
			}
		);
	}

	/**
	 * Authorizations with live tokens, one row each, without any token value.
	 *
	 * @return array<int,array{grant_id:string,client_id:string,user_id:int,created:int,expires:int}>
	 */
	public function grants(): array {
		$now    = (int) call_user_func( $this->clock );
		$grants = array();

		foreach ( $this->all() as $token ) {
			if ( $token['expires'] <= $now || $token['used'] ) {
				continue;
			}
			$id = $token['grant_id'];
			if ( ! isset( $grants[ $id ] ) ) {
				$grants[ $id ] = array(
					'grant_id'  => $id,
					'client_id' => $token['client_id'],
					'user_id'   => $token['user_id'],
					'created'   => $token['created'],
					'expires'   => $token['expires'],
				);
			} else {
				$grants[ $id ]['created'] = min( $grants[ $id ]['created'], $token['created'] );
				$grants[ $id ]['expires'] = max( $grants[ $id ]['expires'], $token['expires'] );
			}
		}

		return array_values( $grants );
	}

	/**
	 * Clients that hold at least one live token.
	 *
	 * @return string[]
	 */
	public function client_ids(): array {
		return array_values( array_unique( array_column( $this->grants(), 'client_id' ) ) );
	}

	/**
	 * Removes the stored tokens matching a predicate.
	 *
	 * @param callable $matches Receives a token record, returns true to remove it.
	 */
	private function revoke_where( callable $matches ): int {
		$removed = 0;

		foreach ( $this->all() as $name => $token ) {
			if ( $matches( $token ) && delete_option( $name ) ) {
				++$removed;
			}
		}

		return $removed;
	}

	/**
	 * Every stored token keyed by option name.
	 *
	 * @return array<string,array{type:string,user_id:int,client_id:string,grant_id:string,created:int,expires:int,used:bool,origin:int}>
	 */
	private function all(): array {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- tokens are enumerated by their option name prefix.
		$names  = $wpdb->get_col( $wpdb->prepare( "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( self::PREFIX ) . '%' ) );
		$tokens = array();

		foreach ( (array) $names as $name ) {
			$value = get_option( (string) $name, null );
			if ( is_array( $value ) && isset( $value['type'], $value['user_id'], $value['client_id'], $value['grant_id'], $value['created'], $value['expires'] ) ) {
				$tokens[ (string) $name ] = array(
					'type'      => (string) $value['type'],
					'user_id'   => (int) $value['user_id'],
					'client_id' => (string) $value['client_id'],
					'grant_id'  => (string) $value['grant_id'],
					'created'   => (int) $value['created'],
					'expires'   => (int) $value['expires'],
					'used'      => ! empty( $value['used'] ),
					'origin'    => (int) ( $value['origin'] ?? $value['created'] ),
				);
			}
		}

		return $tokens;
	}

	/**
	 * Token type recognised from its prefix, or null for anything that is not one of ours.
	 *
	 * @param string $plain Presented token.
	 */
	private static function type_of( string $plain ): ?string {
		foreach ( self::PLAINTEXT_PREFIX as $type => $prefix ) {
			if ( 0 === strpos( $plain, $prefix ) && strlen( $plain ) > strlen( $prefix ) && strlen( $plain ) <= 128 ) {
				return $type;
			}
		}

		return null;
	}

	/**
	 * Hash under which a token is stored.
	 *
	 * @param string $plain Token.
	 */
	private static function hash( string $plain ): string {
		return hash( 'sha256', $plain );
	}
}
