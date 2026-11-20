<?php
/**
 * Storage of registered OAuth clients.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\OAuth;

/**
 * One option per client. Every client is public (no secret) and relies on PKCE.
 */
final class ClientStore {

	public const IDLE_TTL = DAY_IN_SECONDS;

	private const PREFIX = 'wpar_cli_';

	/**
	 * Registers a client, or returns the existing one with the same name and redirect URIs.
	 *
	 * @param string   $name Client name.
	 * @param string[] $uris Valid redirect URIs.
	 * @return array{client_id:string,client_name:string,redirect_uris:string[],created:int}|null Null when the limit of clients is reached.
	 */
	public function register( string $name, array $uris ): ?array {
		sort( $uris );
		$fingerprint = hash( 'sha256', (string) wp_json_encode( array( $name, $uris ) ) );

		foreach ( $this->all() as $client ) {
			if ( $client['fingerprint'] === $fingerprint ) {
				return $this->public_view( $client );
			}
		}

		if ( count( $this->all() ) >= Policy::MAX_CLIENTS ) {
			$this->purge_idle( ( new TokenStore() )->client_ids() );

			if ( count( $this->all() ) >= Policy::MAX_CLIENTS ) {
				return null;
			}
		}

		$client = array(
			'client_id'     => 'wpar_c_' . bin2hex( random_bytes( 16 ) ),
			'client_name'   => $name,
			'redirect_uris' => $uris,
			'created'       => time(),
			'fingerprint'   => $fingerprint,
		);

		add_option( self::PREFIX . $client['client_id'], $client, '', false );

		return $this->public_view( $client );
	}

	/**
	 * A registered client by identifier.
	 *
	 * @param mixed $client_id Presented identifier.
	 * @return array{client_id:string,client_name:string,redirect_uris:string[],created:int}|null
	 */
	public function get( $client_id ): ?array {
		if ( ! is_string( $client_id ) || 1 !== preg_match( '/^wpar_c_[0-9a-f]{32}$/', $client_id ) ) {
			return null;
		}

		$value = get_option( self::PREFIX . $client_id, null );

		return is_array( $value ) && isset( $value['client_id'], $value['client_name'], $value['redirect_uris'], $value['created'], $value['fingerprint'] ) ? $this->public_view( $value ) : null;
	}

	/**
	 * Removes a client.
	 *
	 * @param string $client_id Identifier.
	 */
	public function delete( string $client_id ): void {
		if ( null !== $this->get( $client_id ) ) {
			delete_option( self::PREFIX . $client_id );
		}
	}

	/**
	 * Removes clients older than IDLE_TTL that hold no live token.
	 *
	 * @param string[] $active Identifiers of clients that hold a live token.
	 */
	public function purge_idle( array $active ): void {
		$limit = time() - self::IDLE_TTL;

		foreach ( $this->all() as $client ) {
			if ( (int) $client['created'] < $limit && ! in_array( $client['client_id'], $active, true ) ) {
				delete_option( self::PREFIX . $client['client_id'] );
			}
		}
	}

	/**
	 * Number of registered clients.
	 */
	public function count(): int {
		return count( $this->all() );
	}

	/**
	 * Every stored client record.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	private function all(): array {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- clients are enumerated by their option name prefix.
		$names   = $wpdb->get_col( $wpdb->prepare( "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( self::PREFIX ) . '%' ) );
		$clients = array();

		foreach ( (array) $names as $name ) {
			$value = get_option( (string) $name, null );
			if ( is_array( $value ) && isset( $value['client_id'], $value['client_name'], $value['redirect_uris'], $value['created'], $value['fingerprint'] ) ) {
				$clients[] = $value;
			}
		}

		return $clients;
	}

	/**
	 * A record without the internal fingerprint.
	 *
	 * @param array<string,mixed> $client Stored record.
	 * @return array{client_id:string,client_name:string,redirect_uris:string[],created:int}
	 */
	private function public_view( array $client ): array {
		return array(
			'client_id'     => (string) $client['client_id'],
			'client_name'   => (string) $client['client_name'],
			'redirect_uris' => array_values( array_map( 'strval', (array) $client['redirect_uris'] ) ),
			'created'       => (int) $client['created'],
		);
	}
}
