<?php
/**
 * Storage of authorization codes.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\OAuth;

/**
 * Codes live for one minute and work once. Only the hash of a code is stored.
 */
final class AuthCodes {

	public const TTL = 60;

	private const TOMBSTONE_TTL = 600;

	private const PREFIX = 'wpar_code_';

	/**
	 * Issues a code for an approved request and returns its plaintext.
	 *
	 * @param array{client_id:string,redirect_uri:string,code_challenge:string,user_id:int,grant_id:string} $data Request the code is bound to.
	 */
	public function issue( array $data ): string {
		$code = 'wpar_ac_' . bin2hex( random_bytes( 32 ) );

		add_option(
			self::PREFIX . hash( 'sha256', $code ),
			array(
				'client_id'      => $data['client_id'],
				'redirect_uri'   => $data['redirect_uri'],
				'code_challenge' => $data['code_challenge'],
				'user_id'        => $data['user_id'],
				'grant_id'       => $data['grant_id'],
				'expires'        => time() + self::TTL,
			),
			'',
			false
		);

		return $code;
	}

	/**
	 * Redeems a code. The stored record is deleted first and the code only counts when this request removed it,
	 * so concurrent redemptions cannot both succeed.
	 *
	 * @param mixed $code Presented code.
	 * @return array{client_id:string,redirect_uri:string,code_challenge:string,user_id:int,grant_id:string}|null Null when unknown, used or expired.
	 */
	public function redeem( $code ): ?array {
		if ( ! is_string( $code ) || 1 !== preg_match( '/^wpar_ac_[0-9a-f]{64}$/', $code ) ) {
			return null;
		}

		$name  = self::PREFIX . hash( 'sha256', $code );
		$value = get_option( $name, null );

		if ( ! is_array( $value ) || ! isset( $value['client_id'], $value['redirect_uri'], $value['code_challenge'], $value['user_id'], $value['grant_id'], $value['expires'] ) || ! empty( $value['used'] ) ) {
			return null;
		}

		if ( ! delete_option( $name ) ) {
			return null;
		}

		add_option(
			$name,
			array(
				'used'      => true,
				'client_id' => $value['client_id'],
				'grant_id'  => $value['grant_id'],
				'expires'   => time() + self::TOMBSTONE_TTL,
			),
			'',
			false
		);

		if ( (int) $value['expires'] <= time() ) {
			return null;
		}

		return array(
			'client_id'      => (string) $value['client_id'],
			'redirect_uri'   => (string) $value['redirect_uri'],
			'code_challenge' => (string) $value['code_challenge'],
			'user_id'        => (int) $value['user_id'],
			'grant_id'       => (string) $value['grant_id'],
		);
	}

	/**
	 * The authorization a code was already redeemed for, when it is presented again by the client it was issued to.
	 *
	 * @param mixed  $code      Presented code.
	 * @param string $client_id Authenticated client.
	 * @return string|null Grant identifier, or null when the code was not redeemed before.
	 */
	public function replayed_grant( $code, string $client_id ): ?string {
		if ( ! is_string( $code ) || 1 !== preg_match( '/^wpar_ac_[0-9a-f]{64}$/', $code ) ) {
			return null;
		}

		$value = get_option( self::PREFIX . hash( 'sha256', $code ), null );

		return is_array( $value ) && ! empty( $value['used'] ) && isset( $value['grant_id'], $value['client_id'] ) && $value['client_id'] === $client_id ? (string) $value['grant_id'] : null;
	}

	/**
	 * Removes expired codes.
	 */
	public function purge_expired(): int {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- codes are enumerated by their option name prefix.
		$names   = $wpdb->get_col( $wpdb->prepare( "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( self::PREFIX ) . '%' ) );
		$removed = 0;

		foreach ( (array) $names as $name ) {
			$value = get_option( (string) $name, null );
			if ( ! is_array( $value ) || ! isset( $value['expires'] ) || (int) $value['expires'] <= time() ) {
				$removed += delete_option( (string) $name ) ? 1 : 0;
			}
		}

		return $removed;
	}
}
