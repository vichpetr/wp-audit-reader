<?php
/**
 * Integration tests for OAuth token storage.
 *
 * @package WpAuditReader
 */

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- the test inspects the options table directly.

use WpAuditReader\OAuth\TokenStore;

/**
 * Token store tests.
 */
final class TokenStoreTest extends WP_UnitTestCase {

	/**
	 * Current fake time.
	 *
	 * @var int
	 */
	private $now = 1000;

	/**
	 * Builds a store on the fake clock.
	 */
	private function store(): TokenStore {
		return new TokenStore(
			function (): int {
				return $this->now;
			}
		);
	}

	/**
	 * An issued token is found until it expires.
	 */
	public function test_token_lives_until_expiry(): void {
		$store = $this->store();
		$plain = $store->issue( TokenStore::ACCESS, 7, 'client-a', 'grant-1', 3600 );

		$found = $store->find( $plain, TokenStore::ACCESS );
		$this->assertSame( 7, $found['user_id'] );
		$this->assertSame( 'client-a', $found['client_id'] );

		$this->now += 3599;
		$this->assertNotNull( $store->find( $plain, TokenStore::ACCESS ) );

		$this->now += 1;
		$this->assertNull( $store->find( $plain, TokenStore::ACCESS ) );
		$this->assertNotNull( $store->record( $plain ), 'An expired token is still recognised for reuse detection.' );
	}

	/**
	 * The plaintext is never stored, only its hash.
	 */
	public function test_plaintext_is_not_stored(): void {
		global $wpdb;

		$plain = $this->store()->issue( TokenStore::REFRESH, 7, 'client-a', 'grant-1', 60 );

		$this->assertSame( 0, (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s OR option_value LIKE %s", '%' . $wpdb->esc_like( $plain ) . '%', '%' . $wpdb->esc_like( $plain ) . '%' ) ) );
		$this->assertSame( 1, (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name = %s AND autoload IN ('no','off')", 'wpar_tok_' . hash( 'sha256', $plain ) ) ), 'Tokens are not autoloaded.' );
	}

	/**
	 * A token is accepted only as the type it was issued as.
	 */
	public function test_type_must_match(): void {
		$store   = $this->store();
		$refresh = $store->issue( TokenStore::REFRESH, 7, 'client-a', 'grant-1', 60 );
		$access  = $store->issue( TokenStore::ACCESS, 7, 'client-a', 'grant-1', 60 );

		$this->assertNull( $store->find( $refresh, TokenStore::ACCESS ) );
		$this->assertNull( $store->find( $access, TokenStore::REFRESH ) );
	}

	/**
	 * Strings that are not tokens of ours never reach the database.
	 */
	public function test_foreign_strings_are_rejected(): void {
		$store = $this->store();

		foreach ( array( '', 'wpar_at_', 'abc', 'wpar_at_' . str_repeat( 'a', 200 ), "wpar_at_x' OR 1=1 --" ) as $value ) {
			$this->assertNull( $store->find( $value, TokenStore::ACCESS ) );
			$this->assertNull( $store->record( $value ) );
		}
	}

	/**
	 * Tokens are revoked one by one, by grant, by user and all at once.
	 */
	public function test_revocation(): void {
		$store = $this->store();
		$a1    = $store->issue( TokenStore::ACCESS, 7, 'c', 'g1', 60 );
		$a2    = $store->issue( TokenStore::REFRESH, 7, 'c', 'g1', 60 );
		$b     = $store->issue( TokenStore::ACCESS, 8, 'c', 'g2', 60 );
		$c     = $store->issue( TokenStore::ACCESS, 9, 'c', 'g3', 60 );

		$store->revoke( $a1 );
		$this->assertNull( $store->find( $a1, TokenStore::ACCESS ) );
		$this->assertNotNull( $store->find( $a2, TokenStore::REFRESH ) );

		$this->assertSame( 1, $store->revoke_grant( 'g1' ) );
		$this->assertNull( $store->find( $a2, TokenStore::REFRESH ) );

		$this->assertSame( 1, $store->revoke_user( 8 ) );
		$this->assertNull( $store->find( $b, TokenStore::ACCESS ) );
		$this->assertNotNull( $store->find( $c, TokenStore::ACCESS ) );

		$this->assertSame( 1, $store->revoke_all() );
		$this->assertNull( $store->find( $c, TokenStore::ACCESS ) );
	}

	/**
	 * Expired tokens are purged and grants list no secrets.
	 */
	public function test_purge_and_grants(): void {
		$store = $this->store();
		$store->issue( TokenStore::ACCESS, 7, 'c', 'g1', 60 );
		$store->issue( TokenStore::REFRESH, 7, 'c', 'g1', 600 );
		$store->issue( TokenStore::ACCESS, 8, 'c', 'g2', 30 );

		$grants = $store->grants();
		$this->assertCount( 2, $grants );
		foreach ( $grants as $grant ) {
			$this->assertSame( array( 'grant_id', 'client_id', 'user_id', 'created', 'expires' ), array_keys( $grant ) );
		}

		$this->now += 100;
		$this->assertSame( 2, $store->purge_expired() );
		$this->assertCount( 1, $store->grants() );
	}
}
