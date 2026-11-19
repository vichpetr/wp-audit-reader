<?php
/**
 * Administration of OAuth authorizations.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Admin;
use WpAuditReader\OAuth\ClientStore;
use WpAuditReader\OAuth\TokenStore;
use WpAuditReader\Role;
use WpAuditReader\Settings;

/**
 * OAuth admin tests.
 */
final class OAuthAdminTest extends WP_UnitTestCase {

	/**
	 * Prevents redirects from ending the test run.
	 */
	public function set_up(): void {
		parent::set_up();
		add_filter( 'wp_redirect', '__return_false' );
		update_option(
			Settings::OPTION,
			array(
				'enabled'       => true,
				'oauth_enabled' => true,
			)
		);
	}

	/**
	 * Restores state.
	 */
	public function tear_down(): void {
		$_POST    = array();
		$_REQUEST = array();
		parent::tear_down();
	}

	/**
	 * Signs in an administrator.
	 */
	private function admin(): void {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
	}

	/**
	 * Fills the request for an admin-post action.
	 *
	 * @param string              $action Action.
	 * @param array<string,mixed> $data   Extra data.
	 * @param bool                $nonce  Whether to include a valid nonce.
	 */
	private function request( string $action, array $data, bool $nonce = true ): void {
		$_POST    = array_merge( $data, $nonce ? array( '_wpnonce' => wp_create_nonce( $action ) ) : array() );
		$_REQUEST = $_POST; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- test helper builds the request, nonce included.
	}

	/**
	 * Renders the admin page.
	 */
	private function page(): string {
		ob_start();
		Admin::render();

		return (string) ob_get_clean();
	}

	/**
	 * The OAuth section appears only while OAuth is on, lists authorizations without token values and escapes names.
	 */
	public function test_section_and_listing(): void {
		$this->admin();
		$client = ( new ClientStore() )->register( '<b>Evil</b>', array( 'https://chatgpt.com/cb' ) );
		$reader = self::factory()->user->create(
			array(
				'role'       => Role::NAME,
				'user_login' => 'agent-one',
			)
		);
		$token  = ( new TokenStore() )->issue( TokenStore::ACCESS, $reader, $client['client_id'], 'grant-1', 3600 );

		$html = $this->page();
		$this->assertStringContainsString( 'AI connectors (OAuth)', $html );
		$this->assertStringContainsString( 'agent-one', $html );
		$this->assertStringNotContainsString( '<b>Evil', $html );
		$this->assertStringNotContainsString( $token, $html );
		$this->assertStringNotContainsString( hash( 'sha256', $token ), $html );

		update_option( Settings::OPTION, array( 'enabled' => true ) );
		$this->assertStringNotContainsString( 'AI connectors (OAuth)', $this->page() );
	}

	/**
	 * One authorization, or all of them, can be revoked.
	 */
	public function test_revocation(): void {
		$this->admin();
		$store = new TokenStore();
		$a     = $store->issue( TokenStore::ACCESS, 5, 'c', 'g1', 3600 );
		$b     = $store->issue( TokenStore::ACCESS, 6, 'c', 'g2', 3600 );

		$this->request( Admin::ACTION_REVOKE, array( 'grant_id' => 'g1' ) );
		Admin::handle_revoke();
		$this->assertNull( $store->find( $a, TokenStore::ACCESS ) );
		$this->assertNotNull( $store->find( $b, TokenStore::ACCESS ) );

		$this->request( Admin::ACTION_REVOKE, array() );
		Admin::handle_revoke();
		$this->assertNull( $store->find( $b, TokenStore::ACCESS ) );
	}

	/**
	 * Revocation needs an administrator and a valid nonce.
	 */
	public function test_revocation_is_protected(): void {
		$token = ( new TokenStore() )->issue( TokenStore::ACCESS, 5, 'c', 'g1', 3600 );

		foreach ( array( 'editor', 'subscriber', Role::NAME ) as $role ) {
			wp_set_current_user( self::factory()->user->create( array( 'role' => $role ) ) );
			$this->request( Admin::ACTION_REVOKE, array() );
			try {
				Admin::handle_revoke();
				$this->fail( $role . ' must not revoke' );
			} catch ( WPDieException $e ) {
				$this->assertStringContainsString( 'permission', $e->getMessage() );
			}
		}

		$this->admin();
		$this->request( Admin::ACTION_REVOKE, array(), false );
		try {
			Admin::handle_revoke();
			$this->fail( 'A missing nonce must be refused' );
		} catch ( WPDieException $e ) {
			$this->assertNotNull( ( new TokenStore() )->find( $token, TokenStore::ACCESS ) );
		}
	}

	/**
	 * The discovery check reports success only when the document names this site as the issuer.
	 */
	public function test_discovery_check(): void {
		$this->admin();
		$issuer = untrailingslashit( home_url() );

		$answer = static function ( $body, int $status ) {
			return static function () use ( $body, $status ) {
				return array(
					'headers'  => array(),
					'body'     => $body,
					'response' => array(
						'code'    => $status,
						'message' => '',
					),
				);
			};
		};

		$seen = null;
		add_filter(
			'wp_redirect',
			static function ( $location ) use ( &$seen ) {
				$seen = $location;

				return false;
			},
			5
		);

		foreach ( array(
			'discovery_ok'     => (string) wp_json_encode( array( 'issuer' => $issuer ) ),
			'discovery_failed' => (string) wp_json_encode( array( 'issuer' => 'https://other.example' ) ),
		) as $notice => $body ) {
			add_filter( 'pre_http_request', $answer( $body, 200 ), 10, 3 );
			$this->request( Admin::ACTION_CHECK, array() );
			Admin::handle_check_discovery();
			$this->assertStringContainsString( 'wpar_notice=' . $notice, (string) $seen );
			remove_all_filters( 'pre_http_request' );
		}

		add_filter( 'pre_http_request', $answer( 'not json', 404 ), 10, 3 );
		$this->request( Admin::ACTION_CHECK, array() );
		Admin::handle_check_discovery();
		$this->assertStringContainsString( 'discovery_failed', (string) $seen );
	}
}
