<?php
/**
 * Users service against a real WordPress.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Envelope;
use WpAuditReader\Services\UsersAccessService;
use WpAuditReader\Settings;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * Integration tests for the users service.
 */
final class UsersAccessIntegrationTest extends WP_UnitTestCase {

	use SchemaAssertions;

	/**
	 * Fixture users are reported; no hash or password leaks; e-mails stay hidden by default.
	 */
	public function test_fixture_users(): void {
		$admin_id = 1;
		wp_update_user(
			array(
				'ID'         => $admin_id,
				'user_email' => 'boss@elsewhere.example',
				'user_pass'  => 'Sup3rS3cret-Fixture-Pw',
			)
		);
		self::factory()->user->create_many( 3, array( 'role' => 'subscriber' ) );
		$hash = get_user_by( 'id', $admin_id )->user_pass;
		WP_Application_Passwords::create_new_application_password( $admin_id, array( 'name' => 'fixture' ) );

		$result   = ( new UsersAccessService() )->run( array( 'batch' => 100 ) );
		$response = Envelope::for_site()->build( $result['data'], $result['findings'], $result['warnings'], $result['next_cursor'] );

		$this->assert_matches_schema( $result['data'], 'data/users-access.schema.json' );
		$this->assert_matches_schema( $response );

		$keys = array_column( $result['findings'], 'finding_key' );
		$this->assertContains( 'users/admin-login-exists', $keys );
		$this->assertContains( 'users/xmlrpc-enabled', $keys );

		$json = (string) wp_json_encode( $response );
		$this->assertStringNotContainsString( $hash, $json );
		$this->assertStringNotContainsString( 'Sup3rS3cret-Fixture-Pw', $json );
		$this->assertStringNotContainsString( 'boss@elsewhere.example', $json );

		$row = current(
			array_filter(
				$result['data']['users'],
				static function ( array $user ) use ( $admin_id ): bool {
					return $user['id'] === $admin_id;
				}
			)
		);
		$this->assertSame( 1, $row['application_passwords']['count'] );
	}

	/**
	 * E-mail addresses appear only when the setting allows it.
	 */
	public function test_emails_follow_setting(): void {
		$id = self::factory()->user->create( array( 'user_email' => 'visible@example.org' ) );
		update_option( Settings::OPTION, array( 'show_user_emails' => true ) );

		$result = ( new UsersAccessService() )->run( array() );
		$emails = array_column( $result['data']['users'], 'email', 'id' );

		$this->assertSame( 'visible@example.org', $emails[ $id ] );
	}

	/**
	 * Paging covers every user once.
	 */
	public function test_paging(): void {
		self::factory()->user->create_many( 5 );
		$service = new UsersAccessService();
		$seen    = array();
		$cursor  = null;
		$calls   = 0;

		do {
			$input = array( 'batch' => 2 );
			if ( null !== $cursor ) {
				$input['cursor'] = $cursor;
			}
			$result = $service->run( $input );
			$seen   = array_merge( $seen, array_column( $result['data']['users'], 'id' ) );
			$cursor = $result['next_cursor'];
			++$calls;
		} while ( null !== $cursor && $calls < 50 );

		$this->assertSame( count( $seen ), count( array_unique( $seen ) ) );
		$this->assertCount( count( get_users() ), $seen );
	}
}
