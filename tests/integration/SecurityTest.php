<?php
/**
 * Negative security tests: the plugin changes nothing, grants nothing and reveals no secret.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Abilities;
use WpAuditReader\AccessGuard;
use WpAuditReader\Role;
use WpAuditReader\Settings;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * Security tests.
 */
final class SecurityTest extends WP_UnitTestCase {

	use SchemaAssertions;

	/**
	 * Server variables restored after each test.
	 *
	 * @var array<string,mixed>
	 */
	private $server;

	/**
	 * Enables access over HTTPS and keeps HTTP offline.
	 */
	public function set_up(): void {
		parent::set_up();
		Role::register();
		AccessGuard::reset();
		$this->server = $_SERVER;

		$_SERVER['HTTPS']       = 'on';
		$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
		update_option( Settings::OPTION, array( 'enabled' => true ) );
		add_filter(
			'pre_http_request',
			static function () {
				return new WP_Error( 'offline', 'Offline in tests.' );
			}
		);
	}

	/**
	 * Restores state.
	 */
	public function tear_down(): void {
		$_SERVER = $this->server;
		AccessGuard::reset();
		parent::tear_down();
	}

	/**
	 * Signs in as the audit reader authenticated by an Application Password.
	 *
	 * @param string $role Role.
	 */
	private function sign_in( string $role = Role::NAME ): int {
		$user_id = self::factory()->user->create( array( 'role' => $role ) );
		wp_set_current_user( $user_id );
		AccessGuard::remember_app_password_user( get_user_by( 'id', $user_id ) );

		return $user_id;
	}

	/**
	 * Runs every ability to completion (following cursors) and returns all outputs.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	private function run_everything(): array {
		$outputs = array();

		foreach ( Abilities::services() as $service ) {
			$ability = wp_get_ability( Abilities::NAMESPACE_SLUG . '/' . $service->name() );
			$cursor  = null;
			$calls   = 0;

			do {
				$input = null === $cursor ? array() : array( 'cursor' => $cursor );
				$out   = $ability->execute( $input );
				$this->assertNotWPError( $out, $service->name() );
				$outputs[] = $out;
				$cursor    = $out['next_cursor'];
				++$calls;
			} while ( null !== $cursor && $calls < 400 );
		}

		return $outputs;
	}

	/**
	 * All string values of a structure, joined; keys are structure, not content, and are left out.
	 *
	 * @param mixed $value Structure.
	 */
	private function leaves( $value ): string {
		if ( is_array( $value ) ) {
			return implode( "\n", array_map( array( $this, 'leaves' ), $value ) );
		}

		return is_scalar( $value ) ? (string) $value : '';
	}

	/**
	 * Checksums of every table (the plugin's own options excluded) and a listing of every file.
	 *
	 * @return array<string,string>
	 */
	private function snapshot(): array {
		global $wpdb;

		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL -- the snapshot reads raw tables on purpose.

		$state = array();
		foreach ( (array) $wpdb->get_col( 'SHOW TABLES' ) as $table ) {
			if ( $table === $wpdb->options ) {
				$rows                    = $wpdb->get_results( "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name NOT LIKE '%wpar\\_%' ORDER BY option_name", ARRAY_A ); // phpcs:ignore WordPress.DB
				$state[ 'db:' . $table ] = md5( serialize( $rows ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
				continue;
			}
			$row                     = $wpdb->get_row( 'CHECKSUM TABLE `' . esc_sql( (string) $table ) . '`', ARRAY_A ); // phpcs:ignore WordPress.DB
			$state[ 'db:' . $table ] = (string) ( $row['Checksum'] ?? '' );
		}

		$files    = array();
		$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( ABSPATH, FilesystemIterator::SKIP_DOTS ) );
		foreach ( $iterator as $file ) {
			$path = $file->getPathname();
			if ( false !== strpos( $path, '/.git/' ) || false !== strpos( $path, '/node_modules/' ) || '/debug.log' === substr( $path, -10 ) ) {
				continue;
			}
			$files[] = $path . '|' . $file->getSize() . '|' . $file->getMTime();
		}
		sort( $files );
		$state['files'] = md5( implode( "\n", $files ) );
		// phpcs:enable

		return $state;
	}

	/**
	 * Running every ability changes no table row and no file.
	 */
	public function test_zero_write(): void {
		$this->sign_in();
		self::factory()->post->create_many( 3, array( 'post_content' => '<a href="https://casino-x.example.net/">casino</a>' ) );
		wp_get_ability( 'wp-audit-reader/environment' );

		$before = $this->snapshot();
		$this->run_everything();
		$after = $this->snapshot();

		$this->assertSame( $before, $after );
	}

	/**
	 * The audit reader cannot use other REST routes: reading private data or writing anything.
	 */
	public function test_audit_reader_cannot_use_other_routes(): void {
		$this->sign_in();
		$post_id = self::factory()->post->create();

		$attempts = array(
			array( 'GET', '/wp/v2/settings' ),
			array( 'GET', '/wp/v2/users/me' ),
			array( 'POST', '/wp/v2/users/me' ),
			array( 'GET', '/wp/v2/posts' ),
			array( 'GET', '/wp-abilities/v1/abilities' ),
			array( 'GET', '/wp/v2/plugins' ),
			array( 'POST', '/wp/v2/posts' ),
			array( 'POST', '/wp/v2/users' ),
			array( 'POST', '/wp/v2/settings' ),
			array( 'POST', "/wp/v2/posts/$post_id" ),
			array( 'DELETE', "/wp/v2/posts/$post_id" ),
			array( 'POST', '/wp/v2/media' ),
			array( 'POST', '/wp/v2/plugins' ),
		);

		foreach ( $attempts as list( $method, $route ) ) {
			$request = new WP_REST_Request( $method, $route );
			$request->set_body_params(
				array(
					'title'    => 'x',
					'status'   => 'publish',
					'username' => 'x',
					'email'    => 'x@example.org',
					'password' => 'x',
					'plugin'   => 'hello',
				)
			);
			$status = rest_do_request( $request )->get_status();

			$this->assertContains( $status, array( 401, 403 ), "$method $route returned $status" );
		}
		$this->assertSame( 'publish', get_post_status( $post_id ) );
	}

	/**
	 * Other roles and anonymous visitors cannot call any ability.
	 */
	public function test_everyone_else_is_refused(): void {
		$this->setExpectedIncorrectUsage( 'WP_Ability::execute' );

		foreach ( array( '', 'subscriber', 'contributor', 'author', 'editor', 'administrator' ) as $role ) {
			AccessGuard::reset();
			'' === $role ? wp_set_current_user( 0 ) : $this->sign_in( $role );

			foreach ( Abilities::ability_names() as $name ) {
				$this->assertWPError( wp_get_ability( $name )->execute( array() ), "$role / $name" );
			}
		}
	}

	/**
	 * A cookie session of the right user is refused: only Application Passwords work.
	 */
	public function test_cookie_session_is_refused(): void {
		$this->setExpectedIncorrectUsage( 'WP_Ability::execute' );
		wp_set_current_user( self::factory()->user->create( array( 'role' => Role::NAME ) ) );

		$this->assertWPError( wp_get_ability( 'wp-audit-reader/environment' )->execute( array() ) );
	}

	/**
	 * Known secrets planted in content, options and metadata appear in no output of any ability.
	 */
	public function test_no_secret_in_any_output(): void {
		$this->sign_in();
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );

		$corpus = require dirname( __DIR__ ) . '/fixtures/secret-corpus.php';
		$lure   = '<a href="https://casino-x.example.net/">casino</a> ';

		foreach ( $corpus as $entry ) {
			$post_id = self::factory()->post->create( array( 'post_content' => $lure . $entry[0] ) );
			update_post_meta( $post_id, 'planted', $lure . $entry[0] );
		}
		$admin = get_user_by( 'id', get_current_user_id() );
		update_option( 'widget_text', array( 2 => array( 'text' => $lure . 'user_pass: ' . $admin->user_pass ) ) );

		$this->sign_in();
		$secrets = array_column( $corpus, 1 );
		foreach ( array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT', 'DB_PASSWORD' ) as $name ) {
			if ( defined( $name ) && strlen( (string) constant( $name ) ) >= 8 ) {
				$secrets[] = (string) constant( $name );
			}
		}
		$secrets[] = $admin->user_pass;

		$json = $this->leaves( $this->run_everything() );

		foreach ( array_unique( $secrets ) as $secret ) {
			$this->assertStringNotContainsString( (string) wp_json_encode( $secret ), '' === $secret ? '' : $json, 'Secret leaked' );
			$position = strpos( $json, $secret );
			$this->assertFalse( false !== $position, 'Secret leaked: ' . substr( $secret, 0, 12 ) . ' in ...' . ( false === $position ? '' : substr( $json, max( 0, $position - 120 ), 260 ) ) );
		}
		$this->assertStringContainsString( '[REDACTED]', $json );
	}

	/**
	 * Crafted cursors and paths never escape the root or break a service.
	 */
	public function test_crafted_cursors_are_harmless(): void {
		$this->sign_in();
		$payloads = array(
			'../../etc/passwd',
			'/etc/passwd',
			"a\0b",
			'wp-includes/../../../etc',
			str_repeat( 'A', 5000 ),
		);

		foreach ( Abilities::services() as $service ) {
			$ability = wp_get_ability( Abilities::NAMESPACE_SLUG . '/' . $service->name() );
			foreach ( $payloads as $payload ) {
				foreach ( array(
					$payload,
					\WpAuditReader\Cursor::encode(
						(string) wp_json_encode(
							array(
								'p' => 'x',
								'i' => 0,
								'c' => $payload,
							)
						)
					),
					\WpAuditReader\Cursor::encode(
						(string) wp_json_encode(
							array(
								'p' => 'w',
								'c' => $payload,
							)
						)
					),
				) as $cursor ) {
					$out = $ability->execute( array( 'cursor' => $cursor ) );

					if ( is_wp_error( $out ) ) {
						continue;
					}
					$this->assert_matches_schema( $out );
					$this->assertStringNotContainsString( 'root:x:', (string) wp_json_encode( $out ) );
					$this->assertStringNotContainsString( '/etc/passwd', (string) wp_json_encode( $out ) );
				}
			}
		}
	}

	/**
	 * Garbage input is rejected or handled, never fatal and never a stack trace.
	 */
	public function test_fuzzed_input(): void {
		$this->sign_in();
		$inputs = array(
			array( 'batch' => 0 ),
			array( 'batch' => -1 ),
			array( 'batch' => PHP_INT_MAX ),
			array( 'batch' => 'abc' ),
			array( 'batch' => array( 1 ) ),
			array( 'batch' => 1.5 ),
			array( 'batch' => null ),
			array( 'cursor' => 12345 ),
			array( 'cursor' => array( 'x' ) ),
			array( 'cursor' => '' ),
			array( 'cursor' => str_repeat( '%', 100000 ) ),
			array( 'days' => 0 ),
			array( 'days' => 100000 ),
			array( 'days' => '1; DROP TABLE wp_posts' ),
			array( 'unknown' => 'x' ),
			array(
				'batch'   => 5,
				'unknown' => array(),
			),
			array( '__proto__' => 'x' ),
			array( 'cursor' => "'; DROP TABLE wp_posts; --" ),
			array(),
		);

		foreach ( Abilities::services() as $service ) {
			$ability = wp_get_ability( Abilities::NAMESPACE_SLUG . '/' . $service->name() );
			foreach ( $inputs as $input ) {
				$out = $ability->execute( $input );

				if ( is_wp_error( $out ) ) {
					$this->assertStringNotContainsString( 'Stack trace', $out->get_error_message() );
					continue;
				}
				$this->assert_matches_schema( $out );
			}
		}

		global $wpdb;
		$this->assertNotNull( $wpdb->get_var( "SHOW TABLES LIKE '{$wpdb->posts}'" ), 'posts table must still exist' ); // phpcs:ignore WordPress.DB
	}
}
