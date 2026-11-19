<?php
/**
 * Tests for the Redactor.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Redactor;

/**
 * Redactor tests.
 */
final class RedactorTest extends TestCase {

	/**
	 * Builds a redactor rooted at a fake WordPress directory.
	 *
	 * @param string[] $known_secrets  Known literal secrets.
	 * @param string[] $extra_patterns Extra patterns.
	 */
	private function redactor( array $known_secrets = array(), array $extra_patterns = array() ): Redactor {
		return new Redactor( '/var/www/html', $known_secrets, $extra_patterns );
	}

	/**
	 * Secret corpus.
	 *
	 * @return array<string,array{string,string}>
	 */
	public function secret_corpus(): array {
		return require __DIR__ . '/../fixtures/secret-corpus.php';
	}

	/**
	 * Every corpus entry loses its secret in free text.
	 *
	 * @dataProvider secret_corpus
	 *
	 * @param string $text   Text containing the secret.
	 * @param string $secret Secret that must disappear.
	 */
	public function test_text_secrets_are_masked( string $text, string $secret ): void {
		$out = $this->redactor()->redact_text( $text );

		$this->assertStringNotContainsString( $secret, $out );
		$this->assertStringContainsString( Redactor::MASK, $out );
	}

	/**
	 * The same entries are masked when nested in arrays.
	 *
	 * @dataProvider secret_corpus
	 *
	 * @param string $text   Text containing the secret.
	 * @param string $secret Secret that must disappear.
	 */
	public function test_nested_secrets_are_masked( string $text, string $secret ): void {
		$out = $this->redactor()->redact( array( 'a' => array( 'b' => array( 'context' => $text ) ) ) );

		$this->assertStringNotContainsString( $secret, $this->flatten( $out ) );
	}

	/**
	 * Concatenates every string leaf of a value.
	 *
	 * @param mixed $value Value to flatten.
	 */
	private function flatten( $value ): string {
		if ( is_array( $value ) ) {
			return implode( "\n", array_map( array( $this, 'flatten' ), array_merge( array_keys( $value ), array_values( $value ) ) ) );
		}

		return is_scalar( $value ) ? (string) $value : '';
	}

	/**
	 * Sensitive keys mask their string values regardless of content.
	 */
	public function test_sensitive_keys_mask_values(): void {
		$out = $this->redactor()->redact(
			array(
				'user_pass'     => 'plain',
				'password'      => 'plain',
				'api_key'       => 'plain',
				'Authorization' => 'plain',
				'client_secret' => 'plain',
				'auth_token'    => 'plain',
				'AUTH_SALT'     => 'plain',
				'cookie'        => 'plain',
			)
		);

		foreach ( $out as $value ) {
			$this->assertSame( Redactor::MASK, $value );
		}
	}

	/**
	 * Identifiers and counters that merely resemble secret keys stay readable.
	 */
	public function test_innocent_keys_are_kept(): void {
		$input = array(
			'finding_key'     => 'plugins/outdated-hello-dolly',
			'meta_key'        => '_thumbnail_id', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- plain array key, no query.
			'passed'          => 'yes',
			'bypass'          => 'no',
			'token_count'     => 3,
			'has_password'    => true,
			'password_policy' => array( 'min_length' => '8' ),
			'sha256'          => str_repeat( 'ab', 32 ),
			'hash'            => str_repeat( 'cd', 32 ),
		);

		$out = $this->redactor()->redact( $input );

		$this->assertSame( $input, $out );
	}

	/**
	 * A *_key entry is masked only when the value looks like key material.
	 */
	public function test_key_suffix_masks_only_key_material(): void {
		$redactor = $this->redactor();

		$this->assertSame( Redactor::MASK, $redactor->redact( array( 'secure_auth_key' => str_repeat( 'a1b2c3d4', 4 ) ) )['secure_auth_key'] );
		$this->assertSame( Redactor::MASK, $redactor->redact( array( 'site_key' => 'Zm9vYmFyQmF6UXV4MTIzNDU2Nzg5MGFi' ) )['site_key'] );
		$this->assertSame( 'home', $redactor->redact( array( 'option_key' => 'home' ) )['option_key'] );
	}

	/**
	 * Known literal secrets are masked wherever they occur, even in unusual surroundings.
	 */
	public function test_known_secrets_are_masked_anywhere(): void {
		$redactor = $this->redactor( array( 'Qw3rty-Un1que-Salt', 'ab', 'root' ) );

		$out = $redactor->redact_text( 'prefix:Qw3rty-Un1que-Salt:suffix and ab stays, root stays' );

		$this->assertStringNotContainsString( 'Qw3rty-Un1que-Salt', $out );
		$this->assertStringContainsString( 'ab stays, root stays', $out );
	}

	/**
	 * Absolute paths become relative to the WordPress root.
	 */
	public function test_paths_are_relativized(): void {
		$out = $this->redactor()->redact_text( 'in /var/www/html/wp-content/plugins/x/a.php and /var/www/html' );

		$this->assertSame( 'in wp-content/plugins/x/a.php and .', $out );
	}

	/**
	 * Non-strings pass through; objects are masked rather than leaked.
	 */
	public function test_scalars_and_objects(): void {
		$redactor = $this->redactor();

		$this->assertSame( 5, $redactor->redact( 5 ) );
		$this->assertTrue( $redactor->redact( true ) );
		$this->assertNull( $redactor->redact( null ) );
		$this->assertSame( Redactor::MASK, $redactor->redact( new stdClass() ) );
	}

	/**
	 * Extra patterns apply; invalid ones are ignored instead of breaking output.
	 */
	public function test_extra_patterns(): void {
		$redactor = $this->redactor( array(), array( '~INTERNAL-\d{4}~', '~(unclosed~' ) );

		$this->assertSame( '[REDACTED] ok', $redactor->redact_text( 'INTERNAL-1234 ok' ) );
	}

	/**
	 * Input that breaks a pattern is masked entirely (fail closed).
	 */
	public function test_unprocessable_input_fails_closed(): void {
		$redactor = $this->redactor( array(), array( '~(?:a+)+$~' ) );

		$out = $redactor->redact_text( str_repeat( 'a', 100000 ) . '!' );

		$this->assertSame( Redactor::MASK, $out );
	}

	/**
	 * Ordinary prose is left alone.
	 */
	public function test_plain_text_is_unchanged(): void {
		$text = 'Basic information about the plugin. This that with from Just fine.';

		$this->assertSame( $text, $this->redactor()->redact_text( $text ) );
	}
}
