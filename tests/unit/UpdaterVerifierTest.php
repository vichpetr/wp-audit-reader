<?php
/**
 * Tests for the release manifest verifier.
 *
 * @package WpAuditReader
 */

// phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- encodes test keys and signatures.

namespace WpAuditReader\Tests;

use PHPUnit\Framework\TestCase;
use WpAuditReader\Updater\Verifier;

/**
 * Signature and checksum checks.
 */
final class UpdaterVerifierTest extends TestCase {

	private const SHA = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

	/**
	 * Signs a manifest and returns it with the signature and public key.
	 *
	 * @param array<string,mixed> $data Manifest content.
	 * @return array{0:string,1:string,2:string}
	 */
	private function signed( array $data ): array {
		$pair     = sodium_crypto_sign_keypair();
		$manifest = (string) json_encode( $data );

		return array(
			$manifest,
			base64_encode( sodium_crypto_sign_detached( $manifest, sodium_crypto_sign_secretkey( $pair ) ) ),
			base64_encode( sodium_crypto_sign_publickey( $pair ) ),
		);
	}

	/**
	 * Valid manifest is returned.
	 */
	public function test_valid_manifest_is_returned(): void {
		list( $json, $sig, $key ) = $this->signed(
			array(
				'version'    => '1.2.3',
				'zip_sha256' => self::SHA,
			)
		);

		$this->assertSame(
			array(
				'version'    => '1.2.3',
				'zip_sha256' => self::SHA,
			),
			Verifier::manifest( $json, $sig, $key, '1.2.3' )
		);
	}

	/**
	 * Tampered manifest is refused.
	 */
	public function test_tampered_manifest_is_refused(): void {
		list( $json, $sig, $key ) = $this->signed(
			array(
				'version'    => '1.2.3',
				'zip_sha256' => self::SHA,
			)
		);

		$this->assertNull( Verifier::manifest( str_replace( 'aaaa', 'bbbb', $json ), $sig, $key, '1.2.3' ) );
	}

	/**
	 * Signature from another key is refused.
	 */
	public function test_signature_from_another_key_is_refused(): void {
		list( $json, $sig )    = $this->signed(
			array(
				'version'    => '1.2.3',
				'zip_sha256' => self::SHA,
			)
		);
		list( , , $other_key ) = $this->signed( array() );

		$this->assertNull( Verifier::manifest( $json, $sig, $other_key, '1.2.3' ) );
	}

	/**
	 * Manifest for another version is refused.
	 */
	public function test_manifest_for_another_version_is_refused(): void {
		list( $json, $sig, $key ) = $this->signed(
			array(
				'version'    => '1.2.3',
				'zip_sha256' => self::SHA,
			)
		);

		$this->assertNull( Verifier::manifest( $json, $sig, $key, '1.2.4' ) );
	}

	/**
	 * Malformed signature or key is refused.
	 *
	 * @dataProvider malformed
	 *
	 * @param string $sig Signature text.
	 * @param string $key Public key text.
	 */
	public function test_malformed_signature_or_key_is_refused( string $sig, string $key ): void {
		$this->assertNull( Verifier::manifest( '{}', $sig, $key, '1.2.3' ) );
	}

	/**
	 * Malformed inputs.
	 *
	 * @return array<string,array{string,string}>
	 */
	public function malformed(): array {
		return array(
			'empty'         => array( '', '' ),
			'not base64'    => array( '***', '***' ),
			'wrong lengths' => array( base64_encode( 'short' ), base64_encode( 'short' ) ),
		);
	}

	/**
	 * Manifest with a bad checksum is refused.
	 */
	public function test_manifest_with_a_bad_checksum_is_refused(): void {
		list( $json, $sig, $key ) = $this->signed(
			array(
				'version'    => '1.2.3',
				'zip_sha256' => 'not-a-hash',
			)
		);

		$this->assertNull( Verifier::manifest( $json, $sig, $key, '1.2.3' ) );
	}

	/**
	 * File matches compares the digest.
	 */
	public function test_file_matches_compares_the_digest(): void {
		$path = tempnam( sys_get_temp_dir(), 'wpar' );
		file_put_contents( $path, 'package' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- temp file in a test.

		$this->assertTrue( Verifier::file_matches( $path, hash( 'sha256', 'package' ) ) );
		$this->assertFalse( Verifier::file_matches( $path, hash( 'sha256', 'other' ) ) );
		$this->assertFalse( Verifier::file_matches( $path . '-missing', hash( 'sha256', 'package' ) ) );

		unlink( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- temp file in a test.
	}

	/**
	 * Updates stay unavailable without a built in key.
	 */
	public function test_updates_stay_unavailable_without_a_built_in_key(): void {
		$this->assertSame( '' === Verifier::PUBLIC_KEY, ! Verifier::available() );
	}
}
