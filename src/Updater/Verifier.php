<?php
/**
 * Verification of a signed release manifest.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Updater;

/**
 * Checks the Ed25519 signature of a release manifest and the SHA-256 of a downloaded package.
 */
final class Verifier {

	/**
	 * Base64 Ed25519 public key that release manifests are signed with. Updates are refused while it is empty.
	 */
	public const PUBLIC_KEY = 'u9P+yj4Ga7zPQ4ahvzgN9N2s/c//Yyr0SQbvCXqEJ8o=';

	/**
	 * Whether signatures can be checked on this server.
	 */
	public static function available(): bool {
		return function_exists( 'sodium_crypto_sign_verify_detached' ) && '' !== self::public_key();
	}

	/**
	 * The built-in public key.
	 */
	public static function public_key(): string {
		return (string) constant( self::class . '::PUBLIC_KEY' );
	}

	/**
	 * Returns the manifest when the signature is valid and the manifest names the expected version.
	 *
	 * @param string $json          Raw manifest.
	 * @param string $signature_b64 Base64 detached signature of the raw manifest.
	 * @param string $public_key    Base64 public key.
	 * @param string $version       Version the manifest must describe.
	 * @return array{version:string,zip_sha256:string}|null
	 */
	public static function manifest( string $json, string $signature_b64, string $public_key, string $version ): ?array {
		if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
			return null;
		}

		// phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- decodes a signature and a public key, never code.
		$signature = base64_decode( trim( $signature_b64 ), true );
		$key       = base64_decode( $public_key, true );
		// phpcs:enable WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode

		if ( false === $signature || false === $key || SODIUM_CRYPTO_SIGN_BYTES !== strlen( $signature ) || SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES !== strlen( $key ) ) {
			return null;
		}

		if ( ! sodium_crypto_sign_verify_detached( $signature, $json, $key ) ) {
			return null;
		}

		$data = json_decode( $json, true );

		if ( ! is_array( $data ) || ( $data['version'] ?? null ) !== $version || ! is_string( $data['zip_sha256'] ?? null ) || 1 !== preg_match( '/^[a-f0-9]{64}$/', $data['zip_sha256'] ) ) {
			return null;
		}

		return array(
			'version'    => $version,
			'zip_sha256' => $data['zip_sha256'],
		);
	}

	/**
	 * Whether the file's SHA-256 equals the expected value.
	 *
	 * @param string $path   File path.
	 * @param string $sha256 Expected lowercase hex digest.
	 */
	public static function file_matches( string $path, string $sha256 ): bool {
		$actual = is_readable( $path ) ? hash_file( 'sha256', $path ) : false;

		return false !== $actual && hash_equals( $sha256, $actual );
	}
}
