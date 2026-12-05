<?php
/**
 * A single audit finding.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Builds findings in the shape every ability returns.
 */
final class Finding {

	public const INFO     = 'info';
	public const WARN     = 'warn';
	public const CRITICAL = 'critical';

	public const MAX_EVIDENCE = 200;

	private const MAX_SLUG    = 80;
	private const HASH_LENGTH = 12;

	/**
	 * Creates a finding.
	 *
	 * @param string               $key      Stable key "module/slug", lowercase ASCII.
	 * @param string               $severity One of info, warn, critical.
	 * @param string               $title    Short description.
	 * @param string               $evidence Short excerpt supporting the finding.
	 * @param array<string,string> $locator  Optional "path" or "id" of the affected item.
	 * @return array<string,string>
	 * @throws \InvalidArgumentException For a malformed key, severity or locator.
	 */
	public static function make( string $key, string $severity, string $title, string $evidence = '', array $locator = array() ): array {
		if ( 1 !== preg_match( '~^[a-z0-9_-]+/[a-z0-9._-]+$~', $key ) ) {
			throw new \InvalidArgumentException( 'finding_key must look like module/slug.' );
		}
		if ( ! in_array( $severity, array( self::INFO, self::WARN, self::CRITICAL ), true ) ) {
			throw new \InvalidArgumentException( 'Unknown severity.' );
		}

		$finding = array(
			'finding_key'   => $key,
			'severity_hint' => $severity,
			'title'         => $title,
			'evidence'      => self::shorten( $evidence ),
		);

		foreach ( $locator as $name => $value ) {
			if ( ! in_array( $name, array( 'path', 'id' ), true ) ) {
				throw new \InvalidArgumentException( 'Locator may only hold path or id.' );
			}
			$finding[ $name ] = $value;
		}

		return $finding;
	}

	/**
	 * Builds a lowercase ASCII slug usable as the second part of a key. Text that cannot be kept as it is gets a hash
	 * of the original, so that different items never share a slug.
	 *
	 * @param string $text Source text.
	 */
	public static function slug( string $text ): string {
		$slug = strtolower( (string) preg_replace( '~[^a-zA-Z0-9._-]+~', '-', $text ) );
		$slug = trim( $slug, '-.' );

		// Text that looks like a hashed slug is hashed too, or it could take over the slug of another item.
		if ( $slug === $text && '' !== $slug && strlen( $slug ) <= self::MAX_SLUG && 0 === preg_match( '~--[0-9a-f]{' . self::HASH_LENGTH . '}$~', $slug ) ) {
			return $slug;
		}

		$suffix = '--' . substr( hash( 'sha256', $text ), 0, self::HASH_LENGTH );
		$prefix = rtrim( (string) substr( $slug, 0, self::MAX_SLUG - strlen( $suffix ) ), '-.' );

		return ( '' === $prefix ? 'item' : $prefix ) . $suffix;
	}

	/**
	 * Cuts evidence to the allowed length.
	 *
	 * @param string $evidence Excerpt.
	 */
	private static function shorten( string $evidence ): string {
		return strlen( $evidence ) > self::MAX_EVIDENCE ? substr( $evidence, 0, self::MAX_EVIDENCE - 3 ) . '...' : $evidence;
	}
}
