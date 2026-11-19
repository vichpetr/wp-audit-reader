<?php
/**
 * Suspicious code patterns loaded from a data file.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Validated list of named patterns with a severity each.
 */
final class PatternSet {

	/**
	 * Patterns keyed by name.
	 *
	 * @var array<string,array{regex:string,severity:string,description:string}>
	 */
	private $patterns;

	/**
	 * Creates a set; invalid entries are dropped.
	 *
	 * @param array<string,mixed> $raw Name => array with regex, severity, description.
	 */
	public function __construct( array $raw ) {
		$this->patterns = array();

		foreach ( $raw as $name => $entry ) {
			if ( ! is_array( $entry ) || ! isset( $entry['regex'], $entry['severity'] ) || ! is_string( $entry['regex'] ) ) {
				continue;
			}
			if ( ! in_array( $entry['severity'], array( Finding::INFO, Finding::WARN, Finding::CRITICAL ), true ) ) {
				continue;
			}
			// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- probing pattern validity.
			if ( false === @preg_match( $entry['regex'], '' ) ) {
				continue;
			}

			$this->patterns[ (string) $name ] = array(
				'regex'       => $entry['regex'],
				'severity'    => (string) $entry['severity'],
				'description' => isset( $entry['description'] ) ? (string) $entry['description'] : (string) $name,
			);
		}
	}

	/**
	 * Loads a JSON file; a missing or malformed file yields an empty set.
	 *
	 * @param string $file Path to the JSON file.
	 */
	public static function from_file( string $file ): self {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- plugin's own data file.
		$json = is_readable( $file ) ? file_get_contents( $file ) : false;
		$data = false === $json ? null : json_decode( $json, true );

		return new self( is_array( $data ) ? $data : array() );
	}

	/**
	 * Name => regex, as SafeFs::match_lines expects.
	 *
	 * @return array<string,string>
	 */
	public function regexes(): array {
		return array_map(
			static function ( array $pattern ): string {
				return $pattern['regex'];
			},
			$this->patterns
		);
	}

	/**
	 * Severity of a pattern; warn for unknown names.
	 *
	 * @param string $name Pattern name.
	 */
	public function severity( string $name ): string {
		return $this->patterns[ $name ]['severity'] ?? Finding::WARN;
	}

	/**
	 * Description of a pattern.
	 *
	 * @param string $name Pattern name.
	 */
	public function description( string $name ): string {
		return $this->patterns[ $name ]['description'] ?? $name;
	}

	/**
	 * Number of valid patterns.
	 */
	public function count(): int {
		return count( $this->patterns );
	}
}
