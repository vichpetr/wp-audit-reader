<?php
/**
 * The response envelope shared by every ability.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Wraps ability results in one machine readable shape and passes them through the Redactor.
 */
final class Envelope {

	public const SCHEMA_VERSION = '1.0';
	public const MAX_BYTES      = 524288;

	/**
	 * Redactor applied to the whole response.
	 *
	 * @var Redactor
	 */
	private $redactor;

	/**
	 * Site descriptor included in every response.
	 *
	 * @var array{url:string,plugin_version:string,wp_version:string}
	 */
	private $site;

	/**
	 * Creates an envelope builder.
	 *
	 * @param Redactor                                                  $redactor Redactor.
	 * @param array{url:string,plugin_version:string,wp_version:string} $site     Site descriptor.
	 */
	public function __construct( Redactor $redactor, array $site ) {
		$this->redactor = $redactor;
		$this->site     = $site;
	}

	/**
	 * Builds the envelope for the running site.
	 */
	public static function for_site(): self {
		return new self(
			Redactor::from_environment( Settings::all()['extra_patterns'] ),
			array(
				'url'            => home_url(),
				'plugin_version' => defined( 'WPAR_VERSION' ) ? WPAR_VERSION : '',
				'wp_version'     => get_bloginfo( 'version' ),
			)
		);
	}

	/**
	 * Builds a response.
	 *
	 * @param array<string,mixed>             $data        Result data.
	 * @param array<int,array<string,string>> $findings    Findings from Finding::make().
	 * @param string[]                        $warnings    Warnings for the reader.
	 * @param string|null                     $next_cursor Cursor of the next page, if any.
	 * @param int|null                        $time        Unix time of generation; defaults to now.
	 * @return array<string,mixed>
	 */
	public function build( array $data, array $findings = array(), array $warnings = array(), ?string $next_cursor = null, ?int $time = null ): array {
		$response = array(
			'schema_version' => self::SCHEMA_VERSION,
			'generated_at'   => gmdate( 'Y-m-d\TH:i:s\Z', $time ?? time() ),
			'site'           => $this->site,
			'data'           => $data,
			'findings'       => array_values( $findings ),
			'warnings'       => array_values( $warnings ),
			'truncated'      => null !== $next_cursor,
			'next_cursor'    => $next_cursor,
		);

		$fitted   = $this->fit( $response );
		$redacted = $this->redactor->redact( $fitted );

		// Finding keys are validated slugs; masking a known literal inside one would break the contract with the tickets.
		foreach ( $fitted['findings'] as $index => $finding ) {
			if ( isset( $redacted['findings'][ $index ] ) ) {
				$redacted['findings'][ $index ]['finding_key'] = $finding['finding_key'];
			}
		}

		return $redacted;
	}

	/**
	 * Cuts a response that exceeds the size limit: findings go first, the least severe ones first, then data.
	 *
	 * @param array<string,mixed> $response Response.
	 * @return array<string,mixed>
	 */
	private function fit( array $response ): array {
		if ( self::size( $response ) <= self::MAX_BYTES ) {
			return $response;
		}

		$response['truncated']  = true;
		$response['warnings'][] = 'output_size_limit';
		$response['findings']   = self::most_severe_first( $response['findings'] );

		while ( array() !== $response['findings'] && self::size( $response ) > self::MAX_BYTES ) {
			$response['findings'] = array_slice( $response['findings'], 0, intdiv( count( $response['findings'] ), 2 ) );
		}

		if ( self::size( $response ) > self::MAX_BYTES ) {
			$response['data'] = array();
		}

		return $response;
	}

	/**
	 * Orders findings by severity, keeping the order within one severity.
	 *
	 * @param array<int,array<string,string>> $findings Findings.
	 * @return array<int,array<string,string>>
	 */
	private static function most_severe_first( array $findings ): array {
		$buckets = array(
			Finding::CRITICAL => array(),
			Finding::WARN     => array(),
			Finding::INFO     => array(),
		);
		foreach ( $findings as $finding ) {
			$buckets[ $finding['severity_hint'] ?? Finding::INFO ][] = $finding;
		}

		return array_merge( ...array_values( $buckets ) );
	}

	/**
	 * Encoded size of a response in bytes.
	 *
	 * @param array<string,mixed> $response Response.
	 */
	private static function size( array $response ): int {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- measuring size only; works without WordPress loaded.
		$json = json_encode( $response, JSON_PARTIAL_OUTPUT_ON_ERROR );

		return false === $json ? PHP_INT_MAX : strlen( $json );
	}
}
