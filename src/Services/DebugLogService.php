<?php
/**
 * Debug log audit.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Services;

use WpAuditReader\Finding;
use WpAuditReader\Redactor;
use WpAuditReader\SafeFs;

/**
 * Reports whether a PHP debug log exists inside the WordPress tree and returns its last lines after redaction.
 */
final class DebugLogService implements Service {

	public const DEFAULT_LINES = 50;
	public const MAX_LINES     = 200;

	private const LARGE_BYTES = 10485760;
	private const TAIL_BYTES  = 65536;
	private const LINE_LIMIT  = 300;

	/**
	 * Filesystem guard.
	 *
	 * @var SafeFs|null
	 */
	private $fs;

	/**
	 * Creates the service.
	 *
	 * @param SafeFs|null $fs Filesystem guard.
	 */
	public function __construct( ?SafeFs $fs = null ) {
		$this->fs = $fs;
	}

	/**
	 * {@inheritDoc}
	 */
	public function name(): string {
		return 'debug-log';
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return 'Reports whether wp-content/debug.log (or the file named by WP_DEBUG_LOG) exists and is readable, its size and modification time, and returns its last lines with secrets and absolute paths masked. Findings: log inside the web-accessible tree, very large log, recent fatal errors. Use `lines` (1-200, default 50) to choose how many.';
	}

	/**
	 * {@inheritDoc}
	 */
	public function input_schema(): array {
		return array(
			'type'                 => 'object',
			'properties'           => array(
				'lines' => array(
					'type'    => 'integer',
					'minimum' => 1,
					'maximum' => self::MAX_LINES,
				),
			),
			'additionalProperties' => false,
		);
	}

	/**
	 * {@inheritDoc}
	 */
	public function data_schema(): string {
		return 'data/debug-log.schema.json';
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param array<string,mixed> $input Input.
	 */
	public function run( array $input ): array {
		$lines  = min( self::MAX_LINES, max( 1, (int) ( $input['lines'] ?? self::DEFAULT_LINES ) ) );
		$result = self::analyze( $this->collect(), $lines, Redactor::from_environment() );

		return array(
			'data'        => $result['data'],
			'findings'    => $result['findings'],
			'warnings'    => $result['warnings'],
			'next_cursor' => null,
		);
	}

	/**
	 * Reads the end of the log from the running site.
	 *
	 * @return array{path:?string,status:string,text:string,size:int,modified:int,truncated:bool}
	 */
	public function collect(): array {
		$configured = defined( 'WP_DEBUG_LOG' ) ? constant( 'WP_DEBUG_LOG' ) : false;
		$root       = untrailingslashit( wp_normalize_path( ABSPATH ) );
		$path       = wp_normalize_path( is_string( $configured ) && '' !== $configured ? $configured : WP_CONTENT_DIR . '/debug.log' );

		if ( 0 !== strpos( $path, $root . '/' ) ) {
			return array(
				'path'      => null,
				'status'    => SafeFs::OUTSIDE_ROOT,
				'text'      => '',
				'size'      => 0,
				'modified'  => 0,
				'truncated' => false,
			);
		}

		$fs   = $this->fs ?? new SafeFs( ABSPATH );
		$read = $fs->read_tail( substr( $path, strlen( $root ) + 1 ), self::TAIL_BYTES );

		return array(
			'path'      => $read['path'],
			'status'    => $read['status'],
			'text'      => $read['text'],
			'size'      => $read['size'],
			'modified'  => $read['modified'],
			'truncated' => $read['truncated'],
		);
	}

	/**
	 * Turns the tail of the log into data and findings.
	 *
	 * @param array{path:?string,status:string,text:string,size:int,modified:int,truncated:bool} $facts    Facts from collect().
	 * @param int                                                                                $max_lines Lines to return.
	 * @param Redactor                                                                           $redactor  Redactor.
	 * @return array{data:array<string,mixed>,findings:array<int,array<string,string>>,warnings:string[]}
	 */
	public static function analyze( array $facts, int $max_lines, Redactor $redactor ): array {
		$findings = array();
		$warnings = array();
		$exists   = SafeFs::OK === $facts['status'];

		if ( ! $exists && ! in_array( $facts['status'], array( SafeFs::NOT_FOUND, SafeFs::OUTSIDE_ROOT ), true ) ) {
			$warnings[] = 'The debug log could not be read (' . $facts['status'] . ').';
		}

		$lines  = array();
		$errors = 0;

		if ( $exists ) {
			$all = preg_split( '/\r\n|\n|\r/', $facts['text'] );
			$all = false === $all ? array() : $all;

			if ( $facts['truncated'] && array() !== $all ) {
				array_shift( $all );
			}

			$all = array_values(
				array_filter(
					$all,
					static function ( string $line ): bool {
						return '' !== trim( $line );
					}
				)
			);

			foreach ( $all as $line ) {
				if ( 1 === preg_match( '/PHP (?:Fatal error|Parse error)|Uncaught /', $line ) ) {
					++$errors;
				}
			}

			foreach ( array_slice( $all, -$max_lines ) as $line ) {
				$masked  = $redactor->redact_text( $line );
				$lines[] = strlen( $masked ) > self::LINE_LIMIT ? substr( $masked, 0, self::LINE_LIMIT - 3 ) . '...' : $masked;
			}

			$findings[] = Finding::make( 'debug-log/present', Finding::WARN, 'A debug log exists inside the web-accessible tree; block it in the web server or move it out of the web root', $facts['size'] . ' bytes', array( 'path' => (string) $facts['path'] ) );

			if ( $facts['size'] >= self::LARGE_BYTES ) {
				$findings[] = Finding::make( 'debug-log/large', Finding::WARN, 'The debug log is very large', $facts['size'] . ' bytes', array( 'path' => (string) $facts['path'] ) );
			}

			if ( $errors > 0 ) {
				$findings[] = Finding::make( 'debug-log/fatal-errors', Finding::WARN, 'The recent part of the debug log contains fatal errors', $errors . ' in the last ' . count( $all ) . ' lines', array( 'path' => (string) $facts['path'] ) );
			}
		}

		return array(
			'data'     => array(
				'exists'          => $exists,
				'path'            => $exists ? (string) $facts['path'] : null,
				'size_bytes'      => $exists ? $facts['size'] : null,
				'modified'        => $exists && $facts['modified'] > 0 ? gmdate( 'c', $facts['modified'] ) : null,
				'lines_truncated' => $exists && ( $facts['truncated'] || count( $lines ) >= $max_lines ),
				'fatal_errors'    => $errors,
				'lines'           => $lines,
			),
			'findings' => $findings,
			'warnings' => $warnings,
		);
	}
}
