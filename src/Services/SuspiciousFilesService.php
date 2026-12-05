<?php
/**
 * Suspicious files in wp-content and the site root.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Services;

use WpAuditReader\Cursor;
use WpAuditReader\Finding;
use WpAuditReader\PatternSet;
use WpAuditReader\SafeFs;

/**
 * Looks for PHP in uploads, double extensions, hidden and world-writable files, random names and malicious code patterns.
 * Reports positions and pattern names only, never code.
 */
final class SuspiciousFilesService implements Service {

	private const DEFAULT_BATCH = 200;
	private const MAX_BATCH     = 1000;
	private const CODE_EXT      = '~\.(?:php\d?|phtml|pht|phar|inc)$~i';
	private const IMAGE_EXT     = '~\.(?:jpe?g|png|gif|ico|webp|bmp|svg)$~i';

	// The short echo tag is left out: three bytes occur in compressed image data by chance.
	private const PHP_OPEN_TAG = '~<\?php\s~i';
	private const HIDDEN_OK    = array( '.htaccess', '.user.ini', '.well-known', '.gitkeep', '.gitignore', '.ds_store' );

	// Tool settings shipped inside plugins and themes; listed, but only as information.
	private const HIDDEN_DEV = array( '.browserslistrc', '.editorconfig', '.eslintignore', '.eslintrc', '.eslintrc.json', '.gitattributes', '.jshintrc', '.npmrc', '.nvmrc', '.prettierignore', '.prettierrc', '.stylelintignore', '.stylelintrc', '.stylelintrc-css.json', '.stylelintrc.json' );

	/**
	 * Filesystem guard.
	 *
	 * @var SafeFs|null
	 */
	private $fs;

	/**
	 * Patterns.
	 *
	 * @var PatternSet|null
	 */
	private $patterns;

	/**
	 * Content directory relative to the root.
	 *
	 * @var string|null
	 */
	private $content_dir;

	/**
	 * Fixed clock for tests.
	 *
	 * @var int|null
	 */
	private $now;

	/**
	 * Creates the service.
	 *
	 * @param SafeFs|null     $fs          Filesystem guard.
	 * @param PatternSet|null $patterns    Pattern set.
	 * @param string|null     $content_dir Content directory relative to the root.
	 * @param int|null        $now         Unix time override.
	 */
	public function __construct( ?SafeFs $fs = null, ?PatternSet $patterns = null, ?string $content_dir = null, ?int $now = null ) {
		$this->fs          = $fs;
		$this->patterns    = $patterns;
		$this->content_dir = $content_dir;
		$this->now         = $now;
	}

	/**
	 * {@inheritDoc}
	 */
	public function name(): string {
		return 'suspicious-files';
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return 'Scans wp-content and the site root for PHP files in uploads, PHP code inside uploaded images, double extensions, hidden files, world-writable files, random-looking PHP names and code patterns such as eval of decoded strings or request data. Returns path, line number and pattern name only, never code. Lists files changed in the last N days. Runs in batches: call again with next_cursor while truncated is true.';
	}

	/**
	 * {@inheritDoc}
	 */
	public function input_schema(): array {
		return array(
			'type'                 => 'object',
			'properties'           => array(
				'cursor' => array(
					'type'        => 'string',
					'description' => 'next_cursor of the previous call.',
				),
				'batch'  => array(
					'type'    => 'integer',
					'minimum' => 1,
					'maximum' => self::MAX_BATCH,
				),
				'days'   => array(
					'type'        => 'integer',
					'minimum'     => 1,
					'maximum'     => 365,
					'description' => 'Report files changed within this many days (default 30).',
				),
			),
			'additionalProperties' => false,
		);
	}

	/**
	 * {@inheritDoc}
	 */
	public function data_schema(): string {
		return 'data/suspicious-files.schema.json';
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param array<string,mixed> $input Input.
	 */
	public function run( array $input ): array {
		$fs       = $this->fs ?? new SafeFs( ABSPATH );
		$patterns = $this->patterns ?? PatternSet::from_file( WPAR_DIR . '/data/suspicious-patterns.json' );
		$content  = $this->content_dir ?? self::detect_content_dir();
		$limit    = min( self::MAX_BATCH, max( 1, (int) ( $input['batch'] ?? self::DEFAULT_BATCH ) ) );
		$days     = min( 365, max( 1, (int) ( $input['days'] ?? 30 ) ) );
		$now      = $this->now ?? time();
		$state    = $this->decode( isset( $input['cursor'] ) ? (string) $input['cursor'] : null );

		$result = array(
			'data'        => array(
				'phase'   => 'content',
				'scanned' => 0,
				'files'   => array(),
				'recent'  => array(),
			),
			'findings'    => array(),
			'warnings'    => array(),
			'next_cursor' => null,
		);

		if ( 'w' === $state['p'] && null === $content ) {
			$result['warnings'][] = 'content_dir_outside_root';
			$state                = array(
				'p' => 'r',
				'c' => null,
			);
		}

		if ( 'w' === $state['p'] ) {
			$page  = $fs->list_files( (string) $content, $state['c'], $limit );
			$files = $page['files'];
		} else {
			$result['data']['phase'] = 'root';
			$files                   = $fs->list_directory( '' )['files'];
			$page                    = array(
				'truncated'   => false,
				'next_cursor' => null,
			);
		}

		foreach ( $files as $meta ) {
			++$result['data']['scanned'];
			$this->examine( $fs, $patterns, (string) $content, $meta, $now - $days * 86400, $result );
		}

		if ( $page['truncated'] ) {
			$result['next_cursor'] = $this->token(
				array(
					'p' => 'w',
					'c' => $page['next_cursor'],
				)
			);
		} elseif ( 'w' === $state['p'] ) {
			$result['next_cursor'] = $this->token(
				array(
					'p' => 'r',
					'c' => null,
				)
			);
		}

		return $result;
	}

	/**
	 * Examines one file and records flags, pattern hits and recent changes.
	 *
	 * @param SafeFs              $fs       Filesystem.
	 * @param PatternSet          $patterns Patterns.
	 * @param string              $content  Content directory.
	 * @param array<string,mixed> $meta     File metadata from SafeFs.
	 * @param int                 $since    Unix time for the "recent" list.
	 * @param array<string,mixed> $result   Result, modified in place.
	 */
	private function examine( SafeFs $fs, PatternSet $patterns, string $content, array $meta, int $since, array &$result ): void {
		$path  = (string) $meta['path'];
		$base  = strtolower( basename( $path ) );
		$flags = array();

		if ( SafeFs::OUTSIDE_ROOT === $meta['status'] ) {
			$flags[] = array( 'symlink-outside-root', Finding::WARN, 'Symbolic link points outside the WordPress root' );
		}

		$is_code    = 1 === preg_match( self::CODE_EXT, $path );
		$in_uploads = '' !== $content && 0 === strpos( $path, $content . '/uploads/' );

		$silence_stub = $in_uploads && 'index.php' === $base && $fs->is_inert_php( $path );

		if ( $is_code && $in_uploads && ! $silence_stub ) {
			$flags[] = array( 'php-in-uploads', Finding::CRITICAL, 'PHP file inside the uploads directory' );
		}
		if ( 1 === preg_match( '~\.(?:php\d?|phtml|pht|phar)\.(?:jpe?g|png|gif|ico|svg|webp|bmp|pdf|txt|docx?|zip|css|js|html?)$~i', $base ) || 1 === preg_match( '~\.(?:jpe?g|png|gif|ico|svg|webp|bmp|pdf|txt|docx?|zip|css|js|html?)\.(?:php\d?|phtml|pht|phar)$~i', $base ) ) {
			$flags[] = array( 'double-extension', Finding::CRITICAL, 'File with a double extension' );
		}
		if ( 0 === strpos( $base, '.' ) && ! in_array( $base, self::HIDDEN_OK, true ) ) {
			$severity = ! $in_uploads && in_array( $base, self::HIDDEN_DEV, true ) ? Finding::INFO : Finding::WARN;
			$flags[]  = array( 'hidden-file', $severity, 'Hidden file' );
		}
		if ( $in_uploads && '.htaccess' === $base ) {
			$flags[] = array( 'htaccess-in-uploads', Finding::WARN, '.htaccess inside the uploads directory' );
		}
		if ( isset( $meta['perms'] ) && ( octdec( (string) $meta['perms'] ) & 0002 ) ) {
			$flags[] = array( 'world-writable', Finding::WARN, 'File is writable by everyone' );
		}
		if ( $is_code && self::looks_random( $base ) ) {
			$flags[] = array( 'random-name', Finding::WARN, 'PHP file with a random-looking name' );
		}

		if ( $in_uploads && 1 === preg_match( self::IMAGE_EXT, $path ) && SafeFs::OK === $meta['status'] && ! empty( $meta['readable'] ) ) {
			$scan = $fs->match_lines( $path, array( 'php-tag' => self::PHP_OPEN_TAG ), 1 );
			if ( array() !== $scan['matches'] ) {
				$flags[] = array( 'php-in-image', Finding::CRITICAL, 'PHP code inside an image in the uploads directory' );
			} elseif ( SafeFs::TOO_LARGE === $scan['status'] ) {
				$result['warnings'][] = 'too_large:' . $path;
			}
		}

		$matches = array();
		if ( $is_code && SafeFs::OK === $meta['status'] && ! empty( $meta['readable'] ) ) {
			$scan = $fs->match_lines( $path, $patterns->regexes(), 20 );
			if ( SafeFs::OK === $scan['status'] ) {
				foreach ( $scan['matches'] as $match ) {
					$matches[] = array(
						'line'     => $match['line'],
						'pattern'  => $match['pattern'],
						'severity' => $patterns->severity( $match['pattern'] ),
					);
				}
			} elseif ( SafeFs::TOO_LARGE === $scan['status'] ) {
				$result['warnings'][] = 'too_large:' . $path;
			}
		}

		if ( isset( $meta['mtime'] ) && (int) $meta['mtime'] >= $since && ! ( $in_uploads && ! $is_code ) && count( $result['data']['recent'] ) < 200 ) {
			$result['data']['recent'][] = array(
				'path'  => $path,
				'mtime' => (int) $meta['mtime'],
			);
		}

		if ( array() === $flags && array() === $matches ) {
			return;
		}

		$result['data']['files'][] = array(
			'path'    => $path,
			'flags'   => array_column( $flags, 0 ),
			'matches' => $matches,
		);

		foreach ( $flags as $flag ) {
			$result['findings'][] = Finding::make( 'files/' . $flag[0] . '-' . Finding::slug( $path ), $flag[1], $flag[2], $path, array( 'path' => $path ) );
		}
		foreach ( $matches as $match ) {
			$result['findings'][] = Finding::make(
				'files/' . $match['pattern'] . '-' . Finding::slug( $path ) . '-l' . $match['line'],
				$match['severity'],
				ucfirst( $patterns->description( $match['pattern'] ) ),
				'line ' . $match['line'],
				array( 'path' => $path )
			);
		}
	}

	/**
	 * Whether a lowercase PHP file name looks generated. Class names such as "hmacsha1" or "secp256k1" also mix
	 * letters and digits, so beyond that the name must be hexadecimal, hold no run of four letters, or switch to
	 * digits at least three times.
	 *
	 * @param string $base Lowercase file name.
	 */
	private static function looks_random( string $base ): bool {
		if ( 1 !== preg_match( '~^(?=[a-z]*\d)([a-z0-9]{8,})\.php$~', $base, $match ) ) {
			return false;
		}

		return 1 === preg_match( '~^[0-9a-f]+$~', $match[1] )
			|| 0 === preg_match( '~[a-z]{4}~', $match[1] )
			|| (int) preg_match_all( '~\d+~', $match[1] ) >= 3;
	}

	/**
	 * Content directory relative to the root, or null when it lies outside.
	 */
	private static function detect_content_dir(): ?string {
		$root = rtrim( (string) realpath( ABSPATH ), '/' ) . '/';
		$dir  = (string) realpath( WP_CONTENT_DIR );

		return 0 === strpos( $dir . '/', $root ) ? trim( substr( $dir, strlen( $root ) ), '/' ) : null;
	}

	/**
	 * Decodes the cursor; anything invalid starts over.
	 *
	 * @param string|null $cursor Cursor.
	 * @return array{p:string,c:?string}
	 */
	private function decode( ?string $cursor ): array {
		$decoded = null === $cursor ? null : Cursor::decode( $cursor );
		$state   = null === $decoded ? null : json_decode( $decoded, true );

		if ( is_array( $state ) && isset( $state['p'] ) && in_array( $state['p'], array( 'w', 'r' ), true ) ) {
			return array(
				'p' => (string) $state['p'],
				'c' => isset( $state['c'] ) && is_string( $state['c'] ) ? $state['c'] : null,
			);
		}

		return array(
			'p' => 'w',
			'c' => null,
		);
	}

	/**
	 * Encodes a cursor state.
	 *
	 * @param array<string,string|null> $state State.
	 */
	private function token( array $state ): string {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- small internal cursor state.
		return Cursor::encode( (string) json_encode( $state ) );
	}
}
