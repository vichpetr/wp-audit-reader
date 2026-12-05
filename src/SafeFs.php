<?php
/**
 * The only layer that touches the filesystem.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Read-only file access confined to the WordPress root.
 *
 * File contents are never returned: only metadata, hashes and the position of pattern matches.
 */
final class SafeFs {

	public const OK              = 'ok';
	public const INVALID         = 'invalid';
	public const OUTSIDE_ROOT    = 'outside_root';
	public const NOT_FOUND       = 'not_found';
	public const TOO_LARGE       = 'too_large';
	public const UNREADABLE      = 'unreadable';
	public const NOT_A_DIRECTORY = 'not_a_directory';

	private const MAX_LINE_BYTES = 65536;
	private const SEAM_BYTES     = 256;
	private const MAX_STUB_BYTES = 1024;

	// A status header whose text is fixed; anything else, a redirect included, makes the file not inert.
	private const INERT_CODE = '~^(?:(?:header\((?:\$_server\[\'server_protocol\'\]\.)?\'(?:status: ?|http/\d(?:\.\d)? | )?[45]\d\d[a-z ]*\'\)|http_response_code\([45]\d\d\)|(?:exit|die)(?:\(\d*\))?);)*$~i';

	/**
	 * Real path of the WordPress root without trailing slash.
	 *
	 * @var string
	 */
	private $root;

	/**
	 * Maximum files per listing batch.
	 *
	 * @var int
	 */
	private $max_files;

	/**
	 * Maximum size of a file that is hashed or scanned, in bytes.
	 *
	 * @var int
	 */
	private $max_bytes;

	/**
	 * Time budget of one operation in seconds.
	 *
	 * @var float
	 */
	private $max_seconds;

	/**
	 * Creates the filesystem guard.
	 *
	 * @param string                  $root   WordPress root directory.
	 * @param array<string,int|float> $limits Optional max_files, max_bytes, max_seconds.
	 * @throws \InvalidArgumentException When the root does not exist.
	 */
	public function __construct( string $root, array $limits = array() ) {
		$real = realpath( $root );
		if ( false === $real || ! is_dir( $real ) ) {
			throw new \InvalidArgumentException( 'SafeFs root is not a directory.' );
		}

		$this->root        = rtrim( $real, '/\\' );
		$this->max_files   = max( 1, (int) ( $limits['max_files'] ?? 1000 ) );
		$this->max_bytes   = max( 1, (int) ( $limits['max_bytes'] ?? 5 * 1024 * 1024 ) );
		$this->max_seconds = max( 0.0, (float) ( $limits['max_seconds'] ?? 10 ) );
	}

	/**
	 * Resolves a path to a real path inside the root.
	 *
	 * @param string $path Path relative to the root, or absolute inside it.
	 * @return array{status:string,real:string,relative:string}
	 */
	public function resolve( string $path ): array {
		$fail = static function ( string $status ): array {
			return array(
				'status'   => $status,
				'real'     => '',
				'relative' => '',
			);
		};

		if ( '' === $path || false !== strpos( $path, "\0" ) ) {
			return $fail( self::INVALID );
		}

		$segments = preg_split( '~[/\\\\]~', $path );
		if ( false === $segments || in_array( '..', $segments, true ) ) {
			return $fail( self::OUTSIDE_ROOT );
		}

		$absolute = ( '/' === $path[0] ) ? $path : $this->root . '/' . $path;
		$real     = realpath( $absolute );

		if ( false === $real ) {
			return $fail( 0 === strpos( $absolute, $this->root . '/' ) ? self::NOT_FOUND : self::OUTSIDE_ROOT );
		}

		if ( ! $this->is_inside( $real ) ) {
			return $fail( self::OUTSIDE_ROOT );
		}

		return array(
			'status'   => self::OK,
			'real'     => $real,
			'relative' => $this->relative( $real ),
		);
	}

	/**
	 * Metadata of one file, optionally with its hash.
	 *
	 * @param string $path      Path relative to the root.
	 * @param bool   $with_hash Include the hash.
	 * @param string $algo      Hash algorithm.
	 * @return array<string,mixed>
	 */
	public function inspect( string $path, bool $with_hash = false, string $algo = 'sha256' ): array {
		$resolved = $this->resolve( $path );
		if ( self::OK !== $resolved['status'] ) {
			return array(
				'path'   => $path,
				'status' => $resolved['status'],
			);
		}

		$meta            = $this->describe( $resolved['relative'], $resolved['real'], $with_hash, $algo );
		$meta['symlink'] = is_link( ( '/' === $path[0] ) ? $path : $this->root . '/' . $path );

		return $meta;
	}

	/**
	 * Lists files under a directory in a stable order, one batch at a time.
	 *
	 * Symbolic links are never followed into directories; a link whose target lies outside the root is reported, not read.
	 *
	 * @param string      $dir    Directory relative to the root; empty string for the root itself.
	 * @param string|null $cursor Path of the last file of the previous batch.
	 * @param int|null    $limit  Batch size, capped by the configured maximum.
	 * @return array{status:string,files:array<int,array<string,mixed>>,next_cursor:?string,truncated:bool}
	 */
	public function list_files( string $dir = '', ?string $cursor = null, ?int $limit = null ): array {
		$empty = static function ( string $status ): array {
			return array(
				'status'      => $status,
				'files'       => array(),
				'next_cursor' => null,
				'truncated'   => false,
			);
		};

		if ( null !== $cursor && false !== strpos( $cursor, "\0" ) ) {
			return $empty( self::INVALID );
		}

		if ( '' === $dir || '.' === $dir ) {
			$start = array(
				'status'   => self::OK,
				'real'     => $this->root,
				'relative' => '',
			);
		} else {
			$start = $this->resolve( $dir );
		}

		if ( self::OK !== $start['status'] ) {
			return $empty( $start['status'] );
		}
		if ( ! is_dir( $start['real'] ) ) {
			return $empty( self::NOT_A_DIRECTORY );
		}

		$limit    = min( $this->max_files, max( 1, $limit ?? $this->max_files ) );
		$deadline = microtime( true ) + $this->max_seconds;
		$files    = array();
		$last     = null;
		$truncate = false;

		foreach ( $this->walk( $start['real'], $start['relative'], $cursor ) as $relative => $absolute ) {
			if ( count( $files ) >= $limit || ( array() !== $files && microtime( true ) > $deadline ) ) {
				$truncate = true;
				break;
			}

			$files[] = $this->describe( (string) $relative, $absolute, false, 'sha256' );
			$last    = (string) $relative;
		}

		return array(
			'status'      => self::OK,
			'files'       => $files,
			'next_cursor' => $truncate ? $last : null,
			'truncated'   => $truncate,
		);
	}

	/**
	 * Reads the beginning of a text file. The only content-returning method; callers must pass the text through the
	 * Redactor and use it for configuration files that are meant to be reviewed (.htaccess, robots.txt), never for code.
	 *
	 * @param string $path      Path relative to the root.
	 * @param int    $max_bytes Maximum bytes returned.
	 * @return array{status:string,path:string,text:string,truncated:bool}
	 */
	public function read_excerpt( string $path, int $max_bytes = 8192 ): array {
		$result   = array(
			'status'    => self::OK,
			'path'      => $path,
			'text'      => '',
			'truncated' => false,
		);
		$resolved = $this->resolve( $path );

		if ( self::OK !== $resolved['status'] ) {
			$result['status'] = $resolved['status'];
			return $result;
		}
		$result['path'] = $resolved['relative'];

		if ( ! is_file( $resolved['real'] ) ) {
			$result['status'] = self::NOT_FOUND;
			return $result;
		}
		if ( ! is_readable( $resolved['real'] ) ) {
			$result['status'] = self::UNREADABLE;
			return $result;
		}

		$max_bytes = max( 1, min( $max_bytes, $this->max_bytes ) );
		$handle    = fopen( $resolved['real'], 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- read-only, path already confined to the root.
		if ( false === $handle ) {
			$result['status'] = self::UNREADABLE;
			return $result;
		}

		$text = fread( $handle, $max_bytes + 1 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- read-only excerpt.
		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closes the read-only handle above.

		$text                = false === $text ? '' : $text;
		$result['truncated'] = strlen( $text ) > $max_bytes;
		$result['text']      = substr( $text, 0, $max_bytes );

		return $result;
	}

	/**
	 * Reads the end of a text file, for logs that grow at the end. Same contract as read_excerpt(): the caller passes
	 * the text through the Redactor, and the first line of a truncated tail may be partial.
	 *
	 * @param string $path      Path relative to the root.
	 * @param int    $max_bytes Maximum bytes returned.
	 * @return array{status:string,path:string,text:string,truncated:bool,size:int,modified:int}
	 */
	public function read_tail( string $path, int $max_bytes = 65536 ): array {
		$result   = array(
			'status'    => self::OK,
			'path'      => $path,
			'text'      => '',
			'truncated' => false,
			'size'      => 0,
			'modified'  => 0,
		);
		$resolved = $this->resolve( $path );

		if ( self::OK !== $resolved['status'] ) {
			$result['status'] = $resolved['status'];
			return $result;
		}
		$result['path'] = $resolved['relative'];

		if ( ! is_file( $resolved['real'] ) ) {
			$result['status'] = self::NOT_FOUND;
			return $result;
		}
		if ( ! is_readable( $resolved['real'] ) ) {
			$result['status'] = self::UNREADABLE;
			return $result;
		}

		$size                = (int) filesize( $resolved['real'] );
		$result['size']      = $size;
		$result['modified']  = (int) filemtime( $resolved['real'] );
		$max_bytes           = max( 1, min( $max_bytes, $this->max_bytes ) );
		$result['truncated'] = $size > $max_bytes;

		if ( 0 === $size ) {
			return $result;
		}

		$handle = fopen( $resolved['real'], 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- read-only, path already confined to the root.
		if ( false === $handle ) {
			$result['status'] = self::UNREADABLE;
			return $result;
		}

		fseek( $handle, max( 0, $size - $max_bytes ) );
		$text = fread( $handle, $max_bytes ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- read-only tail.
		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closes the read-only handle above.

		$result['text'] = false === $text ? '' : $text;

		return $result;
	}

	/**
	 * Lists the files directly inside a directory, without descending.
	 *
	 * @param string $dir Directory relative to the root; empty string for the root itself.
	 * @return array{status:string,files:array<int,array<string,mixed>>}
	 */
	public function list_directory( string $dir = '' ): array {
		$start = ( '' === $dir || '.' === $dir )
			? array(
				'status'   => self::OK,
				'real'     => $this->root,
				'relative' => '',
			)
			: $this->resolve( $dir );

		if ( self::OK !== $start['status'] ) {
			return array(
				'status' => $start['status'],
				'files'  => array(),
			);
		}
		if ( ! is_dir( $start['real'] ) || ! is_readable( $start['real'] ) ) {
			return array(
				'status' => self::NOT_A_DIRECTORY,
				'files'  => array(),
			);
		}

		$names = scandir( $start['real'] );
		$files = array();
		foreach ( false === $names ? array() : $names as $name ) {
			$absolute = $start['real'] . '/' . $name;
			if ( '.' === $name || '..' === $name || ( is_dir( $absolute ) && ! is_link( $absolute ) ) ) {
				continue;
			}
			$files[] = $this->describe( ( '' === $start['relative'] ? '' : $start['relative'] . '/' ) . $name, $absolute, false, 'sha256' );
		}

		return array(
			'status' => self::OK,
			'files'  => array_slice( $files, 0, $this->max_files ),
		);
	}

	/**
	 * Whether a small PHP file provably does nothing but refuse the request: comments, a 4xx or 5xx status and exit.
	 *
	 * @param string $path Path relative to the root.
	 */
	public function is_inert_php( string $path ): bool {
		if ( ! function_exists( 'token_get_all' ) ) {
			return false;
		}

		$file = $this->read_excerpt( $path, self::MAX_STUB_BYTES );
		if ( self::OK !== $file['status'] || $file['truncated'] ) {
			return false;
		}

		$code = '';
		foreach ( token_get_all( $file['text'] ) as $token ) {
			if ( ! is_array( $token ) ) {
				$code .= $token;
			} elseif ( T_CLOSE_TAG === $token[0] ) {
				$code .= ';';
			} elseif ( T_INLINE_HTML === $token[0] && '' !== trim( $token[1] ) ) {
				return false;
			} elseif ( ! in_array( $token[0], array( T_OPEN_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_INLINE_HTML ), true ) ) {
				$code .= $token[1];
			}
		}

		// A closing tag after a finished statement adds an empty one.
		return 1 === preg_match( self::INERT_CODE, (string) preg_replace( '~;{2,}|^;~', ';', ltrim( $code, ';' ) ) );
	}

	/**
	 * Finds lines matching patterns. Returns line numbers and pattern names only, never the line text.
	 *
	 * @param string               $path     Path relative to the root.
	 * @param array<string,string> $patterns Pattern name => PCRE with delimiters.
	 * @param int                  $max_hits Maximum number of hits returned.
	 * @return array{status:string,path:string,matches:array<int,array{line:int,pattern:string}>,truncated:bool}
	 */
	public function match_lines( string $path, array $patterns, int $max_hits = 100 ): array {
		$result = array(
			'status'    => self::OK,
			'path'      => $path,
			'matches'   => array(),
			'truncated' => false,
		);

		$resolved = $this->resolve( $path );
		if ( self::OK !== $resolved['status'] ) {
			$result['status'] = $resolved['status'];
			return $result;
		}
		$result['path'] = $resolved['relative'];

		if ( ! is_file( $resolved['real'] ) ) {
			$result['status'] = self::NOT_FOUND;
			return $result;
		}
		if ( (int) filesize( $resolved['real'] ) > $this->max_bytes ) {
			$result['status'] = self::TOO_LARGE;
			return $result;
		}
		if ( ! is_readable( $resolved['real'] ) ) {
			$result['status'] = self::UNREADABLE;
			return $result;
		}

		$handle = fopen( $resolved['real'], 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- read-only, path already confined to the root.
		if ( false === $handle ) {
			$result['status'] = self::UNREADABLE;
			return $result;
		}

		$deadline = microtime( true ) + $this->max_seconds;
		$line_no  = 1;
		$carry    = '';
		$on_line  = array();

		while ( ! feof( $handle ) ) {
			$chunk = fgets( $handle, self::MAX_LINE_BYTES );
			if ( false === $chunk ) {
				break;
			}

			// A line longer than one read is cut anywhere, so the text around each cut is matched as well.
			$seam = '' === $carry ? '' : $carry . substr( $chunk, 0, self::SEAM_BYTES );

			foreach ( $patterns as $name => $pattern ) {
				if ( isset( $on_line[ $name ] ) ) {
					continue;
				}
				if ( 1 === @preg_match( $pattern, $chunk ) || ( '' !== $seam && 1 === @preg_match( $pattern, $seam ) ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- patterns come from trusted code; a bad one must not abort the scan.
					if ( count( $result['matches'] ) >= $max_hits ) {
						$result['truncated'] = true;
						break 2;
					}
					$result['matches'][] = array(
						'line'    => $line_no,
						'pattern' => (string) $name,
					);

					$on_line[ $name ] = true;
				}
			}

			if ( "\n" === substr( $chunk, -1 ) ) {
				++$line_no;
				$carry   = '';
				$on_line = array();
			} else {
				$carry = substr( $chunk, -self::SEAM_BYTES );
			}

			if ( microtime( true ) > $deadline ) {
				$result['truncated'] = true;
				break;
			}
		}

		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closes the read-only handle above.

		return $result;
	}

	/**
	 * Describes one file.
	 *
	 * @param string $relative  Path relative to the root.
	 * @param string $absolute  Path to inspect.
	 * @param bool   $with_hash Include the hash.
	 * @param string $algo      Hash algorithm.
	 * @return array<string,mixed>
	 */
	private function describe( string $relative, string $absolute, bool $with_hash, string $algo ): array {
		$link = is_link( $absolute );
		$real = realpath( $absolute );

		if ( false === $real ) {
			return array(
				'path'    => $relative,
				'status'  => self::NOT_FOUND,
				'symlink' => $link,
			);
		}

		if ( ! $this->is_inside( $real ) ) {
			return array(
				'path'    => $relative,
				'status'  => self::OUTSIDE_ROOT,
				'symlink' => $link,
			);
		}

		$meta = array(
			'path'     => $relative,
			'status'   => self::OK,
			'symlink'  => $link,
			'size'     => (int) filesize( $real ),
			'mtime'    => (int) filemtime( $real ),
			'perms'    => substr( sprintf( '%o', (int) fileperms( $real ) ), -4 ),
			'readable' => is_readable( $real ),
		);

		if ( ! $with_hash ) {
			return $meta;
		}

		if ( ! is_file( $real ) ) {
			$meta['status'] = self::INVALID;
		} elseif ( $meta['size'] > $this->max_bytes ) {
			$meta['status'] = self::TOO_LARGE;
		} elseif ( ! $meta['readable'] || ! in_array( $algo, hash_algos(), true ) ) {
			$meta['status'] = self::UNREADABLE;
		} else {
			$hash = hash_file( $algo, $real );
			if ( false === $hash ) {
				$meta['status'] = self::UNREADABLE;
			} else {
				$meta[ $algo ] = $hash;
			}
		}

		return $meta;
	}

	/**
	 * Walks a directory in a stable order, resuming after a cursor.
	 *
	 * Entries sort by name with a trailing slash on directories, so the traversal order equals
	 * the string order of the file paths and a path can serve as a cursor.
	 *
	 * @param string      $absolute Directory to walk.
	 * @param string      $relative Its path relative to the root.
	 * @param string|null $cursor   Resume after this file path.
	 * @return \Generator<string,string> Relative path => absolute path.
	 */
	private function walk( string $absolute, string $relative, ?string $cursor ): \Generator {
		if ( ! is_readable( $absolute ) ) {
			return;
		}

		$names = scandir( $absolute );
		if ( false === $names ) {
			return;
		}

		$entries = array();
		foreach ( $names as $name ) {
			if ( '.' === $name || '..' === $name ) {
				continue;
			}
			$child_abs = $absolute . '/' . $name;
			$is_dir    = is_dir( $child_abs ) && ! is_link( $child_abs );
			$entries[] = array(
				'key'  => $name . ( $is_dir ? '/' : '' ),
				'name' => $name,
				'dir'  => $is_dir,
			);
		}

		usort(
			$entries,
			static function ( array $a, array $b ): int {
				return strcmp( $a['key'], $b['key'] );
			}
		);

		foreach ( $entries as $entry ) {
			$child_rel = ( '' === $relative ? '' : $relative . '/' ) . $entry['name'];
			$child_abs = $absolute . '/' . $entry['name'];

			if ( $entry['dir'] ) {
				$prefix = $child_rel . '/';
				if ( null !== $cursor && strcmp( $cursor, $prefix ) >= 0 && 0 !== strpos( $cursor, $prefix ) ) {
					continue;
				}
				yield from $this->walk( $child_abs, $child_rel, $cursor );
				continue;
			}

			if ( null !== $cursor && strcmp( $child_rel, $cursor ) <= 0 ) {
				continue;
			}

			yield $child_rel => $child_abs;
		}
	}

	/**
	 * Whether a real path lies inside the root.
	 *
	 * @param string $real Real path.
	 */
	private function is_inside( string $real ): bool {
		return $real === $this->root || 0 === strpos( $real, $this->root . '/' );
	}

	/**
	 * Path relative to the root.
	 *
	 * @param string $real Real path inside the root.
	 */
	private function relative( string $real ): string {
		return $real === $this->root ? '' : substr( $real, strlen( $this->root ) + 1 );
	}
}
