<?php
/**
 * WordPress core file integrity.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Services;

use WpAuditReader\Cursor;
use WpAuditReader\Finding;
use WpAuditReader\SafeFs;

/**
 * Compares core files with the official checksums: modified, missing and extra files, in batches.
 */
final class CoreIntegrityService implements Service {

	private const DEFAULT_BATCH = 500;
	private const MAX_BATCH     = 2000;

	/**
	 * Directories scanned recursively for files that do not belong to core.
	 */
	private const SCANNED_DIRS = array( 'wp-admin', 'wp-includes' );

	/**
	 * Files that legitimately sit next to core in the root.
	 */
	private const ROOT_ALLOWED = array( 'wp-config.php', '.htaccess', 'robots.txt', 'favicon.ico', '.user.ini', '.maintenance', 'ads.txt', 'php.ini', 'error_log' );

	/**
	 * Filesystem guard.
	 *
	 * @var SafeFs|null
	 */
	private $fs;

	/**
	 * Returns path => md5 checksums, or false when unavailable.
	 *
	 * @var callable|null
	 */
	private $provider;

	/**
	 * Creates the service.
	 *
	 * @param SafeFs|null   $fs       Filesystem guard; defaults to the WordPress root.
	 * @param callable|null $provider Checksum provider; defaults to the api.wordpress.org lookup.
	 */
	public function __construct( ?SafeFs $fs = null, ?callable $provider = null ) {
		$this->fs       = $fs;
		$this->provider = $provider;
	}

	/**
	 * {@inheritDoc}
	 */
	public function name(): string {
		return 'core-integrity';
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return 'Compares WordPress core files with the official checksums and lists modified, missing and extra files in wp-admin, wp-includes and the root. Runs in batches: call again with next_cursor while truncated is true. A modified or added PHP file in core is critical. Reports "cannot verify" instead of failing when the checksum API is unreachable.';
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
					'type'        => 'integer',
					'minimum'     => 1,
					'maximum'     => self::MAX_BATCH,
					'description' => 'Items per call.',
				),
			),
			'additionalProperties' => false,
		);
	}

	/**
	 * {@inheritDoc}
	 */
	public function data_schema(): string {
		return 'data/core-integrity.schema.json';
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param array<string,mixed> $input Input.
	 */
	public function run( array $input ): array {
		$fs     = $this->fs ?? new SafeFs( ABSPATH );
		$limit  = min( self::MAX_BATCH, max( 1, (int) ( $input['batch'] ?? self::DEFAULT_BATCH ) ) );
		$state  = $this->decode( isset( $input['cursor'] ) ? (string) $input['cursor'] : null );
		$sums   = $this->checksums();
		$result = array(
			'data'        => array(
				'verified' => false,
				'phase'    => 'checksums',
				'progress' => array(
					'done'  => 0,
					'total' => 0,
				),
				'counts'   => array(
					'checked'  => 0,
					'modified' => 0,
					'missing'  => 0,
					'extra'    => 0,
				),
				'files'    => array(),
			),
			'findings'    => array(),
			'warnings'    => array(),
			'next_cursor' => null,
		);

		if ( null === $sums ) {
			$result['warnings'][] = 'checksums_unavailable';
			$result['findings'][] = Finding::make( 'core/cannot-verify', Finding::WARN, 'Core checksums could not be fetched, integrity is unverified', 'api.wordpress.org unreachable' );

			return $result;
		}

		$result['data']['verified'] = true;

		return 'c' === $state['p']
			? $this->checksum_batch( $fs, $sums, (int) $state['o'], $limit, $result )
			: $this->extras_batch( $fs, $sums, (int) $state['i'], $state['c'], $limit, $result );
	}

	/**
	 * Verifies a slice of the checksum list.
	 *
	 * @param SafeFs                                                                                                         $fs     Filesystem.
	 * @param array<string,string>                                                                                           $sums   Checksums.
	 * @param int                                                                                                            $offset Start index.
	 * @param int                                                                                                            $limit  Batch size.
	 * @param array{data:array<string,mixed>,findings:array<int,array<string,string>>,warnings:string[],next_cursor:?string} $result Result skeleton.
	 * @return array{data:array<string,mixed>,findings:array<int,array<string,string>>,warnings:string[],next_cursor:?string}
	 */
	private function checksum_batch( SafeFs $fs, array $sums, int $offset, int $limit, array $result ): array {
		$paths = array_keys( $sums );
		sort( $paths, SORT_STRING );
		$slice = array_slice( $paths, $offset, $limit );

		foreach ( $slice as $path ) {
			$meta = $fs->inspect( $path, true, 'md5' );
			++$result['data']['counts']['checked'];

			if ( SafeFs::NOT_FOUND === $meta['status'] ) {
				if ( 0 !== strpos( $path, 'wp-content/' ) ) {
					$this->record( $result, 'missing', $path, Finding::WARN, 'Core file is missing' );
				}
				continue;
			}
			if ( SafeFs::OK !== $meta['status'] ) {
				$result['warnings'][] = 'unreadable:' . $path;
				continue;
			}
			if ( strtolower( (string) $meta['md5'] ) !== strtolower( (string) $sums[ $path ] ) ) {
				$this->record( $result, 'modified', $path, self::is_php( $path ) ? Finding::CRITICAL : Finding::WARN, 'Core file differs from the official checksum' );
			}
		}

		$next                                = $offset + $limit;
		$total                               = count( $paths );
		$result['data']['progress']['done']  = min( $next, $total );
		$result['data']['progress']['total'] = $total;
		$result['next_cursor']               = Cursor::encode(
			(string) self::state_json(
				$next < $total ? array(
					'p' => 'c',
					'o' => $next,
				) : array(
					'p' => 'x',
					'i' => 0,
					'c' => null,
				)
			)
		);

		return $result;
	}

	/**
	 * Looks for files in core directories that are not in the checksum list.
	 *
	 * @param SafeFs                                                                                                         $fs     Filesystem.
	 * @param array<string,string>                                                                                           $sums   Checksums.
	 * @param int                                                                                                            $index  Index into the scanned locations (core directories, then the root).
	 * @param string|null                                                                                                    $cursor SafeFs cursor inside the directory.
	 * @param int                                                                                                            $limit  Batch size.
	 * @param array{data:array<string,mixed>,findings:array<int,array<string,string>>,warnings:string[],next_cursor:?string} $result Result skeleton.
	 * @return array{data:array<string,mixed>,findings:array<int,array<string,string>>,warnings:string[],next_cursor:?string}
	 */
	private function extras_batch( SafeFs $fs, array $sums, int $index, ?string $cursor, int $limit, array $result ): array {
		$result['data']['phase'] = 'extras';
		$locations               = self::SCANNED_DIRS;

		if ( $index < count( $locations ) ) {
			$page  = $fs->list_files( $locations[ $index ], $cursor, $limit );
			$files = $page['files'];
		} else {
			$page  = array(
				'truncated'   => false,
				'next_cursor' => null,
			);
			$files = $fs->list_directory( '' )['files'];
		}

		foreach ( $files as $meta ) {
			$path = (string) $meta['path'];
			if ( isset( $sums[ $path ] ) ) {
				continue;
			}
			if ( $index >= count( $locations ) && in_array( $path, self::ROOT_ALLOWED, true ) ) {
				continue;
			}
			$this->record( $result, 'extra', $path, self::is_php( $path ) ? Finding::CRITICAL : Finding::WARN, 'File is not part of WordPress core' );
		}

		$result['data']['progress'] = array(
			'done'  => $index,
			'total' => count( $locations ) + 1,
		);

		if ( $page['truncated'] ) {
			$result['next_cursor'] = Cursor::encode(
				(string) self::state_json(
					array(
						'p' => 'x',
						'i' => $index,
						'c' => $page['next_cursor'],
					)
				)
			);
		} elseif ( $index < count( $locations ) ) {
			$result['next_cursor'] = Cursor::encode(
				(string) self::state_json(
					array(
						'p' => 'x',
						'i' => $index + 1,
						'c' => null,
					)
				)
			);
		}

		return $result;
	}

	/**
	 * Records a file in the data and as a finding.
	 *
	 * @param array<string,mixed> $result   Result, modified in place.
	 * @param string              $status   modified, missing or extra.
	 * @param string              $path     Path.
	 * @param string              $severity Severity.
	 * @param string              $title    Title.
	 */
	private function record( array &$result, string $status, string $path, string $severity, string $title ): void {
		++$result['data']['counts'][ $status ];
		$result['data']['files'][] = array(
			'path'   => $path,
			'status' => $status,
		);
		$result['findings'][]      = Finding::make( 'core/' . $status . '-' . Finding::slug( $path ), $severity, $title, $path, array( 'path' => $path ) );
	}

	/**
	 * JSON of a cursor state.
	 *
	 * @param array<string,mixed> $state State.
	 */
	private static function state_json( array $state ): string {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- small internal cursor state; also runs without WordPress in unit tests.
		return (string) json_encode( $state );
	}

	/**
	 * Whether the path is executable PHP.
	 *
	 * @param string $path Path.
	 */
	private static function is_php( string $path ): bool {
		return 1 === preg_match( '~\.(?:php\d?|phtml|phar|inc)$~i', $path );
	}

	/**
	 * Decodes the cursor into a state; anything invalid starts over.
	 *
	 * @param string|null $cursor Cursor.
	 * @return array{p:string,o:int,i:int,c:?string}
	 */
	private function decode( ?string $cursor ): array {
		$start   = array(
			'p' => 'c',
			'o' => 0,
			'i' => 0,
			'c' => null,
		);
		$decoded = null === $cursor ? null : Cursor::decode( $cursor );
		$state   = null === $decoded ? null : json_decode( $decoded, true );

		if ( ! is_array( $state ) || ! isset( $state['p'] ) ) {
			return $start;
		}
		if ( 'c' === $state['p'] ) {
			return array_merge( $start, array( 'o' => max( 0, (int) ( $state['o'] ?? 0 ) ) ) );
		}
		if ( 'x' === $state['p'] ) {
			return array(
				'p' => 'x',
				'o' => 0,
				'i' => max( 0, (int) ( $state['i'] ?? 0 ) ),
				'c' => isset( $state['c'] ) && is_string( $state['c'] ) ? $state['c'] : null,
			);
		}

		return $start;
	}

	/**
	 * Checksums, from the provider or the cached official API.
	 *
	 * @return array<string,string>|null Null when unavailable.
	 */
	private function checksums(): ?array {
		$sums = null !== $this->provider ? call_user_func( $this->provider ) : self::fetch();

		return is_array( $sums ) && array() !== $sums ? $sums : null;
	}

	/**
	 * Fetches checksums for the running version and locale, cached for 12 hours.
	 *
	 * @return array<string,string>|false
	 */
	private static function fetch() {
		$version = get_bloginfo( 'version' );
		$locale  = get_locale();
		$key     = 'wpar_core_sums_' . md5( $version . $locale );
		$cached  = get_transient( $key );
		if ( is_array( $cached ) ) {
			return $cached;
		}

		require_once ABSPATH . 'wp-admin/includes/update.php';

		$sums = get_core_checksums( $version, $locale );
		if ( false === $sums && 'en_US' !== $locale ) {
			$sums = get_core_checksums( $version, 'en_US' );
		}

		if ( is_array( $sums ) && array() !== $sums ) {
			set_transient( $key, $sums, 12 * HOUR_IN_SECONDS );
			return $sums;
		}

		return false;
	}
}
