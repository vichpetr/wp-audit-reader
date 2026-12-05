<?php
/**
 * Integrity of installed plugins and themes.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Services;

use WpAuditReader\Cursor;
use WpAuditReader\Finding;
use WpAuditReader\SafeFs;

/**
 * Compares plugin files with the WordPress.org checksums where they exist; lists hashes of everything else.
 */
final class PluginIntegrityService implements Service {

	private const DEFAULT_BATCH = 3;
	private const MAX_BATCH     = 20;
	private const MAX_FILES     = 20000;
	private const MAX_HASHES    = 200;
	private const CODE_EXT      = '~\.(?:php\d?|phtml|pht|phar|inc)$~i';
	private const VOLATILE_DIR  = '~(?:^|/)(?:cache|caches|logs?|tmp|temp|uploads|backups?)/~i';

	// A full batch of items must stay under the envelope size limit, which would otherwise drop the whole result.
	private const MAX_LISTED   = 100;
	private const MAX_WARNINGS = 20;

	/**
	 * Filesystem guard.
	 *
	 * @var SafeFs|null
	 */
	private $fs;

	/**
	 * Returns path => md5 list for a plugin version, null when none exists, false on error.
	 *
	 * @var callable|null
	 */
	private $checksums;

	/**
	 * Inventory override: list of type, slug, version, dir.
	 *
	 * @var array<int,array<string,string>>|null
	 */
	private $inventory;

	/**
	 * Most files listed per item.
	 *
	 * @var int
	 */
	private $max_files;

	/**
	 * Creates the service.
	 *
	 * @param SafeFs|null                          $fs        Filesystem guard.
	 * @param callable|null                        $checksums Checksum provider (slug, version).
	 * @param array<int,array<string,string>>|null $inventory Inventory override.
	 * @param int                                  $max_files Most files listed per item.
	 */
	public function __construct( ?SafeFs $fs = null, ?callable $checksums = null, ?array $inventory = null, int $max_files = self::MAX_FILES ) {
		$this->max_files = $max_files;
		$this->fs        = $fs;
		$this->checksums = $checksums;
		$this->inventory = $inventory;
	}

	/**
	 * {@inheritDoc}
	 */
	public function name(): string {
		return 'plugin-integrity';
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return 'Verifies installed plugins against the WordPress.org checksums (modified, missing and extra files; modified or extra PHP is critical). Plugins and themes without checksums are reported as unverifiable with hashes of their PHP files. The file list of an item is capped; its counts and the findings cover every difference. Runs a few items per call: call again with next_cursor while truncated is true.';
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
			),
			'additionalProperties' => false,
		);
	}

	/**
	 * {@inheritDoc}
	 */
	public function data_schema(): string {
		return 'data/plugin-integrity.schema.json';
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param array<string,mixed> $input Input.
	 */
	public function run( array $input ): array {
		$fs        = $this->fs ?? new SafeFs( ABSPATH );
		$inventory = $this->inventory ?? self::detect_inventory();
		$limit     = min( self::MAX_BATCH, max( 1, (int) ( $input['batch'] ?? self::DEFAULT_BATCH ) ) );
		$decoded   = isset( $input['cursor'] ) ? Cursor::decode( (string) $input['cursor'] ) : null;
		$offset    = null !== $decoded && 1 === preg_match( '~^\d{1,6}$~', $decoded ) ? (int) $decoded : 0;

		$result = array(
			'data'        => array(
				'total' => count( $inventory ),
				'items' => array(),
			),
			'findings'    => array(),
			'warnings'    => array(),
			'next_cursor' => null,
		);

		foreach ( array_slice( $inventory, $offset, $limit ) as $entry ) {
			$this->check( $fs, $entry, $result );
		}

		$next = $offset + $limit;
		if ( $next < count( $inventory ) ) {
			$result['next_cursor'] = Cursor::encode( (string) $next );
		}

		return $result;
	}

	/**
	 * Checks one plugin or theme.
	 *
	 * @param SafeFs               $fs     Filesystem.
	 * @param array<string,string> $entry  Inventory entry.
	 * @param array<string,mixed>  $result Result, modified in place.
	 */
	private function check( SafeFs $fs, array $entry, array &$result ): void {
		$item = array(
			'type'    => $entry['type'],
			'slug'    => $entry['slug'],
			'version' => $entry['version'],
			'status'  => 'unverifiable',
			'counts'  => array(
				'checked'  => 0,
				'modified' => 0,
				'missing'  => 0,
				'extra'    => 0,
			),
			'files'   => array(),
			'hashes'  => array(),
		);

		$local = $this->local_files( $fs, $entry['dir'], $result );
		$sums  = 'plugin' === $entry['type'] ? $this->lookup( $entry['slug'], $entry['version'] ) : null;

		if ( false === $sums ) {
			$item['status']       = 'error';
			$result['warnings'][] = 'checksums_unavailable:' . $entry['slug'];
			$result['findings'][] = Finding::make( 'plugins/cannot-verify-' . Finding::slug( $entry['slug'] ), Finding::WARN, 'Plugin checksums could not be fetched', $entry['slug'] . ' ' . $entry['version'] );
		} elseif ( null === $sums ) {
			$result['findings'][] = Finding::make( 'plugins/unverified-' . Finding::slug( $entry['type'] . '-' . $entry['slug'] ), Finding::INFO, ucfirst( $entry['type'] ) . ' has no WordPress.org checksums', $entry['slug'] . ' ' . $entry['version'] );
			foreach ( $local as $relative => $path ) {
				if ( count( $item['hashes'] ) >= self::MAX_HASHES ) {
					$result['warnings'][] = 'hashes_truncated:' . $entry['slug'];
					break;
				}
				if ( 1 === preg_match( self::CODE_EXT, $relative ) ) {
					$meta = $fs->inspect( $path, true, 'sha256' );
					if ( SafeFs::OK === $meta['status'] ) {
						$item['hashes'][] = array(
							'path'   => $path,
							'sha256' => (string) $meta['sha256'],
						);
					}
				}
			}
		} else {
			$item['status'] = 'verified';
			$this->compare( $fs, $entry, $local, $sums, $item, $result );
			$differences = (int) $item['counts']['modified'] + (int) $item['counts']['missing'] + (int) $item['counts']['extra'];
			if ( 0 < $differences ) {
				$item['status'] = 'modified';
			}
		}

		$result['data']['items'][] = $item;
	}

	/**
	 * Compares local files with the official list.
	 *
	 * @param SafeFs                          $fs     Filesystem.
	 * @param array<string,string>            $entry  Inventory entry.
	 * @param array<string,string>            $local  Relative path => root-relative path.
	 * @param array<string,array<int,string>> $sums Official md5 lists.
	 * @param array<string,mixed>             $item   Item, modified in place.
	 * @param array<string,mixed>             $result Result, modified in place.
	 */
	private function compare( SafeFs $fs, array $entry, array $local, array $sums, array &$item, array &$result ): void {
		$unchecked = array();
		$found     = array(
			Finding::CRITICAL => array(),
			Finding::WARN     => array(),
			Finding::INFO     => array(),
		);

		foreach ( $sums as $relative => $md5s ) {
			++$item['counts']['checked'];
			// A file absent from a truncated listing may still exist, so only the filesystem can call it missing.
			$path = $local[ $relative ] ?? $entry['dir'] . '/' . $relative;
			$meta = $fs->inspect( $path, true, 'md5' );
			if ( SafeFs::NOT_FOUND === $meta['status'] || SafeFs::INVALID === $meta['status'] ) {
				$this->record( $entry, $item, $result, $found, 'missing', $relative, $path, Finding::WARN );
			} elseif ( SafeFs::OK === $meta['status'] && ! in_array( strtolower( (string) $meta['md5'] ), $md5s, true ) ) {
				$is_code  = 1 === preg_match( self::CODE_EXT, $relative );
				$severity = $is_code ? Finding::CRITICAL : Finding::WARN;
				$this->record( $entry, $item, $result, $found, 'modified', $relative, $path, $severity );
			} elseif ( SafeFs::OK !== $meta['status'] ) {
				$unchecked[] = $path;
				if ( count( $unchecked ) <= self::MAX_WARNINGS ) {
					$result['warnings'][] = 'unchecked_file:' . $path;
				}
			}
		}

		if ( array() !== $unchecked ) {
			$result['findings'][] = Finding::make( 'plugins/unchecked-' . Finding::slug( $entry['slug'] ), Finding::WARN, 'Some official files could not be checked (unreadable, too large or linked outside)', $entry['slug'] . ': ' . count( $unchecked ), array( 'path' => $unchecked[0] ) );
		}

		foreach ( $local as $relative => $path ) {
			if ( isset( $sums[ $relative ] ) ) {
				continue;
			}
			if ( 1 === preg_match( self::CODE_EXT, $relative ) ) {
				$volatile = 1 === preg_match( self::VOLATILE_DIR, '/' . $relative );
				$this->record( $entry, $item, $result, $found, 'extra', $relative, $path, $volatile ? Finding::WARN : Finding::CRITICAL );
			} else {
				++$item['counts']['extra'];
				$found[ Finding::INFO ][] = array(
					'path'   => $path,
					'status' => 'extra',
				);
			}
		}

		$listed        = array_merge( $found[ Finding::CRITICAL ], $found[ Finding::WARN ], $found[ Finding::INFO ] );
		$item['files'] = array_slice( $listed, 0, self::MAX_LISTED );
		if ( count( $listed ) > self::MAX_LISTED ) {
			$result['warnings'][] = 'files_truncated:' . $entry['slug'];
		}
	}

	/**
	 * Records a file difference.
	 *
	 * @param array<string,string>                          $entry    Inventory entry.
	 * @param array<string,mixed>                           $item     Item, modified in place.
	 * @param array<string,mixed>                           $result   Result, modified in place.
	 * @param array<string,array<int,array<string,string>>> $found    Differences by severity, modified in place.
	 * @param string                                        $status   modified, missing or extra.
	 * @param string                                        $relative Path inside the plugin.
	 * @param string                                        $path     Root-relative path.
	 * @param string                                        $severity Severity.
	 */
	private function record( array $entry, array &$item, array &$result, array &$found, string $status, string $relative, string $path, string $severity ): void {
		++$item['counts'][ $status ];
		$found[ $severity ][] = array(
			'path'   => $path,
			'status' => $status,
		);

		$result['findings'][] = Finding::make(
			'plugins/' . $status . '-' . Finding::slug( $entry['slug'] . '-' . $relative ),
			$severity,
			ucfirst( $status ) . ' file in plugin ' . $entry['slug'],
			$entry['slug'] . ' ' . $entry['version'],
			array( 'path' => $path )
		);
	}

	/**
	 * Lists the files of an item: path inside the item => root-relative path.
	 *
	 * @param SafeFs              $fs     Filesystem.
	 * @param string              $dir    Item directory relative to the root.
	 * @param array<string,mixed> $result Result for warnings.
	 * @return array<string,string>
	 */
	private function local_files( SafeFs $fs, string $dir, array &$result ): array {
		$files  = array();
		$cursor = null;

		do {
			$page = $fs->list_files( $dir, $cursor, 1000 );
			if ( SafeFs::OK !== $page['status'] ) {
				$result['warnings'][] = 'unreadable_dir:' . $dir;
				break;
			}
			foreach ( $page['files'] as $meta ) {
				$files[ substr( (string) $meta['path'], strlen( $dir ) + 1 ) ] = (string) $meta['path'];
			}
			$cursor = $page['next_cursor'];
			if ( $page['truncated'] && count( $files ) >= $this->max_files ) {
				$result['warnings'][] = 'file_list_truncated:' . $dir;
				$result['findings'][] = Finding::make( 'plugins/partially-listed-' . Finding::slug( basename( $dir ) ), Finding::WARN, 'Too many files: some were not checked for unknown additions', $dir, array( 'path' => $dir ) );
				break;
			}
		} while ( $page['truncated'] );

		return $files;
	}

	/**
	 * Official checksums via the provider or WordPress.org.
	 *
	 * @param string $slug    Plugin slug.
	 * @param string $version Version.
	 * @return array<string,array<int,string>>|false|null
	 */
	private function lookup( string $slug, string $version ) {
		return null !== $this->checksums ? call_user_func( $this->checksums, $slug, $version ) : self::fetch( $slug, $version );
	}

	/**
	 * Fetches checksums from downloads.wordpress.org, cached.
	 *
	 * @param string $slug    Plugin slug.
	 * @param string $version Version.
	 * @return array<string,array<int,string>>|false|null Null when WordPress.org has none.
	 */
	private static function fetch( string $slug, string $version ) {
		$key    = 'wpar_pl_sums_' . md5( $slug . '|' . $version );
		$cached = get_transient( $key );
		if ( is_array( $cached ) ) {
			return array() === $cached ? null : $cached;
		}

		$response = wp_remote_get(
			'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json',
			array( 'timeout' => 10 )
		);
		if ( is_wp_error( $response ) ) {
			return false;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( 404 === $code ) {
			set_transient( $key, array(), HOUR_IN_SECONDS );
			return null;
		}

		$body = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( 200 !== $code || ! is_array( $body ) || ! isset( $body['files'] ) || ! is_array( $body['files'] ) ) {
			return false;
		}

		$sums = array();
		foreach ( $body['files'] as $path => $hashes ) {
			$md5 = is_array( $hashes ) && isset( $hashes['md5'] ) ? (array) $hashes['md5'] : array();
			if ( array() !== $md5 ) {
				$sums[ (string) $path ] = array_map( 'strtolower', array_map( 'strval', $md5 ) );
			}
		}

		set_transient( $key, $sums, 12 * HOUR_IN_SECONDS );

		return $sums;
	}

	/**
	 * Installed plugins and themes with directories relative to the root.
	 *
	 * @return array<int,array<string,string>>
	 */
	private static function detect_inventory(): array {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';

		$root      = rtrim( (string) realpath( ABSPATH ), '/' ) . '/';
		$inventory = array();

		foreach ( get_plugins() as $file => $data ) {
			$slug = dirname( $file );
			if ( '.' === $slug ) {
				continue;
			}
			$dir = self::relative( $root, WP_PLUGIN_DIR . '/' . $slug );
			if ( null !== $dir ) {
				$inventory[] = array(
					'type'    => 'plugin',
					'slug'    => $slug,
					'version' => (string) $data['Version'],
					'dir'     => $dir,
				);
			}
		}

		foreach ( wp_get_themes() as $slug => $theme ) {
			$dir = self::relative( $root, $theme->get_stylesheet_directory() );
			if ( null !== $dir ) {
				$inventory[] = array(
					'type'    => 'theme',
					'slug'    => (string) $slug,
					'version' => (string) $theme->get( 'Version' ),
					'dir'     => $dir,
				);
			}
		}

		return $inventory;
	}

	/**
	 * Path relative to the root, or null when outside.
	 *
	 * @param string $root Root with trailing slash.
	 * @param string $path Absolute path.
	 */
	private static function relative( string $root, string $path ): ?string {
		$real = realpath( $path );

		return false !== $real && 0 === strpos( $real . '/', $root ) ? trim( substr( $real, strlen( $root ) ), '/' ) : null;
	}
}
