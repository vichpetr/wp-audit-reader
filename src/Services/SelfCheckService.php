<?php
/**
 * Integrity and state of the plugin itself.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Services;

use WpAuditReader\Abilities;
use WpAuditReader\Finding;
use WpAuditReader\Role;
use WpAuditReader\Settings;

/**
 * Reports what the agent needs to trust the plugin: its version, a hash of its own files (to compare with the value
 * published with the release), the role, the list of abilities and when the settings last changed.
 * The expected hash is known to the agent, never to the site; a mismatch means the results must not be trusted.
 */
final class SelfCheckService implements Service {

	public const CHANGED_OPTION = 'wpar_settings_changed';
	private const MAX_FILES     = 500;

	/**
	 * Plugin directory.
	 *
	 * @var string|null
	 */
	private $dir;

	/**
	 * Creates the service.
	 *
	 * @param string|null $dir Plugin directory; defaults to the installed one.
	 */
	public function __construct( ?string $dir = null ) {
		$this->dir = $dir;
	}

	/**
	 * {@inheritDoc}
	 */
	public function name(): string {
		return 'self-check';
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return 'Reports the plugin version, a tree hash and per-file SHA-256 of the plugin files (compare tree_hash with the one published with the GitHub Release; a mismatch means the plugin was modified and every result of this site is untrustworthy), the state of the audit_reader role and how many users have it, the abilities exposed and whether each is read-only, when the settings last changed and whether a plugin update is pending. Call it before every other tool.';
	}

	/**
	 * {@inheritDoc}
	 */
	public function input_schema(): array {
		return array(
			'type'                 => 'object',
			'properties'           => array(),
			'additionalProperties' => false,
		);
	}

	/**
	 * {@inheritDoc}
	 */
	public function data_schema(): string {
		return 'data/self-check.schema.json';
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param array<string,mixed> $input Unused.
	 */
	public function run( array $input ): array {
		unset( $input );
		$dir   = rtrim( $this->dir ?? WPAR_DIR, '/' );
		$files = self::hash_files( $dir );
		$lines = self::manifest( $files );

		$role  = Role::status();
		$users = count(
			get_users(
				array(
					'role'   => Role::NAME,
					'fields' => 'ID',
				)
			)
		);

		$abilities = array();
		$prefix    = Abilities::NAMESPACE_SLUG . '/';
		foreach ( wp_get_abilities() as $ability ) {
			if ( 0 === strpos( $ability->get_name(), $prefix ) ) {
				$meta        = $ability->get_meta();
				$abilities[] = array(
					'name'        => $ability->get_name(),
					'readonly'    => true === ( $meta['annotations']['readonly'] ?? null ),
					'destructive' => true === ( $meta['annotations']['destructive'] ?? null ),
					'idempotent'  => true === ( $meta['annotations']['idempotent'] ?? null ),
					'mcp_public'  => true === ( $meta['mcp']['public'] ?? null ),
				);
			}
		}

		$changed  = get_option( self::CHANGED_OPTION, null );
		$updates  = get_site_transient( 'update_plugins' );
		$basename = plugin_basename( WPAR_FILE );
		$update   = is_object( $updates ) && isset( $updates->response[ $basename ]->new_version ) ? (string) $updates->response[ $basename ]->new_version : null;

		$facts = array(
			'version'        => defined( 'WPAR_VERSION' ) ? WPAR_VERSION : '',
			'role'           => array_merge( $role, array( 'users' => $users ) ),
			'enabled'        => (bool) Settings::all()['enabled'],
			'changed_at'     => is_numeric( $changed ) ? gmdate( 'Y-m-d\TH:i:s\Z', (int) $changed ) : null,
			'abilities'      => $abilities,
			'expected_names' => Abilities::ability_names(),
			'update'         => $update,
		);

		$out = self::analyze( $facts );

		$out['data']['integrity'] = array(
			'tree_hash'  => hash( 'sha256', $lines ),
			'file_count' => count( $files ),
			'truncated'  => count( $files ) > self::MAX_FILES,
			'files'      => array_slice(
				array_map(
					static function ( string $path, string $hash ): array {
						return array(
							'path'   => $path,
							'sha256' => $hash,
						);
					},
					array_keys( $files ),
					array_values( $files )
				),
				0,
				self::MAX_FILES
			),
		);

		return array(
			'data'        => $out['data'],
			'findings'    => $out['findings'],
			'warnings'    => array(),
			'next_cursor' => null,
		);
	}

	/**
	 * SHA-256 of every file below a directory, keyed by path relative to it, sorted bytewise.
	 *
	 * @param string $dir Directory.
	 * @return array<string,string>
	 */
	public static function hash_files( string $dir ): array {
		$files = array();
		$root  = rtrim( $dir, '/' );

		if ( ! is_dir( $root ) ) {
			return $files;
		}

		$iterator = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $root, \FilesystemIterator::SKIP_DOTS ) );
		foreach ( $iterator as $file ) {
			if ( $file->isFile() ) {
				$hash = hash_file( 'sha256', $file->getPathname() );
				if ( false !== $hash ) {
					$files[ substr( $file->getPathname(), strlen( $root ) + 1 ) ] = $hash;
				}
			}
		}
		uksort( $files, 'strcmp' );

		return $files;
	}

	/**
	 * The manifest text, in the format of the release's checksums.txt: "sha256  path" per line.
	 *
	 * @param array<string,string> $files Path => hash.
	 */
	public static function manifest( array $files ): string {
		$text = '';
		foreach ( $files as $path => $hash ) {
			$text .= $hash . '  ' . $path . "\n";
		}

		return $text;
	}

	/**
	 * Turns facts into data (without integrity) and findings.
	 *
	 * @param array<string,mixed> $facts Facts.
	 * @return array{data:array<string,mixed>,findings:array<int,array<string,string>>}
	 */
	public static function analyze( array $facts ): array {
		$findings = array();

		if ( ! $facts['role']['minimal'] ) {
			$findings[] = Finding::make( 'self-check/role-not-minimal', Finding::CRITICAL, 'The audit_reader role is missing or holds capabilities beyond audit_reader_read', implode( ', ', $facts['role']['capabilities'] ) );
		}
		if ( 0 === (int) $facts['role']['users'] ) {
			$findings[] = Finding::make( 'self-check/no-audit-user', Finding::INFO, 'No user holds the audit_reader role', 'users 0' );
		}

		$seen = array();
		foreach ( $facts['abilities'] as $ability ) {
			$seen[] = $ability['name'];
			$slug   = Finding::slug( (string) $ability['name'] );

			if ( ! in_array( $ability['name'], $facts['expected_names'], true ) ) {
				$findings[] = Finding::make( 'self-check/unexpected-ability-' . $slug, Finding::CRITICAL, 'An ability outside the fixed list is registered under the plugin namespace', (string) $ability['name'] );
			}
			if ( ! $ability['readonly'] || $ability['destructive'] ) {
				$findings[] = Finding::make( 'self-check/ability-not-readonly-' . $slug, Finding::CRITICAL, 'An ability is not marked read-only', (string) $ability['name'] );
			}
		}
		foreach ( array_diff( $facts['expected_names'], $seen ) as $missing ) {
			$findings[] = Finding::make( 'self-check/ability-missing-' . Finding::slug( (string) $missing ), Finding::WARN, 'An expected ability is not registered', (string) $missing );
		}

		if ( is_string( $facts['update'] ) && '' !== $facts['update'] ) {
			$findings[] = Finding::make( 'self-check/update-available', Finding::INFO, 'A plugin update is pending', $facts['version'] . ' -> ' . $facts['update'] );
		}

		return array(
			'data'     => array(
				'plugin'    => array( 'version' => (string) $facts['version'] ),
				'role'      => array(
					'exists'       => (bool) $facts['role']['exists'],
					'minimal'      => (bool) $facts['role']['minimal'],
					'capabilities' => array_values( $facts['role']['capabilities'] ),
					'users'        => (int) $facts['role']['users'],
				),
				'settings'  => array(
					'enabled'    => (bool) $facts['enabled'],
					'changed_at' => $facts['changed_at'],
				),
				'abilities' => $facts['abilities'],
				'update'    => array(
					'available' => is_string( $facts['update'] ) && '' !== $facts['update'],
					'version'   => $facts['update'],
				),
			),
			'findings' => $findings,
		);
	}
}
