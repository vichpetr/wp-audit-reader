<?php
/**
 * Inventory of plugins, must-use plugins, drop-ins and themes with risk flags.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Services;

use WpAuditReader\Cursor;
use WpAuditReader\Finding;
use WpAuditReader\Vulnerabilities\Source;
use WpAuditReader\Vulnerabilities\Vulnerabilities;

/**
 * Lists everything installed and, for items on WordPress.org, adds last update, installs and compatibility.
 * A network failure yields "cannot verify", never an error.
 */
final class PluginsThemesService implements Service {

	private const DEFAULT_BATCH = 5;
	private const MAX_BATCH     = 25;

	/**
	 * Returns WordPress.org data: array when found, null when not hosted there, false when unknown.
	 *
	 * @var callable|null
	 */
	private $directory;

	/**
	 * Vulnerability source; null means the configured one, if any.
	 *
	 * @var Source|null
	 */
	private $vulnerabilities;

	/**
	 * Creates the service.
	 *
	 * @param callable|null $directory       Directory lookup (type, slug); defaults to the cached WordPress.org API.
	 * @param Source|null   $vulnerabilities Vulnerability source; defaults to the configured one.
	 */
	public function __construct( ?callable $directory = null, ?Source $vulnerabilities = null ) {
		$this->directory       = $directory;
		$this->vulnerabilities = $vulnerabilities;
	}

	/**
	 * {@inheritDoc}
	 */
	public function name(): string {
		return 'plugins-themes';
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return 'Inventory of plugins, must-use plugins, drop-ins and themes: version, activation, author, last file change, available update, and for WordPress.org items the last update, active installs and tested-up-to version. With a WPScan key set by the administrator, also known vulnerabilities of the installed version (only slug and version are sent). Findings: known vulnerability, not on WordPress.org, closed or removed, not updated for two years, incompatible with the running WordPress, inactive but installed, update pending with auto-updates off, too many themes. Network errors become "cannot verify". Runs a few items per call: call again with next_cursor while truncated is true.';
	}

	/**
	 * {@inheritDoc}
	 */
	public function input_schema(): array {
		return array(
			'type'                 => 'object',
			'properties'           => array(
				'cursor' => array( 'type' => 'string' ),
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
		return 'data/plugins-themes.schema.json';
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param array<string,mixed> $input Input.
	 */
	public function run( array $input ): array {
		$limit   = min( self::MAX_BATCH, max( 1, (int) ( $input['batch'] ?? self::DEFAULT_BATCH ) ) );
		$decoded = isset( $input['cursor'] ) ? Cursor::decode( (string) $input['cursor'] ) : null;
		$offset  = null !== $decoded && 1 === preg_match( '~^\d{1,6}$~', $decoded ) ? (int) $decoded : 0;

		$inventory = $this->inventory();
		$slice     = array_slice( $inventory, $offset, $limit );
		$source    = $this->vulnerabilities ?? Vulnerabilities::configured();

		foreach ( $slice as $index => $item ) {
			$listed                             = in_array( $item['type'], array( 'plugin', 'theme' ), true );
			$slice[ $index ]['directory']       = $listed ? $this->lookup( $item['type'], $item['slug'] ) : null;
			$slice[ $index ]['vulnerabilities'] = $listed && null !== $source ? $source->lookup( $item['type'], $item['slug'], $item['version'] ) : null;
		}

		$result = self::analyze(
			$slice,
			get_bloginfo( 'version' ),
			time(),
			array(
				'total_inactive_themes' => count(
					array_filter(
						$inventory,
						static function ( array $item ): bool {
							return 'theme' === $item['type'] && ! $item['active'];
						}
					)
				),
				'first_page'            => 0 === $offset,
			)
		);

		$next = $offset + $limit;

		return array(
			'data'        => array_merge( array( 'total' => count( $inventory ) ), $result['data'] ),
			'findings'    => $result['findings'],
			'warnings'    => array(),
			'next_cursor' => $next < count( $inventory ) ? Cursor::encode( (string) $next ) : null,
		);
	}

	/**
	 * Installed items from the site.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	private function inventory(): array {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';

		$items     = array();
		$active    = (array) get_option( 'active_plugins', array() );
		$network   = is_multisite() ? array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) : array();
		$updates   = get_site_transient( 'update_plugins' );
		$auto      = (array) get_site_option( 'auto_update_plugins', array() );
		$auto_thm  = (array) get_site_option( 'auto_update_themes', array() );
		$themes_up = get_site_transient( 'update_themes' );

		foreach ( get_plugins() as $file => $data ) {
			$slug    = '.' === dirname( $file ) ? basename( $file, '.php' ) : dirname( $file );
			$update  = is_object( $updates ) && isset( $updates->response[ $file ]->new_version ) ? (string) $updates->response[ $file ]->new_version : null;
			$items[] = $this->item( 'plugin', $slug, $data['Name'], $data['Version'], in_array( $file, $active, true ) || in_array( $file, $network, true ), $data['Author'], $data['PluginURI'], WP_PLUGIN_DIR . '/' . $file, $update, in_array( $file, $auto, true ) );
		}
		foreach ( get_mu_plugins() as $file => $data ) {
			$items[] = $this->item( 'mu-plugin', basename( $file, '.php' ), $data['Name'], $data['Version'], true, $data['Author'], $data['PluginURI'], WPMU_PLUGIN_DIR . '/' . $file, null, false );
		}
		foreach ( get_dropins() as $file => $data ) {
			$items[] = $this->item( 'drop-in', basename( $file, '.php' ), $data['Name'] ? $data['Name'] : $file, '', true, '', '', WP_CONTENT_DIR . '/' . $file, null, false );
		}
		foreach ( wp_get_themes() as $slug => $theme ) {
			$update  = is_object( $themes_up ) && isset( $themes_up->response[ $slug ]['new_version'] ) ? (string) $themes_up->response[ $slug ]['new_version'] : null;
			$items[] = $this->item( 'theme', (string) $slug, (string) $theme->get( 'Name' ), (string) $theme->get( 'Version' ), get_stylesheet() === $slug || get_template() === $slug, (string) $theme->get( 'Author' ), (string) $theme->get( 'ThemeURI' ), $theme->get_stylesheet_directory() . '/style.css', $update, in_array( $slug, $auto_thm, true ) );
		}

		return $items;
	}

	/**
	 * Builds one inventory entry.
	 *
	 * @param string      $type     Item type.
	 * @param string      $slug     Slug.
	 * @param string      $name     Name.
	 * @param string      $version  Version.
	 * @param bool        $active   Whether active.
	 * @param string      $author   Author.
	 * @param string      $uri      Item URL.
	 * @param string      $file     Main file for the modification time.
	 * @param string|null $update   Available version.
	 * @param bool        $auto     Whether auto-updates are on.
	 * @return array<string,mixed>
	 */
	private function item( string $type, string $slug, string $name, string $version, bool $active, string $author, string $uri, string $file, ?string $update, bool $auto ): array {
		$mtime = file_exists( $file ) ? (int) filemtime( $file ) : 0;

		return array(
			'type'        => $type,
			'slug'        => $slug,
			'name'        => wp_strip_all_tags( $name ),
			'version'     => $version,
			'active'      => $active,
			'author'      => wp_strip_all_tags( $author ),
			'uri'         => $uri,
			'modified'    => 0 === $mtime ? null : gmdate( 'Y-m-d\TH:i:s\Z', $mtime ),
			'update'      => $update,
			'auto_update' => $auto,
			'directory'   => null,
		);
	}

	/**
	 * Directory data through the provider or the cached WordPress.org API.
	 *
	 * @param string $type Plugin or theme.
	 * @param string $slug Slug.
	 * @return array<string,mixed>|false|null
	 */
	private function lookup( string $type, string $slug ) {
		return null !== $this->directory ? call_user_func( $this->directory, $type, $slug ) : self::fetch( $type, $slug );
	}

	/**
	 * WordPress.org lookup cached for 12 hours.
	 *
	 * @param string $type Plugin or theme.
	 * @param string $slug Slug.
	 * @return array<string,mixed>|false|null
	 */
	private static function fetch( string $type, string $slug ) {
		$key    = 'wpar_dir_' . md5( $type . '|' . $slug );
		$cached = get_transient( $key );
		if ( is_array( $cached ) && array_key_exists( 'status', $cached ) ) {
			return 'not_found' === $cached['status'] ? null : $cached['data'];
		}

		// A REST request does not load these; plugins_api() and themes_api() live in different files.
		require_once ABSPATH . 'wp-admin/includes/plugin-install.php';
		require_once ABSPATH . 'wp-admin/includes/theme.php';

		$fields = array(
			'last_updated'    => true,
			'active_installs' => true,
			'tested'          => true,
			'requires_php'    => true,
		);
		$result = 'plugin' === $type
			? plugins_api(
				'plugin_information',
				array(
					'slug'   => $slug,
					'fields' => $fields,
				)
			)
			: themes_api(
				'theme_information',
				array(
					'slug'   => $slug,
					'fields' => $fields,
				)
			);

		if ( is_wp_error( $result ) ) {
			$message = strtolower( $result->get_error_message() );
			if ( false !== strpos( $message, 'closed' ) ) {
				$data = array(
					'closed'          => true,
					'last_updated'    => null,
					'active_installs' => null,
					'tested'          => null,
				);
			} elseif ( false !== strpos( $message, 'not found' ) || false !== strpos( $message, 'could not be found' ) ) {
				set_transient(
					$key,
					array(
						'status' => 'not_found',
						'data'   => null,
					),
					HOUR_IN_SECONDS
				);
				return null;
			} else {
				return false;
			}
		} else {
			$object = (object) $result;
			$data   = array(
				'closed'          => false,
				'last_updated'    => isset( $object->last_updated ) ? (string) $object->last_updated : null,
				'active_installs' => isset( $object->active_installs ) ? (int) $object->active_installs : null,
				'tested'          => isset( $object->tested ) ? (string) $object->tested : null,
			);
		}

		set_transient(
			$key,
			array(
				'status' => 'found',
				'data'   => $data,
			),
			12 * HOUR_IN_SECONDS
		);

		return $data;
	}

	/**
	 * Turns inventory entries with directory data into output and findings.
	 *
	 * @param array<int,array<string,mixed>> $items      Entries for this page.
	 * @param string                         $wp_version Running WordPress version.
	 * @param int                            $now        Unix time.
	 * @param array<string,mixed>            $context    total_inactive_themes and first_page.
	 * @return array{data:array<string,mixed>,findings:array<int,array<string,string>>}
	 */
	public static function analyze( array $items, string $wp_version, int $now, array $context ): array {
		$findings   = array();
		$rows       = array();
		$vuln_blind = false;

		foreach ( $items as $item ) {
			$type = (string) $item['type'];
			$slug = Finding::slug( (string) $item['slug'] );
			$kind = 'theme' === $type ? 'themes' : 'plugins';
			$dir  = $item['directory'];

			if ( ! $item['active'] && in_array( $type, array( 'plugin', 'theme' ), true ) && 'theme' !== $type ) {
				$findings[] = Finding::make( "plugins/inactive-$slug", Finding::INFO, 'Plugin is installed but inactive', (string) $item['name'], array( 'id' => $type . ':' . $item['slug'] ) );
			}

			$status = 'n/a';
			if ( in_array( $type, array( 'plugin', 'theme' ), true ) ) {
				if ( false === $dir ) {
					$status     = 'unknown';
					$findings[] = Finding::make( "$kind/cannot-verify-$slug", Finding::INFO, ucfirst( $type ) . ' could not be checked against WordPress.org', (string) $item['slug'], array( 'id' => $type . ':' . $item['slug'] ) );
				} elseif ( null === $dir ) {
					$status     = 'not_found';
					$findings[] = Finding::make( "$kind/not-on-wporg-$slug", Finding::INFO, ucfirst( $type ) . ' is not on WordPress.org (premium or custom)', (string) $item['slug'], array( 'id' => $type . ':' . $item['slug'] ) );
				} elseif ( ! empty( $dir['closed'] ) ) {
					$status     = 'closed';
					$findings[] = Finding::make( "$kind/closed-$slug", Finding::CRITICAL, ucfirst( $type ) . ' was closed or removed from WordPress.org', (string) $item['slug'], array( 'id' => $type . ':' . $item['slug'] ) );
				} else {
					$status = 'found';
					$stale  = is_string( $dir['last_updated'] ) ? (int) strtotime( $dir['last_updated'] ) : 0;
					if ( 0 < $stale && $stale < $now - 2 * 365 * 86400 ) {
						$findings[] = Finding::make( "$kind/stale-$slug", Finding::WARN, ucfirst( $type ) . ' has not been updated for over two years', 'last updated ' . gmdate( 'Y-m-d', $stale ), array( 'id' => $type . ':' . $item['slug'] ) );
					}
					if ( is_string( $dir['tested'] ) && '' !== $dir['tested'] && self::lag( $wp_version, $dir['tested'] ) >= 3 ) {
						$findings[] = Finding::make( "$kind/incompatible-$slug", Finding::WARN, ucfirst( $type ) . ' is not tested with the running WordPress', 'tested up to ' . $dir['tested'], array( 'id' => $type . ':' . $item['slug'] ) );
					}
				}
			}

			if ( is_string( $item['update'] ) && '' !== $item['update'] ) {
				$findings[] = Finding::make( "$kind/update-available-$slug", Finding::WARN, 'Update available', (string) $item['version'] . ' -> ' . $item['update'], array( 'id' => $type . ':' . $item['slug'] ) );
				if ( ! $item['auto_update'] ) {
					$findings[] = Finding::make( "$kind/auto-update-off-$slug", Finding::INFO, 'Automatic updates are off while an update is pending', (string) $item['slug'], array( 'id' => $type . ':' . $item['slug'] ) );
				}
			}

			$vulnerable = $item['vulnerabilities'] ?? null;
			$vuln_state = 'n/a';
			$vuln_items = array();
			if ( in_array( $type, array( 'plugin', 'theme' ), true ) ) {
				if ( null === $vulnerable ) {
					$vuln_state = 'not_configured';
				} elseif ( false === $vulnerable ) {
					$vuln_state = 'unknown';
					$vuln_blind = true;
				} elseif ( array() === $vulnerable ) {
					$vuln_state = 'none';
				} else {
					$vuln_state = 'known';
					$vuln_items = array_values( $vulnerable );
					$fixed      = array_filter( array_column( $vuln_items, 'fixed_in' ) );
					$findings[] = Finding::make(
						"$kind/vulnerable-$slug",
						Finding::CRITICAL,
						'Known vulnerabilities affect the installed version',
						count( $vuln_items ) . ' known: ' . implode( ', ', array_column( $vuln_items, 'id' ) ) . ( array() === $fixed ? '; no fix released' : '; fixed in ' . implode( ', ', array_unique( $fixed ) ) ),
						array( 'id' => $type . ':' . $item['slug'] )
					);
				}
			}

			$rows[] = array(
				'type'            => $type,
				'slug'            => (string) $item['slug'],
				'name'            => (string) $item['name'],
				'version'         => (string) $item['version'],
				'active'          => (bool) $item['active'],
				'author'          => (string) $item['author'],
				'uri'             => (string) $item['uri'],
				'modified'        => $item['modified'],
				'update'          => $item['update'],
				'auto_update'     => (bool) $item['auto_update'],
				'vulnerabilities' => array(
					'status' => $vuln_state,
					'items'  => $vuln_items,
				),
				'wporg'           => array(
					'status'          => $status,
					'last_updated'    => is_array( $dir ) ? $dir['last_updated'] : null,
					'active_installs' => is_array( $dir ) ? $dir['active_installs'] : null,
					'tested'          => is_array( $dir ) ? $dir['tested'] : null,
				),
			);
		}

		if ( $vuln_blind ) {
			$findings[] = Finding::make( 'plugins/vulnerability-source-unavailable', Finding::INFO, 'The vulnerability source could not be reached for some items', 'the answer was not available; it is retried later' );
		}

		if ( ! empty( $context['first_page'] ) && (int) $context['total_inactive_themes'] > 3 ) {
			$findings[] = Finding::make( 'themes/too-many-themes', Finding::INFO, 'Many unused themes are installed', $context['total_inactive_themes'] . ' inactive themes' );
		}

		return array(
			'data'     => array( 'items' => $rows ),
			'findings' => $findings,
		);
	}

	/**
	 * How many minor releases the tested version lags behind the running one (WordPress 6.9 and 7.0 count as consecutive).
	 *
	 * @param string $running Running version.
	 * @param string $tested  Tested-up-to version.
	 */
	private static function lag( string $running, string $tested ): int {
		$to_index = static function ( string $version ): int {
			$parts = explode( '.', (string) preg_replace( '/-.*$/', '', $version ) );

			return (int) $parts[0] * 10 + (int) ( $parts[1] ?? 0 );
		};

		return $to_index( $running ) - $to_index( $tested );
	}
}
