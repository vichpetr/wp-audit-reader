<?php
/**
 * Security relevant configuration.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Services;

use WpAuditReader\Finding;
use WpAuditReader\SafeFs;

/**
 * Reports configuration files, permissions, exposed leftovers, REST and XML-RPC state, selected Site Health tests,
 * consent managers and external scripts. Reads only; Site Health runs a fixed list of side-effect free direct tests.
 */
final class ConfigurationService implements Service {

	/**
	 * Direct Site Health tests that only read local state.
	 */
	private const HEALTH_TESTS = array( 'wordpress_version', 'plugin_version', 'theme_version', 'php_version', 'php_extensions', 'php_sessions', 'sql_server', 'utf8mb4_support', 'is_in_debug_mode', 'file_uploads' );

	private const CONSENT = array( 'complianz-gdpr', 'cookie-law-info', 'cookiebot', 'cookie-notice', 'real-cookie-banner', 'borlabs-cookie', 'iubenda-cookie-law-solution', 'gdpr-cookie-compliance' );

	private const LEFTOVER = '#(?:\.(?:sql|zip|tar|tgz|gz|bak|old|orig|save|swp)$|~$|^(?:debug\.log|error_log|\.env|phpinfo\.php|info\.php)$|^wp-config\.php\.|^wp-config\.[^.]+\.php$)#i';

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
		return 'configuration';
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return 'Returns the redacted beginning of .htaccess and robots.txt, permissions of wp-config.php and uploads (numbers only), whether readme.html, license.txt, .git, backups or debug files are exposed, registered REST namespaces, XML-RPC state, results of selected read-only Site Health tests, active cookie consent managers and external scripts registered by WordPress. Never returns wp-config.php content.';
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
		return 'data/configuration.schema.json';
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param array<string,mixed> $input Unused.
	 */
	public function run( array $input ): array {
		unset( $input );
		$result = self::analyze( $this->collect() );

		return array(
			'data'        => $result['data'],
			'findings'    => $result['findings'],
			'warnings'    => array(),
			'next_cursor' => null,
		);
	}

	/**
	 * Gathers facts from the site.
	 *
	 * @return array<string,mixed>
	 */
	private function collect(): array {
		$fs      = $this->fs ?? new SafeFs( ABSPATH );
		$content = trim( str_replace( rtrim( (string) realpath( ABSPATH ), '/' ), '', (string) realpath( WP_CONTENT_DIR ) ), '/' );

		$present = static function ( string $path ) use ( $fs ): bool {
			return SafeFs::OK === $fs->inspect( $path )['status'];
		};

		$leftovers = array();
		foreach ( array( '', $content ) as $dir ) {
			foreach ( $fs->list_directory( $dir )['files'] as $meta ) {
				if ( 1 === preg_match( self::LEFTOVER, basename( (string) $meta['path'] ) ) ) {
					$leftovers[] = (string) $meta['path'];
				}
			}
		}

		$scripts = array();
		$host    = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		foreach ( wp_scripts()->registered as $handle => $script ) {
			$src = is_string( $script->src ) ? $script->src : '';
			if ( 1 === preg_match( '~^(?:https?:)?//([^/]+)~i', $src, $match ) && strtolower( $match[1] ) !== strtolower( $host ) ) {
				$scripts[] = array(
					'handle' => (string) $handle,
					'host'   => strtolower( $match[1] ),
				);
			}
		}

		$consent = array();
		foreach ( (array) get_option( 'active_plugins', array() ) as $file ) {
			if ( in_array( dirname( (string) $file ), self::CONSENT, true ) ) {
				$consent[] = dirname( (string) $file );
			}
		}

		return array(
			'htaccess'    => $fs->read_excerpt( '.htaccess', 4096 ),
			'robots'      => $fs->read_excerpt( 'robots.txt', 4096 ),
			'wp_config'   => $fs->inspect( 'wp-config.php' ),
			'uploads'     => $fs->inspect( $content . '/uploads' ),
			'readme_html' => $present( 'readme.html' ),
			'license_txt' => $present( 'license.txt' ),
			'git'         => $present( '.git' ),
			'leftovers'   => $leftovers,
			'rest'        => array_values( rest_get_server()->get_namespaces() ),
			'xmlrpc'      => (bool) apply_filters( 'xmlrpc_enabled', true ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook.
			'health'      => $this->health(),
			'consent'     => $consent,
			'scripts'     => $scripts,
		);
	}

	/**
	 * Runs the whitelisted direct Site Health tests.
	 *
	 * @return array<int,array{test:string,status:string,label:string}>
	 */
	private function health(): array {
		// A REST request does not load the administration includes the Site Health tests rely on.
		foreach ( array( 'file', 'misc', 'plugin', 'theme', 'update' ) as $include ) {
			require_once ABSPATH . 'wp-admin/includes/' . $include . '.php';
		}
		if ( ! class_exists( 'WP_Site_Health' ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-site-health.php';
		}

		$instance = \WP_Site_Health::get_instance();
		$out      = array();

		if ( null === $instance ) {
			return $out;
		}

		foreach ( self::HEALTH_TESTS as $test ) {
			$method = 'get_test_' . $test;
			if ( ! method_exists( $instance, $method ) ) {
				continue;
			}
			$result = $instance->$method();
			if ( is_array( $result ) && isset( $result['status'], $result['label'] ) ) {
				$out[] = array(
					'test'   => $test,
					'status' => (string) $result['status'],
					'label'  => wp_strip_all_tags( (string) $result['label'] ),
				);
			}
		}

		return $out;
	}

	/**
	 * Turns facts into data and findings.
	 *
	 * @param array<string,mixed> $facts Facts.
	 * @return array{data:array<string,mixed>,findings:array<int,array<string,string>>}
	 */
	public static function analyze( array $facts ): array {
		$findings = array();

		if ( ! empty( $facts['readme_html'] ) ) {
			$findings[] = Finding::make( 'config/readme-html-present', Finding::INFO, 'readme.html reveals the WordPress version', 'readme.html', array( 'path' => 'readme.html' ) );
		}
		if ( ! empty( $facts['license_txt'] ) ) {
			$findings[] = Finding::make( 'config/license-txt-present', Finding::INFO, 'license.txt is publicly reachable', 'license.txt', array( 'path' => 'license.txt' ) );
		}
		if ( ! empty( $facts['git'] ) ) {
			$findings[] = Finding::make( 'config/git-directory-exposed', Finding::CRITICAL, 'A .git directory is inside the web root', '.git', array( 'path' => '.git' ) );
		}
		foreach ( $facts['leftovers'] as $path ) {
			$critical   = 1 === preg_match( '~(?:\.sql|\.env|wp-config\.[^/]*)$~i', (string) $path );
			$findings[] = Finding::make( 'config/leftover-' . Finding::slug( (string) $path ), $critical ? Finding::CRITICAL : Finding::WARN, 'Backup, debug or configuration leftover in a public folder', (string) $path, array( 'path' => (string) $path ) );
		}

		foreach ( array(
			'wp_config' => 'wp-config.php',
			'uploads'   => 'uploads',
		) as $key => $label ) {
			$perms = (string) ( $facts[ $key ]['perms'] ?? '' );
			if ( '' !== $perms && ( octdec( $perms ) & 0002 ) ) {
				$findings[] = Finding::make( 'config/' . $label . '-world-writable', Finding::WARN, $label . ' is writable by everyone', 'permissions ' . $perms );
			} elseif ( 'wp_config' === $key && '' !== $perms && ( octdec( $perms ) & 0004 ) && 0 !== ( octdec( $perms ) & 0020 ) ) {
				$findings[] = Finding::make( 'config/wp-config-group-writable', Finding::WARN, 'wp-config.php is writable by its group', 'permissions ' . $perms );
			}
		}

		if ( $facts['xmlrpc'] ) {
			$findings[] = Finding::make( 'config/xmlrpc-enabled', Finding::INFO, 'XML-RPC is enabled', 'xmlrpc_enabled=true' );
		}

		foreach ( $facts['health'] as $test ) {
			if ( 'good' !== $test['status'] ) {
				$findings[] = Finding::make( 'config/site-health-' . Finding::slug( $test['test'] ), 'critical' === $test['status'] ? Finding::WARN : Finding::INFO, 'Site Health: ' . $test['label'], $test['status'] );
			}
		}

		return array(
			'data'     => array(
				'files'            => array(
					'htaccess'    => self::excerpt( $facts['htaccess'] ),
					'robots'      => self::excerpt( $facts['robots'] ),
					'wp_config'   => array( 'perms' => $facts['wp_config']['perms'] ?? null ),
					'uploads'     => array( 'perms' => $facts['uploads']['perms'] ?? null ),
					'readme_html' => (bool) $facts['readme_html'],
					'license_txt' => (bool) $facts['license_txt'],
					'git'         => (bool) $facts['git'],
					'leftovers'   => array_values( $facts['leftovers'] ),
				),
				'rest'             => array( 'namespaces' => $facts['rest'] ),
				'xmlrpc'           => (bool) $facts['xmlrpc'],
				'site_health'      => $facts['health'],
				'consent_managers' => $facts['consent'],
				'external_scripts' => $facts['scripts'],
			),
			'findings' => $findings,
		);
	}

	/**
	 * Shapes a file excerpt for output.
	 *
	 * @param array<string,mixed> $excerpt Result of SafeFs::read_excerpt().
	 * @return array{exists:bool,text:?string,truncated:bool}
	 */
	private static function excerpt( array $excerpt ): array {
		$exists = SafeFs::OK === $excerpt['status'];

		return array(
			'exists'    => $exists,
			'text'      => $exists ? (string) $excerpt['text'] : null,
			'truncated' => $exists && ! empty( $excerpt['truncated'] ),
		);
	}
}
