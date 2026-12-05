<?php
/**
 * End to end: a clean installation yields no critical finding; after a simulated compromise every injected artifact is found.
 *
 * Payloads are harmless on purpose, see the comments below.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Abilities;
use WpAuditReader\AccessGuard;
use WpAuditReader\Finding;
use WpAuditReader\Role;
use WpAuditReader\SafeFs;
use WpAuditReader\Services\ContentScanService;
use WpAuditReader\Services\CoreIntegrityService;
use WpAuditReader\Services\PluginIntegrityService;
use WpAuditReader\Services\SuspiciousFilesService;
use WpAuditReader\Settings;

/**
 * Infected installation test.
 */
final class InfectedInstallTest extends WP_UnitTestCase {

	/**
	 * Files created or changed by the test, restored afterwards: path => original content or null.
	 *
	 * @var array<string,string|null>
	 */
	private $touched = array();

	/**
	 * Directories created by the test.
	 *
	 * @var string[]
	 */
	private $dirs = array();

	/**
	 * Server variables restored after each test.
	 *
	 * @var array<string,mixed>
	 */
	private $server;

	/**
	 * Prepares access over HTTPS, offline.
	 */
	public function set_up(): void {
		parent::set_up();
		Role::register();
		AccessGuard::reset();
		$this->server = $_SERVER;

		$_SERVER['HTTPS']       = 'on';
		$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
		update_option( Settings::OPTION, array( 'enabled' => true ) );
		add_filter(
			'pre_http_request',
			static function () {
				return new WP_Error( 'offline', 'Offline in tests.' );
			}
		);
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
	}

	/**
	 * Restores every file the test touched.
	 */
	public function tear_down(): void {
		foreach ( array_reverse( $this->touched, true ) as $path => $original ) {
			if ( null === $original ) {
				if ( file_exists( $path ) ) {
					unlink( $path );
				}
			} else {
				file_put_contents( $path, $original );
			}
		}
		foreach ( array_reverse( $this->dirs ) as $dir ) {
			if ( is_dir( $dir ) ) {
				rmdir( $dir );
			}
		}
		$_SERVER = $this->server;
		AccessGuard::reset();
		parent::tear_down();
	}

	/**
	 * Writes a file, remembering how to undo it.
	 *
	 * @param string $path    Absolute path.
	 * @param string $content Content.
	 */
	private function write( string $path, string $content ): void {
		$this->touched[ $path ] = file_exists( $path ) ? (string) file_get_contents( $path ) : null;
		file_put_contents( $path, $content );
	}

	/**
	 * Creates a directory, remembering to remove it.
	 *
	 * @param string $path Absolute path.
	 */
	private function make_dir( string $path ): void {
		if ( ! is_dir( $path ) ) {
			mkdir( $path, 0777, true );
			$this->dirs[] = $path;
		}
	}

	/**
	 * Official checksums as of now: the current core files stand in for the API response.
	 *
	 * @return array<string,string>
	 */
	private function core_checksums(): array {
		$sums = array();
		foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
			$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( ABSPATH . $dir, FilesystemIterator::SKIP_DOTS ) );
			foreach ( $iterator as $file ) {
				$sums[ $dir . '/' . substr( $file->getPathname(), strlen( ABSPATH . $dir ) + 1 ) ] = md5_file( $file->getPathname() );
			}
		}
		foreach ( (array) glob( ABSPATH . '*' ) as $file ) {
			if ( is_file( $file ) && 'wp-config.php' !== basename( $file ) ) {
				$sums[ basename( $file ) ] = md5_file( $file );
			}
		}

		return $sums;
	}

	/**
	 * Runs every service through its ability to completion and collects the findings.
	 *
	 * @param array<string,array<string,string>> $core_sums Checksums used for the core service.
	 * @return array<string,string> finding_key => severity.
	 */
	private function scan_all( array $core_sums ): array {
		$sums     = $core_sums;
		$services = array(
			new CoreIntegrityService(
				new SafeFs( ABSPATH ),
				static function () use ( $sums ) {
					return $sums;
				}
			),
			new PluginIntegrityService(
				null,
				static function () {
					return null;
				}
			),
			new SuspiciousFilesService(),
			new ContentScanService(),
		);

		$findings = array();
		foreach ( $services as $service ) {
			$cursor = null;
			$calls  = 0;
			do {
				$input = null === $cursor ? array( 'batch' => 400 ) : array(
					'batch'  => 400,
					'cursor' => $cursor,
				);
				$out   = $service->run( $input );
				foreach ( $out['findings'] as $finding ) {
					$findings[ $finding['finding_key'] ] = $finding['severity_hint'];
				}
				$cursor = $out['next_cursor'];
				++$calls;
			} while ( null !== $cursor && $calls < 400 );
		}

		return $findings;
	}

	/**
	 * Builds an element.
	 *
	 * @param string               $tag   Tag name.
	 * @param array<string,string> $attrs Attributes.
	 * @param string               $inner Inner markup.
	 */
	private function el( string $tag, array $attrs, string $inner = '' ): string {
		$attr = '';
		foreach ( $attrs as $name => $value ) {
			$attr .= sprintf( ' %s="%s"', $name, $value );
		}

		return sprintf( '<%1$s%2$s>%3$s</%1$s>', $tag, $attr, $inner );
	}

	/**
	 * Clean first, then infected: every injected artifact is found.
	 */
	public function test_clean_then_infected(): void {
		$sums = $this->core_checksums();

		$clean    = $this->scan_all( $sums );
		$critical = array_keys(
			array_filter(
				$clean,
				static function ( string $severity ): bool {
					return 'critical' === $severity;
				}
			)
		);
		$this->assertSame( array(), $critical, 'A clean installation must have no critical finding' );

		// 1. Spam link and hidden frame in content.
		$hidden = $this->el( 'div', array( 'style' => 'position:absolute;left:-9999px' ), $this->el( 'iframe', array( 'src' => 'https://tracker.invalid-example.net/x' ) ) );
		$spam   = self::factory()->post->create( array( 'post_content' => $this->el( 'a', array( 'href' => 'https://casinotest2.com/' ), 'best offers' ) ) );
		$frame  = self::factory()->post->create( array( 'post_content' => 'Hello ' . $hidden ) );

		// 2. PHP file dropped into uploads. The content is harmless: wp-content is a bind mount of the host disk, where real malware strings would be quarantined by antivirus; strong code patterns are covered by unit tests in a temporary directory.
		$uploads = WP_CONTENT_DIR . '/uploads';
		$this->make_dir( $uploads );
		$this->write( $uploads . '/cache-1a2b3c4d5e.php', '<?php // dropped file' );

		// 3. Modified core file and an added one.
		$version = ABSPATH . 'wp-includes/version.php';
		$this->write( $version, (string) file_get_contents( $version ) . "\n// tampered\n" );
		$this->write( ABSPATH . 'wp-includes/class-extra-loader.php', '<?php // added by an attacker' );

		// 4. Plugin without a WordPress.org record that evaluates a variable.
		$plugin = WP_PLUGIN_DIR . '/rogue-plugin';
		$this->make_dir( $plugin );
		$this->write( $plugin . '/rogue-plugin.php', "<?php\n/**\n * Plugin Name: Rogue Plugin\n * Version: 1.0\n */\n" . 'eval( $payload );' . "\n" );

		// get_plugins() caches within a request; a real compromise happens between requests.
		wp_cache_delete( 'plugins', 'plugins' );

		$infected = $this->scan_all( $sums );

		$expected = array(
			"content/spam-link-post-$spam"           => 'warn',
			"content/hidden-content-post-$frame"     => 'critical',
			'files/php-in-uploads-' . Finding::slug( 'wp-content/uploads/cache-1a2b3c4d5e.php' ) => 'critical',
			'core/modified-' . Finding::slug( 'wp-includes/version.php' ) => 'critical',
			'core/extra-' . Finding::slug( 'wp-includes/class-extra-loader.php' ) => 'critical',
			'files/eval-call-' . Finding::slug( 'wp-content/plugins/rogue-plugin/rogue-plugin.php' ) . '-l6' => 'warn',
			'plugins/unverified-plugin-rogue-plugin' => 'info',
		);

		foreach ( $expected as $key => $severity ) {
			$this->assertArrayHasKey( $key, $infected, "Missed: $key" );
			$this->assertSame( $severity, $infected[ $key ], $key );
		}

		// 5. Through the ability layer the same infection is reported and nothing leaks.
		AccessGuard::reset();
		$user_id = self::factory()->user->create( array( 'role' => Role::NAME ) );
		wp_set_current_user( $user_id );
		AccessGuard::remember_app_password_user( get_user_by( 'id', $user_id ) );
		$ability = wp_get_ability( 'wp-audit-reader/suspicious-files' );
		$json    = '';
		$cursor  = null;
		$calls   = 0;
		do {
			$output = $ability->execute(
				null === $cursor ? array( 'batch' => 1000 ) : array(
					'batch'  => 1000,
					'cursor' => $cursor,
				)
			);
			$this->assertNotWPError( $output );
			$json  .= (string) wp_json_encode( $output );
			$cursor = $output['next_cursor'];
			++$calls;
		} while ( null !== $cursor && $calls < 100 );

		$this->assertStringContainsString( 'cache-1a2b3c4d5e.php', $json );
		$this->assertStringNotContainsString( '$payload', $json );
	}
}
