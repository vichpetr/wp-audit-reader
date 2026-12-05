<?php
/**
 * Tests for the suspicious files service on a fake tree. Payloads are assembled at runtime.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Finding;
use WpAuditReader\PatternSet;
use WpAuditReader\SafeFs;
use WpAuditReader\Services\SuspiciousFilesService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * SuspiciousFilesService tests.
 */
final class SuspiciousFilesServiceTest extends TestCase {

	use SchemaAssertions;

	private const NOW = 1800000000;

	/**
	 * Fake root.
	 *
	 * @var string
	 */
	private $root;

	/**
	 * Builds a clean fake site.
	 */
	protected function setUp(): void {
		$this->root = sys_get_temp_dir() . '/wpar-sus-' . bin2hex( random_bytes( 6 ) );
		foreach ( array( 'wp-content/uploads/2026/11', 'wp-content/plugins/demo', 'wp-content/themes/t' ) as $dir ) {
			mkdir( $this->root . '/' . $dir, 0777, true );
		}
		$this->put( 'index.php', '<?php // front' );
		$this->put( 'wp-content/index.php', '<?php // Silence is golden.' );
		$this->put( 'wp-content/uploads/index.php', '<?php // Silence is golden.' );
		$this->put( 'wp-content/uploads/2026/11/photo.jpg', 'jpegdata' );
		$this->put( 'wp-content/plugins/demo/demo.php', '<?php function demo() { return 1; }' );
		$this->put( 'wp-content/themes/t/functions.php', '<?php // theme' );
		$this->old( array( 'index.php', 'wp-content/index.php', 'wp-content/uploads/index.php', 'wp-content/uploads/2026/11/photo.jpg', 'wp-content/plugins/demo/demo.php', 'wp-content/themes/t/functions.php' ) );
	}

	/**
	 * Removes the tree.
	 */
	protected function tearDown(): void {
		$this->remove( $this->root );
	}

	/**
	 * Writes a file.
	 *
	 * @param string $path    Relative path.
	 * @param string $content Content.
	 */
	private function put( string $path, string $content ): void {
		file_put_contents( $this->root . '/' . $path, $content );
	}

	/**
	 * Marks files as old.
	 *
	 * @param string[] $paths Paths.
	 */
	private function old( array $paths ): void {
		foreach ( $paths as $path ) {
			touch( $this->root . '/' . $path, self::NOW - 400 * 86400 );
		}
	}

	/**
	 * Recursive delete.
	 *
	 * @param string $path Path.
	 */
	private function remove( string $path ): void {
		if ( is_file( $path ) || is_link( $path ) ) {
			unlink( $path );
			return;
		}
		foreach ( scandir( $path ) as $name ) {
			if ( '.' !== $name && '..' !== $name ) {
				$this->remove( $path . '/' . $name );
			}
		}
		rmdir( $path );
	}

	/**
	 * Assembles PHP code that calls function(s) with an argument, without the source holding the whole call.
	 *
	 * @param string $outer Outer function.
	 * @param string $inner Inner function or empty.
	 * @param string $arg   Argument.
	 */
	private function code( string $outer, string $inner, string $arg ): string {
		return '' === $inner ? sprintf( '<?php %s(%s);', $outer, $arg ) : sprintf( '<?php %s(%s(%s));', $outer, $inner, $arg );
	}

	/**
	 * Runs all batches.
	 *
	 * @param int $batch Batch size.
	 * @return array{findings:array<string,string>,files:array<string,array<string,mixed>>,recent:string[],calls:int}
	 */
	private function run_all( int $batch = 500 ): array {
		$service = new SuspiciousFilesService(
			new SafeFs( $this->root ),
			PatternSet::from_file( dirname( __DIR__, 2 ) . '/data/suspicious-patterns.json' ),
			'wp-content',
			self::NOW
		);
		$out     = array(
			'findings' => array(),
			'files'    => array(),
			'recent'   => array(),
			'calls'    => 0,
		);
		$cursor  = null;

		do {
			$input = array(
				'batch' => $batch,
				'days'  => 30,
			);
			if ( null !== $cursor ) {
				$input['cursor'] = $cursor;
			}
			$result = $service->run( $input );
			$this->assert_matches_schema( $result['data'], 'data/suspicious-files.schema.json' );

			$out['findings'] = array_merge( $out['findings'], array_column( $result['findings'], 'severity_hint', 'finding_key' ) );
			foreach ( $result['data']['files'] as $file ) {
				$out['files'][ $file['path'] ] = $file;
			}
			$out['recent'] = array_merge( $out['recent'], array_column( $result['data']['recent'], 'path' ) );
			$cursor        = $result['next_cursor'];
			++$out['calls'];
		} while ( null !== $cursor && $out['calls'] < 100 );

		return $out;
	}

	/**
	 * A clean site has no findings, whatever the batch size.
	 */
	public function test_clean_site(): void {
		foreach ( array( 1, 3, 500 ) as $batch ) {
			$this->assertSame( array(), $this->run_all( $batch )['findings'], "Batch $batch" );
		}
	}

	/**
	 * A webshell in uploads is found by location and by pattern, without exposing code.
	 */
	public function test_webshell_in_uploads(): void {
		$this->put( 'wp-content/uploads/2026/11/x.php', $this->code( 'eval', 'base64_decode', '$_POST["c"]' ) );

		$out = $this->run_all();

		$this->assertSame( 'critical', $out['findings'][ 'files/php-in-uploads-' . Finding::slug( 'wp-content/uploads/2026/11/x.php' ) ] );
		$this->assertSame( 'critical', $out['findings'][ 'files/eval-decoder-' . Finding::slug( 'wp-content/uploads/2026/11/x.php' ) . '-l1' ] );
		$this->assertSame( 1, $out['files']['wp-content/uploads/2026/11/x.php']['matches'][0]['line'] );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- tests run without WordPress loaded.
		$this->assertStringNotContainsString( 'base64', (string) json_encode( $out ) );
	}

	/**
	 * PHP code appended to an uploaded image is critical; a stray short tag in binary data and images elsewhere are not reported.
	 */
	public function test_php_inside_an_image(): void {
		$this->put( 'wp-content/uploads/2026/11/avatar.png', "\x89PNG\r\n\x1a\n\0\0" . $this->code( 'eval', '', '$_POST["c"]' ) );
		$this->put( 'wp-content/uploads/2026/11/noise.jpg', "\xFF\xD8\xFF\0<?=\x01\x02" );
		$this->put( 'wp-content/plugins/demo/example.svg', $this->code( 'phpinfo', '', '' ) );
		// The tag straddles the boundary of the first read.
		$this->put( 'wp-content/uploads/2026/11/split.gif', str_repeat( 'A', 65533 ) . $this->code( 'phpinfo', '', '' ) );

		$out = $this->run_all();

		$this->assertSame(
			array(
				'files/php-in-image-' . Finding::slug( 'wp-content/uploads/2026/11/avatar.png' ) => 'critical',
				'files/php-in-image-' . Finding::slug( 'wp-content/uploads/2026/11/split.gif' )  => 'critical',
			),
			$out['findings']
		);
		$this->assertSame( array(), $out['files']['wp-content/uploads/2026/11/avatar.png']['matches'] );
	}

	/**
	 * A modified plugin file with request-driven execution is critical; a plain eval only warns.
	 */
	public function test_patterns_and_severity(): void {
		$this->put( 'wp-content/plugins/demo/demo.php', $this->code( 'eval', '', '$_REQUEST["x"]' ) );
		$this->put( 'wp-content/plugins/demo/legacy.php', $this->code( 'eval', '', '$code' ) );
		$this->put( 'wp-content/plugins/demo/exec.php', $this->code( 'system', '', '$_GET["c"]' ) );

		$out = $this->run_all();

		$this->assertSame( 'critical', $out['findings'][ 'files/eval-request-' . Finding::slug( 'wp-content/plugins/demo/demo.php' ) . '-l1' ] );
		$this->assertSame( 'warn', $out['findings'][ 'files/eval-call-' . Finding::slug( 'wp-content/plugins/demo/legacy.php' ) . '-l1' ] );
		$this->assertSame( 'critical', $out['findings'][ 'files/exec-request-' . Finding::slug( 'wp-content/plugins/demo/exec.php' ) . '-l1' ] );
	}

	/**
	 * Double extensions, hidden files, permissions, random names and uploads htaccess.
	 */
	public function test_file_flags(): void {
		$this->put( 'wp-content/uploads/pic.php.jpg', 'x' );
		$this->put( 'wp-content/uploads/.hidden.php', '<?php // h' );
		$this->put( 'wp-content/uploads/.htaccess', 'Options -Indexes' );
		$this->put( 'wp-content/plugins/demo/open.php', '<?php // open' );
		chmod( $this->root . '/wp-content/plugins/demo/open.php', 0777 );
		$this->put( 'wp-content/plugins/demo/a8f3k2m9x1.php', '<?php // random' );
		$this->put( 'a1b2c3d4e5.php', '<?php // root random' );

		$out = $this->run_all();

		$this->assertSame( 'critical', $out['findings'][ 'files/double-extension-' . Finding::slug( 'wp-content/uploads/pic.php.jpg' ) ] );
		$this->assertSame( 'warn', $out['findings'][ 'files/hidden-file-' . Finding::slug( 'wp-content/uploads/.hidden.php' ) ] );
		$this->assertSame( 'warn', $out['findings'][ 'files/htaccess-in-uploads-' . Finding::slug( 'wp-content/uploads/.htaccess' ) ] );
		$this->assertSame( 'warn', $out['findings'][ 'files/world-writable-' . Finding::slug( 'wp-content/plugins/demo/open.php' ) ] );
		$this->assertSame( 'warn', $out['findings'][ 'files/random-name-' . Finding::slug( 'wp-content/plugins/demo/a8f3k2m9x1.php' ) ] );
		$this->assertSame( 'warn', $out['findings'][ 'files/random-name-' . Finding::slug( 'a1b2c3d4e5.php' ) ] );
	}

	/**
	 * Ordinary dotted names are not double extensions; media masquerading as PHP is.
	 */
	public function test_double_extension_is_not_overreported(): void {
		$this->put( 'wp-content/plugins/demo/settings.dist.php', '<?php // dist' );
		$this->put( 'wp-content/plugins/demo/tool.phar.asc', 'signature' );
		$this->put( 'wp-content/plugins/demo/logo.png.php', '<?php // fake image' );

		$out = $this->run_all();

		$this->assertArrayNotHasKey( 'files/double-extension-' . Finding::slug( 'wp-content/plugins/demo/settings.dist.php' ), $out['findings'] );
		$this->assertArrayNotHasKey( 'files/double-extension-' . Finding::slug( 'wp-content/plugins/demo/tool.phar.asc' ), $out['findings'] );
		$this->assertSame( 'critical', $out['findings'][ 'files/double-extension-' . Finding::slug( 'wp-content/plugins/demo/logo.png.php' ) ] );
	}

	/**
	 * Library class names that mix letters and digits are not random names; generated ones are.
	 */
	public function test_random_names(): void {
		$ordinary  = array( 'HmacSha1', 'secp256k1', 'brainpoolP160r1', 'base64url', 'bootstrap80', 'Zf2CacheAdapter', 'Upgrade1672', 'S3compat' );
		$generated = array( 'a8f3k2m9x1', '5d41402abc4b', 'qz7xkv2w', 'wordpress1a2b3c' );
		foreach ( array_merge( $ordinary, $generated ) as $name ) {
			$this->put( "wp-content/plugins/demo/$name.php", '<?php // x' );
		}

		$findings = array_keys( $this->run_all()['findings'] );
		sort( $findings );
		$expected = array_map(
			static function ( string $name ): string {
				return 'files/random-name-' . Finding::slug( "wp-content/plugins/demo/$name.php" );
			},
			$generated
		);
		sort( $expected );

		$this->assertSame( $expected, $findings );
	}

	/**
	 * An index.php in uploads is skipped only when it provably does nothing.
	 */
	public function test_inert_index_in_uploads(): void {
		$inert  = array(
			'silence' => "<?php\n// Silence is golden.\n",
			'refuse'  => "<?php\nheader( \$_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found' );\nheader( 'Status: 404 Not Found' );\n",
			'forbid'  => '<?php http_response_code( 403 ); exit; ?>' . "\n",
		);
		$active = array(
			'redirect' => "<?php header( 'Location: https://example.test' );",
			'include'  => '<?php include $_GET["f"];',
			'closed'   => '<?php // ?><?php phpinfo();',
			'html'     => '<?php // x ?><script></script>',
			'big'      => '<?php //' . str_repeat( 'a', 2000 ),
		);
		foreach ( $inert + $active as $dir => $content ) {
			mkdir( "{$this->root}/wp-content/uploads/$dir" );
			$this->put( "wp-content/uploads/$dir/index.php", $content );
		}

		$findings = array_keys( $this->run_all()['findings'] );
		sort( $findings );
		$expected = array_map(
			static function ( string $dir ): string {
				return 'files/php-in-uploads-' . Finding::slug( "wp-content/uploads/$dir/index.php" );
			},
			array_keys( $active )
		);
		sort( $expected );

		$this->assertSame( $expected, $findings );
	}

	/**
	 * Tool settings are information only, and method calls named system are not shell execution.
	 */
	public function test_developer_files_and_system_methods(): void {
		$this->put( 'wp-content/themes/t/.nvmrc', '20' );
		$this->put( 'wp-content/uploads/.nvmrc', '20' );
		$this->put( 'wp-content/plugins/demo/demo.php', "<?php\n\$a->system( 1 );\nB::system( 2 );\nfunction system () {}\n// the file system (default), system(s) and new Views\\System()\n" );
		$this->put( 'wp-content/plugins/demo/shell.php', $this->code( 'system', '', '$c' ) );
		$this->put( 'wp-content/plugins/demo/nested.php', $this->code( 'system', 'trim', '$c' ) );
		$this->put( 'wp-content/plugins/demo/wrapped.php', $this->code( 'system', '', '($_GET["c"])' ) );
		$this->put( 'wp-content/plugins/demo/cast.php', $this->code( 'system', '', '(string) $c' ) );
		$this->put( 'wp-content/plugins/demo/joined.php', $this->code( 'system', '', 'CMD . $c' ) );

		$findings = $this->run_all()['findings'];

		foreach ( array( 'nested', 'wrapped', 'cast', 'joined' ) as $name ) {
			$this->assertSame( 'warn', $findings[ 'files/system-call-' . Finding::slug( "wp-content/plugins/demo/$name.php" ) . '-l1' ], $name );
		}

		$this->assertSame( 'info', $findings[ 'files/hidden-file-' . Finding::slug( 'wp-content/themes/t/.nvmrc' ) ] );
		$this->assertSame( 'warn', $findings[ 'files/hidden-file-' . Finding::slug( 'wp-content/uploads/.nvmrc' ) ] );
		$this->assertSame( 'warn', $findings[ 'files/system-call-' . Finding::slug( 'wp-content/plugins/demo/shell.php' ) . '-l1' ] );
		$this->assertSame( array(), preg_grep( '~system-call-wp-content-plugins-demo-demo~', array_keys( $findings ) ) );
	}

	/**
	 * Recently changed files are listed, old ones are not, upload media are skipped.
	 */
	public function test_recent_changes(): void {
		touch( $this->root . '/wp-content/themes/t/functions.php', self::NOW - 3600 );
		touch( $this->root . '/wp-content/uploads/2026/11/photo.jpg', self::NOW - 3600 );

		$recent = $this->run_all()['recent'];

		$this->assertContains( 'wp-content/themes/t/functions.php', $recent );
		$this->assertNotContains( 'wp-content/uploads/2026/11/photo.jpg', $recent );
		$this->assertNotContains( 'wp-content/plugins/demo/demo.php', $recent );
	}

	/**
	 * Patterns are data: invalid entries are dropped.
	 */
	public function test_pattern_set_validation(): void {
		$set = new PatternSet(
			array(
				'ok'           => array(
					'regex'    => '~foo~',
					'severity' => 'warn',
				),
				'broken'       => array(
					'regex'    => '~(foo~',
					'severity' => 'warn',
				),
				'bad-severity' => array(
					'regex'    => '~foo~',
					'severity' => 'severe',
				),
				'not-array'    => 'x',
			)
		);

		$this->assertSame( array( 'ok' => '~foo~' ), $set->regexes() );
		$this->assertSame( 'warn', $set->severity( 'unknown' ) );
		$this->assertGreaterThanOrEqual( 8, PatternSet::from_file( dirname( __DIR__, 2 ) . '/data/suspicious-patterns.json' )->count() );
		$this->assertSame( 0, PatternSet::from_file( '/nonexistent.json' )->count() );
	}
}
