<?php
/**
 * Tests for core integrity checking on a fake WordPress tree.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Finding;
use WpAuditReader\SafeFs;
use WpAuditReader\Services\CoreIntegrityService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * CoreIntegrityService tests.
 */
final class CoreIntegrityServiceTest extends TestCase {

	use SchemaAssertions;

	/**
	 * Fake root.
	 *
	 * @var string
	 */
	private $root;

	/**
	 * Official checksums of the clean tree.
	 *
	 * @var array<string,string>
	 */
	private $sums = array();

	/**
	 * Builds a clean fake core tree.
	 */
	protected function setUp(): void {
		$this->root = sys_get_temp_dir() . '/wpar-core-' . bin2hex( random_bytes( 6 ) );
		foreach ( array( 'wp-admin/includes', 'wp-includes', 'wp-content/plugins' ) as $dir ) {
			mkdir( $this->root . '/' . $dir, 0777, true );
		}
		$files = array(
			'index.php'                 => '<?php // front',
			'wp-admin/index.php'        => '<?php // admin',
			'wp-admin/includes/a.php'   => '<?php // a',
			'wp-includes/version.php'   => '<?php $wp_version = "7.1.5";',
			'wp-includes/functions.php' => '<?php // fn',
			'readme.html'               => '<html>readme</html>',
			'wp-config.php'             => '<?php // not in checksums',
			'.htaccess'                 => 'RewriteEngine On',
			'wp-content/plugins/x.php'  => '<?php // plugin',
		);
		foreach ( $files as $path => $content ) {
			file_put_contents( $this->root . '/' . $path, $content );
		}

		$this->sums = array();
		foreach ( array( 'index.php', 'wp-admin/index.php', 'wp-admin/includes/a.php', 'wp-includes/version.php', 'wp-includes/functions.php', 'readme.html' ) as $path ) {
			$this->sums[ $path ] = md5_file( $this->root . '/' . $path );
		}
	}

	/**
	 * Removes the tree.
	 */
	protected function tearDown(): void {
		$this->remove( $this->root );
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
	 * Official checksums of the clean tree.
	 *
	 * @return array<string,string>
	 */
	public function checksums(): array {
		return $this->sums;
	}

	/**
	 * Runs all batches and merges the results.
	 *
	 * @param callable|null $provider Checksum provider.
	 * @param int           $batch    Batch size.
	 * @return array<string,mixed>
	 */
	private function run_all( ?callable $provider = null, int $batch = 500 ): array {
		$sums    = $this->checksums();
		$service = new CoreIntegrityService(
			new SafeFs( $this->root ),
			$provider ?? static function () use ( $sums ) {
				return $sums;
			}
		);

		$out    = array(
			'findings' => array(),
			'files'    => array(),
			'warnings' => array(),
			'calls'    => 0,
			'last'     => array(),
		);
		$cursor = null;
		do {
			$input = array( 'batch' => $batch );
			if ( null !== $cursor ) {
				$input['cursor'] = $cursor;
			}
			$result = $service->run( $input );
			$this->assert_matches_schema( $result['data'], 'data/core-integrity.schema.json' );

			$out['findings'] = array_merge( $out['findings'], $result['findings'] );
			$out['files']    = array_merge( $out['files'], $result['data']['files'] );
			$out['warnings'] = array_merge( $out['warnings'], $result['warnings'] );
			$out['last']     = $result;
			$cursor          = $result['next_cursor'];
			++$out['calls'];
		} while ( null !== $cursor && $out['calls'] < 50 );

		return $out;
	}

	/**
	 * A clean installation has no findings, whatever the batch size.
	 */
	public function test_clean_install_has_no_findings(): void {
		foreach ( array( 1, 2, 500 ) as $batch ) {
			$out = $this->run_all( null, $batch );

			$this->assertSame( array(), $out['findings'], "Batch $batch" );
			$this->assertSame( array(), $out['files'] );
		}
	}

	/**
	 * A modified core file and an added PHP file are both found as critical.
	 */
	public function test_modified_and_added_php_files_are_critical(): void {
		file_put_contents( $this->root . '/wp-includes/version.php', '<?php $wp_version = "9.9";' );
		file_put_contents( $this->root . '/wp-includes/extra.php', '<?php // added file' );

		$out    = $this->run_all();
		$by_key = array_column( $out['findings'], 'severity_hint', 'finding_key' );

		$this->assertSame( 'critical', $by_key[ 'core/modified-' . Finding::slug( 'wp-includes/version.php' ) ] );
		$this->assertSame( 'critical', $by_key[ 'core/extra-' . Finding::slug( 'wp-includes/extra.php' ) ] );
		$this->assertCount( 2, $out['findings'] );
	}

	/**
	 * Missing files, extra non-PHP files and root extras.
	 */
	public function test_missing_extra_and_root_files(): void {
		unlink( $this->root . '/wp-admin/index.php' );
		file_put_contents( $this->root . '/wp-admin/error_log', 'log' );
		file_put_contents( $this->root . '/stray.php', '<?php // root extra' );

		$out    = $this->run_all();
		$by_key = array_column( $out['findings'], 'severity_hint', 'finding_key' );

		$this->assertSame( 'warn', $by_key[ 'core/missing-' . Finding::slug( 'wp-admin/index.php' ) ] );
		$this->assertSame( 'warn', $by_key[ 'core/extra-' . Finding::slug( 'wp-admin/error_log' ) ] );
		$this->assertSame( 'critical', $by_key['core/extra-stray.php'] );
		$this->assertArrayNotHasKey( 'core/extra-wp-config.php', $by_key );
		$this->assertArrayNotHasKey( 'core/extra-' . Finding::slug( '.htaccess' ), $by_key );
	}

	/**
	 * Files in wp-content are never reported as extra or missing core files.
	 */
	public function test_wp_content_is_ignored(): void {
		file_put_contents( $this->root . '/wp-content/plugins/new.php', '<?php // new plugin' );

		$this->assertSame( array(), $this->run_all()['findings'] );
	}

	/**
	 * Small batches cover everything and finish with no cursor.
	 */
	public function test_batches_and_progress(): void {
		$out = $this->run_all( null, 2 );

		$this->assertGreaterThan( 3, $out['calls'] );
		$this->assertNull( $out['last']['next_cursor'] );
	}

	/**
	 * An unreachable checksum API yields a "cannot verify" finding, not an error.
	 */
	public function test_unavailable_checksums(): void {
		$out = $this->run_all(
			static function () {
				return false;
			}
		);

		$this->assertSame( array( 'core/cannot-verify' ), array_column( $out['findings'], 'finding_key' ) );
		$this->assertContains( 'checksums_unavailable', $out['warnings'] );
		$this->assertFalse( $out['last']['data']['verified'] );
		$this->assertNull( $out['last']['next_cursor'] );
	}

	/**
	 * A forged cursor starts over instead of failing or leaving the root.
	 */
	public function test_bad_cursor_restarts(): void {
		$service = new CoreIntegrityService( new SafeFs( $this->root ), array( $this, 'checksums' ) );

		$result = $service->run( array( 'cursor' => '!!!not-a-cursor!!!' ) );

		$this->assertSame( 'checksums', $result['data']['phase'] );
		$this->assertSame( array(), $result['findings'] );
	}
}
