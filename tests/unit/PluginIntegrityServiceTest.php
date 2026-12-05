<?php
/**
 * Tests for plugin integrity on a fake plugins directory.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Finding;
use WpAuditReader\SafeFs;
use WpAuditReader\Services\PluginIntegrityService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * PluginIntegrityService tests.
 */
final class PluginIntegrityServiceTest extends TestCase {

	use SchemaAssertions;

	/**
	 * Fake root.
	 *
	 * @var string
	 */
	private $root;

	/**
	 * Official sums of the clean demo plugin.
	 *
	 * @var array<string,array<int,string>>
	 */
	private $sums = array();

	/**
	 * Builds a root with a verifiable plugin, a premium plugin and a theme.
	 */
	protected function setUp(): void {
		$this->root = sys_get_temp_dir() . '/wpar-pl-' . bin2hex( random_bytes( 6 ) );
		foreach ( array( 'wp-content/plugins/demo/inc', 'wp-content/plugins/premium', 'wp-content/themes/mytheme' ) as $dir ) {
			mkdir( $this->root . '/' . $dir, 0777, true );
		}
		$files = array(
			'wp-content/plugins/demo/demo.php'        => '<?php // demo',
			'wp-content/plugins/demo/inc/lib.php'     => '<?php // lib',
			'wp-content/plugins/demo/readme.txt'      => 'readme',
			'wp-content/plugins/premium/premium.php'  => '<?php // premium',
			'wp-content/themes/mytheme/style.css'     => '/* theme */',
			'wp-content/themes/mytheme/functions.php' => '<?php // theme',
		);
		foreach ( $files as $path => $content ) {
			file_put_contents( $this->root . '/' . $path, $content );
		}
		foreach ( array( 'demo.php', 'inc/lib.php', 'readme.txt' ) as $relative ) {
			$this->sums[ $relative ] = array( md5_file( $this->root . '/wp-content/plugins/demo/' . $relative ) );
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
	 * Runs all batches.
	 *
	 * @param callable|null $provider Checksum provider.
	 * @param int           $batch    Batch size.
	 * @return array{findings:array<string,string>,items:array<string,array<string,mixed>>,warnings:string[]}
	 */
	private function run_all( ?callable $provider = null, int $batch = 5 ): array {
		$sums      = $this->sums;
		$provider  = $provider ?? static function ( string $slug ) use ( $sums ) {
			return 'demo' === $slug ? $sums : null;
		};
		$inventory = array(
			array(
				'type'    => 'plugin',
				'slug'    => 'demo',
				'version' => '1.0',
				'dir'     => 'wp-content/plugins/demo',
			),
			array(
				'type'    => 'plugin',
				'slug'    => 'premium',
				'version' => '2.0',
				'dir'     => 'wp-content/plugins/premium',
			),
			array(
				'type'    => 'theme',
				'slug'    => 'mytheme',
				'version' => '3.0',
				'dir'     => 'wp-content/themes/mytheme',
			),
		);
		$service   = new PluginIntegrityService( new SafeFs( $this->root ), $provider, $inventory );
		$out       = array(
			'findings' => array(),
			'items'    => array(),
			'warnings' => array(),
		);
		$cursor    = null;
		$calls     = 0;

		do {
			$input = array( 'batch' => $batch );
			if ( null !== $cursor ) {
				$input['cursor'] = $cursor;
			}
			$result = $service->run( $input );
			$this->assert_matches_schema( $result['data'], 'data/plugin-integrity.schema.json' );

			$out['findings'] = array_merge( $out['findings'], array_column( $result['findings'], 'severity_hint', 'finding_key' ) );
			foreach ( $result['data']['items'] as $item ) {
				$out['items'][ $item['slug'] ] = $item;
			}
			$out['warnings'] = array_merge( $out['warnings'], $result['warnings'] );
			$cursor          = $result['next_cursor'];
			++$calls;
		} while ( null !== $cursor && $calls < 20 );

		return $out;
	}

	/**
	 * Clean plugins verify; others are unverifiable with hashes; batches do not matter.
	 */
	public function test_clean_site(): void {
		foreach ( array( 1, 2, 5 ) as $batch ) {
			$out = $this->run_all( null, $batch );

			$this->assertSame( 'verified', $out['items']['demo']['status'], "Batch $batch" );
			$this->assertSame( 'unverifiable', $out['items']['premium']['status'] );
			$this->assertSame( 'unverifiable', $out['items']['mytheme']['status'] );
			$this->assertSame( array( 'wp-content/plugins/premium/premium.php' ), array_column( $out['items']['premium']['hashes'], 'path' ) );
			$this->assertSame( array( 'wp-content/themes/mytheme/functions.php' ), array_column( $out['items']['mytheme']['hashes'], 'path' ) );
			$this->assertNotContains( 'critical', $out['findings'] );
			$this->assertNotContains( 'warn', $out['findings'] );
		}
	}

	/**
	 * A modified and an added PHP file in a verified plugin are critical; a missing file warns.
	 */
	public function test_modified_extra_and_missing(): void {
		file_put_contents( $this->root . '/wp-content/plugins/demo/inc/lib.php', '<?php // tampered' );
		file_put_contents( $this->root . '/wp-content/plugins/demo/inc/added.php', '<?php // added' );
		unlink( $this->root . '/wp-content/plugins/demo/readme.txt' );

		$out = $this->run_all();

		$this->assertSame( 'critical', $out['findings'][ 'plugins/modified-' . Finding::slug( 'demo/inc/lib.php' ) ] );
		$this->assertSame( 'critical', $out['findings'][ 'plugins/extra-' . Finding::slug( 'demo/inc/added.php' ) ] );
		$this->assertSame( 'warn', $out['findings'][ 'plugins/missing-' . Finding::slug( 'demo/readme.txt' ) ] );
		$this->assertSame( 'modified', $out['items']['demo']['status'] );
	}

	/**
	 * PHP written into cache directories warns instead of being critical; non-PHP extras are only counted.
	 */
	public function test_extras_in_volatile_dirs(): void {
		mkdir( $this->root . '/wp-content/plugins/demo/cache' );
		file_put_contents( $this->root . '/wp-content/plugins/demo/cache/c.php', '<?php // cache' );
		file_put_contents( $this->root . '/wp-content/plugins/demo/notes.txt', 'n' );

		$out = $this->run_all();

		$this->assertSame( 'warn', $out['findings'][ 'plugins/extra-' . Finding::slug( 'demo/cache/c.php' ) ] );
		$this->assertArrayNotHasKey( 'plugins/extra-' . Finding::slug( 'demo/notes.txt' ), $out['findings'] );
		$this->assertSame( 2, $out['items']['demo']['counts']['extra'] );
	}

	/**
	 * An unreachable checksum service is a warning, not a failure.
	 */
	public function test_checksum_error(): void {
		$out = $this->run_all(
			static function () {
				return false;
			}
		);

		$this->assertSame( 'error', $out['items']['demo']['status'] );
		$this->assertContains( 'checksums_unavailable:demo', $out['warnings'] );
		$this->assertSame( 'warn', $out['findings']['plugins/cannot-verify-demo'] );
	}

	/**
	 * Files beyond the listing limit are verified on disk, never reported missing, and the truncation is a finding.
	 */
	public function test_a_truncated_listing_reports_no_false_missing_files(): void {
		$dir = $this->root . '/wp-content/plugins/big';
		mkdir( $dir );
		$sums = array();
		for ( $i = 0; $i < 1005; $i++ ) {
			$name = sprintf( 'f%04d.php', $i );
			file_put_contents( "$dir/$name", '<?php' );
			$sums[ $name ] = array( md5( '<?php' ) );
		}
		file_put_contents( "$dir/f1004.php", '<?php // changed' );
		$sums['gone.php'] = array( md5( 'gone' ) );

		$service = new PluginIntegrityService(
			new SafeFs( $this->root ),
			static function () use ( $sums ) {
				return $sums;
			},
			array(
				array(
					'type'    => 'plugin',
					'slug'    => 'big',
					'version' => '1.0',
					'dir'     => 'wp-content/plugins/big',
				),
			),
			1000
		);

		$result = $service->run( array() );
		$counts = $result['data']['items'][0]['counts'];

		$this->assertSame( 1, $counts['missing'] );
		$this->assertSame( 1, $counts['modified'] );
		$this->assertContains( 'file_list_truncated:wp-content/plugins/big', $result['warnings'] );
		$this->assertContains( 'plugins/partially-listed-' . Finding::slug( 'wp-content/plugins/big' ), array_column( $result['findings'], 'finding_key' ) );
		$this->assert_matches_schema( $result['data'], 'data/plugin-integrity.schema.json' );
	}

	/**
	 * A directory standing where an official file belongs counts as a missing file.
	 */
	public function test_a_file_replaced_by_a_directory_is_missing(): void {
		unlink( $this->root . '/wp-content/plugins/demo/inc/lib.php' );
		mkdir( $this->root . '/wp-content/plugins/demo/inc/lib.php' );

		$out = $this->run_all();

		$this->assertSame( 1, $out['items']['demo']['counts']['missing'] );
	}

	/**
	 * An official file that cannot be inspected never passes as clean.
	 */
	public function test_a_file_that_cannot_be_checked_is_reported(): void {
		$lib = $this->root . '/wp-content/plugins/demo/inc/lib.php';
		unlink( $lib );
		symlink( __FILE__, $lib );

		$out = $this->run_all();

		$this->assertArrayHasKey( 'plugins/unchecked-demo', $out['findings'] );
		$this->assertContains( 'unchecked_file:wp-content/plugins/demo/inc/lib.php', $out['warnings'] );
	}

	/**
	 * A plugin with many differences keeps complete counts and findings, but a capped file list.
	 */
	public function test_the_file_list_of_an_item_is_capped(): void {
		file_put_contents( $this->root . '/wp-content/plugins/demo/demo.php', '<?php // changed' );
		for ( $i = 0; $i < 150; $i++ ) {
			file_put_contents( $this->root . '/wp-content/plugins/demo/extra-' . $i . '.txt', 'x' );
		}

		$out = $this->run_all();

		$this->assertCount( 100, $out['items']['demo']['files'] );
		$this->assertSame( 150, $out['items']['demo']['counts']['extra'] );
		$this->assertSame( 'wp-content/plugins/demo/demo.php', $out['items']['demo']['files'][0]['path'] );
		$this->assertArrayHasKey( 'plugins/modified-' . Finding::slug( 'demo/demo.php' ), $out['findings'] );
		$this->assertContains( 'files_truncated:demo', $out['warnings'] );
	}
}
