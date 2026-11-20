<?php
/**
 * Tests for SafeFs.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\SafeFs;

/**
 * SafeFs tests.
 */
final class SafeFsTest extends TestCase {

	/**
	 * Fake WordPress root.
	 *
	 * @var string
	 */
	private $root;

	/**
	 * Directory outside the root holding a "secret" file.
	 *
	 * @var string
	 */
	private $outside;

	/**
	 * Creates a root with a small tree and a sibling directory outside it.
	 */
	protected function setUp(): void {
		$base          = sys_get_temp_dir() . '/wpar-' . bin2hex( random_bytes( 6 ) );
		$this->root    = $base . '/site';
		$this->outside = $base . '/outside';

		mkdir( $this->root . '/wp-content/plugins/demo', 0777, true );
		mkdir( $this->root . '/a', 0777, true );
		mkdir( $this->outside, 0777, true );

		file_put_contents( $this->root . '/index.php', "<?php\n// hello\n" );
		file_put_contents( $this->root . '/a.txt', 'a' );
		file_put_contents( $this->root . '/a/b.txt', 'b' );
		file_put_contents( $this->root . '/b.txt', 'b' );
		file_put_contents( $this->root . '/wp-content/plugins/demo/demo.php', "<?php\neval(base64_decode('x'));\n" );
		file_put_contents( $this->outside . '/secret.txt', 'top secret' );
	}

	/**
	 * Removes the temporary tree.
	 */
	protected function tearDown(): void {
		$this->remove( dirname( $this->root ) );
	}

	/**
	 * Recursively deletes a path without following symlinks.
	 *
	 * @param string $path Path to delete.
	 */
	private function remove( string $path ): void {
		if ( is_link( $path ) || is_file( $path ) ) {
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
	 * Parent traversal is rejected.
	 */
	public function test_parent_traversal_is_rejected(): void {
		$fs = new SafeFs( $this->root );

		$this->assertSame( SafeFs::OUTSIDE_ROOT, $fs->inspect( '../../etc/passwd' )['status'] );
		$this->assertSame( SafeFs::OUTSIDE_ROOT, $fs->inspect( '../outside/secret.txt' )['status'] );
		$this->assertSame( SafeFs::OUTSIDE_ROOT, $fs->inspect( 'a/../../outside/secret.txt' )['status'] );
		$this->assertSame( SafeFs::OUTSIDE_ROOT, $fs->inspect( '..\\outside\\secret.txt' )['status'] );
	}

	/**
	 * Absolute paths outside the root are rejected, inside are accepted.
	 */
	public function test_absolute_paths(): void {
		$fs = new SafeFs( $this->root );

		$this->assertSame( SafeFs::OUTSIDE_ROOT, $fs->inspect( '/etc/passwd' )['status'] );
		$this->assertSame( SafeFs::OUTSIDE_ROOT, $fs->inspect( $this->outside . '/secret.txt' )['status'] );
		$this->assertSame( SafeFs::OK, $fs->inspect( realpath( $this->root ) . '/index.php' )['status'] );
	}

	/**
	 * A root prefix match on a sibling directory is not inside the root.
	 */
	public function test_sibling_with_root_prefix_is_outside(): void {
		mkdir( $this->root . '-evil' );
		file_put_contents( $this->root . '-evil/x.txt', 'x' );

		$fs = new SafeFs( $this->root );

		$this->assertSame( SafeFs::OUTSIDE_ROOT, $fs->inspect( realpath( $this->root . '-evil' ) . '/x.txt' )['status'] );
		$this->remove( $this->root . '-evil' );
	}

	/**
	 * Null bytes and empty paths are invalid.
	 */
	public function test_null_byte_and_empty_path_are_invalid(): void {
		$fs = new SafeFs( $this->root );

		$this->assertSame( SafeFs::INVALID, $fs->inspect( "index.php\0.jpg" )['status'] );
		$this->assertSame( SafeFs::INVALID, $fs->inspect( '' )['status'] );
		$this->assertSame( SafeFs::INVALID, $fs->list_files( '', "a\0b" )['status'] );
	}

	/**
	 * A symlink pointing outside the root is rejected and its target is never read.
	 */
	public function test_symlink_outside_root_is_rejected(): void {
		symlink( $this->outside . '/secret.txt', $this->root . '/link.txt' );
		symlink( $this->outside, $this->root . '/linkdir' );
		$fs = new SafeFs( $this->root );

		$this->assertSame( SafeFs::OUTSIDE_ROOT, $fs->inspect( 'link.txt', true )['status'] );
		$this->assertSame( SafeFs::OUTSIDE_ROOT, $fs->inspect( 'linkdir/secret.txt', true )['status'] );
		$this->assertSame( SafeFs::OUTSIDE_ROOT, $fs->match_lines( 'link.txt', array( 'any' => '~secret~' ) )['status'] );

		$listing = $fs->list_files();
		$by_path = array_column( $listing['files'], 'status', 'path' );
		$this->assertSame( SafeFs::OUTSIDE_ROOT, $by_path['link.txt'] );
		$this->assertSame( SafeFs::OUTSIDE_ROOT, $by_path['linkdir'] );
		$this->assertArrayNotHasKey( 'linkdir/secret.txt', $by_path );
	}

	/**
	 * A symlink to a file inside the root is accepted.
	 */
	public function test_symlink_inside_root_is_accepted(): void {
		symlink( $this->root . '/index.php', $this->root . '/inside-link.php' );
		$fs = new SafeFs( $this->root );

		$meta = $fs->inspect( 'inside-link.php', true );

		$this->assertSame( SafeFs::OK, $meta['status'] );
		$this->assertTrue( $meta['symlink'] );
		$this->assertSame( hash_file( 'sha256', $this->root . '/index.php' ), $meta['sha256'] );
	}

	/**
	 * Large files are refused rather than read.
	 */
	public function test_large_file_is_too_large(): void {
		file_put_contents( $this->root . '/big.bin', str_repeat( 'x', 2048 ) );
		$fs = new SafeFs( $this->root, array( 'max_bytes' => 1024 ) );

		$this->assertSame( SafeFs::TOO_LARGE, $fs->inspect( 'big.bin', true )['status'] );
		$this->assertSame( SafeFs::TOO_LARGE, $fs->match_lines( 'big.bin', array( 'x' => '~x~' ) )['status'] );
		$this->assertSame( SafeFs::OK, $fs->inspect( 'big.bin' )['status'] );
	}

	/**
	 * Metadata and hash of a normal file.
	 */
	public function test_inspect_returns_metadata_and_hash(): void {
		$fs   = new SafeFs( $this->root );
		$meta = $fs->inspect( 'index.php', true );

		$this->assertSame( SafeFs::OK, $meta['status'] );
		$this->assertSame( 'index.php', $meta['path'] );
		$this->assertSame( 15, $meta['size'] );
		$this->assertSame( hash_file( 'sha256', $this->root . '/index.php' ), $meta['sha256'] );
		$this->assertMatchesRegularExpression( '/^[0-7]{4}$/', $meta['perms'] );
		$this->assertArrayNotHasKey( 'content', $meta );
	}

	/**
	 * Missing files are reported, not thrown.
	 */
	public function test_missing_file_is_not_found(): void {
		$fs = new SafeFs( $this->root );

		$this->assertSame( SafeFs::NOT_FOUND, $fs->inspect( 'nope.php' )['status'] );
	}

	/**
	 * An unreadable file is marked, not fatal.
	 */
	public function test_unreadable_file_is_marked(): void {
		if ( function_exists( 'posix_geteuid' ) && 0 === posix_geteuid() ) {
			$this->markTestSkipped( 'Root can read any file.' );
		}

		file_put_contents( $this->root . '/locked.php', 'x' );
		chmod( $this->root . '/locked.php', 0000 );
		$fs = new SafeFs( $this->root );

		$meta = $fs->inspect( 'locked.php', true );

		$this->assertSame( SafeFs::UNREADABLE, $meta['status'] );
		$this->assertFalse( $meta['readable'] );
		$this->assertSame( SafeFs::UNREADABLE, $fs->match_lines( 'locked.php', array( 'x' => '~x~' ) )['status'] );
	}

	/**
	 * Pattern matching returns positions and names, never the text.
	 */
	public function test_match_lines_returns_positions_only(): void {
		$fs = new SafeFs( $this->root );

		$result = $fs->match_lines( 'wp-content/plugins/demo/demo.php', array( 'eval_base64' => '~eval\s*\(\s*base64_decode~' ) );

		$this->assertSame( SafeFs::OK, $result['status'] );
		$this->assertSame(
			array(
				array(
					'line'    => 2,
					'pattern' => 'eval_base64',
				),
			),
			$result['matches']
		);
		$this->assertSame( array( 'line', 'pattern' ), array_keys( $result['matches'][0] ) );
	}

	/**
	 * An invalid pattern does not abort the scan.
	 */
	public function test_invalid_pattern_is_skipped(): void {
		$fs = new SafeFs( $this->root );

		$result = $fs->match_lines(
			'index.php',
			array(
				'broken' => '~(unclosed~',
				'hello'  => '~hello~',
			)
		);

		$this->assertSame( SafeFs::OK, $result['status'] );
		$this->assertSame( 'hello', $result['matches'][0]['pattern'] );
	}

	/**
	 * Hits are capped and flagged.
	 */
	public function test_match_hits_are_capped(): void {
		file_put_contents( $this->root . '/many.txt', str_repeat( "foo\n", 10 ) );
		$fs = new SafeFs( $this->root );

		$result = $fs->match_lines( 'many.txt', array( 'foo' => '~foo~' ), 3 );

		$this->assertCount( 3, $result['matches'] );
		$this->assertTrue( $result['truncated'] );
	}

	/**
	 * Listing in batches visits every file once, in path order, whatever the batch size.
	 */
	public function test_pagination_covers_every_file_in_order(): void {
		$fs = new SafeFs( $this->root );

		$expected = array(
			'a.txt',
			'a/b.txt',
			'b.txt',
			'index.php',
			'wp-content/plugins/demo/demo.php',
		);
		$sorted   = $expected;
		sort( $sorted, SORT_STRING );
		$this->assertSame( $sorted, $expected, 'Expected list must be in string order.' );

		foreach ( array( 1, 2, 3, 10 ) as $batch ) {
			$seen   = array();
			$cursor = null;
			$rounds = 0;
			do {
				$page   = $fs->list_files( '', $cursor, $batch );
				$seen   = array_merge( $seen, array_column( $page['files'], 'path' ) );
				$cursor = $page['next_cursor'];
				++$rounds;
			} while ( $page['truncated'] && $rounds < 50 );

			$this->assertSame( $expected, $seen, "Batch size $batch" );
		}
	}

	/**
	 * Listing a subdirectory and the batch cap.
	 */
	public function test_list_subdirectory_and_cap(): void {
		$fs = new SafeFs( $this->root, array( 'max_files' => 2 ) );

		$sub = $fs->list_files( 'wp-content' );
		$this->assertSame( array( 'wp-content/plugins/demo/demo.php' ), array_column( $sub['files'], 'path' ) );

		$all = $fs->list_files( '', null, 1000 );
		$this->assertCount( 2, $all['files'] );
		$this->assertTrue( $all['truncated'] );
		$this->assertSame( 'a/b.txt', $all['next_cursor'] );
	}

	/**
	 * Listing refuses directories outside the root and non-directories.
	 */
	public function test_list_rejects_bad_directories(): void {
		$fs = new SafeFs( $this->root );

		$this->assertSame( SafeFs::OUTSIDE_ROOT, $fs->list_files( '../outside' )['status'] );
		$this->assertSame( SafeFs::NOT_A_DIRECTORY, $fs->list_files( 'index.php' )['status'] );
		$this->assertSame( SafeFs::NOT_FOUND, $fs->list_files( 'missing' )['status'] );
	}

	/**
	 * The time budget ends a batch but always makes progress.
	 */
	public function test_time_budget_truncates_but_progresses(): void {
		$fs = new SafeFs( $this->root, array( 'max_seconds' => 0 ) );

		$page = $fs->list_files();

		$this->assertCount( 1, $page['files'] );
		$this->assertTrue( $page['truncated'] );
		$this->assertNotNull( $page['next_cursor'] );
	}

	/**
	 * Directory listing is flat and files only.
	 */
	public function test_list_directory_is_not_recursive(): void {
		$fs = new SafeFs( $this->root );

		$listing = $fs->list_directory();

		$this->assertSame( SafeFs::OK, $listing['status'] );
		$this->assertSame( array( 'a.txt', 'b.txt', 'index.php' ), array_column( $listing['files'], 'path' ) );
		$this->assertSame( SafeFs::OUTSIDE_ROOT, $fs->list_directory( '../outside' )['status'] );
	}

	/**
	 * A non-existent root is a configuration error.
	 */
	public function test_missing_root_throws(): void {
		$this->expectException( InvalidArgumentException::class );

		new SafeFs( $this->root . '/does-not-exist' );
	}

	/**
	 * The tail of a file is returned, flagged as truncated, and nothing outside the root is readable.
	 */
	public function test_read_tail(): void {
		file_put_contents( $this->root . '/wp-content/debug.log', "one\ntwo\nthree\nfour\n" );
		$fs = new SafeFs( $this->root );

		$all = $fs->read_tail( 'wp-content/debug.log', 1000 );
		$this->assertSame( SafeFs::OK, $all['status'] );
		$this->assertSame( "one\ntwo\nthree\nfour\n", $all['text'] );
		$this->assertFalse( $all['truncated'] );
		$this->assertSame( 19, $all['size'] );

		$tail = $fs->read_tail( 'wp-content/debug.log', 10 );
		$this->assertSame( "ree\nfour\n", substr( $tail['text'], -9 ) );
		$this->assertSame( 10, strlen( $tail['text'] ) );
		$this->assertTrue( $tail['truncated'] );

		$this->assertSame( SafeFs::NOT_FOUND, $fs->read_tail( 'wp-content/nope.log' )['status'] );
		$this->assertSame( SafeFs::OUTSIDE_ROOT, $fs->read_tail( '../outside/secret.txt' )['status'] );

		file_put_contents( $this->root . '/wp-content/empty.log', '' );
		$this->assertSame( '', $fs->read_tail( 'wp-content/empty.log' )['text'] );
	}
}
