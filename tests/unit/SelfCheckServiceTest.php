<?php
/**
 * Tests for the self-check analysis and the tree hash.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Finding;
use WpAuditReader\Services\SelfCheckService;

/**
 * SelfCheckService tests.
 */
final class SelfCheckServiceTest extends TestCase {

	/**
	 * Temporary directory.
	 *
	 * @var string
	 */
	private $dir;

	/**
	 * Builds a small plugin tree.
	 */
	protected function setUp(): void {
		$this->dir = sys_get_temp_dir() . '/wpar-self-' . bin2hex( random_bytes( 6 ) );
		mkdir( $this->dir . '/src/Services', 0777, true );
		file_put_contents( $this->dir . '/plugin.php', '<?php // main' );
		file_put_contents( $this->dir . '/src/B.php', '<?php // b' );
		file_put_contents( $this->dir . '/src/a.php', '<?php // a' );
		file_put_contents( $this->dir . '/src/Services/S.php', '<?php // s' );
	}

	/**
	 * Removes the tree.
	 */
	protected function tearDown(): void {
		foreach ( array( '/src/Services/S.php', '/src/a.php', '/src/B.php', '/plugin.php' ) as $file ) {
			if ( file_exists( $this->dir . $file ) ) {
				unlink( $this->dir . $file );
			}
		}
		rmdir( $this->dir . '/src/Services' );
		rmdir( $this->dir . '/src' );
		rmdir( $this->dir );
	}

	/**
	 * Files are hashed, listed bytewise and formatted like the release's checksums.txt.
	 */
	public function test_manifest_format_and_order(): void {
		$files = SelfCheckService::hash_files( $this->dir );

		$this->assertSame( array( 'plugin.php', 'src/B.php', 'src/Services/S.php', 'src/a.php' ), array_keys( $files ) );
		$this->assertSame( hash( 'sha256', '<?php // main' ), $files['plugin.php'] );

		$manifest = SelfCheckService::manifest( $files );
		$this->assertStringStartsWith( hash( 'sha256', '<?php // main' ) . "  plugin.php\n", $manifest );

		// The release script writes the same lines with sha256sum; verify when the tool exists.
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.system_calls_shell_exec -- test only.
		$shell = (string) shell_exec( 'cd ' . escapeshellarg( $this->dir ) . ' && find . -type f | sed "s|^\./||" | LC_ALL=C sort | while read f; do printf "%s  %s\n" "$(sha256sum "$f" | cut -d" " -f1)" "$f"; done 2>/dev/null' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.system_calls_shell_exec
		if ( '' !== $shell ) {
			$this->assertSame( $shell, $manifest );
		}
	}

	/**
	 * Changing one byte changes the tree hash; the same content gives the same hash.
	 */
	public function test_tree_hash_detects_change(): void {
		$before = hash( 'sha256', SelfCheckService::manifest( SelfCheckService::hash_files( $this->dir ) ) );
		$again  = hash( 'sha256', SelfCheckService::manifest( SelfCheckService::hash_files( $this->dir ) ) );
		file_put_contents( $this->dir . '/src/a.php', '<?php // a!' );
		$after = hash( 'sha256', SelfCheckService::manifest( SelfCheckService::hash_files( $this->dir ) ) );

		$this->assertSame( $before, $again );
		$this->assertNotSame( $before, $after );
	}

	/**
	 * A missing directory yields no files.
	 */
	public function test_missing_directory(): void {
		$this->assertSame( array(), SelfCheckService::hash_files( $this->dir . '/nope' ) );
	}

	/**
	 * Builds facts.
	 *
	 * @param array<string,mixed> $override Overrides.
	 * @return array<string,mixed>
	 */
	private function facts( array $override = array() ): array {
		return array_merge(
			array(
				'version'        => '0.1.0',
				'role'           => array(
					'exists'       => true,
					'minimal'      => true,
					'capabilities' => array( 'audit_reader_read' ),
					'users'        => 1,
				),
				'enabled'        => true,
				'changed_at'     => null,
				'abilities'      => array(
					array(
						'name'        => 'wp-audit-reader/a',
						'readonly'    => true,
						'destructive' => false,
						'idempotent'  => true,
						'mcp_public'  => true,
					),
				),
				'expected_names' => array( 'wp-audit-reader/a' ),
				'update'         => null,
			),
			$override
		);
	}

	/**
	 * Finding keys with severity.
	 *
	 * @param array<string,mixed> $facts Facts.
	 * @return array<string,string>
	 */
	private function findings( array $facts ): array {
		return array_column( SelfCheckService::analyze( $facts )['findings'], 'severity_hint', 'finding_key' );
	}

	/**
	 * A healthy plugin has no findings.
	 */
	public function test_healthy(): void {
		$this->assertSame( array(), $this->findings( $this->facts() ) );
	}

	/**
	 * Role tampering, extra or writable abilities and missing abilities.
	 */
	public function test_tampering_is_critical(): void {
		$role  = $this->findings(
			$this->facts(
				array(
					'role' => array(
						'exists'       => true,
						'minimal'      => false,
						'capabilities' => array( 'audit_reader_read', 'read' ),
						'users'        => 1,
					),
				)
			)
		);
		$extra = $this->findings(
			$this->facts(
				array(
					'abilities' => array(
						array(
							'name'        => 'wp-audit-reader/a',
							'readonly'    => true,
							'destructive' => false,
							'idempotent'  => true,
							'mcp_public'  => true,
						),
						array(
							'name'        => 'wp-audit-reader/delete-posts',
							'readonly'    => false,
							'destructive' => true,
							'idempotent'  => false,
							'mcp_public'  => true,
						),
					),
				)
			)
		);
		$gone  = $this->findings( $this->facts( array( 'abilities' => array() ) ) );

		$this->assertSame( 'critical', $role['self-check/role-not-minimal'] );
		$this->assertSame( 'critical', $extra[ 'self-check/unexpected-ability-' . Finding::slug( 'wp-audit-reader/delete-posts' ) ] );
		$this->assertSame( 'critical', $extra[ 'self-check/ability-not-readonly-' . Finding::slug( 'wp-audit-reader/delete-posts' ) ] );
		$this->assertSame( 'warn', $gone[ 'self-check/ability-missing-' . Finding::slug( 'wp-audit-reader/a' ) ] );
	}

	/**
	 * Informational findings.
	 */
	public function test_info_findings(): void {
		$found = $this->findings(
			$this->facts(
				array(
					'update' => '0.2.0',
					'role'   => array(
						'exists'       => true,
						'minimal'      => true,
						'capabilities' => array( 'audit_reader_read' ),
						'users'        => 0,
					),
				)
			)
		);

		$this->assertSame( 'info', $found['self-check/update-available'] );
		$this->assertSame( 'info', $found['self-check/no-audit-user'] );
	}
}
