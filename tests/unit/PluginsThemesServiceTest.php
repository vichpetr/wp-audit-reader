<?php
/**
 * Tests for the plugin and theme inventory analysis, with mocked WordPress.org answers.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\Services\PluginsThemesService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * PluginsThemesService analysis tests.
 */
final class PluginsThemesServiceTest extends TestCase {

	use SchemaAssertions;

	private const NOW = 1800000000;

	/**
	 * Builds an inventory entry.
	 *
	 * @param string                        $slug     Slug.
	 * @param array<string,mixed>           $override Overrides.
	 * @param array<string,mixed>|bool|null $dir Directory data.
	 * @return array<string,mixed>
	 */
	private function item( string $slug, array $override = array(), $dir = null ): array {
		return array_merge(
			array(
				'type'        => 'plugin',
				'slug'        => $slug,
				'name'        => ucfirst( $slug ),
				'version'     => '1.0',
				'active'      => true,
				'author'      => 'Someone',
				'uri'         => '',
				'modified'    => null,
				'update'      => null,
				'auto_update' => false,
				'directory'   => $dir,
			),
			$override
		);
	}

	/**
	 * Directory data for a healthy, recently updated plugin.
	 *
	 * @param array<string,mixed> $override Overrides.
	 * @return array<string,mixed>
	 */
	private function healthy( array $override = array() ): array {
		return array_merge(
			array(
				'closed'          => false,
				'last_updated'    => gmdate( 'Y-m-d H:i:s', self::NOW - 30 * 86400 ),
				'active_installs' => 100000,
				'tested'          => '7.1',
			),
			$override
		);
	}

	/**
	 * Findings of a single analysis.
	 *
	 * @param array<int,array<string,mixed>> $items   Items.
	 * @param array<string,mixed>            $context Context.
	 * @return array<string,string>
	 */
	private function findings( array $items, array $context = array() ): array {
		$out = PluginsThemesService::analyze(
			$items,
			'7.1.5',
			self::NOW,
			array_merge(
				array(
					'total_inactive_themes' => 0,
					'first_page'            => true,
				),
				$context
			)
		);

		return array_column( $out['findings'], 'severity_hint', 'finding_key' );
	}

	/**
	 * A healthy plugin has no findings and valid data.
	 */
	public function test_healthy_plugin(): void {
		$out = PluginsThemesService::analyze(
			array( $this->item( 'akismet', array(), $this->healthy() ) ),
			'7.1.5',
			self::NOW,
			array(
				'total_inactive_themes' => 0,
				'first_page'            => true,
			)
		);

		$this->assertSame( array(), $out['findings'] );
		$this->assertSame( 'found', $out['data']['items'][0]['wporg']['status'] );
		$this->assert_matches_schema( array_merge( array( 'total' => 1 ), $out['data'] ), 'data/plugins-themes.schema.json' );
	}

	/**
	 * WordPress.org success, 404 and error answers.
	 */
	public function test_directory_outcomes(): void {
		$found = $this->findings(
			array(
				$this->item( 'premium', array(), null ),
				$this->item( 'gone', array(), $this->healthy( array( 'closed' => true ) ) ),
				$this->item( 'offline', array(), false ),
			)
		);

		$this->assertSame( 'info', $found['plugins/not-on-wporg-premium'] );
		$this->assertSame( 'critical', $found['plugins/closed-gone'] );
		$this->assertSame( 'info', $found['plugins/cannot-verify-offline'] );
	}

	/**
	 * Staleness and compatibility.
	 */
	public function test_stale_and_incompatible(): void {
		$found = $this->findings(
			array(
				$this->item( 'old', array(), $this->healthy( array( 'last_updated' => gmdate( 'Y-m-d H:i:s', self::NOW - 800 * 86400 ) ) ) ),
				$this->item( 'untested', array(), $this->healthy( array( 'tested' => '6.4' ) ) ),
				$this->item( 'ok', array(), $this->healthy( array( 'tested' => '7.0' ) ) ),
			)
		);

		$this->assertSame( 'warn', $found['plugins/stale-old'] );
		$this->assertSame( 'warn', $found['plugins/incompatible-untested'] );
		$this->assertArrayNotHasKey( 'plugins/incompatible-ok', $found );
	}

	/**
	 * Updates, auto-updates and inactive plugins.
	 */
	public function test_updates_and_inactive(): void {
		$found = $this->findings(
			array(
				$this->item( 'pending', array( 'update' => '2.0' ), $this->healthy() ),
				$this->item(
					'auto',
					array(
						'update'      => '2.0',
						'auto_update' => true,
					),
					$this->healthy()
				),
				$this->item( 'idle', array( 'active' => false ), $this->healthy() ),
			)
		);

		$this->assertSame( 'warn', $found['plugins/update-available-pending'] );
		$this->assertSame( 'info', $found['plugins/auto-update-off-pending'] );
		$this->assertArrayNotHasKey( 'plugins/auto-update-off-auto', $found );
		$this->assertSame( 'info', $found['plugins/inactive-idle'] );
	}

	/**
	 * Themes: separate keys, no inactive-plugin finding, and a hint about many themes.
	 */
	public function test_themes(): void {
		$found = $this->findings(
			array(
				$this->item(
					'twentyold',
					array(
						'type'   => 'theme',
						'active' => false,
					),
					null
				),
			),
			array( 'total_inactive_themes' => 5 )
		);

		$this->assertArrayHasKey( 'themes/not-on-wporg-twentyold', $found );
		$this->assertArrayHasKey( 'themes/too-many-themes', $found );
		$this->assertArrayNotHasKey( 'plugins/inactive-twentyold', $found );
	}

	/**
	 * Must-use plugins and drop-ins are listed without a directory lookup.
	 */
	public function test_mu_plugins_and_dropins_are_not_looked_up(): void {
		$out = PluginsThemesService::analyze(
			array(
				$this->item( 'loader', array( 'type' => 'mu-plugin' ), null ),
				$this->item( 'object-cache', array( 'type' => 'drop-in' ), null ),
			),
			'7.1.5',
			self::NOW,
			array(
				'total_inactive_themes' => 0,
				'first_page'            => true,
			)
		);

		$this->assertSame( array(), $out['findings'] );
		$this->assertSame( 'n/a', $out['data']['items'][0]['wporg']['status'] );
	}
}
