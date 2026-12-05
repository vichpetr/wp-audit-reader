<?php
/**
 * Content scan against a real WordPress database.
 *
 * @package WpAuditReader
 */

use WpAuditReader\Envelope;
use WpAuditReader\Finding;
use WpAuditReader\Services\ContentScanService;
use WpAuditReader\Tests\SchemaAssertions;

/**
 * Integration tests for the content scan.
 */
final class ContentScanServiceIntegrationTest extends WP_UnitTestCase {

	use SchemaAssertions;

	/**
	 * Content is stored as an administrator would, so kses does not strip the markup under test.
	 */
	public function set_up(): void {
		parent::set_up();
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
	}

	/**
	 * Builds an element; payload markup is assembled at runtime.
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
	 * Runs every batch and merges findings and items.
	 *
	 * @param int $batch Batch size.
	 * @return array{findings:array<int,array<string,string>>,items:array<int,array<string,mixed>>,calls:int}
	 */
	private function scan_all( int $batch = 100 ): array {
		$service = new ContentScanService();
		$out     = array(
			'findings' => array(),
			'items'    => array(),
			'calls'    => 0,
		);
		$cursor  = null;

		do {
			$input = array( 'batch' => $batch );
			if ( null !== $cursor ) {
				$input['cursor'] = $cursor;
			}
			$result = $service->run( $input );
			$this->assert_matches_schema( $result['data'], 'data/content-scan.schema.json' );

			$response = Envelope::for_site()->build( $result['data'], $result['findings'], $result['warnings'], $result['next_cursor'] );
			$this->assert_matches_schema( $response );

			$out['findings'] = array_merge( $out['findings'], $result['findings'] );
			$out['items']    = array_merge( $out['items'], $result['data']['items'] );
			$cursor          = $result['next_cursor'];
			++$out['calls'];
		} while ( null !== $cursor && $out['calls'] < 200 );

		return $out;
	}

	/**
	 * A casino link and a hidden frame are found; ordinary links to Facebook and Google are not.
	 */
	public function test_finds_injected_content_and_ignores_normal_links(): void {
		$casino = $this->el( 'a', array( 'href' => 'https://casinotest2.com/play' ), 'best offers' );
		$hidden = $this->el( 'div', array( 'style' => 'position:absolute;left:-9999px' ), $this->el( 'iframe', array( 'src' => 'https://tracker.invalid-example.net/x' ) ) );
		$normal = $this->el( 'a', array( 'href' => 'https://www.facebook.com/skola' ), 'Facebook' ) . ' ' . $this->el( 'a', array( 'href' => 'https://www.google.com/maps' ), 'Mapa' );

		$bad_id    = self::factory()->post->create( array( 'post_content' => 'Hello ' . $casino ) );
		$hidden_id = self::factory()->post->create(
			array(
				'post_content' => 'Hi ' . $hidden,
				'post_status'  => 'draft',
			)
		);
		$good_id   = self::factory()->post->create( array( 'post_content' => 'Follow us: ' . $normal ) );

		$out    = $this->scan_all();
		$by_key = array_column( $out['findings'], 'severity_hint', 'finding_key' );

		$this->assertSame( 'warn', $by_key[ "content/spam-link-post-$bad_id" ] );
		$this->assertSame( 'critical', $by_key[ "content/hidden-content-post-$hidden_id" ] );
		foreach ( $out['findings'] as $finding ) {
			$this->assertStringNotContainsString( "post-$good_id", $finding['finding_key'] );
			$this->assertLessThanOrEqual( 200, strlen( $finding['evidence'] ) );
		}
		$ids = array_column( $out['items'], 'id' );
		$this->assertNotContains( (string) $good_id, $ids );
	}

	/**
	 * Comments, widgets and custom fields are scanned too.
	 */
	public function test_scans_comments_widgets_and_meta(): void {
		$link = $this->el( 'a', array( 'href' => 'https://pills-shop.example.net/' ), 'cheap pharma' );

		$post_id    = self::factory()->post->create( array( 'post_content' => 'Clean' ) );
		$comment_id = self::factory()->comment->create(
			array(
				'comment_post_ID' => $post_id,
				'comment_content' => 'Nice ' . $link,
			)
		);
		update_option(
			'widget_text',
			array(
				2 => array(
					'title' => 'Box',
					'text'  => $link,
				),
			)
		);
		update_post_meta( $post_id, 'custom_html', $link );

		$findings = array_column( $this->scan_all( 1 )['findings'], 'finding_key' );

		$this->assertContains( "content/spam-link-comment-$comment_id", $findings );
		$this->assertContains( 'content/spam-link-option-widget_text', $findings );
		$this->assertContains( 'content/' . Finding::slug( "spam-link-meta-$post_id:custom_html" ), $findings );
	}

	/**
	 * A fresh site with ordinary content has no warn or critical findings, whatever the batch size.
	 */
	public function test_clean_content_has_no_findings(): void {
		self::factory()->post->create_many( 5, array( 'post_content' => '<p>Ahoj světe, <a href="/kontakt">kontakt</a>.</p>' ) );

		foreach ( array( 1, 3, 100 ) as $batch ) {
			$this->assertSame( array(), $this->scan_all( $batch )['findings'], "Batch $batch" );
		}
	}

	/**
	 * A forged cursor does not break the scan.
	 */
	public function test_bad_cursor_restarts(): void {
		$result = ( new ContentScanService() )->run( array( 'cursor' => 'garbage!!' ) );

		$this->assertSame( 'posts', $result['data']['source'] );
	}
}
