<?php
/**
 * Tests for the content analyzer. Markup is assembled at runtime so the source holds no ready-made payloads.
 *
 * @package WpAuditReader
 */

use PHPUnit\Framework\TestCase;
use WpAuditReader\ContentAnalyzer;

/**
 * ContentAnalyzer tests.
 */
final class ContentAnalyzerTest extends TestCase {

	/**
	 * Analyzer for the site example.org.
	 *
	 * @param bool $latin Latin language site.
	 */
	private function analyzer( bool $latin = true ): ContentAnalyzer {
		return new ContentAnalyzer( array( 'example.org' ), array( 'partner.example' ), array(), $latin );
	}

	/**
	 * Builds an element.
	 *
	 * @param string               $tag   Tag name.
	 * @param array<string,string> $attrs Attributes.
	 * @param string               $inner Inner markup; null makes a void element.
	 */
	private function el( string $tag, array $attrs, string $inner = '' ): string {
		$attr = '';
		foreach ( $attrs as $name => $value ) {
			$attr .= sprintf( ' %s="%s"', $name, $value );
		}

		return sprintf( '<%1$s%2$s>%3$s</%1$s>', $tag, $attr, $inner );
	}

	/**
	 * Rules and severities of hits.
	 *
	 * @param string $text  Content.
	 * @param bool   $latin Latin language site.
	 * @return array<string,string>
	 */
	private function rules( string $text, bool $latin = true ): array {
		return array_column( $this->analyzer( $latin )->analyze( $text ), 'severity', 'rule' );
	}

	/**
	 * A casino link is reported as spam.
	 */
	public function test_casino_link(): void {
		$text = 'Read <a href="https://casinotest2.com/play">our favourite pages</a> today.';
		$hits = $this->analyzer()->analyze( $text );

		$this->assertSame( 'spam-link', $hits[0]['rule'] );
		$this->assertSame( 'warn', $hits[0]['severity'] );
		$this->assertSame( 'casinotest2.com', $hits[0]['domain'] );
	}

	/**
	 * A hidden frame to a foreign host is critical.
	 */
	public function test_hidden_frame_is_critical(): void {
		$frame = $this->el( 'iframe', array( 'src' => 'https://tracker.invalid-example.net/x' ) );
		$text  = 'Hello ' . $this->el( 'div', array( 'style' => 'position:absolute;left:-9999px' ), $frame );

		$this->assertSame( 'critical', $this->rules( $text )['hidden-content'] );
	}

	/**
	 * Hidden blocks with foreign links are critical, via several hiding techniques.
	 */
	public function test_hidden_links_via_various_styles(): void {
		$link = $this->el( 'a', array( 'href' => 'https://seo-spam.example.net/' ), 'cheap stuff' );

		foreach ( array( 'display:none', 'visibility: hidden', 'font-size:0', 'width:0;height:0', 'opacity:0;', 'top:-5000px', 'text-indent:-9999px' ) as $style ) {
			$this->assertSame( 'critical', $this->rules( $this->el( 'span', array( 'style' => $style ), $link ) )['hidden-content'] ?? 'missing', $style );
		}
	}

	/**
	 * Hidden blocks without foreign links are fine.
	 */
	public function test_hidden_block_without_links_is_ignored(): void {
		$this->assertSame( array(), $this->rules( $this->el( 'div', array( 'style' => 'display:none' ), 'accordion content' ) ) );
		$own = $this->el( 'a', array( 'href' => 'https://example.org/page' ), 'own' );
		$this->assertSame( array(), $this->rules( $this->el( 'div', array( 'style' => 'display:none' ), $own ) ) );
	}

	/**
	 * Foreign scripts are critical, inline scripts warn, allowed frames are fine.
	 */
	public function test_embeds(): void {
		$this->assertSame( 'critical', $this->rules( $this->el( 'script', array( 'src' => 'https://cdn.badhost.example/x.js' ) ) )['foreign-script'] );
		$this->assertSame( 'warn', $this->rules( $this->el( 'iframe', array( 'src' => '//other.example.net/embed' ) ) )['foreign-frame'] );
		$this->assertSame( 'warn', $this->rules( $this->el( 'script', array(), 'var a = 1;' ) )['inline-script'] );
		$this->assertSame( array(), $this->rules( $this->el( 'iframe', array( 'src' => 'https://www.youtube.com/embed/abc' ) ) ) );
		$this->assertSame( array(), $this->rules( $this->el( 'script', array( 'src' => 'https://example.org/wp-includes/js/x.js' ) ) ) );
	}

	/**
	 * Meta refresh to a foreign host is critical.
	 */
	public function test_meta_refresh(): void {
		$text = sprintf( '<%s http-equiv="refresh" content="0;url=https://redirect.example.net/">', 'meta' );

		$this->assertSame( 'critical', $this->rules( $text )['meta-refresh'] );
	}

	/**
	 * Many links to one domain form a link farm; a few are informational.
	 */
	public function test_link_farm_and_plain_links(): void {
		$text = '';
		for ( $i = 0; $i < 6; $i++ ) {
			$text .= $this->el( 'a', array( 'href' => "https://farm.example.net/p$i" ), "page $i" ) . ' ';
		}
		$this->assertSame( 'warn', $this->rules( $text )['link-farm'] );

		$one = $this->el( 'a', array( 'href' => 'https://news.example.net/article' ), 'article' );
		$this->assertSame( array( 'foreign-link' => 'info' ), $this->rules( $one ) );
	}

	/**
	 * Common sites, the site itself and configured domains are not foreign.
	 */
	public function test_allowed_and_own_domains(): void {
		$text = implode(
			' ',
			array(
				'<a href="https://www.facebook.com/page">fb</a>',
				'<a href="https://maps.google.com/?q=x">map</a>',
				'<a href="https://blog.example.org/post">blog</a>',
				'<a href="/relative/path">rel</a>',
				'<a href="https://partner.example/x">partner</a>',
				'<a href="mailto:a@b.cz">mail</a>',
			)
		);

		$this->assertSame( array(), $this->rules( $text ) );
	}

	/**
	 * Lookalike hosts are not mistaken for allowed ones.
	 */
	public function test_lookalike_domains_are_foreign(): void {
		$text = '<a href="https://facebook.com.evil.example/x">x</a> <a href="https://notexample.org/">y</a>';

		$this->assertArrayHasKey( 'foreign-link', $this->rules( $text ) );
		$this->assertCount( 2, $this->analyzer()->analyze( $text ) );
	}

	/**
	 * Mostly non-Latin text on a Latin site is flagged, but not on a Cyrillic site.
	 */
	public function test_foreign_language(): void {
		$text = str_repeat( 'Привет мир, это спам. ', 20 );

		$this->assertSame( 'warn', $this->rules( $text )['foreign-language'] );
		$this->assertSame( array(), $this->rules( $text, false ) );
		$this->assertSame( array(), $this->rules( str_repeat( 'Příliš žluťoučký kůň úpěl ďábelské ódy. ', 10 ) ) );
	}

	/**
	 * Context is short and carries no markup structure beyond the snippet.
	 */
	public function test_context_is_short(): void {
		$text = str_repeat( 'lorem ipsum ', 200 ) . '<a href="https://casino-x.example.net/">casino</a>' . str_repeat( ' dolor sit', 200 );

		foreach ( $this->analyzer()->analyze( $text ) as $hit ) {
			$this->assertLessThanOrEqual( ContentAnalyzer::MAX_CONTEXT, strlen( $hit['context'] ) );
		}
	}

	/**
	 * Configured spam words apply.
	 */
	public function test_custom_words(): void {
		$analyzer = new ContentAnalyzer( array( 'example.org' ), array(), array( 'zlatá-rybka' ) );
		$hits     = $analyzer->analyze( '<a href="https://shop.example.net/">zlatá-rybka akce</a>' );

		$this->assertContains( 'spam-link', array_column( $hits, 'rule' ) );
	}

	/**
	 * Ordinary prose and malformed markup cause no errors or hits.
	 */
	public function test_plain_and_malformed_input(): void {
		$this->assertSame( array(), $this->analyzer()->analyze( '' ) );
		$this->assertSame( array(), $this->analyzer()->analyze( 'Just a paragraph with <b>bold</b> text and 5 < 6.' ) );
		$this->assertIsArray( $this->analyzer()->analyze( '<a href="https://x.example.net/ <div style="display:none' ) );
	}
}
