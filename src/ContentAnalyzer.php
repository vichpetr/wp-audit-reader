<?php
/**
 * Static analysis of content for injected links, embeds and hidden spam.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Reads content strictly as text: nothing is parsed into a DOM, rendered or executed.
 */
final class ContentAnalyzer {

	public const MAX_CONTEXT = 160;

	/**
	 * Domains that are not reported as foreign. Subdomains match too.
	 */
	public const DEFAULT_ALLOWED = array(
		'facebook.com',
		'fb.com',
		'instagram.com',
		'youtube.com',
		'youtu.be',
		'youtube-nocookie.com',
		'google.com',
		'google.cz',
		'googleapis.com',
		'gstatic.com',
		'googletagmanager.com',
		'wordpress.org',
		'wordpress.com',
		'w.org',
		'gravatar.com',
		'twitter.com',
		'x.com',
		'linkedin.com',
		'vimeo.com',
		'mapy.cz',
		'seznam.cz',
		'wikipedia.org',
		'gov.cz',
		'schema.org',
		'w3.org',
		'creativecommons.org',
		'github.com',
	);

	/**
	 * Words that mark spam links, matched against the address and the link text.
	 */
	public const DEFAULT_WORDS = array( 'casino', 'kasino', 'sázk', 'sazk', 'poker', 'betting', 'gambl', 'slots', 'viagra', 'cialis', 'pharma', 'farma', 'porn', 'escort' );

	private const HIDDEN_STYLE = '(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|pt)?\s*(?=;|["\'])|(?:left|top|text-indent)\s*:\s*-\d{3,}(?:px|em)?|(?:width|height)\s*:\s*0(?:px)?\s*(?=;|["\'])|opacity\s*:\s*0\s*(?=;|["\']))';

	/**
	 * Hosts treated as the site itself.
	 *
	 * @var string[]
	 */
	private $own_hosts;

	/**
	 * Allowed foreign domains.
	 *
	 * @var string[]
	 */
	private $allowed;

	/**
	 * Regular expression of spam words, or empty when none.
	 *
	 * @var string
	 */
	private $word_pattern;

	/**
	 * Whether the site language uses the Latin alphabet.
	 *
	 * @var bool
	 */
	private $latin_site;

	/**
	 * Creates an analyzer.
	 *
	 * @param string[] $own_hosts       Hosts of the site.
	 * @param string[] $extra_allowed   Extra allowed domains.
	 * @param string[] $extra_words     Extra spam words.
	 * @param bool     $latin_site      Whether the site language is Latin-based.
	 */
	public function __construct( array $own_hosts, array $extra_allowed = array(), array $extra_words = array(), bool $latin_site = true ) {
		$this->own_hosts  = array_map( array( self::class, 'normalize_host' ), $own_hosts );
		$this->allowed    = array_merge( self::DEFAULT_ALLOWED, array_map( array( self::class, 'normalize_host' ), $extra_allowed ) );
		$this->latin_site = $latin_site;

		$words  = array_values(
			array_filter(
				array_map( 'trim', array_merge( self::DEFAULT_WORDS, $extra_words ) ),
				static function ( string $word ): bool {
					return '' !== $word;
				}
			)
		);
		$quoted = array_map(
			static function ( string $word ): string {
				return preg_quote( $word, '~' );
			},
			$words
		);

		$this->word_pattern = array() === $quoted ? '' : '~(?:' . implode( '|', $quoted ) . ')~iu';
	}

	/**
	 * Analyzes one piece of content.
	 *
	 * @param string $text Raw content.
	 * @return array<int,array{rule:string,severity:string,domain:?string,count:int,context:string}>
	 */
	public function analyze( string $text ): array {
		$hits = array();

		$this->hidden_blocks( $text, $hits );
		$this->embeds( $text, $hits );
		$this->meta_refresh( $text, $hits );
		$this->links( $text, $hits );
		$this->language( $text, $hits );

		return $hits;
	}

	/**
	 * Hidden elements holding foreign links or embeds.
	 *
	 * @param string                         $text Content.
	 * @param array<int,array<string,mixed>> $hits Hits, appended to.
	 */
	private function hidden_blocks( string $text, array &$hits ): void {
		if ( false === preg_match_all( '~<(\w+)\b[^>]*\bstyle\s*=\s*(["\'])[^"\']*' . self::HIDDEN_STYLE . '[^"\']*\2[^>]*>~i', $text, $matches, PREG_OFFSET_CAPTURE ) || array() === $matches[0] ) {
			return;
		}

		foreach ( $matches[0] as $index => $match ) {
			$offset = (int) $match[1];
			$region = substr( $text, $offset, 2000 );
			$close  = stripos( $region, '</' . $matches[1][ $index ][0] . '>' );
			$region = false === $close ? $region : substr( $region, 0, $close );

			$domains = $this->foreign_hosts( $region );
			if ( array() === $domains ) {
				continue;
			}

			$hits[] = $this->hit( 'hidden-content', 'critical', $domains[0], count( $domains ), $text, $offset );
		}
	}

	/**
	 * Script, iframe, object and embed tags.
	 *
	 * @param string                         $text Content.
	 * @param array<int,array<string,mixed>> $hits Hits, appended to.
	 */
	private function embeds( string $text, array &$hits ): void {
		if ( 0 === preg_match_all( '~<(script|iframe|object|embed)\b([^>]*)>~i', $text, $matches, PREG_OFFSET_CAPTURE ) ) {
			return;
		}

		foreach ( $matches[0] as $index => $match ) {
			$tag        = strtolower( $matches[1][ $index ][0] );
			$offset     = (int) $match[1];
			$has_source = 1 === preg_match( '~\b(?:src|data)\s*=\s*(["\'])(.*?)\1~is', $matches[2][ $index ][0], $source );
			$host       = $has_source ? self::host_of( $source[2] ) : null;

			if ( null !== $host && $this->is_foreign( $host ) ) {
				$hits[] = $this->hit( 'script' === $tag ? 'foreign-script' : 'foreign-frame', 'script' === $tag ? 'critical' : 'warn', $host, 1, $text, $offset );
			} elseif ( 'script' === $tag && ! $has_source ) {
				$hits[] = $this->hit( 'inline-script', 'warn', null, 1, $text, $offset );
			}
		}
	}

	/**
	 * Meta refresh redirects to foreign hosts.
	 *
	 * @param string                         $text Content.
	 * @param array<int,array<string,mixed>> $hits Hits, appended to.
	 */
	private function meta_refresh( string $text, array &$hits ): void {
		if ( 0 === preg_match_all( '~<meta\b[^>]*http-equiv\s*=\s*["\']?refresh[^>]*>~i', $text, $matches, PREG_OFFSET_CAPTURE ) ) {
			return;
		}

		foreach ( $matches[0] as $match ) {
			$host = self::host_of( $match[0] );
			if ( null !== $host && $this->is_foreign( $host ) ) {
				$hits[] = $this->hit( 'meta-refresh', 'critical', $host, 1, $text, (int) $match[1] );
			}
		}
	}

	/**
	 * Foreign links, spam words and link farms.
	 *
	 * @param string                         $text Content.
	 * @param array<int,array<string,mixed>> $hits Hits, appended to.
	 */
	private function links( string $text, array &$hits ): void {
		$counts = array();
		$first  = array();

		if ( false !== preg_match_all( '~<a\b[^>]*?\bhref\s*=\s*(["\'])(.*?)\1[^>]*>(.*?)</a\s*>~is', $text, $anchors, PREG_OFFSET_CAPTURE ) ) {
			foreach ( $anchors[0] as $index => $anchor ) {
				$host = self::host_of( $anchors[2][ $index ][0] );
				if ( null === $host || ! $this->is_foreign( $host ) ) {
					continue;
				}
				$counts[ $host ] = ( $counts[ $host ] ?? 0 ) + 1;
				$first[ $host ]  = $first[ $host ] ?? (int) $anchor[1];

				if ( '' !== $this->word_pattern && 1 === preg_match( $this->word_pattern, $anchors[2][ $index ][0] . ' ' . preg_replace( '~<[^>]*>~', '', $anchors[3][ $index ][0] ) ) ) {
					$hits[] = $this->hit( 'spam-link', 'warn', $host, 1, $text, (int) $anchor[1] );
				}
			}
		}

		foreach ( $this->all_hosts( $text ) as $host => $position ) {
			if ( ! isset( $counts[ $host ] ) ) {
				$counts[ $host ] = 1;
				$first[ $host ]  = $position;
			}
		}

		foreach ( $counts as $host => $count ) {
			$hits[] = $this->hit( $count >= 5 ? 'link-farm' : 'foreign-link', $count >= 5 ? 'warn' : 'info', (string) $host, $count, $text, $first[ $host ] );
		}
	}

	/**
	 * Mostly non-Latin text on a Latin-language site.
	 *
	 * @param string                         $text Content.
	 * @param array<int,array<string,mixed>> $hits Hits, appended to.
	 */
	private function language( string $text, array &$hits ): void {
		$length = strlen( $text );
		if ( ! $this->latin_site || $length < 200 ) {
			return;
		}

		$foreign = preg_match_all( '~[\x{0400}-\x{04FF}\x{4E00}-\x{9FFF}\x{0600}-\x{06FF}\x{0E00}-\x{0E7F}]~u', $text );
		if ( false !== $foreign && $foreign * 3 > mb_strlen( $text, 'UTF-8' ) ) {
			$hits[] = $this->hit( 'foreign-language', 'warn', null, (int) $foreign, $text, 0 );
		}
	}

	/**
	 * Foreign hosts of every URL in a region.
	 *
	 * @param string $region Text region.
	 * @return string[]
	 */
	private function foreign_hosts( string $region ): array {
		return array_keys( $this->all_hosts( $region ) );
	}

	/**
	 * Foreign hosts found in a text with the position of their first URL.
	 *
	 * @param string $text Text.
	 * @return array<string,int>
	 */
	private function all_hosts( string $text ): array {
		$found = array();

		if ( false === preg_match_all( '~(?:https?:)?//[A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,}[^\s"\'<>)]*~i', $text, $matches, PREG_OFFSET_CAPTURE ) ) {
			return $found;
		}

		foreach ( $matches[0] as $match ) {
			$host = self::host_of( $match[0] );
			if ( null !== $host && $this->is_foreign( $host ) && ! isset( $found[ $host ] ) ) {
				$found[ $host ] = (int) $match[1];
			}
		}

		return $found;
	}

	/**
	 * Whether a host is neither the site nor an allowed domain.
	 *
	 * @param string $host Host.
	 */
	private function is_foreign( string $host ): bool {
		foreach ( array_merge( $this->own_hosts, $this->allowed ) as $known ) {
			if ( '' !== $known && ( $host === $known || self::ends_with( $host, '.' . $known ) ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Builds a hit with a short context.
	 *
	 * @param string      $rule     Rule slug.
	 * @param string      $severity Severity.
	 * @param string|null $domain   Domain involved.
	 * @param int         $count    Number of occurrences.
	 * @param string      $text     Full text.
	 * @param int         $offset   Position of the match.
	 * @return array{rule:string,severity:string,domain:?string,count:int,context:string}
	 */
	private function hit( string $rule, string $severity, ?string $domain, int $count, string $text, int $offset ): array {
		$context = (string) preg_replace( '~\s+~', ' ', substr( $text, max( 0, $offset - 40 ), self::MAX_CONTEXT ) );

		return array(
			'rule'     => $rule,
			'severity' => $severity,
			'domain'   => $domain,
			'count'    => $count,
			'context'  => substr( $context, 0, self::MAX_CONTEXT ),
		);
	}

	/**
	 * Host of a URL, lowercase without "www.", or null for relative or invalid URLs.
	 *
	 * @param string $url URL or text containing one.
	 */
	private static function host_of( string $url ): ?string {
		if ( 1 !== preg_match( '~(?:https?:)?//([A-Za-z0-9][A-Za-z0-9.\-]*)~i', $url, $match ) ) {
			return null;
		}

		return self::normalize_host( $match[1] );
	}

	/**
	 * Lowercase host without "www." and a trailing dot.
	 *
	 * @param string $host Host.
	 */
	private static function normalize_host( string $host ): string {
		$host = strtolower( trim( $host, ". \t\n\r" ) );

		return 0 === strpos( $host, 'www.' ) ? (string) substr( $host, 4 ) : $host;
	}

	/**
	 * Suffix test for PHP 7.4.
	 *
	 * @param string $haystack Text.
	 * @param string $suffix   Suffix.
	 */
	private static function ends_with( string $haystack, string $suffix ): bool {
		return '' === $suffix || substr( $haystack, -strlen( $suffix ) ) === $suffix;
	}
}
