<?php
/**
 * Offset pagination over in-memory lists.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Slices a list and produces the cursor of the next page.
 */
final class Paginator {

	public const DEFAULT_LIMIT = 100;
	public const MAX_LIMIT     = 500;

	/**
	 * Returns one page.
	 *
	 * @param array<int,mixed> $items  Full list.
	 * @param string|null      $cursor Cursor from the previous page; an invalid cursor starts from the beginning.
	 * @param int|null         $limit  Page size, clamped to 1..MAX_LIMIT.
	 * @return array{items:array<int,mixed>,next_cursor:?string,truncated:bool}
	 */
	public static function page( array $items, ?string $cursor = null, ?int $limit = null ): array {
		$limit  = min( self::MAX_LIMIT, max( 1, $limit ?? self::DEFAULT_LIMIT ) );
		$offset = self::offset( $cursor );
		$items  = array_values( $items );
		$slice  = array_slice( $items, $offset, $limit );
		$next   = $offset + $limit;
		$more   = $next < count( $items );

		return array(
			'items'       => $slice,
			'next_cursor' => $more ? Cursor::encode( (string) $next ) : null,
			'truncated'   => $more,
		);
	}

	/**
	 * Offset encoded in a cursor.
	 *
	 * @param string|null $cursor Cursor.
	 */
	private static function offset( ?string $cursor ): int {
		if ( null === $cursor ) {
			return 0;
		}

		$decoded = Cursor::decode( $cursor );

		return null !== $decoded && 1 === preg_match( '~^\d{1,9}$~', $decoded ) ? (int) $decoded : 0;
	}
}
