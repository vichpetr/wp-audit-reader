<?php
/**
 * Log of the most recent audit requests.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Keeps the last requests as time, ability, result and duration. No input, output, user or address is stored.
 */
final class QueryLog {

	public const OPTION    = 'wpar_query_log';
	public const MAX_ITEMS = 200;
	public const RETENTION = 30 * 86400;

	/**
	 * Records a request and prunes old entries.
	 *
	 * @param string   $ability     Ability or endpoint name.
	 * @param string   $result      "ok" or an error code.
	 * @param int      $duration_ms Duration in milliseconds.
	 * @param int|null $now         Unix time override.
	 */
	public static function record( string $ability, string $result, int $duration_ms, ?int $now = null ): void {
		$now     = $now ?? time();
		$entries = self::all( $now );

		$entries[] = array(
			'time'        => gmdate( 'Y-m-d\TH:i:s\Z', $now ),
			'ability'     => substr( $ability, 0, 80 ),
			'result'      => substr( $result, 0, 80 ),
			'duration_ms' => max( 0, $duration_ms ),
		);

		update_option( self::OPTION, array_slice( $entries, -self::MAX_ITEMS ), false );
	}

	/**
	 * Current entries, oldest first, without those past the retention period.
	 *
	 * @param int|null $now Unix time override.
	 * @return array<int,array{time:string,ability:string,result:string,duration_ms:int}>
	 */
	public static function all( ?int $now = null ): array {
		$now    = $now ?? time();
		$stored = get_option( self::OPTION, array() );
		$out    = array();

		foreach ( is_array( $stored ) ? $stored : array() as $entry ) {
			if ( is_array( $entry ) && isset( $entry['time'], $entry['ability'], $entry['result'], $entry['duration_ms'] ) && (int) strtotime( (string) $entry['time'] ) >= $now - self::RETENTION ) {
				$out[] = array(
					'time'        => (string) $entry['time'],
					'ability'     => (string) $entry['ability'],
					'result'      => (string) $entry['result'],
					'duration_ms' => (int) $entry['duration_ms'],
				);
			}
		}

		return $out;
	}
}
