<?php
/**
 * WP-Cron audit.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Services;

use WpAuditReader\Cursor;
use WpAuditReader\Finding;
use WpAuditReader\Paginator;

/**
 * Lists scheduled events without their arguments and reports orphaned hooks, very short intervals and a stalled
 * scheduler.
 */
final class CronService implements Service {

	public const SHORT_INTERVAL = 300;
	public const OVERDUE_AFTER  = 3600;
	public const MAX_FINDINGS   = 20;

	/**
	 * Hooks that WordPress core schedules itself.
	 */
	private const CORE_HOOKS = array(
		'wp_version_check',
		'wp_update_plugins',
		'wp_update_themes',
		'wp_scheduled_delete',
		'wp_scheduled_auto_draft_delete',
		'delete_expired_transients',
		'wp_privacy_delete_old_export_files',
		'recovery_mode_clean_expired_keys',
		'wp_site_health_scheduled_check',
		'wp_update_user_counts',
		'wp_https_detection',
		'wp_delete_temp_updater_backups',
		'publish_future_post',
		'importer_scheduled_cleanup',
		'upgrader_scheduled_cleanup',
		'wp_cron_test',
	);

	/**
	 * {@inheritDoc}
	 */
	public function name(): string {
		return 'cron';
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return 'Lists WP-Cron events (hook, next run, schedule, interval, whether core or a registered callback owns the hook; arguments are never returned) with findings for hooks nobody handles, recurring events with an interval under five minutes, events more than an hour overdue and a disabled WP-Cron. Returns a page of events per call: call again with next_cursor while it is set.';
	}

	/**
	 * {@inheritDoc}
	 */
	public function input_schema(): array {
		return array(
			'type'                 => 'object',
			'properties'           => array(
				'cursor' => array( 'type' => 'string' ),
				'limit'  => array(
					'type'    => 'integer',
					'minimum' => 1,
					'maximum' => Paginator::MAX_LIMIT,
				),
			),
			'additionalProperties' => false,
		);
	}

	/**
	 * {@inheritDoc}
	 */
	public function data_schema(): string {
		return 'data/cron.schema.json';
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param array<string,mixed> $input Input.
	 */
	public function run( array $input ): array {
		$cursor = isset( $input['cursor'] ) ? (string) $input['cursor'] : null;
		$limit  = isset( $input['limit'] ) ? (int) $input['limit'] : null;
		$result = self::analyze( $this->collect(), time(), $cursor, $limit );

		return array(
			'data'        => $result['data'],
			'findings'    => $result['findings'],
			'warnings'    => array(),
			'next_cursor' => $result['next_cursor'],
		);
	}

	/**
	 * Gathers the scheduled events.
	 *
	 * @return array{cron_disabled:bool,events:array<int,array{hook:string,next_run:int,schedule:string,interval:?int,args:int,source:string}>}
	 */
	public function collect(): array {
		$events = array();
		$cron   = _get_cron_array();

		foreach ( is_array( $cron ) ? $cron : array() as $timestamp => $hooks ) {
			if ( ! is_array( $hooks ) ) {
				continue;
			}

			foreach ( $hooks as $hook => $entries ) {
				if ( ! is_array( $entries ) ) {
					continue;
				}

				foreach ( $entries as $entry ) {
					$schedule = is_array( $entry ) && isset( $entry['schedule'] ) && is_string( $entry['schedule'] ) ? $entry['schedule'] : '';
					$interval = is_array( $entry ) && isset( $entry['interval'] ) ? (int) $entry['interval'] : null;

					$events[] = array(
						'hook'     => (string) $hook,
						'next_run' => (int) $timestamp,
						'schedule' => $schedule,
						'interval' => '' === $schedule ? null : $interval,
						'args'     => is_array( $entry ) && isset( $entry['args'] ) && is_array( $entry['args'] ) ? count( $entry['args'] ) : 0,
						'source'   => in_array( $hook, self::CORE_HOOKS, true ) ? 'core' : ( has_action( (string) $hook ) ? 'registered' : 'none' ),
					);
				}
			}
		}

		return array(
			'cron_disabled' => defined( 'DISABLE_WP_CRON' ) && (bool) DISABLE_WP_CRON,
			'events'        => $events,
		);
	}

	/**
	 * Turns events into one page of data and, on the first page, findings about all events.
	 *
	 * @param array{cron_disabled:bool,events:array<int,array{hook:string,next_run:int,schedule:string,interval:?int,args:int,source:string}>} $facts  Facts from collect().
	 * @param int                                                                                                                              $now    Unix time.
	 * @param string|null                                                                                                                      $cursor Cursor of the page.
	 * @param int|null                                                                                                                         $limit  Page size.
	 * @return array{data:array<string,mixed>,findings:array<int,array<string,string>>,next_cursor:?string}
	 */
	public static function analyze( array $facts, int $now, ?string $cursor = null, ?int $limit = null ): array {
		$events = $facts['events'];

		usort(
			$events,
			static function ( array $a, array $b ): int {
				return array( $a['next_run'], $a['hook'] ) <=> array( $b['next_run'], $b['hook'] );
			}
		);

		$recurring = 0;
		$overdue   = 0;
		$orphaned  = 0;
		$findings  = array();
		$first     = null === $cursor || null === Cursor::decode( $cursor );

		foreach ( $events as $event ) {
			$recurring += null === $event['interval'] ? 0 : 1;
			$overdue   += $event['next_run'] < $now - self::OVERDUE_AFTER ? 1 : 0;
			$orphaned  += 'none' === $event['source'] ? 1 : 0;

			if ( ! $first || count( $findings ) >= self::MAX_FINDINGS ) {
				continue;
			}

			if ( 'none' === $event['source'] ) {
				$findings[] = Finding::make( 'cron/orphaned-hook', Finding::INFO, 'A scheduled event has no registered callback', $event['hook'], array( 'id' => Finding::slug( $event['hook'] ) ) );
			} elseif ( null !== $event['interval'] && $event['interval'] > 0 && $event['interval'] < self::SHORT_INTERVAL ) {
				$findings[] = Finding::make( 'cron/short-interval', Finding::WARN, 'A recurring event runs more often than every five minutes', $event['hook'] . ' every ' . $event['interval'] . ' s', array( 'id' => Finding::slug( $event['hook'] ) ) );
			}
		}

		if ( $first ) {
			if ( $overdue > 0 ) {
				$findings[] = Finding::make( 'cron/overdue', Finding::WARN, 'Scheduled events are more than an hour overdue, WP-Cron may not be running', $overdue . ' events' );
			}

			if ( $facts['cron_disabled'] ) {
				$findings[] = Finding::make( 'cron/wp-cron-disabled', Finding::INFO, 'WP-Cron is disabled; a system cron must call wp-cron.php', 'DISABLE_WP_CRON=true' );
			}
		}

		$page = Paginator::page( $events, $cursor, $limit );

		$items = array_map(
			static function ( array $event ) use ( $now ): array {
				return array(
					'hook'             => $event['hook'],
					'next_run'         => gmdate( 'c', $event['next_run'] ),
					'overdue_seconds'  => max( 0, $now - $event['next_run'] ),
					'schedule'         => '' === $event['schedule'] ? 'single' : $event['schedule'],
					'interval_seconds' => $event['interval'],
					'argument_count'   => $event['args'],
					'source'           => $event['source'],
				);
			},
			$page['items']
		);

		return array(
			'data'        => array(
				'cron_disabled' => $facts['cron_disabled'],
				'total_events'  => count( $events ),
				'recurring'     => $recurring,
				'overdue'       => $overdue,
				'orphaned'      => $orphaned,
				'truncated'     => $page['truncated'],
				'events'        => $items,
			),
			'findings'    => $findings,
			'next_cursor' => $page['next_cursor'],
		);
	}
}
