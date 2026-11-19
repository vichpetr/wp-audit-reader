<?php
/**
 * Environment and version audit.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Services;

use WpAuditReader\Finding;

/**
 * Reports versions, selected PHP directives and security constants. Never reads wp-config.php.
 */
final class EnvironmentService implements Service {

	private const CONSTANTS = array( 'WP_DEBUG', 'WP_DEBUG_DISPLAY', 'DISALLOW_FILE_EDIT', 'DISALLOW_FILE_MODS', 'FORCE_SSL_ADMIN', 'WP_AUTO_UPDATE_CORE' );
	private const INI       = array( 'memory_limit', 'display_errors', 'allow_url_fopen', 'disable_functions', 'open_basedir', 'upload_max_filesize', 'max_execution_time' );

	/**
	 * Last day of security support per PHP branch.
	 */
	private const PHP_EOL = array(
		'7.4' => '2022-11-28',
		'8.0' => '2023-11-26',
		'8.1' => '2025-12-31',
		'8.2' => '2026-12-31',
		'8.3' => '2027-12-31',
		'8.4' => '2028-12-31',
	);

	/**
	 * {@inheritDoc}
	 */
	public function name(): string {
		return 'environment';
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return 'Returns WordPress, PHP, database and web server versions, selected PHP directives, security constants as true/false and pending core updates, with findings for unsupported PHP, display_errors, the file editor and debug mode on production. Call it first in every audit.';
	}

	/**
	 * {@inheritDoc}
	 */
	public function input_schema(): array {
		return array(
			'type'                 => 'object',
			'properties'           => new \stdClass(),
			'additionalProperties' => false,
		);
	}

	/**
	 * {@inheritDoc}
	 */
	public function data_schema(): string {
		return 'data/environment.schema.json';
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param array<string,mixed> $input Unused.
	 */
	public function run( array $input ): array {
		unset( $input );
		$result = self::analyze( $this->collect(), time() );

		return array(
			'data'        => $result['data'],
			'findings'    => $result['findings'],
			'warnings'    => array(),
			'next_cursor' => null,
		);
	}

	/**
	 * Gathers facts from the running site.
	 *
	 * @return array<string,mixed>
	 */
	public function collect(): array {
		global $wpdb;

		$constants = array();
		foreach ( self::CONSTANTS as $name ) {
			$constants[ $name ] = defined( $name ) && (bool) constant( $name );
		}

		$ini = array();
		foreach ( self::INI as $directive ) {
			$value             = ini_get( $directive );
			$ini[ $directive ] = false === $value ? '' : $value;
		}

		$updates = get_site_transient( 'update_core' );
		$latest  = null;
		if ( is_object( $updates ) && ! empty( $updates->updates ) && is_array( $updates->updates ) ) {
			$first = $updates->updates[0];
			if ( is_object( $first ) && isset( $first->response, $first->current ) && 'upgrade' === $first->response ) {
				$latest = (string) $first->current;
			}
		}

		return array(
			'wp_version'       => get_bloginfo( 'version' ),
			'php_version'      => PHP_VERSION,
			'db_server'        => ! empty( $wpdb->is_mariadb ) ? 'MariaDB' : 'MySQL',
			'db_version'       => (string) $wpdb->db_version(),
			'web_server'       => isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : '',
			'multisite'        => is_multisite(),
			'locale'           => get_locale(),
			'timezone'         => wp_timezone_string(),
			'environment_type' => wp_get_environment_type(),
			'ini'              => $ini,
			'constants'        => $constants,
			'latest_core'      => $latest,
		);
	}

	/**
	 * Turns facts into data and findings.
	 *
	 * @param array<string,mixed> $facts Facts from collect().
	 * @param int                 $now   Unix time.
	 * @return array{data:array<string,mixed>,findings:array<int,array<string,string>>}
	 */
	public static function analyze( array $facts, int $now ): array {
		$findings   = array();
		$php_branch = implode( '.', array_slice( explode( '.', (string) $facts['php_version'] ), 0, 2 ) );
		$eol        = self::PHP_EOL[ $php_branch ] ?? null;
		$eol_ts     = null === $eol ? null : (int) strtotime( $eol . ' 23:59:59 UTC' );
		$supported  = null === $eol_ts ? version_compare( $php_branch, '8.4', '>=' ) : $eol_ts >= $now;

		if ( ! $supported ) {
			$findings[] = Finding::make( 'environment/php-unsupported', Finding::CRITICAL, 'PHP branch is past the end of security support', 'PHP ' . $facts['php_version'] );
		} elseif ( null !== $eol_ts && $eol_ts - $now < 180 * 86400 ) {
			$findings[] = Finding::make( 'environment/php-eol-soon', Finding::INFO, 'PHP branch loses security support within 180 days', 'PHP ' . $facts['php_version'] . ' until ' . $eol );
		}

		$display = strtolower( (string) $facts['ini']['display_errors'] );
		if ( in_array( $display, array( '1', 'on', 'true', 'yes', 'stdout', 'stderr' ), true ) ) {
			$findings[] = Finding::make( 'environment/display-errors-on', Finding::WARN, 'PHP display_errors is on', 'display_errors=' . $display );
		}

		if ( empty( $facts['constants']['DISALLOW_FILE_EDIT'] ) ) {
			$findings[] = Finding::make( 'environment/file-editor-enabled', Finding::WARN, 'The theme and plugin file editor is enabled in the administration', 'DISALLOW_FILE_EDIT=false' );
		}

		if ( ! empty( $facts['constants']['WP_DEBUG'] ) && 'production' === $facts['environment_type'] ) {
			$findings[] = Finding::make( 'environment/debug-on-production', Finding::WARN, 'WP_DEBUG is on in a production environment', 'WP_DEBUG=true' );
		}

		$latest = $facts['latest_core'];
		if ( is_string( $latest ) && '' !== $latest && version_compare( $latest, (string) $facts['wp_version'], '>' ) ) {
			$same_branch = self::branch( $latest ) === self::branch( (string) $facts['wp_version'] );
			$findings[]  = Finding::make(
				'environment/wordpress-update-available',
				$same_branch ? Finding::CRITICAL : Finding::WARN,
				$same_branch ? 'A WordPress security release is available' : 'A newer WordPress version is available',
				$facts['wp_version'] . ' -> ' . $latest
			);
		}

		$data = array(
			'wordpress'  => array(
				'version'          => (string) $facts['wp_version'],
				'multisite'        => (bool) $facts['multisite'],
				'locale'           => (string) $facts['locale'],
				'timezone'         => (string) $facts['timezone'],
				'environment_type' => (string) $facts['environment_type'],
			),
			'php'        => array(
				'version'   => (string) $facts['php_version'],
				'supported' => $supported,
				'eol_date'  => $eol,
				'ini'       => $facts['ini'],
			),
			'database'   => array(
				'server'  => (string) $facts['db_server'],
				'version' => (string) $facts['db_version'],
			),
			'web_server' => (string) $facts['web_server'],
			'constants'  => $facts['constants'],
			'updates'    => array(
				'core_available' => is_string( $latest ) && '' !== $latest && version_compare( $latest, (string) $facts['wp_version'], '>' ),
				'core_latest'    => $latest,
			),
		);

		return array(
			'data'     => $data,
			'findings' => $findings,
		);
	}

	/**
	 * Major.minor branch of a WordPress version.
	 *
	 * @param string $version Version.
	 */
	private static function branch( string $version ): string {
		return implode( '.', array_slice( explode( '.', (string) preg_replace( '/-.*$/', '', $version ) ), 0, 2 ) );
	}
}
