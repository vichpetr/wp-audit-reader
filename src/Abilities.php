<?php
/**
 * Registration of audit services as abilities and of the dedicated MCP server.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

use WpAuditReader\Services\ConfigurationService;
use WpAuditReader\Services\ContentScanService;
use WpAuditReader\Services\CoreIntegrityService;
use WpAuditReader\Services\CronService;
use WpAuditReader\Services\DatabaseService;
use WpAuditReader\Services\DebugLogService;
use WpAuditReader\Services\EnvironmentService;
use WpAuditReader\Services\PluginIntegrityService;
use WpAuditReader\Services\PluginsThemesService;
use WpAuditReader\Services\SelfCheckService;
use WpAuditReader\Services\Service;
use WpAuditReader\Services\SuspiciousFilesService;
use WpAuditReader\Services\UsersAccessService;

/**
 * Exposes a fixed list of read-only abilities and nothing else.
 */
final class Abilities {

	public const NAMESPACE_SLUG = 'wp-audit-reader';
	public const CATEGORY       = 'wp-audit-reader';
	public const SERVER_ID      = 'wp-audit-reader';
	public const REST_NAMESPACE = 'audit-reader';
	public const REST_ROUTE     = 'mcp';

	/**
	 * The fixed list of services. Adding a service here is the only way to expose it.
	 *
	 * @return Service[]
	 */
	public static function services(): array {
		return array(
			new SelfCheckService(),
			new EnvironmentService(),
			new PluginsThemesService(),
			new CoreIntegrityService(),
			new PluginIntegrityService(),
			new SuspiciousFilesService(),
			new ContentScanService(),
			new UsersAccessService(),
			new ConfigurationService(),
			new CronService(),
			new DatabaseService(),
			new DebugLogService(),
		);
	}

	/**
	 * Ability names of the fixed list.
	 *
	 * @return string[]
	 */
	public static function ability_names(): array {
		return array_map(
			static function ( Service $service ): string {
				return self::NAMESPACE_SLUG . '/' . $service->name();
			},
			self::services()
		);
	}

	/**
	 * Registers the hooks. Called only when the Abilities API and the MCP Adapter are present.
	 */
	public static function hooks(): void {
		add_action( 'wp_abilities_api_categories_init', array( self::class, 'register_category' ) );
		add_action( 'wp_abilities_api_init', array( self::class, 'register_abilities' ) );
		add_action( 'mcp_adapter_init', array( self::class, 'register_server' ) );
		add_filter( 'mcp_adapter_create_default_server', '__return_false' );
		add_filter( 'rest_request_after_callbacks', array( self::class, 'restore_denial_status' ), 10, 3 );
	}

	/**
	 * Registers the ability category.
	 */
	public static function register_category(): void {
		wp_register_ability_category(
			self::CATEGORY,
			array(
				'label'       => __( 'Site audit (read-only)', 'wp-audit-reader' ),
				'description' => __( 'Read-only audit of the WordPress installation.', 'wp-audit-reader' ),
			)
		);
	}

	/**
	 * Registers one ability per service.
	 */
	public static function register_abilities(): void {
		foreach ( self::services() as $service ) {
			wp_register_ability(
				strtolower( self::NAMESPACE_SLUG . '/' . $service->name() ),
				array(
					'label'               => ucwords( str_replace( '-', ' ', $service->name() ) ),
					'description'         => $service->description(),
					'category'            => self::CATEGORY,
					'input_schema'        => $service->input_schema(),
					'output_schema'       => Schemas::output( Schemas::load( $service->data_schema() ) ),
					'execute_callback'    => static function ( $input = null ) use ( $service ) {
						return self::execute( $service, is_array( $input ) ? $input : array() );
					},
					'permission_callback' => static function () {
						return ( new AccessGuard() )->check( false );
					},
					'meta'                => array(
						'show_in_rest' => false,
						'mcp'          => array( 'public' => true ),
						'annotations'  => array(
							'readonly'    => true,
							'destructive' => false,
							'idempotent'  => true,
						),
					),
				)
			);
		}
	}

	/**
	 * Creates the dedicated MCP server with exactly the fixed list of abilities.
	 *
	 * @param object $adapter The MCP Adapter instance.
	 */
	public static function register_server( $adapter ): void {
		if ( ! is_object( $adapter ) || ! method_exists( $adapter, 'create_server' ) ) {
			return;
		}

		$adapter->create_server(
			self::SERVER_ID,
			self::REST_NAMESPACE,
			self::REST_ROUTE,
			'WP Audit Reader',
			'Read-only audit of this WordPress site.',
			defined( 'WPAR_VERSION' ) ? WPAR_VERSION : '0',
			array( '\\WP\\MCP\\Transport\\HttpTransport' ),
			'\\WP\\MCP\\Infrastructure\\ErrorHandling\\ErrorLogMcpErrorHandler',
			null,
			self::ability_names(),
			array(),
			array(),
			array( self::class, 'transport_permission' )
		);
	}

	/**
	 * Transport-level permission: the full access guard, counted and logged once per HTTP request.
	 *
	 * @param \WP_REST_Request<array<string,mixed>> $request Request.
	 * @return bool
	 */
	public static function transport_permission( \WP_REST_Request $request ): bool {
		$repeated = AccessGuard::was_checked( $request );
		$result   = ( new AccessGuard() )->check_request( $request );

		if ( true !== $result && ! $repeated ) {
			QueryLog::record( 'mcp', 'denied:' . $result->get_error_code(), 0 );
		}

		return true === $result;
	}

	/**
	 * Gives denied MCP requests the real status (401, 403, 429) instead of the adapter's generic refusal.
	 *
	 * @param \WP_REST_Response|\WP_HTTP_Response|\WP_Error|mixed $response Response or error so far.
	 * @param mixed                                               $handler  Route handler.
	 * @param \WP_REST_Request                                    $request  Request.
	 * @return mixed
	 */
	public static function restore_denial_status( $response, $handler, $request ) {
		unset( $handler );
		$error = AccessGuard::last_error();

		if ( null === $error || ! is_wp_error( $response ) || ! $request instanceof \WP_REST_Request || '/' . self::REST_NAMESPACE . '/' . self::REST_ROUTE !== $request->get_route() ) {
			return $response;
		}

		return $error;
	}

	/**
	 * Runs a service and wraps the result in the envelope; failures become a generic error without details.
	 *
	 * @param Service             $service Service.
	 * @param array<string,mixed> $input   Input.
	 * @return array<string,mixed>|\WP_Error
	 */
	public static function execute( Service $service, array $input ) {
		$started = microtime( true );

		try {
			$result   = $service->run( $input );
			$response = Envelope::for_site()->build( $result['data'], $result['findings'], $result['warnings'], $result['next_cursor'] );
			QueryLog::record( $service->name(), 'ok', (int) round( ( microtime( true ) - $started ) * 1000 ) );

			return $response;
		} catch ( \Throwable $e ) {
			QueryLog::record( $service->name(), 'service_failed', (int) round( ( microtime( true ) - $started ) * 1000 ) );

			return new \WP_Error( 'audit_reader_service_failed', __( 'The audit service failed.', 'wp-audit-reader' ), array( 'status' => 500 ) );
		}
	}
}
