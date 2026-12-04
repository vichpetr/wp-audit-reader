<?php
/**
 * Updates from GitHub Releases for the build that is not distributed through wordpress.org.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Updater;

use WpAuditReader\Settings;

/**
 * Offers a newer release and installs it only after its signed manifest and SHA-256 check out. Nothing updates
 * automatically; an administrator starts every update. Inert until the setting is on and a public key is built in.
 */
final class Module {

	private const REPO      = 'vichpetr/wp-audit-reader';
	private const DOWNLOADS = 'https://github.com/vichpetr/wp-audit-reader/releases/download/';
	private const LATEST    = 'wpar_update_latest';
	private const CACHE_TTL = 12 * HOUR_IN_SECONDS;
	private const FAIL_TTL  = HOUR_IN_SECONDS;

	// GitHub's release metadata carries the notes and every asset, so it needs far more room than a manifest.
	private const API_BYTES      = 524288;
	private const MANIFEST_BYTES = 4096;

	/**
	 * Registers the hooks.
	 */
	public static function hooks(): void {
		add_filter( 'pre_set_site_transient_update_plugins', array( self::class, 'offer' ) );
		add_filter( 'upgrader_pre_download', array( self::class, 'download' ), 10, 2 );
		add_filter( 'auto_update_plugin', array( self::class, 'never_automatic' ), 10, 2 );
		add_filter( 'plugins_api', array( self::class, 'information' ), 10, 3 );
		register_deactivation_hook( WPAR_FILE, array( self::class, 'withdraw' ) );
		add_action( 'update_option_' . Settings::OPTION, array( self::class, 'withdraw_if_inactive' ) );
	}

	/**
	 * Whether updates are switched on and can be verified.
	 */
	public static function active(): bool {
		// Offers are network wide, so the main site's setting decides for the whole network.
		$settings = is_multisite() ? Settings::sanitize( (array) get_blog_option( get_main_site_id(), Settings::OPTION, array() ) ) : Settings::all();

		return $settings['github_updates']
			&& Verifier::available()
			&& self::loaded_for_all_updates( is_multisite(), (array) get_site_option( 'active_sitewide_plugins', array() ), plugin_basename( WPAR_FILE ) );
	}

	/**
	 * Update offers are shared by a whole network, so on multisite the verifier must run on every site of it.
	 *
	 * @param bool                $multisite Whether this is a network.
	 * @param array<string,mixed> $sitewide  Network-activated plugins, keyed by basename.
	 * @param string              $basename  This plugin.
	 */
	public static function loaded_for_all_updates( bool $multisite, array $sitewide, string $basename ): bool {
		return ! $multisite || isset( $sitewide[ $basename ] );
	}

	/**
	 * Address of the release package for a version.
	 *
	 * @param string $version Version without a leading v.
	 */
	public static function package_url( string $version ): string {
		return self::asset_url( $version, 'wp-audit-reader-' . $version . '.zip' );
	}

	/**
	 * Adds a newer release to the update list.
	 *
	 * @param mixed $transient The update_plugins transient.
	 * @return mixed
	 */
	public static function offer( $transient ) {
		if ( ! $transient instanceof \stdClass || ! self::active() ) {
			return $transient;
		}

		$latest   = self::latest_version();
		$basename = plugin_basename( WPAR_FILE );
		// Right after an update the old code is still loaded, so WPAR_VERSION lags behind what WordPress has read from disk.
		$installed = ( (array) ( $transient->checked ?? array() ) )[ $basename ] ?? WPAR_VERSION;

		if ( null === $latest || ! version_compare( $latest, (string) $installed, '>' ) ) {
			return $transient;
		}

		$response = property_exists( $transient, 'response' ) && is_array( $transient->response ) ? $transient->response : array();

		$response[ $basename ] = (object) array(
			'id'          => 'github.com/' . self::REPO,
			'slug'        => 'wp-audit-reader',
			'plugin'      => $basename,
			'new_version' => $latest,
			'url'         => 'https://github.com/' . self::REPO,
			'package'     => self::package_url( $latest ),
		);

		$transient->response = $response;

		return $transient;
	}

	/**
	 * Downloads our package and refuses it unless it matches the signed manifest.
	 *
	 * @param mixed  $reply   Earlier result of the filter.
	 * @param string $package Package address.
	 * @return mixed A file path or WP_Error for our package, the earlier reply otherwise.
	 */
	public static function download( $reply, $package ) {
		if ( is_wp_error( $reply ) || ! is_string( $package ) || 1 !== preg_match( '#^' . preg_quote( self::DOWNLOADS, '#' ) . 'v(\d+\.\d+\.\d+)/wp-audit-reader-\1\.zip$#', $package, $found ) ) {
			return $reply;
		}

		$version = $found[1];

		if ( ! self::active() ) {
			return new \WP_Error( 'wpar_update_disabled', __( 'Updates from GitHub are switched off or cannot be verified on this server.', 'wp-audit-reader' ) );
		}

		$manifest = self::manifest( $version );

		if ( null === $manifest ) {
			return new \WP_Error( 'wpar_update_manifest', __( 'The release manifest is missing or its signature is not valid. The update was not installed.', 'wp-audit-reader' ) );
		}

		// A path supplied by an earlier filter is installed as it is, so it must pass the same check.
		if ( false !== $reply ) {
			return is_string( $reply ) && Verifier::file_matches( $reply, $manifest['zip_sha256'] ) ? $reply : self::checksum_error();
		}

		if ( ! function_exists( 'download_url' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}

		$file = download_url( $package, 300 );

		if ( is_wp_error( $file ) ) {
			return $file;
		}

		if ( ! Verifier::file_matches( $file, $manifest['zip_sha256'] ) ) {
			wp_delete_file( $file );

			return self::checksum_error();
		}

		return $file;
	}

	/**
	 * Answers the "View version details" screen, which WordPress would otherwise ask wordpress.org. Other callers of
	 * plugins_api, such as the directory lookup of the audit, keep getting the real directory.
	 *
	 * @param mixed  $result Earlier result of the filter.
	 * @param string $action Requested API action.
	 * @param mixed  $args   Request arguments.
	 * @return mixed
	 */
	public static function information( $result, $action, $args ) {
		if ( 'plugin-install.php' !== ( $GLOBALS['pagenow'] ?? '' ) || 'plugin_information' !== $action || ! is_object( $args ) || 'wp-audit-reader' !== ( $args->slug ?? null ) || ! self::active() ) {
			return $result;
		}

		$releases = 'https://github.com/' . self::REPO . '/releases';

		return (object) array(
			'name'     => 'WP Audit Reader',
			'slug'     => 'wp-audit-reader',
			'version'  => self::latest_version() ?? WPAR_VERSION,
			'homepage' => 'https://github.com/' . self::REPO,
			'sections' => array(
				'changelog' => '<p><a href="' . esc_url( $releases ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Release notes on GitHub', 'wp-audit-reader' ) . '</a></p>',
			),
		);
	}

	/**
	 * Drops a cached offer that could no longer be installed after the setting was switched off.
	 */
	public static function withdraw_if_inactive(): void {
		if ( ! self::active() ) {
			self::withdraw();
		}
	}

	/**
	 * Drops our cached offer: once the plugin is inactive nothing would verify that package.
	 */
	public static function withdraw(): void {
		$transient = get_site_transient( 'update_plugins' );
		$basename  = plugin_basename( WPAR_FILE );

		if ( ! $transient instanceof \stdClass || ! isset( $transient->response[ $basename ] ) ) {
			return;
		}

		// Saving the transient would otherwise add the offer straight back.
		remove_filter( 'pre_set_site_transient_update_plugins', array( self::class, 'offer' ) );

		$response = $transient->response;
		unset( $response[ $basename ] );
		$transient->response = $response;

		set_site_transient( 'update_plugins', $transient );
	}

	/**
	 * Keeps this plugin out of WordPress automatic updates.
	 *
	 * @param mixed $update Whether to update automatically.
	 * @param mixed $item   Update offer.
	 * @return mixed
	 */
	public static function never_automatic( $update, $item ) {
		return is_object( $item ) && ( $item->plugin ?? null ) === plugin_basename( WPAR_FILE ) ? false : $update;
	}

	/**
	 * Refusal of a package that differs from the signed manifest.
	 */
	private static function checksum_error(): \WP_Error {
		return new \WP_Error( 'wpar_update_checksum', __( 'The downloaded package does not match the signed checksum. The update was not installed.', 'wp-audit-reader' ) );
	}

	/**
	 * Newest published version with a valid signed manifest, cached; null when there is none.
	 */
	private static function latest_version(): ?string {
		$cached = get_transient( self::LATEST );

		if ( is_string( $cached ) ) {
			return '' === $cached ? null : $cached;
		}

		$body    = self::fetch( 'https://api.github.com/repos/' . self::REPO . '/releases/latest', self::API_BYTES );
		$data    = json_decode( $body, true );
		$version = is_array( $data ) && empty( $data['draft'] ) && empty( $data['prerelease'] ) && is_string( $data['tag_name'] ?? null ) && 1 === preg_match( '/^v(\d+\.\d+\.\d+)$/', $data['tag_name'], $found ) ? $found[1] : '';

		if ( '' !== $version && null === self::manifest( $version ) ) {
			$version = '';
		}

		set_transient( self::LATEST, $version, '' === $version ? self::FAIL_TTL : self::CACHE_TTL );

		return '' === $version ? null : $version;
	}

	/**
	 * The signed manifest of a release, or null unless it verifies.
	 *
	 * @param string $version Version without a leading v.
	 * @return array{version:string,zip_sha256:string}|null
	 */
	private static function manifest( string $version ): ?array {
		return Verifier::manifest(
			self::fetch( self::asset_url( $version, 'release.json' ), self::MANIFEST_BYTES ),
			self::fetch( self::asset_url( $version, 'release.json.sig' ), self::MANIFEST_BYTES ),
			Verifier::public_key(),
			$version
		);
	}

	/**
	 * Bounded GET with a fixed user agent; an empty string on any failure.
	 *
	 * @param string $url       Address.
	 * @param int    $max_bytes Longest response to read.
	 */
	private static function fetch( string $url, int $max_bytes ): string {
		$response = wp_remote_get(
			$url,
			array(
				'timeout'             => 5,
				'redirection'         => 5,
				'user-agent'          => 'wp-audit-reader',
				'limit_response_size' => $max_bytes,
			)
		);

		return is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ? '' : wp_remote_retrieve_body( $response );
	}

	/**
	 * Address of a release asset.
	 *
	 * @param string $version Version without a leading v.
	 * @param string $file    Asset name.
	 */
	private static function asset_url( string $version, string $file ): string {
		return self::DOWNLOADS . 'v' . $version . '/' . $file;
	}
}
