<?php
/**
 * Administration page: Tools, Audit Reader.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Shows what the plugin exposes, lets an administrator switch access on and off, edit settings and read the request log.
 * Nothing shown here is ever returned to the agent except the single value "enabled".
 */
final class Admin {

	public const SLUG          = 'wp-audit-reader';
	public const ACTION_SAVE   = 'wpar_save';
	public const ACTION_TOGGLE = 'wpar_toggle';
	public const ACTION_REVOKE = 'wpar_oauth_revoke';
	public const ACTION_CHECK  = 'wpar_oauth_check';

	/**
	 * Registers the hooks.
	 */
	public static function hooks(): void {
		add_action( 'admin_menu', array( self::class, 'menu' ) );
		add_action( 'admin_post_' . self::ACTION_SAVE, array( self::class, 'handle_save' ) );
		add_action( 'admin_post_' . self::ACTION_TOGGLE, array( self::class, 'handle_toggle' ) );
		add_action( 'admin_post_' . self::ACTION_REVOKE, array( self::class, 'handle_revoke' ) );
		add_action( 'admin_post_' . self::ACTION_CHECK, array( self::class, 'handle_check_discovery' ) );
	}

	/**
	 * Revokes one OAuth authorization, or all of them.
	 */
	public static function handle_revoke(): void {
		self::authorize( self::ACTION_REVOKE );

		$grant = isset( $_POST['grant_id'] ) ? sanitize_text_field( wp_unslash( $_POST['grant_id'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in authorize().
		$store = new OAuth\TokenStore();

		if ( '' === $grant ) {
			$store->revoke_all();
			self::back( 'revoked_all' );

			return;
		}

		$store->revoke_grant( $grant );
		self::back( 'revoked' );
	}

	/**
	 * Checks that the OAuth discovery document is reachable from outside, as an AI service will fetch it.
	 */
	public static function handle_check_discovery(): void {
		self::authorize( self::ACTION_CHECK );

		$response = wp_remote_get( OAuth\Metadata::issuer() . '/.well-known/' . OAuth\Metadata::AUTHORIZATION_SERVER, array( 'timeout' => 8 ) );
		$body     = is_wp_error( $response ) ? null : json_decode( wp_remote_retrieve_body( $response ), true );
		$ok       = is_array( $body ) && ( $body['issuer'] ?? null ) === OAuth\Metadata::issuer();

		self::back( $ok ? 'discovery_ok' : 'discovery_failed' );
	}

	/**
	 * Adds the page under Tools.
	 */
	public static function menu(): void {
		add_management_page( __( 'Audit Reader', 'wp-audit-reader' ), __( 'Audit Reader', 'wp-audit-reader' ), 'manage_options', self::SLUG, array( self::class, 'render' ) );
	}

	/**
	 * Saves the settings form.
	 */
	public static function handle_save(): void {
		self::authorize( self::ACTION_SAVE );

		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- nonce verified in authorize(); every value is normalized by Settings::sanitize().
		$raw                   = isset( $_POST['wpar'] ) && is_array( $_POST['wpar'] ) ? wp_unslash( $_POST['wpar'] ) : array();
		$stored                = Settings::all()['wpscan_api_key'];
		$given                 = isset( $raw['wpscan_api_key'] ) && is_string( $raw['wpscan_api_key'] ) ? trim( $raw['wpscan_api_key'] ) : '';
		$raw['wpscan_api_key'] = ! empty( $raw['wpscan_clear_key'] ) ? '' : ( '' !== $given ? $given : $stored );
		update_option( Settings::OPTION, Settings::sanitize( $raw ) );

		self::back( 'saved' );
	}

	/**
	 * Turns access on or off.
	 */
	public static function handle_toggle(): void {
		self::authorize( self::ACTION_TOGGLE );

		$settings            = Settings::all();
		$settings['enabled'] = isset( $_POST['enable'] ) && '1' === $_POST['enable']; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in authorize().
		update_option( Settings::OPTION, $settings );

		self::back( $settings['enabled'] ? 'enabled' : 'disabled' );
	}

	/**
	 * Renders the page.
	 */
	public static function render(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'wp-audit-reader' ), '', array( 'response' => 403 ) );
		}

		$settings = Settings::all();
		$role     = Role::status();
		$post_url = admin_url( 'admin-post.php' );
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'Audit Reader', 'wp-audit-reader' ); ?></h1>
				<?php self::notice(); ?>

			<h2><?php esc_html_e( 'Status', 'wp-audit-reader' ); ?></h2>
			<p>
				<strong><?php echo $settings['enabled'] ? esc_html__( 'Access is ON', 'wp-audit-reader' ) : esc_html__( 'Access is OFF', 'wp-audit-reader' ); ?></strong>
				<?php echo $role['minimal'] ? '' : ' - ' . esc_html__( 'the audit_reader role is missing or has extra capabilities; deactivate and activate the plugin to reset it.', 'wp-audit-reader' ); ?>
			</p>
			<form method="post" action="<?php echo esc_url( $post_url ); ?>">
				<input type="hidden" name="action" value="<?php echo esc_attr( self::ACTION_TOGGLE ); ?>">
				<input type="hidden" name="enable" value="<?php echo $settings['enabled'] ? '0' : '1'; ?>">
				<?php wp_nonce_field( self::ACTION_TOGGLE ); ?>
				<?php submit_button( $settings['enabled'] ? __( 'Disable access', 'wp-audit-reader' ) : __( 'Enable access', 'wp-audit-reader' ), $settings['enabled'] ? 'delete' : 'primary', 'submit', false ); ?>
			</form>
			<p>
				<a href="<?php echo esc_url( admin_url( 'users.php?role=' . Role::NAME ) ); ?>"><?php esc_html_e( 'Audit Reader users', 'wp-audit-reader' ); ?></a>
				| <a href="<?php echo esc_url( admin_url( 'profile.php#application-passwords-section' ) ); ?>"><?php esc_html_e( 'Create an Application Password (on the user\'s profile)', 'wp-audit-reader' ); ?></a>
			</p>

			<h2><?php esc_html_e( 'What is exposed', 'wp-audit-reader' ); ?></h2>
			<table class="widefat striped">
				<?php foreach ( Abilities::services() as $service ) : ?>
					<tr>
						<td><code><?php echo esc_html( Abilities::NAMESPACE_SLUG . '/' . $service->name() ); ?></code></td>
						<td><?php echo esc_html( $service->description() ); ?></td>
					</tr>
				<?php endforeach; ?>
			</table>

			<h2><?php esc_html_e( 'Settings', 'wp-audit-reader' ); ?></h2>
			<form method="post" action="<?php echo esc_url( $post_url ); ?>">
				<input type="hidden" name="action" value="<?php echo esc_attr( self::ACTION_SAVE ); ?>">
				<?php wp_nonce_field( self::ACTION_SAVE ); ?>
				<table class="form-table" role="presentation">
					<?php self::field_checkbox( 'enabled', __( 'Allow access', 'wp-audit-reader' ), (bool) $settings['enabled'] ); ?>
					<?php self::field_checkbox( 'rest_enabled', __( 'Also offer the tools as read-only REST routes (GET /wp-json/audit-reader/v1/&lt;tool&gt;, Application Password only)', 'wp-audit-reader' ), (bool) $settings['rest_enabled'] ); ?>
					<?php self::field_checkbox( 'oauth_enabled', __( 'Allow AI connectors to sign in with OAuth (for example ChatGPT)', 'wp-audit-reader' ), (bool) $settings['oauth_enabled'] ); ?>
						<?php self::field_checkbox( 'show_user_emails', __( 'Show user e-mail addresses in the users audit', 'wp-audit-reader' ), (bool) $settings['show_user_emails'] ); ?>
					<tr>
						<th scope="row"><label for="wpar-rate"><?php esc_html_e( 'Requests per minute', 'wp-audit-reader' ); ?></label></th>
						<td><input id="wpar-rate" type="number" min="<?php echo (int) Settings::MIN_RATE_LIMIT; ?>" max="<?php echo (int) Settings::MAX_RATE_LIMIT; ?>" name="wpar[rate_limit]" value="<?php echo (int) $settings['rate_limit']; ?>"></td>
					</tr>
					<?php self::field_list( 'trusted_proxies', __( 'Trusted proxies (addresses or ranges of reverse proxies whose X-Forwarded-For header may be believed; empty = none)', 'wp-audit-reader' ), $settings['trusted_proxies'] ); ?>
					<?php self::field_list( 'ip_allowlist', __( 'Allowed IP addresses or ranges (one per line, empty = any)', 'wp-audit-reader' ), $settings['ip_allowlist'] ); ?>
					<?php self::field_list( 'suspicious_words', __( 'Extra suspicious words', 'wp-audit-reader' ), $settings['suspicious_words'] ); ?>
					<?php self::field_list( 'allowed_domains', __( 'Allowed external domains', 'wp-audit-reader' ), $settings['allowed_domains'] ); ?>
					<?php self::field_vulnerability_key( $settings['wpscan_api_key'] ); ?>
					<?php
					if ( Plugin::has_updater() ) {
						self::field_checkbox( 'github_updates', __( 'Offer updates from GitHub Releases (checked against a signed manifest; never installed automatically)', 'wp-audit-reader' ), (bool) $settings['github_updates'] );
					}
					?>
					<?php self::field_list( 'extra_patterns', __( 'Extra redaction patterns (regular expressions with delimiters)', 'wp-audit-reader' ), $settings['extra_patterns'] ); ?>
				</table>
				<?php submit_button(); ?>
			</form>

			<?php if ( $settings['oauth_enabled'] ) : ?>
					<?php self::render_oauth( $post_url ); ?>
				<?php endif; ?>

				<h2><?php esc_html_e( 'Recent requests', 'wp-audit-reader' ); ?></h2>
			<p><?php esc_html_e( 'The last 200 requests of the past 30 days: time, ability, result and duration. No data and no addresses are logged.', 'wp-audit-reader' ); ?></p>
			<table class="widefat striped">
				<thead><tr><th><?php esc_html_e( 'Time (UTC)', 'wp-audit-reader' ); ?></th><th><?php esc_html_e( 'Ability', 'wp-audit-reader' ); ?></th><th><?php esc_html_e( 'Result', 'wp-audit-reader' ); ?></th><th><?php esc_html_e( 'ms', 'wp-audit-reader' ); ?></th></tr></thead>
				<tbody>
				<?php foreach ( array_reverse( QueryLog::all() ) as $entry ) : ?>
					<tr>
						<td><?php echo esc_html( $entry['time'] ); ?></td>
						<td><code><?php echo esc_html( $entry['ability'] ); ?></code></td>
						<td><?php echo esc_html( $entry['result'] ); ?></td>
						<td><?php echo (int) $entry['duration_ms']; ?></td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
		</div>
		<?php
	}

	/**
	 * Prints the outcome of the last action.
	 */
	private static function notice(): void {
		$messages = array(
			'saved'            => array( 'success', __( 'Settings saved.', 'wp-audit-reader' ) ),
			'enabled'          => array( 'success', __( 'Access is on.', 'wp-audit-reader' ) ),
			'disabled'         => array( 'success', __( 'Access is off.', 'wp-audit-reader' ) ),
			'revoked'          => array( 'success', __( 'The authorization was revoked.', 'wp-audit-reader' ) ),
			'revoked_all'      => array( 'success', __( 'All authorizations were revoked.', 'wp-audit-reader' ) ),
			'discovery_ok'     => array( 'success', __( 'The discovery document is reachable.', 'wp-audit-reader' ) ),
			'discovery_failed' => array( 'error', __( 'The discovery document is not reachable. AI services fetch it from the root of the site (/.well-known/); check the web server rules and redirects for that path.', 'wp-audit-reader' ) ),
		);

		$code = isset( $_GET['wpar_notice'] ) ? sanitize_key( wp_unslash( $_GET['wpar_notice'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only selects a fixed message.

		if ( isset( $messages[ $code ] ) ) {
			printf( '<div class="notice notice-%s"><p>%s</p></div>', esc_attr( $messages[ $code ][0] ), esc_html( $messages[ $code ][1] ) );
		}
	}

	/**
	 * Prints the OAuth section: addresses to give to an AI service, and the live authorizations.
	 *
	 * @param string $post_url Address of admin-post.php.
	 */
	private static function render_oauth( string $post_url ): void {
		$grants  = ( new OAuth\TokenStore() )->grants();
		$clients = new OAuth\ClientStore();
		?>
		<h2><?php esc_html_e( 'AI connectors (OAuth)', 'wp-audit-reader' ); ?></h2>
		<p><?php esc_html_e( 'Give this address to the AI service as the server URL. The service registers itself and sends you here to approve it; no password is copied.', 'wp-audit-reader' ); ?></p>
		<p><code><?php echo esc_html( OAuth\Metadata::resource() ); ?></code></p>
		<form method="post" action="<?php echo esc_url( $post_url ); ?>">
			<input type="hidden" name="action" value="<?php echo esc_attr( self::ACTION_CHECK ); ?>">
			<?php wp_nonce_field( self::ACTION_CHECK ); ?>
			<?php submit_button( __( 'Check that the discovery document is reachable', 'wp-audit-reader' ), 'secondary', 'submit', false ); ?>
		</form>

		<h3><?php esc_html_e( 'Active authorizations', 'wp-audit-reader' ); ?></h3>
		<table class="widefat striped">
			<thead><tr><th><?php esc_html_e( 'Application', 'wp-audit-reader' ); ?></th><th><?php esc_html_e( 'Acts as', 'wp-audit-reader' ); ?></th><th><?php esc_html_e( 'Approved (UTC)', 'wp-audit-reader' ); ?></th><th></th></tr></thead>
			<tbody>
			<?php if ( array() === $grants ) : ?>
				<tr><td colspan="4"><?php esc_html_e( 'None.', 'wp-audit-reader' ); ?></td></tr>
			<?php endif; ?>
			<?php foreach ( $grants as $grant ) : ?>
				<?php
				$client = $clients->get( $grant['client_id'] );
				$user   = get_userdata( $grant['user_id'] );
				?>
				<tr>
					<td><?php echo esc_html( null !== $client && '' !== $client['client_name'] ? $client['client_name'] : __( 'Unknown application', 'wp-audit-reader' ) ); ?></td>
					<td><?php echo esc_html( $user ? $user->user_login : '-' ); ?></td>
					<td><?php echo esc_html( gmdate( 'Y-m-d H:i', $grant['created'] ) ); ?></td>
					<td>
						<form method="post" action="<?php echo esc_url( $post_url ); ?>">
							<input type="hidden" name="action" value="<?php echo esc_attr( self::ACTION_REVOKE ); ?>">
							<input type="hidden" name="grant_id" value="<?php echo esc_attr( $grant['grant_id'] ); ?>">
							<?php wp_nonce_field( self::ACTION_REVOKE ); ?>
							<?php submit_button( __( 'Revoke', 'wp-audit-reader' ), 'delete small', 'submit', false ); ?>
						</form>
					</td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		<?php if ( array() !== $grants ) : ?>
			<form method="post" action="<?php echo esc_url( $post_url ); ?>">
				<input type="hidden" name="action" value="<?php echo esc_attr( self::ACTION_REVOKE ); ?>">
				<?php wp_nonce_field( self::ACTION_REVOKE ); ?>
				<?php submit_button( __( 'Revoke all', 'wp-audit-reader' ), 'delete', 'submit', false ); ?>
			</form>
		<?php endif; ?>
		<?php
	}

	/**
	 * Prints a checkbox row.
	 *
	 * @param string $key     Setting key.
	 * @param string $label   Label.
	 * @param bool   $checked Current value.
	 */
	private static function field_checkbox( string $key, string $label, bool $checked ): void {
		?>
		<tr>
			<th scope="row"><?php echo esc_html( $label ); ?></th>
			<td><input type="checkbox" name="wpar[<?php echo esc_attr( $key ); ?>]" value="1" <?php checked( $checked ); ?>></td>
		</tr>
		<?php
	}

	/**
	 * Prints the WPScan key row. The stored key is never sent back to the browser.
	 *
	 * @param string $stored Stored key.
	 */
	private static function field_vulnerability_key( string $stored ): void {
		?>
		<tr>
			<th scope="row"><label for="wpar-wpscan-key"><?php esc_html_e( 'WPScan API key (known vulnerabilities of plugins and themes; only the plugin slug and version are sent to wpscan.com)', 'wp-audit-reader' ); ?></label></th>
			<td>
				<?php if ( Vulnerabilities\Vulnerabilities::key_from_constant() ) : ?>
					<p><?php esc_html_e( 'The key is set by the WPAR_WPSCAN_API_KEY constant in wp-config.php.', 'wp-audit-reader' ); ?></p>
				<?php else : ?>
					<input id="wpar-wpscan-key" type="password" name="wpar[wpscan_api_key]" value="" autocomplete="off" class="regular-text code" placeholder="<?php echo '' === $stored ? '' : esc_attr__( 'A key is stored; leave empty to keep it', 'wp-audit-reader' ); ?>">
					<?php if ( '' !== $stored ) : ?>
						<label><input type="checkbox" name="wpar[wpscan_clear_key]" value="1"> <?php esc_html_e( 'Remove the stored key', 'wp-audit-reader' ); ?></label>
					<?php endif; ?>
				<?php endif; ?>
			</td>
		</tr>
		<?php
	}

	/**
	 * Prints a one-item-per-line textarea row.
	 *
	 * @param string   $key    Setting key.
	 * @param string   $label  Label.
	 * @param string[] $values Current values.
	 */
	private static function field_list( string $key, string $label, array $values ): void {
		?>
		<tr>
			<th scope="row"><label for="wpar-<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $label ); ?></label></th>
			<td><textarea id="wpar-<?php echo esc_attr( $key ); ?>" name="wpar[<?php echo esc_attr( $key ); ?>]" rows="4" class="large-text code"><?php echo esc_textarea( implode( "\n", $values ) ); ?></textarea></td>
		</tr>
		<?php
	}

	/**
	 * Checks capability and nonce; dies otherwise.
	 *
	 * @param string $action Nonce action.
	 */
	private static function authorize( string $action ): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'wp-audit-reader' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( $action );
	}

	/**
	 * Redirects back to the page with a notice code.
	 *
	 * @param string $notice Notice code.
	 */
	private static function back( string $notice ): void {
		if ( wp_safe_redirect( add_query_arg( 'wpar_notice', $notice, admin_url( 'tools.php?page=' . self::SLUG ) ) ) ) {
			exit;
		}
	}
}
