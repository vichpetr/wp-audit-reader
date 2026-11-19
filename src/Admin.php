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

	/**
	 * Registers the hooks.
	 */
	public static function hooks(): void {
		add_action( 'admin_menu', array( self::class, 'menu' ) );
		add_action( 'admin_post_' . self::ACTION_SAVE, array( self::class, 'handle_save' ) );
		add_action( 'admin_post_' . self::ACTION_TOGGLE, array( self::class, 'handle_toggle' ) );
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
		$raw      = isset( $_POST['wpar'] ) && is_array( $_POST['wpar'] ) ? wp_unslash( $_POST['wpar'] ) : array();
		$settings = Settings::sanitize( $raw );
		update_option( Settings::OPTION, $settings );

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
					<?php self::field_checkbox( 'show_user_emails', __( 'Show user e-mail addresses in the users audit', 'wp-audit-reader' ), (bool) $settings['show_user_emails'] ); ?>
					<tr>
						<th scope="row"><label for="wpar-rate"><?php esc_html_e( 'Requests per minute', 'wp-audit-reader' ); ?></label></th>
						<td><input id="wpar-rate" type="number" min="<?php echo (int) Settings::MIN_RATE_LIMIT; ?>" max="<?php echo (int) Settings::MAX_RATE_LIMIT; ?>" name="wpar[rate_limit]" value="<?php echo (int) $settings['rate_limit']; ?>"></td>
					</tr>
					<?php self::field_list( 'ip_allowlist', __( 'Allowed IP addresses or ranges (one per line, empty = any)', 'wp-audit-reader' ), $settings['ip_allowlist'] ); ?>
					<?php self::field_list( 'suspicious_words', __( 'Extra suspicious words', 'wp-audit-reader' ), $settings['suspicious_words'] ); ?>
					<?php self::field_list( 'allowed_domains', __( 'Allowed external domains', 'wp-audit-reader' ), $settings['allowed_domains'] ); ?>
					<?php self::field_list( 'extra_patterns', __( 'Extra redaction patterns (regular expressions with delimiters)', 'wp-audit-reader' ), $settings['extra_patterns'] ); ?>
				</table>
				<?php submit_button(); ?>
			</form>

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
