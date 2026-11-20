<?php
/**
 * The consent screen and the decision behind it.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\OAuth;

use WpAuditReader\Role;
use WpAuditReader\Settings;

/**
 * An administrator reviews what a client asks for, picks the audit reader account the token will act as, and
 * approves or denies. The request is validated again when the form is submitted, never trusted from the form.
 */
final class Consent {

	public const ACTION_AUTHORIZE = 'wpar_oauth_authorize';
	public const ACTION_DECIDE    = 'wpar_oauth_decide';
	public const NONCE            = 'wpar_oauth_decide';

	private const FORWARDED = array( 'client_id', 'redirect_uri', 'response_type', 'code_challenge', 'code_challenge_method', 'state', 'scope', 'resource' );

	/**
	 * Registers the handlers.
	 */
	public static function hooks(): void {
		add_action( 'admin_post_' . self::ACTION_AUTHORIZE, array( self::class, 'handle_authorize' ) );
		add_action( 'admin_post_nopriv_' . self::ACTION_AUTHORIZE, array( self::class, 'sign_in_first' ) );
		add_action( 'admin_post_' . self::ACTION_DECIDE, array( self::class, 'handle_decide' ) );
	}

	/**
	 * Sends a signed-out visitor to the login form and back.
	 */
	public static function sign_in_first(): void {
		if ( ! self::available() ) {
			wp_die( esc_html__( 'Not available.', 'wp-audit-reader' ), '', array( 'response' => 404 ) );
		}

		auth_redirect();
	}

	/**
	 * Shows the consent screen.
	 */
	public static function handle_authorize(): void {
		self::guard_page();

		$request = AuthorizationRequest::parse( self::query(), new ClientStore() );

		if ( ! $request['ok'] ) {
			self::fail( $request );
		}

		self::headers();
		echo self::render( $request, self::reader_accounts(), self::query() ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- the page is escaped inside render().
		exit;
	}

	/**
	 * Processes the form.
	 */
	public static function handle_decide(): void {
		self::guard_page();

		$result = self::decide( self::form() );

		if ( is_wp_error( $result ) ) {
			wp_die( esc_html( $result->get_error_message() ), '', array( 'response' => 400 ) );
		}

		wp_redirect( $result ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- the address equals a redirect URI registered by the client and checked byte for byte.
		exit;
	}

	/**
	 * Decides a submitted form.
	 *
	 * @param array<string,mixed> $form Form fields.
	 * @return string|\WP_Error Address to send the browser to, or an error to show.
	 */
	public static function decide( array $form ) {
		if ( ! self::available() || ! current_user_can( 'manage_options' ) ) {
			return new \WP_Error( 'forbidden', __( 'You may not approve access.', 'wp-audit-reader' ) );
		}

		if ( ! isset( $form['_wpnonce'] ) || ! is_string( $form['_wpnonce'] ) || false === wp_verify_nonce( $form['_wpnonce'], self::NONCE ) ) {
			return new \WP_Error( 'bad_nonce', __( 'The form has expired. Start the connection again.', 'wp-audit-reader' ) );
		}

		$request = AuthorizationRequest::parse( $form, new ClientStore() );

		if ( ! $request['ok'] ) {
			return $request['fatal']
				? new \WP_Error( $request['error'], $request['description'] )
				: AuthorizationRequest::redirect_to(
					$request['redirect_uri'],
					array(
						'error'             => $request['error'],
						'error_description' => $request['description'],
						'state'             => $request['state'],
					)
				);
		}

		if ( 'allow' !== ( $form['decision'] ?? null ) ) {
			return AuthorizationRequest::redirect_to(
				$request['redirect_uri'],
				array(
					'error' => 'access_denied',
					'state' => $request['state'],
				)
			);
		}

		$user_id = isset( $form['user_id'] ) && is_scalar( $form['user_id'] ) ? (int) $form['user_id'] : 0;
		$user    = $user_id > 0 ? get_userdata( $user_id ) : false;

		if ( ! $user instanceof \WP_User || ! in_array( Role::NAME, $user->roles, true ) ) {
			return new \WP_Error( 'invalid_user', __( 'Choose an account with the audit reader role.', 'wp-audit-reader' ) );
		}

		$code = ( new AuthCodes() )->issue(
			array(
				'client_id'      => $request['client']['client_id'],
				'redirect_uri'   => $request['redirect_uri'],
				'code_challenge' => $request['code_challenge'],
				'user_id'        => $user_id,
				'grant_id'       => bin2hex( random_bytes( 8 ) ),
			)
		);

		return AuthorizationRequest::redirect_to(
			$request['redirect_uri'],
			array(
				'code'  => $code,
				'state' => $request['state'],
			)
		);
	}

	/**
	 * Renders the consent page.
	 *
	 * @param array{client:array{client_name:string,redirect_uris:string[]},redirect_uri:string} $request  Vetted request.
	 * @param array<int,array{id:int,login:string}>                                              $accounts Accounts with the audit reader role.
	 * @param array<string,mixed>                                                                $params   Original, unslashed parameters to carry through the form.
	 */
	public static function render( array $request, array $accounts, array $params ): string {
		$host = (string) wp_parse_url( $request['redirect_uri'], PHP_URL_HOST );
		$name = '' !== $request['client']['client_name'] ? $request['client']['client_name'] : __( 'An application', 'wp-audit-reader' );

		$fields = '';
		foreach ( self::FORWARDED as $key ) {
			if ( isset( $params[ $key ] ) && is_string( $params[ $key ] ) ) {
				$fields .= '<input type="hidden" name="' . esc_attr( $key ) . '" value="' . esc_attr( $params[ $key ] ) . '">';
			}
		}

		$options = '';
		foreach ( $accounts as $account ) {
			$options .= '<option value="' . esc_attr( (string) $account['id'] ) . '">' . esc_html( $account['login'] ) . '</option>';
		}

		$body  = '<h1>' . esc_html__( 'Allow read-only access to this site?', 'wp-audit-reader' ) . '</h1>';
		$body .= '<p>' . sprintf(
			/* translators: 1: client name, 2: host it returns to. */
			esc_html__( '%1$s (returns to %2$s) asks to read audit data of this site. It will not be able to change anything.', 'wp-audit-reader' ),
			'<strong>' . esc_html( $name ) . '</strong>',
			'<strong>' . esc_html( $host ) . '</strong>'
		) . '</p>';

		$body .= '<p>' . esc_html__( 'The name is chosen by the application and is not verified. Continue only if you started this connection yourself.', 'wp-audit-reader' ) . '</p>';

		if ( array() === $accounts ) {
			$body .= '<p>' . esc_html__( 'There is no account with the audit reader role yet. Create one under Users, then start the connection again.', 'wp-audit-reader' ) . '</p>';
		} else {
			$body .= '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			$body .= '<input type="hidden" name="action" value="' . esc_attr( self::ACTION_DECIDE ) . '">' . wp_nonce_field( self::NONCE, '_wpnonce', true, false ) . $fields;
			$body .= '<p><label>' . esc_html__( 'Act as account', 'wp-audit-reader' ) . ' <select name="user_id">' . $options . '</select></label></p>';
			$body .= '<p><button name="decision" value="allow" class="button button-primary">' . esc_html__( 'Allow', 'wp-audit-reader' ) . '</button> ';
			$body .= '<button name="decision" value="deny" class="button">' . esc_html__( 'Deny', 'wp-audit-reader' ) . '</button></p></form>';
		}

		return '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>'
			. esc_html__( 'Allow access', 'wp-audit-reader' ) . '</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:10vh auto;padding:0 1rem}button{font:inherit;padding:.4rem 1rem;margin-right:.5rem}</style></head><body>'
			. $body . '</body></html>';
	}

	/**
	 * Accounts that may be chosen.
	 *
	 * @return array<int,array{id:int,login:string}>
	 */
	private static function reader_accounts(): array {
		$accounts = array();

		foreach ( get_users( array( 'role' => Role::NAME ) ) as $user ) {
			$accounts[] = array(
				'id'    => (int) $user->ID,
				'login' => (string) $user->user_login,
			);
		}

		return $accounts;
	}

	/**
	 * Whether the OAuth server is switched on.
	 */
	private static function available(): bool {
		$settings = Settings::all();

		return $settings['enabled'] && $settings['oauth_enabled'];
	}

	/**
	 * Stops unless the feature is on and the visitor is an administrator.
	 */
	private static function guard_page(): void {
		if ( ! self::available() ) {
			wp_die( esc_html__( 'Not available.', 'wp-audit-reader' ), '', array( 'response' => 404 ) );
		}

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Only an administrator may approve access.', 'wp-audit-reader' ), '', array( 'response' => 403 ) );
		}
	}

	/**
	 * Sends headers that keep the page out of frames and caches.
	 */
	private static function headers(): void {
		nocache_headers();
		header( 'X-Frame-Options: DENY' );
		header( "Content-Security-Policy: frame-ancestors 'none'" );
		header( 'Referrer-Policy: no-referrer' );
		header( 'Content-Type: text/html; charset=utf-8' );
	}

	/**
	 * Reports a failed request: to the user when the client is untrusted, otherwise to the client.
	 *
	 * @param array{ok:false,fatal:bool,error:string,description:string,redirect_uri:string,state:string} $failure Failure.
	 * @return never
	 */
	private static function fail( array $failure ): void {
		if ( $failure['fatal'] ) {
			wp_die( esc_html( $failure['description'] ), '', array( 'response' => 400 ) );
		}

		wp_redirect( // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- the address equals a registered redirect URI.
			AuthorizationRequest::redirect_to(
				$failure['redirect_uri'],
				array(
					'error'             => $failure['error'],
					'error_description' => $failure['description'],
					'state'             => $failure['state'],
				)
			)
		);
		exit;
	}

	/**
	 * Query parameters, unslashed.
	 *
	 * @return array<string,mixed>
	 */
	private static function query(): array {
		return wp_unslash( $_GET ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the request is validated, nothing is changed by a GET.
	}

	/**
	 * Form fields, unslashed.
	 *
	 * @return array<string,mixed>
	 */
	private static function form(): array {
		return wp_unslash( $_POST ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- decide() verifies the nonce.
	}
}
