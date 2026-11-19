<?php
/**
 * Users and access audit.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader\Services;

use WpAuditReader\Cursor;
use WpAuditReader\Finding;
use WpAuditReader\Settings;

/**
 * Lists users with roles, registration, last login and session counts, plus access related findings.
 * Never reads or returns password hashes, tokens or Application Password values.
 */
final class UsersAccessService implements Service {

	private const DEFAULT_BATCH = 100;
	private const MAX_BATCH     = 200;
	private const LAST_LOGIN    = array( 'last_login', 'wfls-last-login', 'wp_last_login', 'last_login_time' );

	/**
	 * Active plugin slugs that provide two-factor authentication or login attempt limiting.
	 */
	private const TWO_FACTOR  = array( 'two-factor', 'wp-2fa', 'wordfence', 'miniorange-2-factor-authentication', 'google-authenticator', 'solid-security', 'better-security' );
	private const LOGIN_LIMIT = array( 'limit-login-attempts-reloaded', 'loginizer', 'wp-cerber', 'wordfence', 'solid-security', 'better-security', 'all-in-one-wp-security-and-firewall' );

	/**
	 * {@inheritDoc}
	 */
	public function name(): string {
		return 'users-access';
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return 'Lists users (id, login, roles, registration, last login if recorded, active session count; e-mail only if enabled in settings) and reports access risks: a user named admin, many or newly created administrators, administrators with a foreign e-mail domain, unused accounts, unknown roles, old Application Passwords (count and age only), exposed REST user listing, XML-RPC, and missing two-factor or login limiting. Never returns password hashes. Users are paged: call again with next_cursor while truncated is true.';
	}

	/**
	 * {@inheritDoc}
	 */
	public function input_schema(): array {
		return array(
			'type'                 => 'object',
			'properties'           => array(
				'cursor' => array( 'type' => 'string' ),
				'batch'  => array(
					'type'    => 'integer',
					'minimum' => 1,
					'maximum' => self::MAX_BATCH,
				),
				'days'   => array(
					'type'        => 'integer',
					'minimum'     => 1,
					'maximum'     => 365,
					'description' => 'An administrator created within this many days counts as new (default 30).',
				),
			),
			'additionalProperties' => false,
		);
	}

	/**
	 * {@inheritDoc}
	 */
	public function data_schema(): string {
		return 'data/users-access.schema.json';
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param array<string,mixed> $input Input.
	 */
	public function run( array $input ): array {
		$limit   = min( self::MAX_BATCH, max( 1, (int) ( $input['batch'] ?? self::DEFAULT_BATCH ) ) );
		$days    = min( 365, max( 1, (int) ( $input['days'] ?? 30 ) ) );
		$decoded = isset( $input['cursor'] ) ? Cursor::decode( (string) $input['cursor'] ) : null;
		$offset  = null !== $decoded && 1 === preg_match( '~^\d{1,9}$~', $decoded ) ? (int) $decoded : 0;
		$show    = ! empty( Settings::all()['show_user_emails'] );

		$facts = $this->collect( $offset, $limit, $show );
		$out   = self::analyze( $facts, time(), $days );

		$total = (int) $facts['total'];
		$next  = $offset + $limit;

		return array(
			'data'        => $out['data'],
			'findings'    => $out['findings'],
			'warnings'    => array(),
			'next_cursor' => $next < $total ? Cursor::encode( (string) $next ) : null,
		);
	}

	/**
	 * Gathers facts from the site.
	 *
	 * @param int  $offset Page offset.
	 * @param int  $limit  Page size.
	 * @param bool $emails Whether e-mail addresses may be listed.
	 * @return array<string,mixed>
	 */
	private function collect( int $offset, int $limit, bool $emails ): array {
		$known_roles = array_keys( wp_roles()->roles );
		$query       = new \WP_User_Query(
			array(
				'number'  => $limit,
				'offset'  => $offset,
				'orderby' => 'ID',
				'order'   => 'ASC',
			)
		);

		$users = array();
		foreach ( $query->get_results() as $user ) {
			$users[] = $this->describe( $user, $emails );
		}

		$admins = array();
		foreach ( get_users( array( 'role' => 'administrator' ) ) as $admin ) {
			$admins[] = $this->describe( $admin, true );
		}

		$host = wp_parse_url( home_url(), PHP_URL_HOST );
		$mail = array( is_string( $host ) ? $host : '' );
		foreach ( Settings::all()['allowed_domains'] as $domain ) {
			$mail[] = $domain;
		}

		return array(
			'total'        => (int) $query->get_total(),
			'users'        => $users,
			'admins'       => $admins,
			'known_roles'  => $known_roles,
			'mail_domains' => $mail,
			'rest_users'   => isset( rest_get_server()->get_routes()['/wp/v2/users'] ),
			'xmlrpc'       => (bool) apply_filters( 'xmlrpc_enabled', true ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook.
			'two_factor'   => $this->plugin_active( self::TWO_FACTOR ),
			'login_limit'  => $this->plugin_active( self::LOGIN_LIMIT ),
		);
	}

	/**
	 * Describes one user without any secret.
	 *
	 * @param \WP_User $user   User.
	 * @param bool     $emails Include the e-mail address.
	 * @return array<string,mixed>
	 */
	private function describe( \WP_User $user, bool $emails ): array {
		$last = null;
		foreach ( self::LAST_LOGIN as $key ) {
			$value = get_user_meta( $user->ID, $key, true );
			if ( is_numeric( $value ) && (int) $value > 0 ) {
				$last = gmdate( 'Y-m-d\TH:i:s\Z', (int) $value );
				break;
			}
			if ( is_string( $value ) && '' !== $value && false !== strtotime( $value ) ) {
				$last = gmdate( 'Y-m-d\TH:i:s\Z', (int) strtotime( $value ) );
				break;
			}
		}

		$sessions = 0;
		$tokens   = get_user_meta( $user->ID, 'session_tokens', true );
		if ( is_array( $tokens ) ) {
			foreach ( $tokens as $token ) {
				if ( is_array( $token ) && isset( $token['expiration'] ) && (int) $token['expiration'] > time() ) {
					++$sessions;
				}
			}
		}

		$passwords = array();
		if ( class_exists( 'WP_Application_Passwords' ) ) {
			foreach ( \WP_Application_Passwords::get_user_application_passwords( $user->ID ) as $item ) {
				$passwords[] = array(
					'created'   => (int) ( $item['created'] ?? 0 ),
					'last_used' => isset( $item['last_used'] ) ? (int) $item['last_used'] : null,
				);
			}
		}

		return array(
			'id'            => (int) $user->ID,
			'login'         => (string) $user->user_login,
			'roles'         => array_values( array_map( 'strval', (array) $user->roles ) ),
			'registered'    => gmdate( 'Y-m-d\TH:i:s\Z', (int) strtotime( (string) $user->user_registered . ' UTC' ) ),
			'last_login'    => $last,
			'sessions'      => $sessions,
			'app_passwords' => $passwords,
			'email'         => $emails ? (string) $user->user_email : null,
		);
	}

	/**
	 * Whether any of the plugin slugs is active.
	 *
	 * @param string[] $slugs Plugin directory names.
	 */
	private function plugin_active( array $slugs ): bool {
		foreach ( (array) get_option( 'active_plugins', array() ) as $file ) {
			if ( in_array( dirname( (string) $file ), $slugs, true ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Turns facts into data and findings.
	 *
	 * @param array<string,mixed> $facts Facts from collect().
	 * @param int                 $now   Unix time.
	 * @param int                 $days  Window for "new administrator".
	 * @return array{data:array<string,mixed>,findings:array<int,array<string,string>>}
	 */
	public static function analyze( array $facts, int $now, int $days ): array {
		$findings = array();
		$admins   = $facts['admins'];
		$since    = $now - $days * 86400;

		if ( count( $admins ) > 3 ) {
			$findings[] = Finding::make( 'users/many-administrators', Finding::WARN, 'Many administrator accounts', count( $admins ) . ' administrators' );
		}

		foreach ( $admins as $admin ) {
			$id = (string) $admin['id'];
			if ( 'admin' === strtolower( (string) $admin['login'] ) ) {
				$findings[] = Finding::make( 'users/admin-login-exists', Finding::WARN, 'An administrator is named admin', 'user ' . $id, array( 'id' => $id ) );
			}
			if ( (int) strtotime( (string) $admin['registered'] ) >= $since ) {
				$findings[] = Finding::make( 'users/new-administrator-' . $id, Finding::WARN, 'Administrator created recently', 'registered ' . $admin['registered'], array( 'id' => $id ) );
			}
			$domain = self::mail_domain( (string) ( $admin['email'] ?? '' ) );
			if ( '' !== $domain && ! self::domain_matches( $domain, $facts['mail_domains'] ) ) {
				$findings[] = Finding::make( 'users/administrator-foreign-email-' . $id, Finding::WARN, 'Administrator uses an e-mail domain outside the site', 'domain ' . $domain, array( 'id' => $id ) );
			}
		}

		foreach ( $facts['users'] as $user ) {
			$id = (string) $user['id'];
			foreach ( $user['roles'] as $role ) {
				if ( ! in_array( $role, $facts['known_roles'], true ) ) {
					$findings[] = Finding::make( 'users/unknown-role-' . $id, Finding::WARN, 'User has an unknown role', 'role ' . $role, array( 'id' => $id ) );
				}
			}
			if ( null !== $user['last_login'] && (int) strtotime( (string) $user['last_login'] ) < $now - 365 * 86400 && (int) strtotime( (string) $user['registered'] ) < $now - 365 * 86400 ) {
				$findings[] = Finding::make( 'users/unused-account-' . $id, Finding::INFO, 'Account has not logged in for over a year', 'last login ' . $user['last_login'], array( 'id' => $id ) );
			}
			foreach ( $user['app_passwords'] as $password ) {
				if ( (int) $password['created'] > 0 && (int) $password['created'] < $now - 365 * 86400 ) {
					$findings[] = Finding::make( 'users/old-application-password-' . $id, Finding::WARN, 'Application Password older than a year', 'user ' . $id, array( 'id' => $id ) );
					break;
				}
			}
		}

		if ( $facts['rest_users'] ) {
			$findings[] = Finding::make( 'users/rest-users-exposed', Finding::WARN, 'The REST users endpoint is registered and lists authors', '/wp/v2/users' );
		}
		if ( $facts['xmlrpc'] ) {
			$findings[] = Finding::make( 'users/xmlrpc-enabled', Finding::WARN, 'XML-RPC is enabled', 'xmlrpc_enabled=true' );
		}
		if ( ! $facts['two_factor'] ) {
			$findings[] = Finding::make( 'users/no-two-factor', Finding::INFO, 'No two-factor plugin detected', 'none active' );
		}
		if ( ! $facts['login_limit'] ) {
			$findings[] = Finding::make( 'users/no-login-limit', Finding::INFO, 'No login attempt limiting plugin detected', 'none active' );
		}

		$users = array();
		foreach ( $facts['users'] as $user ) {
			$passwords = $user['app_passwords'];
			$created   = array_column( $passwords, 'created' );
			$users[]   = array(
				'id'                    => $user['id'],
				'login'                 => $user['login'],
				'roles'                 => $user['roles'],
				'registered'            => $user['registered'],
				'last_login'            => $user['last_login'],
				'sessions'              => $user['sessions'],
				'application_passwords' => array(
					'count'          => count( $passwords ),
					'oldest_created' => array() === $created ? null : gmdate( 'Y-m-d\TH:i:s\Z', (int) min( $created ) ),
				),
				'email'                 => $user['email'],
			);
		}

		return array(
			'data'     => array(
				'total'          => (int) $facts['total'],
				'administrators' => count( $admins ),
				'users'          => $users,
				'rest_users'     => (bool) $facts['rest_users'],
				'xmlrpc'         => (bool) $facts['xmlrpc'],
				'two_factor'     => (bool) $facts['two_factor'],
				'login_limit'    => (bool) $facts['login_limit'],
			),
			'findings' => $findings,
		);
	}

	/**
	 * Domain part of an address, lowercase.
	 *
	 * @param string $email Address.
	 */
	private static function mail_domain( string $email ): string {
		$position = strrpos( $email, '@' );

		return false === $position ? '' : strtolower( substr( $email, $position + 1 ) );
	}

	/**
	 * Whether a mail domain belongs to the site or a configured domain.
	 *
	 * @param string   $domain  Mail domain.
	 * @param string[] $allowed Site host and allowed domains.
	 */
	private static function domain_matches( string $domain, array $allowed ): bool {
		foreach ( $allowed as $known ) {
			$known = strtolower( (string) preg_replace( '~^www\.~', '', $known ) );
			if ( '' !== $known && ( $domain === $known || substr( $domain, -strlen( '.' . $known ) ) === '.' . $known || substr( $known, -strlen( '.' . $domain ) ) === '.' . $domain ) ) {
				return true;
			}
		}

		return false;
	}
}
