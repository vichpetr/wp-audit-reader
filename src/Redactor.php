<?php
/**
 * Secret redaction for every plugin output.
 *
 * @package WpAuditReader
 */

namespace WpAuditReader;

/**
 * Masks secrets in arrays and text. Fails closed: input that cannot be processed is masked entirely.
 */
final class Redactor {

	public const MASK = '[REDACTED]';

	private const SECRET_CONSTANT = '(?:[A-Z0-9_]*(?:KEY|SALT|SECRET|PASSWORD|PASSWD|TOKEN)|DB_USER)';

	private const SENSITIVE_KEY = '/(?:^|[_\-.\s])(?:password|passwd|pass|pwd|secret|token|salt|authorization|cookie|credentials?|api_?key|apikey|auth_?key|private_?key|session_?token)(?:[_\-.\s]|$)/i';

	/**
	 * Absolute WordPress root without trailing slash, stripped from paths.
	 *
	 * @var string
	 */
	private $root;

	/**
	 * Literal secret values that are masked wherever they appear.
	 *
	 * @var string[]
	 */
	private $known_secrets;

	/**
	 * Additional regular expressions (full PCRE with delimiters).
	 *
	 * @var string[]
	 */
	private $extra_patterns;

	/**
	 * Regular expression => replacement.
	 *
	 * @var array<string,string>
	 */
	private $rules;

	/**
	 * Creates a redactor.
	 *
	 * @param string   $root           WordPress root directory.
	 * @param string[] $known_secrets  Literal values to mask (values shorter than 6 characters are ignored: short names such as a database user "root" cannot be told apart from ordinary words).
	 * @param string[] $extra_patterns Extra PCRE patterns with delimiters; invalid ones are dropped.
	 */
	public function __construct( string $root, array $known_secrets = array(), array $extra_patterns = array() ) {
		$this->root          = rtrim( $root, '/\\' );
		$this->known_secrets = array_values(
			array_filter(
				array_map( 'strval', $known_secrets ),
				static function ( string $secret ): bool {
					return strlen( $secret ) >= 6;
				}
			)
		);
		// Longest first so a secret containing another one is masked as a whole.
		usort(
			$this->known_secrets,
			static function ( string $a, string $b ): int {
				return strlen( $b ) <=> strlen( $a );
			}
		);

		$this->extra_patterns = array_values(
			array_filter(
				$extra_patterns,
				static function ( string $pattern ): bool {
					// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- probing pattern validity.
					return false !== @preg_match( $pattern, '' );
				}
			)
		);

		$this->rules = self::build_rules();
	}

	/**
	 * Builds a redactor that also knows the secrets defined in wp-config.php.
	 *
	 * @param string[] $extra_patterns Extra PCRE patterns with delimiters.
	 */
	public static function from_environment( array $extra_patterns = array() ): self {
		$secrets = array();
		foreach ( array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT', 'DB_PASSWORD', 'DB_USER' ) as $name ) {
			if ( defined( $name ) && is_string( constant( $name ) ) ) {
				$secrets[] = constant( $name );
			}
		}

		return new self( defined( 'ABSPATH' ) ? ABSPATH : '', $secrets, $extra_patterns );
	}

	/**
	 * Redacts any value: strings are scanned, arrays are walked, other scalars pass through.
	 *
	 * @param mixed $value Value to redact.
	 * @return mixed
	 */
	public function redact( $value ) {
		if ( is_string( $value ) ) {
			return $this->redact_text( $value );
		}

		if ( is_array( $value ) ) {
			$result = array();
			foreach ( $value as $key => $item ) {
				$result[ $key ] = $this->redact_entry( $key, $item );
			}
			return $result;
		}

		if ( is_object( $value ) ) {
			return self::MASK;
		}

		return $value;
	}

	/**
	 * Redacts free text.
	 *
	 * @param string $text Text to scan.
	 */
	public function redact_text( string $text ): string {
		$rules = $this->rules;
		foreach ( $this->extra_patterns as $pattern ) {
			$rules[ $pattern ] = self::MASK;
		}

		foreach ( $rules as $pattern => $replacement ) {
			$replaced = preg_replace( $pattern, $replacement, $text );
			if ( null === $replaced ) {
				return self::MASK;
			}
			$text = $replaced;
		}

		// Literals come after the patterns: a literal such as a weak database password must not
		// destroy the context ("password=...") the patterns rely on.
		foreach ( $this->known_secrets as $secret ) {
			$text = str_replace( $secret, self::MASK, $text );
		}

		return $this->relativize_paths( $text );
	}

	/**
	 * Shortens absolute paths under the WordPress root to relative ones.
	 *
	 * @param string $text Text possibly containing paths.
	 */
	public function relativize_paths( string $text ): string {
		if ( '' === $this->root ) {
			return $text;
		}

		$text = str_replace( $this->root . '/', '', $text );

		return str_replace( $this->root, '.', $text );
	}

	/**
	 * Redacts one array entry using its key as context.
	 *
	 * @param int|string $key  Array key.
	 * @param mixed      $item Entry value.
	 * @return mixed
	 */
	private function redact_entry( $key, $item ) {
		if ( is_string( $key ) && is_string( $item ) && '' !== $item && $this->key_marks_secret( $key, $item ) ) {
			return self::MASK;
		}

		return $this->redact( $item );
	}

	/**
	 * Whether the key says the value is a secret.
	 *
	 * @param string $key   Array key.
	 * @param string $value String value.
	 */
	private function key_marks_secret( string $key, string $value ): bool {
		if ( 1 === preg_match( self::SENSITIVE_KEY, $key ) ) {
			return true;
		}

		// Keys such as secret_key only count when the value looks like key material;
		// finding_key and similar identifiers must stay readable.
		if ( 1 === preg_match( '/_key$/i', $key ) ) {
			return 1 === preg_match( '/^[a-f0-9]{20,}$/i', $value )
				|| ( strlen( $value ) >= 24
					&& 1 === preg_match( '/^[A-Za-z0-9+_=\-]+$/', $value )
					&& 1 === preg_match( '/[A-Z]/', $value )
					&& 1 === preg_match( '/[a-z]/', $value )
					&& 1 === preg_match( '/[0-9]/', $value ) );
		}

		return false;
	}

	/**
	 * Text redaction rules.
	 *
	 * @return array<string,string>
	 */
	private static function build_rules(): array {
		$mask = self::MASK;

		return array(
			// Constants in wp-config.php style, any quote style.
			'~(define\s*\(\s*[\'"]' . self::SECRET_CONSTANT . '[\'"]\s*,\s*)([\'"]).*?\2~s' => '$1\'' . $mask . '\'',
			// Password hashes: phpass, bcrypt, WordPress $wp$, argon2, crypt variants.
			'~\$(?:P|H)\$[A-Za-z0-9./]{31}~'           => $mask,
			'~\$wp\$2[aby]\$\d{2}\$[A-Za-z0-9./]{53}~' => $mask,
			'~\$2[aby]\$\d{2}\$[A-Za-z0-9./]{53}~'     => $mask,
			'~\$argon2(?:id|i|d)\$[^\s"\'<>]+~'        => $mask,
			'~\$[156]\$[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{20,}~' => $mask,
			// Provider tokens.
			'~\bsk-[A-Za-z0-9_\-]{20,}~'               => $mask,
			'~\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}~' => $mask,
			'~\bgh[pousr]_[A-Za-z0-9]{30,}~'           => $mask,
			'~\bgithub_pat_[A-Za-z0-9_]{30,}~'         => $mask,
			'~\b(?:AKIA|ASIA)[0-9A-Z]{16}\b~'          => $mask,
			'~\bxox[abprs]-[A-Za-z0-9-]{10,}~'         => $mask,
			'~\bAIza[0-9A-Za-z_\-]{35}~'               => $mask,
			'~\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}~' => $mask,
			'~-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)~s' => $mask,
			// Authorization headers and bearer tokens.
			'~(Authorization\s*:\s*)(?:(?:Bearer|Basic|Token)\s+)?[^\s]+~i' => '$1' . $mask,
			'~\bBearer\s+[A-Za-z0-9._\~+/=\-]{10,}~'   => 'Bearer ' . $mask,
			// Cookies.
			'~((?:Set-)?Cookie\s*:\s*)[^\r\n]+~i'      => '$1' . $mask,
			'~\b(?:wordpress_(?:logged_in_|sec_)?[a-f0-9]{8,}|wordpress_[A-Za-z0-9_]+|wp-settings-[A-Za-z0-9_\-]+)=[^;\s]+~' => $mask,
			// URL query parameters.
			'~([?&](?:key|token|api_?key|access_?token|auth|secret|password|pwd|sig|signature|code|reset_?key|_wpnonce)=)[^&\s"\'<>#]+~i' => '$1' . $mask,
			// key=value and key: value pairs.
			'~(\b[a-z0-9_\-]*(?:password|passwd|secret|token|api[_\-]?key|apikey|auth[_\-]?key|private[_\-]?key)\s*[:=]\s*)([\'"]?)[^\s\'",;&]+\2~i' => '$1' . $mask,
			// Application Password in its display form: six groups of four characters.
			'~\b(?=(?:[A-Za-z0-9]{4} ){5}[A-Za-z0-9]{4}\b)(?=[A-Za-z0-9 ]{0,28}[A-Z])(?=[A-Za-z0-9 ]{0,28}[a-z])(?:(?=[A-Za-z0-9 ]{0,28}[0-9])|(?=(?:[a-z0-9 ]{0,28}?[A-Z]){3}))(?:[A-Za-z0-9]{4} ){5}[A-Za-z0-9]{4}\b~' => $mask,
		);
	}
}
