<?php
/**
 * Corpus of fake secrets shared by the Redactor and the output tests.
 *
 * All values are fake; the path is allowlisted in .gitleaks.toml.
 * Every entry is array( text containing the secret, the secret that must not survive ).
 *
 * @package WpAuditReader
 */

$wpar_hex32   = str_repeat( 'a1b2c3d4', 4 );
$wpar_b64     = 'Zm9vYmFyQmF6UXV4MTIzNDU2Nzg5MGFiY2RlZg';
$wpar_salt    = 'x7Kq-9Lm_Pz3Vb8Nc2Rt5Yh1Wd4Fg6Js0Ae';
$wpar_phpass  = '$P$B' . str_repeat( 'abcDEF0123', 3 );
$wpar_bcrypt  = '$2y$10$' . str_repeat( 'abcDEF0123', 5 ) . 'abc';
$wpar_wphash  = '$wp$2y$10$' . str_repeat( 'abcDEF0123', 5 ) . 'abc';
$wpar_ghp     = 'ghp_' . str_repeat( 'a1B2c3', 6 );
$wpar_skai    = 'sk-' . str_repeat( 'Ab3dEf9h', 4 );
$wpar_stripe  = 'sk_live_' . str_repeat( 'Ab3dEf9h', 3 );
$wpar_aws     = 'AKIAABCDEFGHIJKLMNOP';
$wpar_slack   = 'xoxb-1234567890-abcdefghij';
$wpar_google  = 'AIza' . str_repeat( 'Ab3dEf9hJ', 3 ) . 'Kl3mNpQr';
$wpar_jwt     = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV';
$wpar_apppass = 'AbCd EfGh IjKl MnOp QrSt UvWx';

return array(
	'hex key in array text'        => array( 'AUTH_KEY=' . $wpar_hex32, $wpar_hex32 ),
	'phpass hash'                  => array( 'user_pass: ' . $wpar_phpass, $wpar_phpass ),
	'phpass hash bare'             => array( 'hash ' . $wpar_phpass . ' end', $wpar_phpass ),
	'bcrypt hash'                  => array( 'stored ' . $wpar_bcrypt . ' value', $wpar_bcrypt ),
	'wordpress wp hash'            => array( 'stored ' . $wpar_wphash . ' value', $wpar_wphash ),
	'argon2 hash'                  => array( 'h=$argon2id$v=19$m=65536,t=4,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG', '$argon2id$v=19$m=65536,t=4,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG' ),
	'sha512 crypt'                 => array( 'x $6$saltsalt$' . str_repeat( 'abcdEFGH12', 8 ), str_repeat( 'abcdEFGH12', 8 ) ),
	'define AUTH_KEY single quote' => array( "define( 'AUTH_KEY', '" . $wpar_salt . "' );", $wpar_salt ),
	'define AUTH_KEY double quote' => array( 'define("AUTH_KEY","' . $wpar_salt . '");', $wpar_salt ),
	'define SECURE_AUTH_SALT'      => array( "define('SECURE_AUTH_SALT', '" . $wpar_salt . "');", $wpar_salt ),
	'define LOGGED_IN_KEY'         => array( "define( 'LOGGED_IN_KEY',    '" . $wpar_salt . "' );", $wpar_salt ),
	'define NONCE_SALT'            => array( "define( 'NONCE_SALT', '" . $wpar_salt . "' );", $wpar_salt ),
	'define DB_PASSWORD'           => array( "define( 'DB_PASSWORD', 'hunter2-Sup3rS3cret' );", 'hunter2-Sup3rS3cret' ),
	'define DB_USER'               => array( "define( 'DB_USER', 'wp_prod_user' );", 'wp_prod_user' ),
	'define custom secret'         => array( "define( 'MYPLUGIN_API_SECRET', 'zz-secret-value-1' );", 'zz-secret-value-1' ),
	'openai style key'             => array( 'key ' . $wpar_skai, $wpar_skai ),
	'stripe live key'              => array( 'stripe ' . $wpar_stripe, $wpar_stripe ),
	'github token'                 => array( 'token ' . $wpar_ghp . ' used', $wpar_ghp ),
	'aws access key'               => array( 'aws ' . $wpar_aws, $wpar_aws ),
	'slack token'                  => array( 'slack ' . $wpar_slack, $wpar_slack ),
	'google api key'               => array( 'maps ' . $wpar_google, $wpar_google ),
	'jwt'                          => array( 'jwt ' . $wpar_jwt, $wpar_jwt ),
	'private key block'            => array( "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAxyz123abc\n-----END RSA PRIVATE KEY-----", 'MIIEowIBAAKCAQEAxyz123abc' ),
	'authorization bearer'         => array( 'Authorization: Bearer abcDEF123456ghiJKL', 'abcDEF123456ghiJKL' ),
	'authorization basic'          => array( 'Authorization: Basic dXNlcjpwYXNzd29yZA==', 'dXNlcjpwYXNzd29yZA==' ),
	'bare bearer'                  => array( 'sent Bearer abcDEF123456ghiJKL here', 'abcDEF123456ghiJKL' ),
	'cookie header'                => array( 'Cookie: wordpress_logged_in_' . $wpar_hex32 . '=admin%7C1700000000%7Cxyz', 'admin%7C1700000000%7Cxyz' ),
	'set-cookie header'            => array( 'Set-Cookie: sessionid=abc123def456; Path=/', 'abc123def456' ),
	'wordpress cookie bare'        => array( 'saw wordpress_sec_' . $wpar_hex32 . '=value%7Cabc here', 'value%7Cabc' ),
	'url key param'                => array( 'https://example.org/?key=S3cretK3yValue&x=1', 'S3cretK3yValue' ),
	'url token param'              => array( 'https://example.org/a?x=1&token=tok_1234567890abcdef', 'tok_1234567890abcdef' ),
	'url reset key'                => array( 'https://example.org/wp-login.php?action=rp&key=Zq9PlmN4vB7xRt2&login=admin', 'Zq9PlmN4vB7xRt2' ),
	'url access_token'             => array( 'https://api.example.org/?access_token=AbCdEf123456', 'AbCdEf123456' ),
	'url wpnonce'                  => array( 'https://example.org/?_wpnonce=1a2b3c4d5e', '1a2b3c4d5e' ),
	'kv password'                  => array( 'password=Sup3rS3cretPw', 'Sup3rS3cretPw' ),
	'kv password quoted'           => array( 'password: "Sup3rS3cretPw"', 'Sup3rS3cretPw' ),
	'kv db password env'           => array( 'DB_PASSWORD=Sup3rS3cretPw', 'Sup3rS3cretPw' ),
	'kv api key'                   => array( 'x-api-key: 9f8e7d6c5b4a', '9f8e7d6c5b4a' ),
	'kv client secret'             => array( 'client_secret = AbCdEf123456', 'AbCdEf123456' ),
	'kv private key'               => array( 'private_key=MIIabcdef123456', 'MIIabcdef123456' ),
	'application password'         => array( 'created ' . $wpar_apppass . ' for agent', $wpar_apppass ),
);
