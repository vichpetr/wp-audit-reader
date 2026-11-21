<?php
// Prints a new Ed25519 release signing key pair, base64 encoded.
// The secret key goes into the GitHub Actions secret RELEASE_SIGNING_KEY, the public key into
// WpAuditReader\Updater\Verifier::PUBLIC_KEY. Never commit the secret key.

$pair = sodium_crypto_sign_keypair();

fwrite( STDOUT, 'RELEASE_SIGNING_KEY=' . base64_encode( sodium_crypto_sign_secretkey( $pair ) ) . "\n" );
fwrite( STDOUT, 'PUBLIC_KEY=' . base64_encode( sodium_crypto_sign_publickey( $pair ) ) . "\n" );
