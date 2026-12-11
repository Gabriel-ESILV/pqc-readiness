<?php
// Payment provider callbacks.

function provider_key(): OpenSSLAsymmetricKey
{
    return openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]); // expect: RSA
}

function verify_callback(string $body, string $sig, $pub): bool
{
    return openssl_verify($body, base64_decode($sig), $pub, OPENSSL_ALGO_SHA1) === 1; // expect: SHA1
}

function card_token(string $pan): string
{
    return hash('md5', $pan . getenv('TOKEN_SALT')); // expect: MD5
}

function encrypt_receipt(string $data, string $key): string
{
    return openssl_encrypt($data, 'des-ede3-cbc', $key); // expect: DES
}

function terminal_key(): OpenSSLAsymmetricKey
{
    return openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']); // expect: ECDSA
}

function audit(string $who): void
{
    error_log("Receipt sent to the customer by " . $who);
}
