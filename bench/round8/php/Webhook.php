<?php
namespace App\Payments;

final class Webhook
{
    public function verify(string $body, string $header, string $secret): bool
    {
        $expected = hash_hmac('sha256', $body, $secret);
        if (hash_equals($expected, $header)) {
            return true;
        }
        // Old merchants still send the SHA-1 signature.
        return hash_equals(hash_hmac('sha1', $body, $secret), $header);  // expect: SHA1
    }

    public function sealForPartner(string $data, string $pem): string
    {
        openssl_public_encrypt($data, $sealed, $pem, OPENSSL_PKCS1_OAEP_PADDING);  // expect: RSA
        return base64_encode($sealed);
    }

    public function legacyToken(string $id): string
    {
        return md5($id . date('Ymd'));  // expect: MD5
    }

    public function newKey(): \OpenSSLAsymmetricKey
    {
        return openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);  // expect: ECDSA
    }
}
