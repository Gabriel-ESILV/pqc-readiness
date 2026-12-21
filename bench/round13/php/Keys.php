<?php

namespace App\Security;

use Illuminate\Support\Facades\Log;

final class Keys
{
    public static function newSigningKey(): \OpenSSLAsymmetricKey
    {
        return openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC, // expect: ECDSA
            'curve_name' => 'prime256v1', // expect: ECDSA
        ]);
    }

    public static function legacyKey(): \OpenSSLAsymmetricKey
    {
        return openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]); // expect: RSA
    }

    public static function sign(string $data, $key): string
    {
        openssl_sign($data, $signature, $key, OPENSSL_ALGO_SHA1); // expect: SHA1
        return base64_encode($signature);
    }

    public static function cacheKey(string $email): string
    {
        return 'avatar:' . md5(strtolower($email)); // expect: MD5
    }

    public static function encrypt(string $data, string $key, string $iv): string
    {
        return openssl_encrypt($data, 'des-ede3-cbc', $key, OPENSSL_RAW_DATA, $iv); // expect: DES
    }

    public static function warn(): void
    {
        Log::warning('Triple DES payloads are still accepted for the old terminals');
    }
}
