<?php
namespace App\Payments;

use App\Support\Logger;

final class Payment
{
    public function newKey()
    {
        return openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]); // expect: RSA
    }

    public function sign(string $data, $key): string
    {
        openssl_sign($data, $signature, $key, OPENSSL_ALGO_SHA1); // expect: SHA1
        return $signature;
    }

    public function checksum(string $file): string
    {
        return md5_file($file); // expect: MD5
    }

    public function token(): string
    {
        return bin2hex(random_bytes(16));
    }

    public function encrypt(string $data, string $key, string $iv): string
    {
        return openssl_encrypt($data, 'aes-128-cbc', $key, 0, $iv); // expect: AES128
    }

    public function encryptStrong(string $data, string $key, string $iv, &$tag): string
    {
        return openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag);
    }

    public function log(string $orderId): void
    {
        Logger::info("Payment for order {$orderId} was signed and stored");
    }
}
