<?php
use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\RSA;

final class Signer
{
    public static function invoiceKey()
    {
        return RSA::createKey(2048); // expect: RSA
    }

    public static function deviceKey()
    {
        return EC::createKey('Ed25519'); // expect: ECDSA
    }

    public static function checksum(string $pdf): string
    {
        return sha1($pdf); // expect: SHA1
    }
}
