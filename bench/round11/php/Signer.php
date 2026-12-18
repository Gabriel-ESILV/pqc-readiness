<?php
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\DES;

final class Signer
{
    public function legacyKey()
    {
        return RSA::createKey(2048);  // expect: RSA
    }

    public function deviceKey()
    {
        return EC::createKey('Ed25519');  // expect: ECDSA
    }

    public function decryptArchive(string $key, string $blob): string
    {
        $des = new DES('cbc');  // expect: DES
        $des->setKey($key);  // expect: DES
        return $des->decrypt($blob);  // expect: DES
    }
}
