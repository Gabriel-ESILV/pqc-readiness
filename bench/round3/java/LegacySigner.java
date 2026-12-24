package com.example.batch;

import java.security.KeyPairGenerator;
import java.security.KeyPair;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

public class LegacySigner {

    public KeyPair dsaPair() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("DSA"); // expect: DSA
        g.initialize(2048);
        return g.generateKeyPair();
    }

    public byte[] sign(KeyPair pair, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA1withDSA"); // expect: DSA, SHA1
        s.initSign(pair.getPrivate());
        s.update(data);
        return s.sign();
    }

    public Cipher ecb(byte[] key) throws Exception {
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        return c;
    }

    public Cipher blowfish(byte[] key) throws Exception {
        return Cipher.getInstance("Blowfish/CBC/PKCS5Padding"); // expect: BLOWFISH
    }

    public KeyPair x448() throws Exception {
        return KeyPairGenerator.getInstance("X448").generateKeyPair(); // expect: ECDH
    }

    public String report(int signed) {
        return "Signed " + signed + " export files for the nightly batch";
    }
}
