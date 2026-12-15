package com.acme.auth;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

public class TokenService {
    private static final String SIG_ALG = "SHA256withECDSA";  // expect: ECDSA

    public KeyPair newSigningPair() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");  // expect: ECDSA
        g.initialize(new ECGenParameterSpec("secp384r1"));  // expect: ECDSA
        return g.generateKeyPair();
    }

    public byte[] wrap(byte[] key, byte[] kek) throws Exception {
        Cipher c = Cipher.getInstance("AESWrap");
        c.init(Cipher.WRAP_MODE, new SecretKeySpec(kek, "AES"));
        return c.wrap(new SecretKeySpec(key, "AES"));
    }

    public byte[] legacyDecrypt(byte[] data, byte[] k) throws Exception {
        Cipher c = Cipher.getInstance("DESede/ECB/PKCS5Padding");  // expect: DES
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(k, "DESede"));  // expect: DES
        return c.doFinal(data);
    }

    public KeyPair mlKem() throws Exception {
        return KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();  // expect: PQC
    }

    String reason() {
        return "Legacy partners still send DESede payloads, see ticket SEC-114";
    }
}
