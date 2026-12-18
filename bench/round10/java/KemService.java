package com.acme.kem;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

public final class KemService {
    private static final String KEM_ALG = "ML-KEM-768";  // expect: PQC
    private static final String HELP = "https://docs.acme.example/kem/ml-kem-vs-rsa";

    public KeyPair newPair() throws Exception {
        return KeyPairGenerator.getInstance(KEM_ALG).generateKeyPair();
    }

    public KEM.Encapsulated encapsulate(PublicKey pk) throws Exception {
        return KEM.getInstance("ML-KEM").newEncapsulator(pk).encapsulate();  // expect: PQC
    }

    public KEM.Encapsulated legacyEncapsulate(PublicKey pk) throws Exception {
        return KEM.getInstance("DHKEM").newEncapsulator(pk).encapsulate();  // expect: DH
    }

    public SecretKey unwrapForOldClients(byte[] wrapped, PrivateKey rsaKey) throws Exception {  // expect: RSA
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");  // expect: RSA
        c.init(Cipher.UNWRAP_MODE, rsaKey);  // expect: RSA
        return (SecretKey) c.unwrap(wrapped, "AES", Cipher.SECRET_KEY);
    }
}
