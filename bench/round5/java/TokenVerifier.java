package com.example.gateway.security;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.Cipher;

public class TokenVerifier {
    private static final JWSAlgorithm EXPECTED = JWSAlgorithm.RS512; // expect: RSA

    public RSASSAVerifier verifier(byte[] der) throws Exception { // expect: RSA
        KeyFactory kf = KeyFactory.getInstance("RSA"); // expect: RSA
        RSAPublicKey pub = (RSAPublicKey) kf.generatePublic(new X509EncodedKeySpec(der)); // expect: RSA
        return new RSASSAVerifier(pub); // expect: RSA
    }

    public Cipher legacyCipher() throws Exception {
        return Cipher.getInstance("DESede/CBC/PKCS5Padding"); // expect: DES
    }

    public MessageDigest checksum() throws Exception {
        return MessageDigest.getInstance("SHA-1"); // expect: SHA1
    }

    public Signature ecSignature() throws Exception {
        return Signature.getInstance("SHA256withECDSA"); // expect: ECDSA
    }

    public String rejectedMessage() {
        return "Token rejected: the signature algorithm is not allowed here";
    }
}
