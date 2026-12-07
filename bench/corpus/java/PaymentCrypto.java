package com.example.payments;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.util.logging.Logger;

/**
 * Crypto helpers for the payment gateway.
 * RSA keys are rotated every 90 days; see the runbook.
 */
public class PaymentCrypto {
    private static final Logger LOG = Logger.getLogger("payments");
    private static final String SIG_ALG = "SHA256withRSA"; // expect: RSA

    public KeyPair newRsaPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // expect: RSA
        kpg.initialize(3072);
        LOG.info("Generated RSA key pair for the gateway");
        return kpg.generateKeyPair();
    }

    public KeyPair newEcPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC"); // expect: ECDSA
        kpg.initialize(new ECGenParameterSpec("secp256r1")); // expect: ECDSA
        return kpg.generateKeyPair();
    }

    public byte[] sign(KeyPair pair, byte[] data) throws Exception {
        Signature s = Signature.getInstance(SIG_ALG);
        s.initSign(pair.getPrivate());
        s.update(data);
        return s.sign();
    }

    public byte[] signEc(KeyPair pair, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA"); // expect: ECDSA
        s.initSign(pair.getPrivate());
        s.update(data);
        return s.sign();
    }

    public byte[] agree(KeyPair mine, java.security.PublicKey theirs) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH"); // expect: ECDH
        ka.init(mine.getPrivate());
        ka.doPhase(theirs, true);
        return ka.generateSecret();
    }

    public byte[] wrapKey(RSAPublicKey pub, byte[] key) throws Exception { // expect: RSA
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // expect: RSA
        c.init(Cipher.WRAP_MODE, pub);
        return c.doFinal(key);
    }

    public SecretKey newDataKey() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(128);
        return kg.generateKey();
    }

    public SecretKey newStrongDataKey() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        return kg.generateKey();
    }

    public byte[] legacyChecksum(byte[] data) throws Exception {
        return MessageDigest.getInstance("MD5").digest(data); // expect: MD5
    }

    public byte[] cardHash(byte[] pan) throws Exception {
        return MessageDigest.getInstance("SHA-1").digest(pan); // expect: SHA1
    }

    public byte[] modernHash(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    public Cipher legacyCipher() throws Exception {
        return Cipher.getInstance("DESede/CBC/PKCS5Padding"); // expect: DES
    }

    public String describeAddress(String street) {
        String description = "Shipping address: " + street;
        return description;
    }
}
