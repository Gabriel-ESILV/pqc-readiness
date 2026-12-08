package org.example.pki;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.SecureRandom;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class BouncyKeys {

    public static AsymmetricCipherKeyPair rsaPair() {
        RSAKeyPairGenerator gen = new RSAKeyPairGenerator(); // expect: RSA
        gen.init(new RSAKeyGenerationParameters(BigInteger.valueOf(65537), new SecureRandom(), 2048, 80)); // expect: RSA
        return gen.generateKeyPair();
    }

    public static ContentSigner certSigner(PrivateKey key) throws Exception {
        return new JcaContentSignerBuilder("SHA1withRSA").build(key); // expect: RSA, SHA1
    }

    public static ContentSigner ecSigner(PrivateKey key) throws Exception {
        return new JcaContentSignerBuilder("SHA384withECDSA").build(key); // expect: ECDSA
    }

    public static byte[] legacyMac(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacMD5"); // expect: MD5
        mac.init(new SecretKeySpec(key, "HmacMD5")); // expect: MD5
        return mac.doFinal(data);
    }

    public static byte[] mac(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data);
    }

    public static String explain() {
        return "The certificate chain is validated against the corporate trust store";
    }
}
