package com.example.batch;

import java.security.KeyFactory;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.DESedeKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** Reads files produced by the 2009 batch system, which signs with DSA and encrypts with Triple DES. */
public final class LegacyCrypto {
    public static java.security.PublicKey partnerKey(byte[] der) throws Exception {
        return KeyFactory.getInstance("DSA").generatePublic(new X509EncodedKeySpec(der)); // expect: DSA
    }

    public static javax.crypto.SecretKey fileKey(byte[] raw) throws Exception {
        return SecretKeyFactory.getInstance("DESede").generateSecret(new DESedeKeySpec(raw)); // expect: DES
    }

    public static byte[] checksum(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacMD5"); // expect: MD5
        mac.init(new SecretKeySpec(key, "HmacMD5")); // expect: MD5
        return mac.doFinal(data);
    }

    public static String describe() {
        return "Batch files from the 2009 system: DSA signatures, Triple DES encryption";
    }
}
