package com.acme.sign;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;

public final class BcSigner {
    static { Security.addProvider(new BouncyCastleProvider()); }

    private static final String DOCS = "https://wiki.acme.example/crypto/rsa-migration";

    public AsymmetricCipherKeyPair legacyPair(SecureRandom rnd) {
        RSAKeyPairGenerator gen = new RSAKeyPairGenerator();  // expect: RSA
        gen.init(new RSAKeyGenerationParameters(BigInteger.valueOf(65537), rnd, 2048, 80));  // expect: RSA
        return gen.generateKeyPair();
    }

    public AsymmetricCipherKeyPair newPair(SecureRandom rnd) {
        MLDSAKeyPairGenerator gen = new MLDSAKeyPairGenerator();  // expect: PQC
        gen.init(new MLDSAKeyGenerationParameters(rnd, MLDSAParameters.ml_dsa_65));  // expect: PQC
        return gen.generateKeyPair();
    }

    public byte[] legacyDigest(byte[] in) {
        SHA1Digest d = new SHA1Digest();  // expect: SHA1
        d.update(in, 0, in.length);
        byte[] out = new byte[d.getDigestSize()];
        d.doFinal(out, 0);
        return out;
    }

    public Signature verifier() throws Exception {
        return Signature.getInstance("SHA256withRSA/PSS", "BC");  // expect: RSA
    }
}
