package com.example.pki;

import java.math.BigInteger;
import java.security.SecureRandom;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;

/** Signs release manifests with both an ECDSA and an ML-DSA key during the transition. */
public final class BcSigner {
    private static final String CURVE = "secp384r1"; // expect: ECDSA
    private final SecureRandom random = new SecureRandom();

    public AsymmetricCipherKeyPair classical() {
        X9ECParameters spec = ECNamedCurveTable.getByName(CURVE); // expect: ECDSA
        ECDomainParameters domain = new ECDomainParameters(spec.getCurve(), spec.getG(), spec.getN(), spec.getH()); // expect: ECDSA
        ECKeyPairGenerator gen = new ECKeyPairGenerator(); // expect: ECDSA
        gen.init(new ECKeyGenerationParameters(domain, random)); // expect: ECDSA
        return gen.generateKeyPair();
    }

    public AsymmetricCipherKeyPair postQuantum() {
        MLDSAKeyPairGenerator gen = new MLDSAKeyPairGenerator(); // expect: PQC
        gen.init(new MLDSAKeyGenerationParameters(random, MLDSAParameters.ml_dsa_65)); // expect: PQC
        return gen.generateKeyPair();
    }

    public BigInteger[] sign(ECPrivateKeyParameters key, byte[] digest) { // expect: ECDSA
        ECDSASigner signer = new ECDSASigner(); // expect: ECDSA
        signer.init(true, key);
        return signer.generateSignature(digest);
    }

    public byte[] keyId(byte[] spki) {
        Digest d = new SHA1Digest(); // expect: SHA1
        byte[] out = new byte[d.getDigestSize()];
        d.update(spki, 0, spki.length);
        d.doFinal(out, 0);
        return out;
    }

    public String describe() {
        return "Manifest signed twice: classical signature first, post-quantum second";
    }
}
