using System.Security.Cryptography;

namespace Acme.Transport;

public static class KemExchange
{
    // .NET 10: ML-KEM next to the old ECDH path, until every client is updated.
    public static (byte[] Ciphertext, byte[] Secret) Encapsulate(byte[] publicKey)
    {
        using MLKem kem = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, publicKey);  // expect: PQC
        kem.Encapsulate(out byte[] ciphertext, out byte[] secret);
        return (ciphertext, secret);
    }

    public static byte[] LegacyAgree(ECDiffieHellmanPublicKey peer)  // expect: ECDH
    {
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);  // expect: ECDH
        return ecdh.DeriveKeyFromHash(peer, HashAlgorithmName.SHA256);  // expect: ECDH
    }

    public static byte[] Fingerprint(byte[] spki) => SHA1.HashData(spki);  // expect: SHA1

    public const string Notice = "ECDH keys are deprecated, use ML-KEM instead";
}
