using System;
using System.Security.Cryptography;

namespace Payments.Security;

public static class Signing
{
    public static byte[] SignReceipt(byte[] receipt)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384); // expect: ECDSA
        return key.SignData(receipt, HashAlgorithmName.SHA384);
    }

    public static byte[] SignLegacy(byte[] data, RSA key) // expect: RSA
    {
        return key.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1); // expect: RSA, SHA1
    }

    public static byte[] Agree(ECDiffieHellman mine, ECDiffieHellmanPublicKey theirs) // expect: ECDH
    {
        return mine.DeriveKeyMaterial(theirs);
    }

    public static string Fingerprint(byte[] cert) => Convert.ToHexString(MD5.HashData(cert)); // expect: MD5

    public static string Describe(string alg) => $"Receipt signed with {alg} on the payment terminal";
}
