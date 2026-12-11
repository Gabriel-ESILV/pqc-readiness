using System.Security.Cryptography;

public static class Licensing
{
    public static byte[] Sign(byte[] data, RSA key) => key.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1); // expect: RSA, SHA1

    public static ECDsa NewKey() => ECDsa.Create(ECCurve.NamedCurves.nistP256); // expect: ECDSA

    public static byte[] Hash(byte[] data) => MD5.HashData(data); // expect: MD5

    public static Aes LegacyAes()
    {
        var aes = Aes.Create();
        aes.KeySize = 128; // expect: AES128
        return aes;
    }
}
