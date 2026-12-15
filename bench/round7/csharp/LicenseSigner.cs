using System;
using System.Security.Cryptography;
using System.Text;

namespace Acme.Licensing;

public sealed class LicenseSigner
{
    private readonly RSA _rsa = RSA.Create(2048);  // expect: RSA

    public byte[] Sign(string license) =>
        _rsa.SignData(Encoding.UTF8.GetBytes(license), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);  // expect: RSA

    public static string Fingerprint(byte[] cert) =>
        Convert.ToHexString(SHA1.HashData(cert));  // expect: SHA1

    public static ECDsa NewDeviceKey() => ECDsa.Create(ECCurve.NamedCurves.nistP256);  // expect: ECDSA

    public static byte[] Protect(byte[] data, byte[] key)
    {
        using var aes = Aes.Create();
        aes.KeySize = 128;  // expect: AES128
        aes.Key = key;
        return aes.EncryptCbc(data, aes.IV);
    }
}
