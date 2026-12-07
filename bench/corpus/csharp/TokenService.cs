using System;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;

namespace Example.Identity
{
    /// <summary>
    /// Issues tokens. Uses RSA for signing and SHA-1 only for legacy ETags.
    /// </summary>
    public class TokenService
    {
        private readonly ILogger<TokenService> _log;
        private const string Algorithm = "RS256"; // expect: RSA

        public TokenService(ILogger<TokenService> log) { _log = log; }

        public RSA NewSigningKey() // expect: RSA
        {
            var rsa = RSA.Create(2048); // expect: RSA
            _log.LogInformation("Created a new RSA key");
            return rsa; // expect: RSA
        }

        public byte[] Sign(RSA key, byte[] data) => // expect: RSA
            key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); // expect: RSA

        public ECDsa NewEcKey() => ECDsa.Create(ECCurve.NamedCurves.nistP256); // expect: ECDSA

        public byte[] Agree(ECDiffieHellman mine, ECDiffieHellmanPublicKey theirs) => // expect: ECDH
            mine.DeriveKeyMaterial(theirs);

        public string LegacyETag(byte[] body)
        {
            using var md5 = MD5.Create(); // expect: MD5
            return Convert.ToHexString(md5.ComputeHash(body)); // expect: MD5
        }

        public string Thumbprint(byte[] cert)
        {
            using var sha1 = SHA1.Create(); // expect: SHA1
            return Convert.ToHexString(sha1.ComputeHash(cert)); // expect: SHA1
        }

        public byte[] Hash(byte[] data) => SHA256.HashData(data);

        public byte[] LegacyEncrypt(byte[] key, byte[] data)
        {
            using var tdes = TripleDES.Create(); // expect: DES
            tdes.Key = key; // expect: DES
            return tdes.EncryptCbc(data, new byte[8]); // expect: DES
        }

        public byte[] Encrypt(byte[] data)
        {
            using var aes = Aes.Create();
            aes.KeySize = 128; // expect: AES128
            return aes.EncryptCbc(data, new byte[16]);
        }

        public string Greeting(string name) => $"Welcome back, {name}. Your session uses a secure cipher.";
    }
}
