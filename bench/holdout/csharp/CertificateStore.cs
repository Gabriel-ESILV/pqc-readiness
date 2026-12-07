using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Crypto.Generators;

namespace Example.Pki
{
    public sealed class CertificateStore
    {
        public X509Certificate2 CreateSelfSigned(string subject)
        {
            using var key = RSA.Create(3072); // expect: RSA
            var req = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pss); // expect: RSA
            return req.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(1));
        }

        public X509Certificate2 CreateEcCert(string subject)
        {
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384); // expect: ECDSA
            var req = new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA384); // expect: ECDSA
            return req.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(1));
        }

        public string LegacyThumbprint(X509Certificate2 cert) => cert.GetCertHashString(HashAlgorithmName.SHA1); // expect: SHA1

        public byte[] Hash(byte[] data) => SHA512.HashData(data);

        public byte[] Derive(string password, byte[] salt) =>
            Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA256, 32);

        public void Report(X509Certificate2 cert) =>
            Console.WriteLine($"Certificate {cert.Subject} expires on {cert.NotAfter:d} and uses a strong key");
    }
}
