using System;
using System.Security.Cryptography;
using System.Text;

namespace Example.Webhooks
{
    public static class Webhooks
    {
        public static string LegacySignature(byte[] secret, string body)
        {
            using var hmac = new HMACMD5(secret); // expect: MD5
            return Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(body)));
        }

        public static string Signature(byte[] secret, string body)
        {
            using var hmac = new HMACSHA256(secret);
            return Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(body)));
        }

        public static byte[] Agree(ECDiffieHellmanPublicKey peer) // expect: ECDH
        {
            using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256); // expect: ECDH
            return ecdh.DeriveKeyFromHash(peer, HashAlgorithmName.SHA256); // expect: ECDH
        }

        public static RSA Import(string pem) // expect: RSA
        {
            var key = RSA.Create(); // expect: RSA
            key.ImportFromPem(pem);
            return key;
        }

        public static string Describe(Uri target) => $"Deliveries to {target.Host} are retried for up to two days";
    }
}
