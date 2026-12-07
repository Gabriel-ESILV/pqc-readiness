using System;
using System.IO;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Example.Vault
{
    internal static class LegacyVault
    {
        public static byte[] Wrap(byte[] key, RSAParameters pub) // expect: RSA
        {
            using var provider = new RSACryptoServiceProvider(); // expect: RSA
            provider.ImportParameters(pub);
            return provider.Encrypt(key, true);
        }

        public static byte[] OldHash(byte[] data)
        {
            using var sha = new SHA1Managed(); // expect: SHA1
            return sha.ComputeHash(data);
        }

        public static byte[] OldChecksum(Stream s)
        {
            using var provider = new MD5CryptoServiceProvider(); // expect: MD5
            return provider.ComputeHash(s);
        }

        public static ICryptoTransform OldDecryptor(byte[] key, byte[] iv)
        {
            var des = new DESCryptoServiceProvider(); // expect: DES
            return des.CreateDecryptor(key, iv); // expect: DES
        }

        public static Aes NewAes()
        {
            var aes = Aes.Create();
            aes.KeySize = 128; // expect: AES128
            return aes;
        }

        public static byte[] Agree(ECDiffieHellmanCng mine, CngKey theirs) => // expect: ECDH
            mine.DeriveKeyMaterial(theirs);

        public static DSA NewDsa() => DSA.Create(2048); // expect: DSA

        public static object BcRsaPair()
        {
            var gen = new RsaKeyPairGenerator(); // expect: RSA
            gen.Init(new RsaKeyGenerationParameters(Org.BouncyCastle.Math.BigInteger.ValueOf(65537), new SecureRandom(), 2048, 80)); // expect: RSA
            return gen.GenerateKeyPair();
        }

        public static string Status(int count) => $"Vault holds {count} wrapped keys and rotates them weekly";
    }
}
