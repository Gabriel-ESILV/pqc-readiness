using System;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace Example.Api
{
    public static class JwtSetup
    {
        public static SigningCredentials RsaCredentials(RSA key) => // expect: RSA
            new SigningCredentials(new RsaSecurityKey(key), SecurityAlgorithms.RsaSha256); // expect: RSA

        public static SigningCredentials EcCredentials(ECDsa key) => // expect: ECDSA
            new SigningCredentials(new ECDsaSecurityKey(key), SecurityAlgorithms.EcdsaSha256); // expect: ECDSA

        public static SigningCredentials HmacCredentials(byte[] secret) =>
            new SigningCredentials(new SymmetricSecurityKey(secret), SecurityAlgorithms.HmacSha256);

        public static byte[] LegacyMac(byte[] secret, byte[] data)
        {
            using var mac = new HMACSHA1(secret); // expect: SHA1
            return mac.ComputeHash(data);
        }

        public static TokenValidationParameters Validation(SecurityKey key) => new TokenValidationParameters
        {
            IssuerSigningKey = key,
            ValidAlgorithms = new[] { "RS256", "ES256" }, // expect: RSA
            ClockSkew = TimeSpan.FromSeconds(30),
        };
    }
}
