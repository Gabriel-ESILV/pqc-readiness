using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace Members.Api;

public static class JwtSetup
{
    public static SigningCredentials Current(ECDsa key) => // expect: ECDSA
        new(new ECDsaSecurityKey(key), SecurityAlgorithms.EcdsaSha384); // expect: ECDSA

    public static SigningCredentials Legacy(RSA key) => // expect: RSA
        new(new RsaSecurityKey(key), SecurityAlgorithms.RsaSha256); // expect: RSA

    public static TokenValidationParameters Validation(SecurityKey key) => new()
    {
        IssuerSigningKey = key,
        ValidAlgorithms = new[] { SecurityAlgorithms.EcdsaSha384, SecurityAlgorithms.RsaSha256 }, // expect: ECDSA
        ValidateLifetime = true,
    };

    public static byte[] LegacyThumbprint(byte[] cert) => SHA1.HashData(cert); // expect: SHA1

    public static string Describe() => "Tokens are signed with ECDSA P-384 since the 2026 migration";
}
