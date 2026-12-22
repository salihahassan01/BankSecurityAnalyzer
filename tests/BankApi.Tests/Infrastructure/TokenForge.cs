using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BankApi.Tests.Infrastructure;

/// <summary>
/// What an attacker can do once the signing key is known (it is in the public source code).
/// </summary>
public static class TokenForge
{
    public const string LeakedSigningKey = "DemoBank-Jwt-Signing-Key-2024-ChangeMe!";

    public static string Forge(int userId, string role, DateTime notBefore, DateTime expires) =>
        Forge(userId, role, notBefore, expires, LeakedSigningKey);

    /// <summary>Signs with an arbitrary key - used by defense tests with the fixed app's real key.</summary>
    public static string Forge(int userId, string role, DateTime notBefore, DateTime expires, string signingKey)
    {
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = "https://auth.demobank.test",
            Audience = "demobank-api",
            IssuedAt = notBefore,
            NotBefore = notBefore,
            Expires = expires,
            Subject = new ClaimsIdentity(
            [
                new Claim(ClaimTypes.NameIdentifier, userId.ToString()),
                new Claim(ClaimTypes.Email, "attacker@evil.test"),
                new Claim(ClaimTypes.Role, role),
            ]),
            SigningCredentials = new SigningCredentials(
                new SymmetricSecurityKey(Encoding.UTF8.GetBytes(signingKey)),
                SecurityAlgorithms.HmacSha256),
        };

        return new JsonWebTokenHandler().CreateToken(descriptor);
    }
}
