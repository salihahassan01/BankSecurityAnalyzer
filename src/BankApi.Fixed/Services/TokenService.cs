using System.Globalization;
using System.Security.Claims;
using BankApi.Fixed.Domain;
using BankApi.Fixed.Dtos;
using BankApi.Fixed.Infrastructure;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BankApi.Fixed.Services;

public interface ITokenService
{
    AuthResponse CreateToken(User user);
}

public sealed class TokenService(IOptions<JwtOptions> options, TimeProvider clock) : ITokenService
{
    private readonly JsonWebTokenHandler _handler = new();

    public AuthResponse CreateToken(User user)
    {
        var jwt = options.Value;
        var now = clock.GetUtcNow().UtcDateTime;
        var expires = now.AddHours(jwt.TokenLifetimeHours);

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = jwt.Issuer,
            Audience = jwt.Audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = expires,
            Subject = new ClaimsIdentity(
            [
                new Claim(ClaimTypes.NameIdentifier, user.Id.ToString(CultureInfo.InvariantCulture)),
                new Claim(ClaimTypes.Email, user.Email),
                new Claim(ClaimTypes.Name, user.FullName),
                new Claim(ClaimTypes.Role, user.Role),
            ]),
            SigningCredentials = new SigningCredentials(JwtSetup.GetSigningKey(jwt), SecurityAlgorithms.HmacSha256),
        };

        return new AuthResponse(_handler.CreateToken(descriptor), expires);
    }
}
