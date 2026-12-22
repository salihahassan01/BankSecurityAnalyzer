using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace BankApi.Fixed.Infrastructure;

public static class JwtSetup
{
    /// <summary>HMAC-SHA256 needs a key of at least 256 bits.</summary>
    public const int MinimumKeyBytes = 32;

    // FIX-07: no fallback key in source - it must be supplied by the environment (Jwt__Key) or a secret store,
    // and the host refuses to start without it (ValidateOnStart below).
    public static bool HasUsableKey(JwtOptions options) =>
        !string.IsNullOrWhiteSpace(options.Key) && Encoding.UTF8.GetByteCount(options.Key) >= MinimumKeyBytes;

    public static SymmetricSecurityKey GetSigningKey(JwtOptions options) =>
        HasUsableKey(options)
            ? new SymmetricSecurityKey(Encoding.UTF8.GetBytes(options.Key!))
            : throw new InvalidOperationException($"Jwt:Key must be configured with at least {MinimumKeyBytes} bytes.");

    public static IServiceCollection AddJwtAuthentication(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<JwtOptions>()
            .Bind(configuration.GetSection(JwtOptions.SectionName))
            .Validate(HasUsableKey, $"Jwt:Key must be configured (environment variable Jwt__Key) with at least {MinimumKeyBytes} bytes.")
            .ValidateOnStart();

        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer();

        services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
            .Configure<IOptions<JwtOptions>>((bearer, jwtOptions) =>
            {
                var jwt = jwtOptions.Value;
                bearer.MapInboundClaims = false;
                bearer.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = jwt.Issuer,
                    ValidateAudience = true,
                    ValidAudience = jwt.Audience,
                    ValidateIssuerSigningKey = true,
                    IssuerSigningKey = GetSigningKey(jwt),
                    // FIX-08: expiry enforced with a small clock-skew allowance; tokens without exp are rejected.
                    ValidateLifetime = true,
                    RequireExpirationTime = true,
                    ClockSkew = TimeSpan.FromSeconds(30),
                    RequireSignedTokens = true,
                    ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
                };
            });

        return services;
    }
}
