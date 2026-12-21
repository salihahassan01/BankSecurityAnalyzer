using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace BankApi.Infrastructure;

public static class JwtSetup
{
    // VULN-07: Hard-coded cryptographic key (CWE-798) - used whenever Jwt:Key is not configured.
    private const string DefaultSigningKey = "DemoBank-Jwt-Signing-Key-2024-ChangeMe!";

    public static SymmetricSecurityKey GetSigningKey(JwtOptions options) =>
        new(Encoding.UTF8.GetBytes(string.IsNullOrWhiteSpace(options.Key) ? DefaultSigningKey : options.Key));

    public static IServiceCollection AddJwtAuthentication(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<JwtOptions>(configuration.GetSection(JwtOptions.SectionName));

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
                    // VULN-08: Insufficient session expiration (CWE-613) - expired tokens are accepted forever.
                    ValidateLifetime = false,
                };
            });

        return services;
    }
}
