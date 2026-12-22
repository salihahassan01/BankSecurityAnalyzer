namespace BankApi.Fixed.Infrastructure;

public sealed class JwtOptions
{
    public const string SectionName = "Jwt";

    public string Issuer { get; set; } = "https://auth.demobank.test";
    public string Audience { get; set; } = "demobank-api";

    /// <summary>HMAC signing key. Expected to be supplied by the environment in production.</summary>
    public string? Key { get; set; }

    public int TokenLifetimeHours { get; set; } = 1;
}
