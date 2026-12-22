using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-08 (VULN-08): token expiry is validated.</summary>
public sealed class Defense08TokenLifetimeTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Expired_token_signed_with_the_real_key_is_rejected()
    {
        var aliceId = TokenInspector.UserIdOf(await factory.LoginAsync(DemoUsers.Alice));
        var longAgo = DateTime.UtcNow.AddYears(-1);
        using var client = factory.CreateClientWithToken(
            TokenForge.Forge(aliceId, "Customer", longAgo, longAgo.AddHours(1), factory.SigningKey));

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/accounts")).StatusCode);
    }

    [Fact]
    public async Task Same_token_within_its_lifetime_is_accepted()
    {
        var aliceId = TokenInspector.UserIdOf(await factory.LoginAsync(DemoUsers.Alice));
        var now = DateTime.UtcNow;
        using var client = factory.CreateClientWithToken(
            TokenForge.Forge(aliceId, "Customer", now, now.AddMinutes(10), factory.SigningKey));

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/accounts")).StatusCode);
    }
}
