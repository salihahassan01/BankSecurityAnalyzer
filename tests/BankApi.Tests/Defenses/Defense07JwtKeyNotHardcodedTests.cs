using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;
using Microsoft.AspNetCore.Hosting;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-07 (VULN-07): no signing key in source; the host refuses to start without one.</summary>
public sealed class Defense07JwtKeyNotHardcodedTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Token_forged_with_the_old_leaked_key_is_rejected()
    {
        var bobId = TokenInspector.UserIdOf(await factory.LoginAsync(DemoUsers.Bob));
        var now = DateTime.UtcNow;
        using var attacker = factory.CreateClientWithToken(TokenForge.Forge(bobId, "Customer", now, now.AddHours(1)));

        Assert.Equal(HttpStatusCode.Unauthorized, (await attacker.GetAsync("/api/accounts")).StatusCode);
    }

    [Fact]
    public void Host_without_a_configured_key_does_not_start()
    {
        using var keyless = new KeylessFixedFactory();

        Assert.ThrowsAny<Exception>(() => keyless.CreateClient());
    }

    private sealed class KeylessFixedFactory : BankApiFactoryBase<BankApi.Fixed.Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            base.ConfigureWebHost(builder);
            builder.UseSetting("Jwt:Key", "");
        }
    }
}
