using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-18 (VULN-18): issued tokens are not logged.</summary>
public sealed class Defense18AccessTokenNotLoggedTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Login_does_not_write_the_token_to_the_log()
    {
        var token = await factory.LoginAsync(DemoUsers.Alice);

        Assert.False(factory.Logs.Contains(token), "Issued access token found in the captured logs.");
        Assert.False(factory.Logs.Contains(token.Split('.')[2]), "Token signature found in the captured logs.");
    }
}
