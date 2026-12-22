using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-15 (VULN-15): only masked card numbers are logged.</summary>
public sealed class Defense15CardNumberNotLoggedTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Listing_cards_never_writes_the_full_PAN_to_the_log()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var account = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);

        var response = await alice.GetAsync($"/api/accounts/{account.Id}/cards");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(factory.Logs.Contains(DemoUsers.AliceCardPan), "Full PAN found in the captured logs.");
        Assert.True(factory.Logs.Contains("1111"), "Expected the masked card to be logged.");
    }
}
