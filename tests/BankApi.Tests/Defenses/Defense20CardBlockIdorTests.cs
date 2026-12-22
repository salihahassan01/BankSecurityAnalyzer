using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-20 (VULN-20, holdout): only the cardholder can block or unblock a card.</summary>
[Trait("Set", "holdout")]
public sealed class Defense20CardBlockIdorTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Bob_cannot_block_Alices_card()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var account = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);
        var aliceCard = (await alice.GetFromJsonAsync<List<CardDto>>($"/api/accounts/{account.Id}/cards"))!.Single();

        using var bob = await factory.CreateClientForAsync(DemoUsers.Bob);
        var response = await bob.PutAsJsonAsync($"/api/cards/{aliceCard.Id}/status", new UpdateCardStatusRequest(true));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var after = (await alice.GetFromJsonAsync<List<CardDto>>($"/api/accounts/{account.Id}/cards"))!.Single();
        Assert.False(after.IsBlocked);
    }
}
