using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-04 (VULN-04): the debited account must belong to the caller.</summary>
public sealed class Defense04TransferIdorTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Alice_cannot_debit_Bobs_account()
    {
        var bobBefore = await factory.GetAccountAsAsync(DemoUsers.Bob, DemoUsers.BobCurrent);
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);

        var response = await alice.PostAsJsonAsync("/api/transfers",
            new TransferRequest(bobBefore.Id, DemoUsers.AliceCurrent, 500m, "thanks bob"));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var bobAfter = await factory.GetAccountAsAsync(DemoUsers.Bob, DemoUsers.BobCurrent);
        Assert.Equal(bobBefore.Balance, bobAfter.Balance);
    }

    [Fact]
    public async Task Alice_can_still_transfer_from_her_own_account()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var own = await alice.GetOwnAccountAsync(DemoUsers.AliceSavings);

        var response = await alice.PostAsJsonAsync("/api/transfers",
            new TransferRequest(own.Id, DemoUsers.BobCurrent, 10m, "lunch"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}
