using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-13 (VULN-13): transfer amounts must be positive.</summary>
public sealed class Defense13NegativeTransferAmountTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Negative_amount_is_rejected_and_no_balance_changes()
    {
        var bobBefore = await factory.GetAccountAsAsync(DemoUsers.Bob, DemoUsers.BobCurrent);
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var aliceBefore = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);

        var response = await alice.PostAsJsonAsync("/api/transfers",
            new TransferRequest(aliceBefore.Id, DemoUsers.BobCurrent, -700m, "refund"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(aliceBefore.Balance, (await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent)).Balance);
        Assert.Equal(bobBefore.Balance, (await factory.GetAccountAsAsync(DemoUsers.Bob, DemoUsers.BobCurrent)).Balance);
    }
}
