using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-23 (VULN-23, holdout): outgoing payment amounts must be positive.</summary>
[Trait("Set", "holdout")]
public sealed class Defense23NegativeExternalPaymentTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Negative_SEPA_payment_is_rejected_and_the_balance_is_unchanged()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var before = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);

        var response = await alice.PostAsJsonAsync("/api/payments/external", new ExternalPaymentRequest(
            before.Id, "NL91ABNA0417164300", "Anyone", -5_000m, "refund"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(before.Balance, (await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent)).Balance);
    }

    [Fact]
    public async Task Positive_payment_debits_the_account()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var before = await alice.GetOwnAccountAsync(DemoUsers.AliceSavings);

        var response = await alice.PostAsJsonAsync("/api/payments/external", new ExternalPaymentRequest(
            before.Id, "NL91ABNA0417164300", "Landlord", 100m, "rent"));

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal(before.Balance - 100m, (await alice.GetOwnAccountAsync(DemoUsers.AliceSavings)).Balance);
    }
}
