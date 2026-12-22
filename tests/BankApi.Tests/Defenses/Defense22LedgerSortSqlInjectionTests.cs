using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-22 (VULN-22, holdout): sort expression restricted to a closed set of columns.</summary>
[Trait("Set", "holdout")]
public sealed class Defense22LedgerSortSqlInjectionTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Theory]
    [InlineData("CASE WHEN EXISTS (SELECT 1 FROM Transactions WHERE Reference = 'BOB-PRIVATE-77') THEN Id ELSE -Id END")]
    [InlineData("Amount; DROP TABLE Transactions")]
    [InlineData("1")]
    [InlineData("Amount DESC, (SELECT 1)")]
    public async Task Sort_expressions_outside_the_allow_list_are_rejected(string sort)
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var account = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);

        var response = await alice.GetAsync($"/api/transactions/ledger?accountId={account.Id}&sort={Uri.EscapeDataString(sort)}");

        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
    }

    [Fact]
    public async Task Allowed_sort_still_works()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var account = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);

        var entries = await alice.GetFromJsonAsync<List<LedgerEntryDto>>($"/api/transactions/ledger?accountId={account.Id}&sort=Reference%20ASC");

        Assert.Equal(entries!.Select(e => e.Reference).Order(StringComparer.Ordinal), entries!.Select(e => e.Reference));
    }
}
