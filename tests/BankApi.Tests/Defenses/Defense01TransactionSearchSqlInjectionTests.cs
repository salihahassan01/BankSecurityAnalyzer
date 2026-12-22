using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-01 (VULN-01): the search term is a query parameter, not SQL.</summary>
public sealed class Defense01TransactionSearchSqlInjectionTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Injection_payload_is_treated_as_literal_text()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var own = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);

        var response = await alice.GetAsync($"/api/transactions?accountId={own.Id}&search={Uri.EscapeDataString("%' OR 1=1 OR Description LIKE '%")}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Empty((await response.Content.ReadFromJsonAsync<List<TransactionDto>>())!);
    }

    [Fact]
    public async Task Ordinary_search_still_finds_own_transactions_only()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var own = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);

        var rows = await alice.GetFromJsonAsync<List<TransactionDto>>($"/api/transactions?accountId={own.Id}&search=Rent");

        Assert.Single(rows!);
        Assert.All(rows!, t => Assert.Equal(own.Id, t.AccountId));
    }
}
