using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-02 (VULN-02): prefix bound as a parameter and validated.</summary>
public sealed class Defense02AdminFreezeSqlInjectionTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Injection_payload_is_rejected_and_no_account_is_frozen()
    {
        using var admin = await factory.CreateClientForAsync(DemoUsers.Admin);

        var response = await admin.PostAsJsonAsync("/api/admin/accounts/freeze",
            new FreezeAccountsRequest("ZZZ' OR AccountNumber LIKE '", "Routine branch closure"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var bob = await factory.GetAccountAsAsync(DemoUsers.Bob, DemoUsers.BobCurrent);
        Assert.Equal("Active", bob.Status);
    }

    [Fact]
    public async Task Prefix_that_matches_nothing_freezes_nothing()
    {
        using var admin = await factory.CreateClientForAsync(DemoUsers.Admin);

        var response = await admin.PostAsJsonAsync("/api/admin/accounts/freeze", new FreezeAccountsRequest("ZZZZ-", "Branch closure"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(0, (await response.Content.ReadFromJsonAsync<FreezeAccountsResult>())!.AccountsFrozen);
    }
}
