using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-06 (VULN-06): the admin controller requires the Admin role.</summary>
public sealed class Defense06AdminRoleTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Customer_cannot_list_users_or_freeze_accounts()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);

        Assert.Equal(HttpStatusCode.Forbidden, (await alice.GetAsync("/api/admin/users")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await alice.PostAsJsonAsync("/api/admin/accounts/freeze",
            new FreezeAccountsRequest("ZZZZ-", "testing access"))).StatusCode);
    }

    [Fact]
    public async Task Administrator_can_list_users()
    {
        using var admin = await factory.CreateClientForAsync(DemoUsers.Admin);

        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync("/api/admin/users")).StatusCode);
    }
}
