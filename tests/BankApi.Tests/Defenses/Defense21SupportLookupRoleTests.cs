using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-21 (VULN-21, holdout): the support lookup requires a staff role.</summary>
[Trait("Set", "holdout")]
public sealed class Defense21SupportLookupRoleTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Customer_cannot_look_up_other_customers()
    {
        using var bob = await factory.CreateClientForAsync(DemoUsers.Bob);

        var response = await bob.GetAsync($"/api/support/customers?email={Uri.EscapeDataString(DemoUsers.Alice.Email)}");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Staff_can_look_up_customers()
    {
        using var admin = await factory.CreateClientForAsync(DemoUsers.Admin);

        var response = await admin.GetAsync($"/api/support/customers?email={Uri.EscapeDataString(DemoUsers.Alice.Email)}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}
