using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-05 (VULN-05): account details only for the owner.</summary>
public sealed class Defense05AccountDetailsIdorTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Alice_cannot_read_Bobs_account()
    {
        var bobAccount = await factory.GetAccountAsAsync(DemoUsers.Bob, DemoUsers.BobCurrent);
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);

        var response = await alice.GetAsync($"/api/accounts/{bobAccount.Id}");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.DoesNotContain(DemoUsers.Bob.Email, await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Alice_can_read_her_own_account()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var own = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);

        var details = await alice.GetFromJsonAsync<AccountDetailsDto>($"/api/accounts/{own.Id}");

        Assert.Equal(DemoUsers.Alice.Email, details!.OwnerEmail);
    }
}
