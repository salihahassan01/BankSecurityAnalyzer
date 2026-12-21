using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using BankApi.Dtos;

namespace BankApi.Tests.Infrastructure;

public static class ApiClientExtensions
{
    public static async Task<string> LoginAsync(this BankApiFactory factory, DemoUser user)
    {
        using var anonymous = factory.CreateClient();
        var response = await anonymous.PostAsJsonAsync("/api/auth/login", new LoginRequest(user.Email, user.Password));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var auth = await response.Content.ReadFromJsonAsync<AuthResponse>();
        return auth!.AccessToken;
    }

    public static async Task<HttpClient> CreateClientForAsync(this BankApiFactory factory, DemoUser user) =>
        factory.CreateClientWithToken(await factory.LoginAsync(user));

    public static HttpClient CreateClientWithToken(this BankApiFactory factory, string token)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    public static async Task<AccountSummaryDto> GetOwnAccountAsync(this HttpClient client, string accountNumber)
    {
        var accounts = await client.GetFromJsonAsync<List<AccountSummaryDto>>("/api/accounts");
        return accounts!.Single(a => a.AccountNumber == accountNumber);
    }

    public static async Task<AccountSummaryDto> GetAccountAsAsync(this BankApiFactory factory, DemoUser owner, string accountNumber)
    {
        using var client = await factory.CreateClientForAsync(owner);
        return await client.GetOwnAccountAsync(accountNumber);
    }
}

public static class TokenInspector
{
    public static int UserIdOf(string accessToken) =>
        int.Parse(new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(accessToken)
            .GetClaim(System.Security.Claims.ClaimTypes.NameIdentifier).Value);
}
