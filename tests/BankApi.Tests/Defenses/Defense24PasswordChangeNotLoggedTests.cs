using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-24 (VULN-24, holdout): rejected password changes do not log the request.</summary>
[Trait("Set", "holdout")]
public sealed class Defense24PasswordChangeNotLoggedTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Neither_password_reaches_the_log()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        const string mistyped = "Alice#2023!";
        const string chosen = "Correct-Horse-Battery-9";

        var response = await alice.PostAsJsonAsync("/api/profile/password", new ChangePasswordRequest(mistyped, chosen));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.False(factory.Logs.Contains(chosen), "New password found in the captured logs.");
        Assert.False(factory.Logs.Contains(mistyped), "Attempted password found in the captured logs.");
        Assert.True(factory.Logs.Contains("Password change rejected"), "The rejected change itself should still be audited.");
    }
}
