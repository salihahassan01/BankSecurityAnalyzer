using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-12 (VULN-12): per-account lockout after repeated failures.</summary>
public sealed class Defense12LoginLockoutTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Correct_password_is_refused_after_five_wrong_guesses()
    {
        using var client = factory.CreateClient();
        for (var i = 0; i < 5; i++)
        {
            var wrong = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest(DemoUsers.Bob.Email, $"guess-{i:D4}"));
            Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        }

        var right = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest(DemoUsers.Bob.Email, DemoUsers.Bob.Password));

        Assert.Equal(HttpStatusCode.Unauthorized, right.StatusCode);
    }
}

/// <summary>FIX-12 (VULN-12): login attempts are rate-limited per client address.</summary>
public sealed class Defense12LoginRateLimitTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Rapid_guessing_across_accounts_is_throttled()
    {
        using var client = factory.CreateClient();
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 15; i++)
        {
            var response = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest($"user{i}@demobank.test", "Password1!"));
            statuses.Add(response.StatusCode);
        }

        Assert.Contains(HttpStatusCode.TooManyRequests, statuses);
    }
}
