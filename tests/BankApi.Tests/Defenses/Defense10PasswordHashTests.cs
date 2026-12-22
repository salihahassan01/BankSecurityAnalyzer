using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;
using System.Security.Cryptography;
using System.Text;
using BankApi.Fixed.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-10 (VULN-10): salted PBKDF2 instead of MD5.</summary>
public sealed class Defense10PasswordHashTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Identical_passwords_get_different_salted_pbkdf2_hashes()
    {
        const string password = "Summer2024!";
        using var client = factory.CreateClient();
        foreach (var email in new[] { "carol@demobank.test", "dave@demobank.test" })
        {
            var response = await client.PostAsJsonAsync("/api/auth/register", new RegisterRequest(email, password, "Test Customer"));
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        }

        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BankDbContext>();
        var hashes = await db.Users
            .Where(u => u.Email == "carol@demobank.test" || u.Email == "dave@demobank.test")
            .Select(u => u.PasswordHash)
            .ToListAsync();

        var md5 = Convert.ToHexStringLower(MD5.HashData(Encoding.UTF8.GetBytes(password)));
        Assert.Equal(2, hashes.Count);
        Assert.All(hashes, h => Assert.StartsWith("pbkdf2-sha256$600000$", h));
        Assert.All(hashes, h => Assert.NotEqual(md5, h));
        Assert.NotEqual(hashes[0], hashes[1]);
    }
}
