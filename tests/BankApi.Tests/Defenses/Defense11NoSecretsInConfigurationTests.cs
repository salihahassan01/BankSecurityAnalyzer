using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;
using System.Text.Json;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-11 (VULN-11): no credentials in shipped configuration files.</summary>
public sealed class Defense11NoSecretsInConfigurationTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public void Shipped_configuration_contains_no_password_or_api_key()
    {
        foreach (var path in Directory.GetFiles(factory.ContentRoot, "appsettings*.json"))
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path), new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip });
            var text = doc.RootElement.GetRawText();

            Assert.DoesNotContain("Password=", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("chk_live_", text, StringComparison.Ordinal);
            if (doc.RootElement.TryGetProperty("Jwt", out var jwt) && jwt.TryGetProperty("Key", out var key))
            {
                Assert.True(string.IsNullOrEmpty(key.GetString()), $"{Path.GetFileName(path)} ships a JWT key.");
            }
        }
    }
}
