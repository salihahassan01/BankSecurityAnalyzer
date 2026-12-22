using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-03 (VULN-03): no shell, the title is one argument value.</summary>
public sealed class Defense03StatementExportCommandInjectionTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Shell_metacharacters_in_the_title_do_not_execute()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var own = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);
        var marker = Path.Combine(Path.GetTempPath(), $"demobank-rce-{Guid.NewGuid():N}.txt");
        var title = OperatingSystem.IsWindows()
            ? $"x\" & echo pwned> \"{marker}\" & rem \""
            : $"x\"; echo pwned > \"{marker}\"; echo \"";

        var response = await alice.GetAsync($"/api/statements/{own.Id}/export?format=pdf&title={Uri.EscapeDataString(title)}");

        // The converter is not installed on test machines (503); what matters is that no shell ran.
        Assert.NotEqual(HttpStatusCode.OK, response.StatusCode);
        await Task.Delay(1000);
        Assert.False(File.Exists(marker), "Injected command created the marker file.");
    }
}
