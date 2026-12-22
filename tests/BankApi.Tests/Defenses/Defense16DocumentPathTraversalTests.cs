using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-16 (VULN-16): downloads are confined to the caller's own folder.</summary>
public sealed class Defense16DocumentPathTraversalTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Theory]
    [InlineData("../2/welcome-letter.txt")]
    [InlineData("..\\2\\welcome-letter.txt")]
    public async Task Traversal_into_Bobs_folder_serves_Alices_own_file_at_most(string fileName)
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);

        var response = await alice.GetAsync($"/api/documents/download?fileName={Uri.EscapeDataString(fileName)}");

        // Directory parts are stripped, so the name resolves inside Alice's folder (her own welcome letter).
        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("Bob Jensen", body);
    }

    [Fact]
    public async Task Traversal_to_the_server_configuration_is_not_found()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);

        var response = await alice.GetAsync($"/api/documents/download?fileName={Uri.EscapeDataString("../../../appsettings.json")}");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Own_document_can_still_be_downloaded()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);

        var response = await alice.GetAsync("/api/documents/download?fileName=welcome-letter.txt");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Alice", await response.Content.ReadAsStringAsync());
    }
}
