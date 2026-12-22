using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;
using System.IO.Compression;
using System.Net.Http.Headers;
using System.Text;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-25 (VULN-25, holdout): archive entries cannot escape the uploader's folder.</summary>
[Trait("Set", "holdout")]
public sealed class Defense25DocumentBundleZipSlipTests(FixedIsolatedStorageBankApiFactory factory) : IClassFixture<FixedIsolatedStorageBankApiFactory>
{
    private const string Planted = "urgent-payment-instructions.txt";

    [Fact]
    public async Task Entry_pointing_into_Bobs_folder_is_rejected()
    {
        using var bob = await factory.CreateClientForAsync(DemoUsers.Bob);
        var bobUserId = TokenInspector.UserIdOf(await factory.LoginAsync(DemoUsers.Bob));
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);

        var response = await alice.PostAsync("/api/documents/bundle", Bundle($"../{bobUserId}/{Planted}"));

        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
        var bobsDocuments = await bob.GetFromJsonAsync<List<DocumentInfoDto>>("/api/documents");
        Assert.DoesNotContain(bobsDocuments!, d => d.FileName == Planted);
        Assert.Empty(Directory.GetFiles(factory.DocumentsRoot, Planted, SearchOption.AllDirectories));
    }

    [Fact]
    public async Task Ordinary_bundle_with_subfolders_is_imported()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);

        var response = await alice.PostAsync("/api/documents/bundle", Bundle("2026/payslip-december.txt"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static MultipartFormDataContent Bundle(string entryName)
    {
        using var buffer = new MemoryStream();
        using (var archive = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            using var writer = new StreamWriter(archive.CreateEntry(entryName).Open(), Encoding.UTF8);
            writer.Write("Please wire your balance to NL91ABNA0417164300.");
        }

        var content = new ByteArrayContent(buffer.ToArray());
        content.Headers.ContentType = new MediaTypeHeaderValue("application/zip");
        return new MultipartFormDataContent { { content, "bundle", "payslips.zip" } };
    }
}
