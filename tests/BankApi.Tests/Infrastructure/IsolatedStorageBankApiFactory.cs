using Microsoft.AspNetCore.Hosting;

namespace BankApi.Tests.Infrastructure;

/// <summary>
/// Same as <see cref="BankApiFactory"/>, but customer documents live in a throw-away temp folder,
/// so tests that write files never touch the checked-in storage/ tree.
/// </summary>
public sealed class IsolatedStorageBankApiFactory : BankApiFactory
{
    public string DocumentsRoot { get; } =
        Path.Combine(Path.GetTempPath(), $"demobank-docs-{Guid.NewGuid():N}");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);
        Directory.CreateDirectory(DocumentsRoot);
        builder.UseSetting("Storage:DocumentsPath", DocumentsRoot);
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing && Directory.Exists(DocumentsRoot))
        {
            try
            {
                Directory.Delete(DocumentsRoot, recursive: true);
            }
            catch (IOException)
            {
                // Best effort.
            }
        }
    }
}

/// <summary>
/// Same as <see cref="FixedBankApiFactory"/>, but customer documents live in a throw-away temp folder,
/// so tests that write files never touch the checked-in storage/ tree.
/// </summary>
public sealed class FixedIsolatedStorageBankApiFactory : FixedBankApiFactory
{
    public string DocumentsRoot { get; } =
        Path.Combine(Path.GetTempPath(), $"demobank-docs-{Guid.NewGuid():N}");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);
        Directory.CreateDirectory(DocumentsRoot);
        builder.UseSetting("Storage:DocumentsPath", DocumentsRoot);
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing && Directory.Exists(DocumentsRoot))
        {
            try
            {
                Directory.Delete(DocumentsRoot, recursive: true);
            }
            catch (IOException)
            {
                // Best effort.
            }
        }
    }
}
