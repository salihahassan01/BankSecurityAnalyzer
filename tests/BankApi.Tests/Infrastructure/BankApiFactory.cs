using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BankApi.Tests.Infrastructure;

/// <summary>
/// Hosts the vulnerable API in-process against a throw-away SQLite database
/// seeded with the standard demo customers (see DbInitializer).
/// Each test class gets its own factory, and therefore its own database.
/// </summary>
public class BankApiFactory : WebApplicationFactory<BankApi.Program>
{
    private readonly string _databasePath =
        Path.Combine(Path.GetTempPath(), $"demobank-tests-{Guid.NewGuid():N}.db");

    public InMemoryLogSink Logs { get; } = new();

    public string ContentRoot => Services.GetRequiredService<IWebHostEnvironment>().ContentRootPath;

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.UseSetting("Database:Provider", "Sqlite");
        builder.UseSetting("ConnectionStrings:BankDb", $"Data Source={_databasePath}");
        builder.ConfigureLogging(logging =>
        {
            logging.AddProvider(new InMemoryLoggerProvider(Logs));
            logging.AddFilter<InMemoryLoggerProvider>(null, LogLevel.Debug);
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing)
        {
            SqliteConnection.ClearAllPools();
            TryDelete(_databasePath);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (IOException)
        {
            // Best effort; the OS temp folder is cleaned eventually.
        }
    }
}
