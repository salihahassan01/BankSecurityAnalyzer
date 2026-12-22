using System.Security.Cryptography;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BankApi.Tests.Infrastructure;

/// <summary>
/// Hosts an API in-process against a throw-away SQLite database seeded with the standard demo
/// customers (see DbInitializer). Each test class gets its own factory, and therefore its own database.
/// </summary>
public abstract class BankApiFactoryBase<TProgram> : WebApplicationFactory<TProgram> where TProgram : class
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

/// <summary>The intentionally vulnerable API (src/BankApi).</summary>
public class BankApiFactory : BankApiFactoryBase<BankApi.Program>;

/// <summary>
/// The fixed API (src/BankApi.Fixed). It refuses to start without a signing key, so each factory
/// supplies a fresh random one - exactly what a deployment would inject from its secret store.
/// </summary>
public class FixedBankApiFactory : BankApiFactoryBase<BankApi.Fixed.Program>
{
    public string SigningKey { get; } = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);
        builder.UseSetting("Jwt:Key", SigningKey);
    }
}
