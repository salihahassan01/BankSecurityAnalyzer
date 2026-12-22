using BankApi.Fixed.Domain;
using BankApi.Fixed.Infrastructure;
using BankApi.Fixed.Services;
using Microsoft.EntityFrameworkCore;

namespace BankApi.Fixed.Data;

public static class DbInitializer
{
    private const int MaxAttempts = 20;

    /// <summary>
    /// Creates or migrates the schema and loads demo data. SQL Server in Docker can take
    /// a few seconds to accept connections, so the first attempts are retried.
    /// </summary>
    public static async Task InitializeAsync(IServiceProvider services, CancellationToken ct = default)
    {
        await using var scope = services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BankDbContext>();
        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();
        var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(DbInitializer));

        for (var attempt = 1; ; attempt++)
        {
            try
            {
                if (db.Database.IsSqlite())
                {
                    await db.Database.EnsureCreatedAsync(ct);
                }
                else
                {
                    await db.Database.MigrateAsync(ct);
                }

                break;
            }
            catch (Exception ex) when (attempt < MaxAttempts && !db.Database.IsSqlite())
            {
                logger.LogWarning("Database not ready (attempt {Attempt}/{Max}): {Message}", attempt, MaxAttempts, ex.Message);
                await Task.Delay(TimeSpan.FromSeconds(3), ct);
            }
        }

        if (await db.Users.AnyAsync(ct))
        {
            return;
        }

        await SeedAsync(db, hasher, logger, ct);
    }

    private static async Task SeedAsync(BankDbContext db, IPasswordHasher hasher, ILogger logger, CancellationToken ct)
    {
        var alice = new User
        {
            Email = "alice@demobank.test",
            FullName = "Alice Martin",
            PasswordHash = hasher.Hash("Alice#2024!"),
        };
        var bob = new User
        {
            Email = "bob@demobank.test",
            FullName = "Bob Jensen",
            PasswordHash = hasher.Hash("Bob#2024!"),
        };
        var admin = new User
        {
            Email = "admin@demobank.test",
            FullName = "Operations Admin",
            PasswordHash = hasher.Hash("Admin#2024!"),
            Role = Roles.Admin,
        };

        var aliceCurrent = new Account { AccountNumber = "DB01-0000-1001", Owner = alice, Balance = 2_500.00m };
        var aliceSavings = new Account { AccountNumber = "DB01-0000-1002", Owner = alice, Type = AccountType.Savings, Balance = 10_000.00m };
        var bobCurrent = new Account { AccountNumber = "DB01-0000-2001", Owner = bob, Balance = 1_200.00m };

        aliceCurrent.Cards.Add(new Card
        {
            CardNumber = "4111111111111111",
            CardholderName = "ALICE MARTIN",
            ExpiryMonth = 9,
            ExpiryYear = 2029,
        });
        bobCurrent.Cards.Add(new Card
        {
            CardNumber = "5555555555554444",
            CardholderName = "BOB JENSEN",
            ExpiryMonth = 3,
            ExpiryYear = 2028,
        });

        db.Users.AddRange(alice, bob, admin);
        db.Accounts.AddRange(aliceCurrent, aliceSavings, bobCurrent);

        var start = DateTime.UtcNow.Date.AddDays(-30);
        db.Transactions.AddRange(
            Entry(aliceCurrent, 3_000.00m, 3_000.00m, "Salary - Acme Logistics", "SAL-2411-001", start),
            Entry(aliceCurrent, -450.00m, 2_550.00m, "Rent payment", "RENT-2411", start.AddDays(2)),
            Entry(aliceCurrent, -50.00m, 2_500.00m, "Grocery store", "POS-883102", start.AddDays(5)),
            Entry(aliceSavings, 10_000.00m, 10_000.00m, "Opening deposit", "DEP-000771", start),
            Entry(bobCurrent, 1_500.00m, 1_500.00m, "Salary - Harbor Freight Co", "SAL-2411-219", start.AddDays(1)),
            Entry(bobCurrent, -300.00m, 1_200.00m, "Private loan repayment", "BOB-PRIVATE-77", start.AddDays(4)));

        await db.SaveChangesAsync(ct);

        foreach (var card in db.Cards.Local)
        {
            // SAFE-09: only the masked PAN reaches the log.
            logger.LogInformation("Seeded card {MaskedCard} for account {AccountId}", CardMasking.Mask(card.CardNumber), card.AccountId);
        }
    }

    private static Transaction Entry(Account account, decimal amount, decimal balanceAfter, string description, string reference, DateTime at) => new()
    {
        Account = account,
        Amount = amount,
        BalanceAfter = balanceAfter,
        Type = amount < 0 ? TransactionType.Debit : TransactionType.Credit,
        Description = description,
        Reference = reference,
        CreatedAt = at,
    };
}
