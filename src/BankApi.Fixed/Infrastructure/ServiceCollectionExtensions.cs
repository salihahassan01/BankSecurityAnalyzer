using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;
using BankApi.Fixed.Data;
using BankApi.Fixed.Repositories;
using BankApi.Fixed.Services;
using Microsoft.EntityFrameworkCore;

namespace BankApi.Fixed.Infrastructure;

public static class ServiceCollectionExtensions
{
    public const string TransferRateLimitPolicy = "transfers";
    public const string CredentialRateLimitPolicy = "credentials";
    public const string LoginRateLimitPolicy = "login";

    public static IServiceCollection AddBankDatabase(this IServiceCollection services)
    {
        // Configuration is resolved lazily so that hosts (and tests) can override it.
        services.AddDbContext<BankDbContext>((sp, options) =>
        {
            var configuration = sp.GetRequiredService<IConfiguration>();
            var provider = configuration["Database:Provider"] ?? "SqlServer";
            var connectionString = configuration.GetConnectionString("BankDb");
            if (string.IsNullOrWhiteSpace(connectionString))
            {
                throw new InvalidOperationException(
                    "Connection string 'BankDb' is not configured (environment variable ConnectionStrings__BankDb).");
            }

            if (provider.Equals("Sqlite", StringComparison.OrdinalIgnoreCase))
            {
                options.UseSqlite(connectionString);
            }
            else
            {
                options.UseSqlServer(connectionString);
            }
        });

        return services;
    }

    public static IServiceCollection AddBankServices(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<StorageOptions>(configuration.GetSection(StorageOptions.SectionName));
        services.Configure<StatementOptions>(configuration.GetSection(StatementOptions.SectionName));
        services.AddSingleton(TimeProvider.System);

        services.AddScoped<IUserRepository, UserRepository>();
        services.AddScoped<IAccountRepository, AccountRepository>();
        services.AddScoped<ITransactionRepository, TransactionRepository>();

        services.AddSingleton<IPasswordHasher, PasswordHasher>();
        services.AddSingleton<ITokenService, TokenService>();
        services.AddSingleton<IFeeScheduleStore, InMemoryFeeScheduleStore>();
        services.AddScoped<IFraudCheckService, FraudCheckService>();
        services.AddScoped<IAuthService, AuthService>();
        services.AddScoped<IAccountService, AccountService>();
        services.AddScoped<ITransferService, TransferService>();
        services.AddScoped<ITransactionService, TransactionService>();
        services.AddScoped<IStatementExportService, StatementExportService>();
        services.AddScoped<IDocumentService, DocumentService>();
        services.AddScoped<IScheduledPaymentService, ScheduledPaymentService>();
        services.AddScoped<IAdminService, AdminService>();
        services.AddScoped<ICardService, CardService>();
        services.AddScoped<IPaymentService, PaymentService>();
        services.AddScoped<ICustomerSupportService, CustomerSupportService>();

        return services;
    }

    public static IServiceCollection AddBankRateLimiting(this IServiceCollection services)
    {
        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.AddFixedWindowLimiter(TransferRateLimitPolicy, limiter =>
            {
                limiter.PermitLimit = 60;
                limiter.Window = TimeSpan.FromMinutes(1);
                limiter.QueueLimit = 0;
            });
            // FIX-12: login attempts per client address - slows password spraying across accounts.
            options.AddPolicy(LoginRateLimitPolicy, httpContext => RateLimitPartition.GetFixedWindowLimiter(
                httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 10,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0,
                }));
            // Credential changes: 5 attempts per user per 15 minutes.
            options.AddPolicy(CredentialRateLimitPolicy, httpContext => RateLimitPartition.GetFixedWindowLimiter(
                httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? "anonymous",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 5,
                    Window = TimeSpan.FromMinutes(15),
                    QueueLimit = 0,
                }));
        });

        return services;
    }
}
