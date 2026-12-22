using BankApi.Data;
using BankApi.Domain;
using BankApi.Dtos;
using BankApi.Repositories;
using Microsoft.EntityFrameworkCore;
using Newtonsoft.Json;

namespace BankApi.Services;

public interface IScheduledPaymentService
{
    Task<IReadOnlyList<ScheduledPaymentDto>> ListForOwnerAsync(int userId, CancellationToken ct);
    Task<ScheduledPaymentDto> CreateAsync(int userId, CreateScheduledPaymentRequest request, CancellationToken ct);
    Task<int> ImportAsync(int userId, string json, CancellationToken ct);
    Task CancelAsync(int userId, int paymentId, CancellationToken ct);
}

public sealed class ScheduledPaymentService(
    BankDbContext db,
    IAccountRepository accounts,
    ILogger<ScheduledPaymentService> logger) : IScheduledPaymentService
{
    public const int MaxImportItems = 500;

    // VULN-09: Insecure deserialization - TypeNameHandling.All applied to client-supplied JSON (CWE-502)
    private static readonly JsonSerializerSettings ImportSettings = new()
    {
        TypeNameHandling = TypeNameHandling.All,
        DateParseHandling = DateParseHandling.None,
    };

    public async Task<IReadOnlyList<ScheduledPaymentDto>> ListForOwnerAsync(int userId, CancellationToken ct)
    {
        var payments = await db.ScheduledPayments.AsNoTracking()
            .Where(p => p.Account!.OwnerId == userId)
            .OrderBy(p => p.NextRunDate)
            .ToListAsync(ct);
        return payments.Select(ToDto).ToList();
    }

    public async Task<ScheduledPaymentDto> CreateAsync(int userId, CreateScheduledPaymentRequest request, CancellationToken ct)
    {
        // SAFE-12: ownership of the debited account enforced in the service layer.
        await EnsureOwnershipAsync(userId, request.AccountId, ct);

        var payment = new ScheduledPayment
        {
            AccountId = request.AccountId,
            PayeeName = request.PayeeName.Trim(),
            PayeeAccountNumber = request.PayeeAccountNumber.Trim(),
            Amount = request.Amount,
            Frequency = request.Frequency,
            NextRunDate = request.FirstRunDate,
            Reference = request.Reference,
        };

        db.ScheduledPayments.Add(payment);
        await db.SaveChangesAsync(ct);
        return ToDto(payment);
    }

    public async Task<int> ImportAsync(int userId, string json, CancellationToken ct)
    {
        var items = JsonConvert.DeserializeObject<List<ScheduledPaymentImportItem>>(json, ImportSettings) ?? [];

        if (items.Count > MaxImportItems)
        {
            throw new BusinessRuleException($"An import file may contain at most {MaxImportItems} payments.");
        }

        foreach (var item in items)
        {
            await EnsureOwnershipAsync(userId, item.AccountId, ct);

            // SAFE-14: imported amounts are explicitly range-checked before use.
            if (item.Amount <= 0 || item.Amount > 100_000m)
            {
                throw new BusinessRuleException($"Invalid amount {item.Amount} for payee '{item.PayeeName}'.");
            }

            db.ScheduledPayments.Add(new ScheduledPayment
            {
                AccountId = item.AccountId,
                PayeeName = item.PayeeName.Trim(),
                PayeeAccountNumber = item.PayeeAccountNumber.Trim(),
                Amount = item.Amount,
                Frequency = item.Frequency,
                NextRunDate = item.FirstRunDate,
                Reference = item.Reference,
            });
        }

        await db.SaveChangesAsync(ct);
        logger.LogInformation("User {UserId} imported {Count} scheduled payments", userId, items.Count);
        return items.Count;
    }

    public async Task CancelAsync(int userId, int paymentId, CancellationToken ct)
    {
        // VULN-19: IDOR - standing order looked up and deleted by route id alone; the caller's ownership is never compared (CWE-639)
        var payment = await db.ScheduledPayments.SingleOrDefaultAsync(p => p.Id == paymentId, ct)
            ?? throw new NotFoundException($"Scheduled payment {paymentId} was not found.");
        db.ScheduledPayments.Remove(payment);

        await db.SaveChangesAsync(ct);
        logger.LogInformation("User {UserId} cancelled scheduled payment {PaymentId}", userId, paymentId);
    }

    private async Task EnsureOwnershipAsync(int userId, int accountId, CancellationToken ct)
    {
        var ownerId = await accounts.GetOwnerIdAsync(accountId, ct)
            ?? throw new NotFoundException($"Account {accountId} was not found.");
        if (ownerId != userId)
        {
            throw new ForbiddenException("You do not have access to this account.");
        }
    }

    private static ScheduledPaymentDto ToDto(ScheduledPayment p) => new(
        p.Id, p.AccountId, p.PayeeName, p.PayeeAccountNumber, p.Amount, p.Frequency.ToString(), p.NextRunDate, p.Reference);
}
