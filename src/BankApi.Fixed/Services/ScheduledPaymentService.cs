using BankApi.Fixed.Data;
using BankApi.Fixed.Domain;
using BankApi.Fixed.Dtos;
using BankApi.Fixed.Repositories;
using Microsoft.EntityFrameworkCore;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BankApi.Fixed.Services;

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

    // FIX-09: System.Text.Json has no type-name handling unless polymorphism is configured per type,
    // so a "$type" property in the request is just data.
    private static readonly JsonSerializerOptions ImportOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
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
        List<ScheduledPaymentImportItem> items;
        try
        {
            items = JsonSerializer.Deserialize<List<ScheduledPaymentImportItem>>(json, ImportOptions) ?? [];
        }
        catch (JsonException)
        {
            throw new BusinessRuleException("The import file is not a valid JSON array of payments.");
        }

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
        // FIX-19: the lookup is scoped to the caller's own accounts - other customers' orders are "not found".
        var payment = await db.ScheduledPayments
                .SingleOrDefaultAsync(p => p.Id == paymentId && p.Account!.OwnerId == userId, ct)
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
