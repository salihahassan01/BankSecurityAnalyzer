using System.Security.Cryptography;
using BankApi.Fixed.Data;
using BankApi.Fixed.Domain;
using BankApi.Fixed.Dtos;
using BankApi.Fixed.Repositories;
using Microsoft.EntityFrameworkCore;

namespace BankApi.Fixed.Services;

public interface IPaymentService
{
    Task<ExternalPaymentResult> SubmitExternalAsync(int userId, ExternalPaymentRequest request, CancellationToken ct);
}

public sealed class PaymentService(
    BankDbContext db,
    IAccountRepository accounts,
    TimeProvider clock,
    ILogger<PaymentService> logger) : IPaymentService
{
    public async Task<ExternalPaymentResult> SubmitExternalAsync(int userId, ExternalPaymentRequest request, CancellationToken ct)
    {
        var ownerId = await accounts.GetOwnerIdAsync(request.AccountId, ct)
            ?? throw new NotFoundException($"Account {request.AccountId} was not found.");
        if (ownerId != userId)
        {
            throw new ForbiddenException("You do not have access to this account.");
        }

        // FIX-23: positive amount required here as well as by [Range] on the request.
        if (request.Amount <= 0)
        {
            throw new BusinessRuleException("Amount must be greater than zero.");
        }

        await using var dbTransaction = await db.Database.BeginTransactionAsync(ct);

        var stamp = Guid.NewGuid();
        var debited = await db.Accounts
            .Where(a => a.Id == request.AccountId && a.Status == AccountStatus.Active && a.Balance >= request.Amount)
            .ExecuteUpdateAsync(s => s
                .SetProperty(a => a.Balance, a => a.Balance - request.Amount)
                .SetProperty(a => a.ConcurrencyStamp, stamp), ct);
        if (debited == 0)
        {
            throw new BusinessRuleException("Insufficient funds or the account is not active.");
        }

        var balanceAfter = await db.Accounts.Where(a => a.Id == request.AccountId).Select(a => a.Balance).SingleAsync(ct);
        var reference = "SEPA-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6));
        var now = clock.GetUtcNow().UtcDateTime;

        db.Transactions.Add(new Transaction
        {
            AccountId = request.AccountId,
            Amount = -request.Amount,
            BalanceAfter = balanceAfter,
            Type = TransactionType.Debit,
            Description = $"SEPA transfer to {request.BeneficiaryName.Trim()}",
            Reference = reference,
            CounterpartyAccountNumber = request.BeneficiaryIban,
            CreatedAt = now,
        });
        await db.SaveChangesAsync(ct);
        await dbTransaction.CommitAsync(ct);

        logger.LogInformation("External payment {Reference} of {Amount} submitted from account {AccountId} by user {UserId}",
            reference, request.Amount, request.AccountId, userId);
        return new ExternalPaymentResult(reference, balanceAfter, now);
    }
}
