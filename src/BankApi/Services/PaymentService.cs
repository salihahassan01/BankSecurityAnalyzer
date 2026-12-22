using System.Security.Cryptography;
using BankApi.Data;
using BankApi.Domain;
using BankApi.Dtos;
using BankApi.Repositories;
using Microsoft.EntityFrameworkCore;

namespace BankApi.Services;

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

        await using var dbTransaction = await db.Database.BeginTransactionAsync(ct);

        // VULN-23: Improper input validation - payment amount never checked to be positive; a negative amount credits the payer (CWE-20)
        var debited = await db.Accounts
            .Where(a => a.Id == request.AccountId && a.Status == AccountStatus.Active && a.Balance >= request.Amount)
            .ExecuteUpdateAsync(s => s.SetProperty(a => a.Balance, a => a.Balance - request.Amount), ct);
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
