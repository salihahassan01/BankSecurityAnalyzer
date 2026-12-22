using System.Security.Cryptography;
using BankApi.Fixed.Domain;
using BankApi.Fixed.Dtos;
using BankApi.Fixed.Repositories;
using Microsoft.EntityFrameworkCore;

namespace BankApi.Fixed.Services;

public interface ITransferService
{
    Task<TransferResult> TransferAsync(int initiatedByUserId, TransferRequest request, CancellationToken ct);
}

public sealed class TransferService(
    IAccountRepository accounts,
    ITransactionRepository transactions,
    IFraudCheckService fraudCheck,
    TimeProvider clock,
    ILogger<TransferService> logger) : ITransferService
{
    public async Task<TransferResult> TransferAsync(int initiatedByUserId, TransferRequest request, CancellationToken ct)
    {
        // FIX-13: defence in depth behind the [Range] attribute - services can be called without model binding.
        if (request.Amount <= 0)
        {
            throw new BusinessRuleException("Amount must be greater than zero.");
        }

        var source = await accounts.GetByIdAsync(request.FromAccountId, ct)
            ?? throw new NotFoundException("Source account was not found.");
        // FIX-04: the debited account must belong to the authenticated caller.
        if (source.OwnerId != initiatedByUserId)
        {
            throw new ForbiddenException("You do not have access to this account.");
        }

        var destination = await accounts.GetByNumberAsync(request.ToAccountNumber, ct)
            ?? throw new NotFoundException("Destination account was not found.");

        if (source.Id == destination.Id)
        {
            throw new BusinessRuleException("Source and destination accounts must be different.");
        }

        if (source.Status != AccountStatus.Active || destination.Status != AccountStatus.Active)
        {
            throw new BusinessRuleException("Both accounts must be active.");
        }

        if (!string.Equals(source.Currency, destination.Currency, StringComparison.Ordinal))
        {
            throw new BusinessRuleException("Cross-currency transfers are not supported.");
        }

        if (source.Balance < request.Amount)
        {
            throw new BusinessRuleException("Insufficient funds.");
        }

        await fraudCheck.AssessAsync(source, destination, request.Amount, ct);

        // FIX-14: Account.ConcurrencyStamp is a concurrency token - a stale read makes SaveChanges fail
        // instead of overwriting a balance another request has already changed.
        source.Balance -= request.Amount;
        destination.Balance += request.Amount;
        source.ConcurrencyStamp = Guid.NewGuid();
        destination.ConcurrencyStamp = Guid.NewGuid();

        var now = clock.GetUtcNow().UtcDateTime;
        var reference = string.IsNullOrWhiteSpace(request.Reference) ? NewReference() : request.Reference.Trim();

        transactions.Add(new Transaction
        {
            AccountId = source.Id,
            Amount = -request.Amount,
            BalanceAfter = source.Balance,
            Type = TransactionType.Debit,
            Description = $"Transfer to {destination.AccountNumber}",
            Reference = reference,
            CounterpartyAccountNumber = destination.AccountNumber,
            CreatedAt = now,
        });
        transactions.Add(new Transaction
        {
            AccountId = destination.Id,
            Amount = request.Amount,
            BalanceAfter = destination.Balance,
            Type = TransactionType.Credit,
            Description = $"Transfer from {source.AccountNumber}",
            Reference = reference,
            CounterpartyAccountNumber = source.AccountNumber,
            CreatedAt = now,
        });

        try
        {
            await accounts.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            throw new ConflictException("The account was changed by another operation. Please retry.");
        }

        logger.LogInformation("Transfer {Reference}: {Amount} {Currency} from account {SourceId} to {DestinationId}, initiated by user {UserId}",
            reference, request.Amount, source.Currency, source.Id, destination.Id, initiatedByUserId);

        return new TransferResult(reference, source.Balance, now);
    }

    private static string NewReference() => "TRF-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6));
}
