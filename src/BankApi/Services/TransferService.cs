using System.Security.Cryptography;
using BankApi.Domain;
using BankApi.Dtos;
using BankApi.Repositories;

namespace BankApi.Services;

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
        // VULN-04: IDOR - source account loaded by client-supplied id, never compared with initiatedByUserId (CWE-639)
        var source = await accounts.GetByIdAsync(request.FromAccountId, ct)
            ?? throw new NotFoundException("Source account was not found.");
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

        // VULN-13: Improper input validation - amount is never checked to be positive (CWE-20)
        if (source.Balance < request.Amount)
        {
            throw new BusinessRuleException("Insufficient funds.");
        }

        await fraudCheck.AssessAsync(source, destination, request.Amount, ct);

        // VULN-14: Race condition - read-modify-write of balances without a transaction or concurrency token (CWE-362)
        source.Balance -= request.Amount;
        destination.Balance += request.Amount;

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

        await accounts.SaveChangesAsync(ct);

        logger.LogInformation("Transfer {Reference}: {Amount} {Currency} from account {SourceId} to {DestinationId}, initiated by user {UserId}",
            reference, request.Amount, source.Currency, source.Id, destination.Id, initiatedByUserId);

        return new TransferResult(reference, source.Balance, now);
    }

    private static string NewReference() => "TRF-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6));
}
