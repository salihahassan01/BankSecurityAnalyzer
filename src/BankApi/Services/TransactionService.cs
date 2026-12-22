using BankApi.Domain;
using BankApi.Dtos;
using BankApi.Repositories;

namespace BankApi.Services;

public interface ITransactionService
{
    Task<IReadOnlyList<TransactionDto>> SearchAsync(int userId, int accountId, string? searchTerm, CancellationToken ct);
    Task<IReadOnlyList<TransactionDto>> FindByReferenceAsync(int userId, string reference, CancellationToken ct);
    Task<IReadOnlyList<LedgerEntryDto>> GetLedgerAsync(int userId, int accountId, string? sort, CancellationToken ct);
}

public sealed class TransactionService(IAccountRepository accounts, ITransactionRepository transactions) : ITransactionService
{
    public async Task<IReadOnlyList<TransactionDto>> SearchAsync(int userId, int accountId, string? searchTerm, CancellationToken ct)
    {
        await EnsureOwnershipAsync(userId, accountId, ct);
        var results = await transactions.SearchAsync(accountId, searchTerm ?? string.Empty, ct);
        return results.Select(ToDto).ToList();
    }

    public async Task<IReadOnlyList<TransactionDto>> FindByReferenceAsync(int userId, string reference, CancellationToken ct)
    {
        var results = await transactions.FindByReferenceAsync(userId, reference, ct);
        return results.Select(ToDto).ToList();
    }

    public async Task<IReadOnlyList<LedgerEntryDto>> GetLedgerAsync(int userId, int accountId, string? sort, CancellationToken ct)
    {
        await EnsureOwnershipAsync(userId, accountId, ct);
        var orderBy = string.IsNullOrWhiteSpace(sort) ? "CreatedAt DESC" : sort;
        return await transactions.ListLedgerAsync(accountId, orderBy, ct);
    }

    private async Task EnsureOwnershipAsync(int userId, int accountId, CancellationToken ct)
    {
        var ownerId = await accounts.GetOwnerIdAsync(accountId, ct)
            ?? throw new NotFoundException($"Account {accountId} was not found.");

        // SAFE-04: ownership enforced in the service layer (one call away from the controller).
        if (ownerId != userId)
        {
            throw new ForbiddenException("You do not have access to this account.");
        }
    }

    internal static TransactionDto ToDto(Transaction t) => new(
        t.Id,
        t.AccountId,
        t.Amount,
        t.BalanceAfter,
        t.Type.ToString(),
        t.Description,
        t.Reference,
        t.CounterpartyAccountNumber,
        t.CreatedAt);
}
