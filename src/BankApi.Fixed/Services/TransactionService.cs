using BankApi.Fixed.Domain;
using BankApi.Fixed.Dtos;
using BankApi.Fixed.Repositories;

namespace BankApi.Fixed.Services;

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
        var (column, descending) = ParseLedgerSort(sort);
        return await transactions.ListLedgerAsync(accountId, column, descending, ct);
    }

    /// <summary>Accepts "Column" or "Column ASC|DESC" where Column is a <see cref="LedgerSortColumn"/> name.</summary>
    private static (LedgerSortColumn Column, bool Descending) ParseLedgerSort(string? sort)
    {
        if (string.IsNullOrWhiteSpace(sort))
        {
            return (LedgerSortColumn.CreatedAt, true);
        }

        var parts = sort.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var validDirection = parts.Length == 1 ||
                             (parts.Length == 2 && (parts[1].Equals("ASC", StringComparison.OrdinalIgnoreCase) ||
                                                    parts[1].Equals("DESC", StringComparison.OrdinalIgnoreCase)));
        if (parts.Length > 2 || !validDirection || parts[0].All(char.IsDigit) ||
            !Enum.TryParse<LedgerSortColumn>(parts[0], ignoreCase: true, out var column) || !Enum.IsDefined(column))
        {
            throw new BusinessRuleException(
                $"Sort must be one of {string.Join(", ", Enum.GetNames<LedgerSortColumn>())}, optionally followed by ASC or DESC.");
        }

        return (column, parts.Length == 2 && parts[1].Equals("DESC", StringComparison.OrdinalIgnoreCase));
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
