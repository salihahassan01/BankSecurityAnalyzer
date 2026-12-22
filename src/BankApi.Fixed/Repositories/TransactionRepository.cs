using System.Data;
using BankApi.Fixed.Data;
using BankApi.Fixed.Domain;
using BankApi.Fixed.Dtos;
using Microsoft.EntityFrameworkCore;

namespace BankApi.Fixed.Repositories;

public interface ITransactionRepository
{
    Task<IReadOnlyList<Transaction>> SearchAsync(int accountId, string searchTerm, CancellationToken ct);
    Task<IReadOnlyList<Transaction>> FindByReferenceAsync(int ownerId, string reference, CancellationToken ct);
    Task<IReadOnlyList<Transaction>> ListForPeriodAsync(int accountId, DateTime fromUtc, DateTime toUtc, CancellationToken ct);
    Task<IReadOnlyList<LedgerEntryDto>> ListLedgerAsync(int accountId, LedgerSortColumn sortBy, bool descending, CancellationToken ct);
    void Add(Transaction transaction);
}

public sealed class TransactionRepository(BankDbContext db) : ITransactionRepository
{
    public async Task<IReadOnlyList<Transaction>> SearchAsync(int accountId, string searchTerm, CancellationToken ct)
    {
        // FIX-01: LINQ query - the search term travels as a DbParameter and is never spliced into SQL text.
        return await db.Transactions.AsNoTracking()
            .Where(t => t.AccountId == accountId && t.Description.Contains(searchTerm))
            .OrderByDescending(t => t.CreatedAt)
            .ToListAsync(ct);
    }

    public async Task<IReadOnlyList<Transaction>> FindByReferenceAsync(int ownerId, string reference, CancellationToken ct)
    {
        // SAFE-01: FromSqlInterpolated turns each interpolation hole into a DbParameter.
        return await db.Transactions.FromSqlInterpolated($@"
                SELECT t.* FROM Transactions t
                INNER JOIN Accounts a ON a.Id = t.AccountId
                WHERE a.OwnerId = {ownerId} AND t.Reference = {reference}")
            .AsNoTracking()
            .ToListAsync(ct);
    }

    public async Task<IReadOnlyList<Transaction>> ListForPeriodAsync(int accountId, DateTime fromUtc, DateTime toUtc, CancellationToken ct) =>
        await db.Transactions.AsNoTracking()
            .Where(t => t.AccountId == accountId && t.CreatedAt >= fromUtc && t.CreatedAt < toUtc)
            .OrderBy(t => t.CreatedAt)
            .ToListAsync(ct);

    /// <summary>
    /// Lightweight ledger projection read with plain ADO.NET (no change tracking, no entity materialisation).
    /// </summary>
    public async Task<IReadOnlyList<LedgerEntryDto>> ListLedgerAsync(int accountId, LedgerSortColumn sortBy, bool descending, CancellationToken ct)
    {
        // FIX-22: ORDER BY cannot be parameterised, so the column comes from a closed enum mapped to constant names.
        var orderBy = sortBy switch
        {
            LedgerSortColumn.CreatedAt => "CreatedAt",
            LedgerSortColumn.Amount => "Amount",
            LedgerSortColumn.Reference => "Reference",
            LedgerSortColumn.Description => "Description",
            _ => throw new ArgumentOutOfRangeException(nameof(sortBy)),
        };

        var connection = db.Database.GetDbConnection();
        if (connection.State != ConnectionState.Open)
        {
            await connection.OpenAsync(ct);
        }

        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT Id, CreatedAt, Description, Reference, Amount, BalanceAfter FROM Transactions " +
                              "WHERE AccountId = @accountId ORDER BY " + orderBy + (descending ? " DESC" : " ASC") + ", Id";

        var accountParameter = command.CreateParameter();
        accountParameter.ParameterName = "@accountId";
        accountParameter.Value = accountId;
        command.Parameters.Add(accountParameter);

        var entries = new List<LedgerEntryDto>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            entries.Add(new LedgerEntryDto(
                reader.GetInt32(0),
                reader.GetDateTime(1),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetDecimal(4),
                reader.GetDecimal(5)));
        }

        return entries;
    }

    public void Add(Transaction transaction) => db.Transactions.Add(transaction);
}
