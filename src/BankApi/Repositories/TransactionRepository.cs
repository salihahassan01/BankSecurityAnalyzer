using System.Data;
using BankApi.Data;
using BankApi.Domain;
using BankApi.Dtos;
using Microsoft.EntityFrameworkCore;

namespace BankApi.Repositories;

public interface ITransactionRepository
{
    Task<IReadOnlyList<Transaction>> SearchAsync(int accountId, string searchTerm, CancellationToken ct);
    Task<IReadOnlyList<Transaction>> FindByReferenceAsync(int ownerId, string reference, CancellationToken ct);
    Task<IReadOnlyList<Transaction>> ListForPeriodAsync(int accountId, DateTime fromUtc, DateTime toUtc, CancellationToken ct);
    Task<IReadOnlyList<LedgerEntryDto>> ListLedgerAsync(int accountId, string orderBy, CancellationToken ct);
    void Add(Transaction transaction);
}

public sealed class TransactionRepository(BankDbContext db) : ITransactionRepository
{
    public async Task<IReadOnlyList<Transaction>> SearchAsync(int accountId, string searchTerm, CancellationToken ct)
    {
        // VULN-01: SQL injection - search term concatenated into raw SQL (CWE-89)
        var sql = "SELECT * FROM Transactions WHERE AccountId = " + accountId +
                  " AND Description LIKE '%" + searchTerm + "%' ORDER BY CreatedAt DESC";

        return await db.Transactions.FromSqlRaw(sql).AsNoTracking().ToListAsync(ct);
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
    public async Task<IReadOnlyList<LedgerEntryDto>> ListLedgerAsync(int accountId, string orderBy, CancellationToken ct)
    {
        var connection = db.Database.GetDbConnection();
        if (connection.State != ConnectionState.Open)
        {
            await connection.OpenAsync(ct);
        }

        await using var command = connection.CreateCommand();
        // VULN-22: SQL injection - client-chosen sort expression appended to ADO.NET command text (CWE-89)
        command.CommandText = "SELECT Id, CreatedAt, Description, Reference, Amount, BalanceAfter FROM Transactions " +
                              "WHERE AccountId = @accountId ORDER BY " + orderBy;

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
