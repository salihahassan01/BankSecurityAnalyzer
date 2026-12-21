using BankApi.Data;
using BankApi.Domain;
using Microsoft.EntityFrameworkCore;

namespace BankApi.Repositories;

public interface ITransactionRepository
{
    Task<IReadOnlyList<Transaction>> SearchAsync(int accountId, string searchTerm, CancellationToken ct);
    Task<IReadOnlyList<Transaction>> FindByReferenceAsync(int ownerId, string reference, CancellationToken ct);
    Task<IReadOnlyList<Transaction>> ListForPeriodAsync(int accountId, DateTime fromUtc, DateTime toUtc, CancellationToken ct);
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

    public void Add(Transaction transaction) => db.Transactions.Add(transaction);
}
