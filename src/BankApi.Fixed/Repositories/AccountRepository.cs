using BankApi.Fixed.Data;
using BankApi.Fixed.Domain;
using Microsoft.EntityFrameworkCore;

namespace BankApi.Fixed.Repositories;

public interface IAccountRepository
{
    Task<Account?> GetByIdAsync(int id, CancellationToken ct);
    Task<Account?> GetWithOwnerAsync(int id, CancellationToken ct);
    Task<Account?> GetByNumberAsync(string accountNumber, CancellationToken ct);
    Task<int?> GetOwnerIdAsync(int accountId, CancellationToken ct);
    Task<IReadOnlyList<Account>> ListByOwnerAsync(int ownerId, CancellationToken ct);
    Task<IReadOnlyList<Card>> ListCardsAsync(int accountId, CancellationToken ct);
    Task<Card?> GetCardAsync(int cardId, CancellationToken ct);
    Task<bool> AccountNumberExistsAsync(string accountNumber, CancellationToken ct);
    void Add(Account account);
    Task SaveChangesAsync(CancellationToken ct);
}

public sealed class AccountRepository(BankDbContext db) : IAccountRepository
{
    public Task<Account?> GetByIdAsync(int id, CancellationToken ct) =>
        db.Accounts.SingleOrDefaultAsync(a => a.Id == id, ct);

    public Task<Account?> GetWithOwnerAsync(int id, CancellationToken ct) =>
        db.Accounts.AsNoTracking().Include(a => a.Owner).SingleOrDefaultAsync(a => a.Id == id, ct);

    public Task<Account?> GetByNumberAsync(string accountNumber, CancellationToken ct) =>
        db.Accounts.SingleOrDefaultAsync(a => a.AccountNumber == accountNumber, ct);

    public Task<int?> GetOwnerIdAsync(int accountId, CancellationToken ct) =>
        db.Accounts.Where(a => a.Id == accountId).Select(a => (int?)a.OwnerId).SingleOrDefaultAsync(ct);

    public async Task<IReadOnlyList<Account>> ListByOwnerAsync(int ownerId, CancellationToken ct) =>
        await db.Accounts.AsNoTracking().Where(a => a.OwnerId == ownerId).OrderBy(a => a.Id).ToListAsync(ct);

    public async Task<IReadOnlyList<Card>> ListCardsAsync(int accountId, CancellationToken ct) =>
        await db.Cards.AsNoTracking().Where(c => c.AccountId == accountId).OrderBy(c => c.Id).ToListAsync(ct);

    public Task<Card?> GetCardAsync(int cardId, CancellationToken ct) =>
        db.Cards.Include(c => c.Account).SingleOrDefaultAsync(c => c.Id == cardId, ct);

    public Task<bool> AccountNumberExistsAsync(string accountNumber, CancellationToken ct) =>
        db.Accounts.AnyAsync(a => a.AccountNumber == accountNumber, ct);

    public void Add(Account account) => db.Accounts.Add(account);

    public Task SaveChangesAsync(CancellationToken ct) => db.SaveChangesAsync(ct);
}
