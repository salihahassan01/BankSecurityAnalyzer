using BankApi.Fixed.Data;
using BankApi.Fixed.Domain;
using Microsoft.EntityFrameworkCore;

namespace BankApi.Fixed.Repositories;

public interface IUserRepository
{
    Task<User?> GetByIdAsync(int id, CancellationToken ct);
    Task<User?> GetByEmailAsync(string email, CancellationToken ct);
    Task<bool> EmailExistsAsync(string email, CancellationToken ct);
    Task<IReadOnlyList<User>> ListWithAccountsAsync(CancellationToken ct);
    void Add(User user);
    Task SaveChangesAsync(CancellationToken ct);
}

public sealed class UserRepository(BankDbContext db) : IUserRepository
{
    public Task<User?> GetByIdAsync(int id, CancellationToken ct) =>
        db.Users.SingleOrDefaultAsync(u => u.Id == id, ct);

    public Task<User?> GetByEmailAsync(string email, CancellationToken ct) =>
        db.Users.SingleOrDefaultAsync(u => u.Email == email.Trim().ToLower(), ct);

    public Task<bool> EmailExistsAsync(string email, CancellationToken ct) =>
        db.Users.AnyAsync(u => u.Email == email.Trim().ToLower(), ct);

    public async Task<IReadOnlyList<User>> ListWithAccountsAsync(CancellationToken ct) =>
        await db.Users.AsNoTracking().Include(u => u.Accounts).OrderBy(u => u.Id).ToListAsync(ct);

    public void Add(User user) => db.Users.Add(user);

    public Task SaveChangesAsync(CancellationToken ct) => db.SaveChangesAsync(ct);
}
