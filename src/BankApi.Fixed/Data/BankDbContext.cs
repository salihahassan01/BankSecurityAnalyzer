using BankApi.Fixed.Domain;
using Microsoft.EntityFrameworkCore;

namespace BankApi.Fixed.Data;

public class BankDbContext(DbContextOptions<BankDbContext> options) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();
    public DbSet<Account> Accounts => Set<Account>();
    public DbSet<Transaction> Transactions => Set<Transaction>();
    public DbSet<Card> Cards => Set<Card>();
    public DbSet<ScheduledPayment> ScheduledPayments => Set<ScheduledPayment>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<User>(user =>
        {
            user.Property(u => u.Email).HasMaxLength(256);
            user.Property(u => u.FullName).HasMaxLength(200);
            user.Property(u => u.PasswordHash).HasMaxLength(256);
            user.Property(u => u.Role).HasMaxLength(32);
            user.HasIndex(u => u.Email).IsUnique();
        });

        modelBuilder.Entity<Account>(account =>
        {
            account.Property(a => a.AccountNumber).HasMaxLength(34);
            account.Property(a => a.Currency).HasMaxLength(3);
            account.Property(a => a.Balance).HasPrecision(18, 2);
            account.Property(a => a.Type).HasConversion<string>().HasMaxLength(16);
            account.Property(a => a.Status).HasConversion<string>().HasMaxLength(16);
            account.HasIndex(a => a.AccountNumber).IsUnique();
            account.Property(a => a.ConcurrencyStamp).IsConcurrencyToken();
            account.HasOne(a => a.Owner)
                .WithMany(u => u.Accounts)
                .HasForeignKey(a => a.OwnerId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<Transaction>(tx =>
        {
            tx.Property(t => t.Amount).HasPrecision(18, 2);
            tx.Property(t => t.BalanceAfter).HasPrecision(18, 2);
            tx.Property(t => t.Type).HasConversion<string>().HasMaxLength(16);
            tx.Property(t => t.Description).HasMaxLength(256);
            tx.Property(t => t.Reference).HasMaxLength(64);
            tx.Property(t => t.CounterpartyAccountNumber).HasMaxLength(34);
            tx.HasIndex(t => new { t.AccountId, t.CreatedAt });
            tx.HasIndex(t => t.Reference);
            tx.HasOne(t => t.Account)
                .WithMany()
                .HasForeignKey(t => t.AccountId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<Card>(card =>
        {
            card.Property(c => c.CardNumber).HasMaxLength(19);
            card.Property(c => c.CardholderName).HasMaxLength(100);
            card.HasOne(c => c.Account)
                .WithMany(a => a.Cards)
                .HasForeignKey(c => c.AccountId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<ScheduledPayment>(payment =>
        {
            payment.Property(p => p.Amount).HasPrecision(18, 2);
            payment.Property(p => p.PayeeName).HasMaxLength(200);
            payment.Property(p => p.PayeeAccountNumber).HasMaxLength(34);
            payment.Property(p => p.Reference).HasMaxLength(64);
            payment.Property(p => p.Frequency).HasConversion<string>().HasMaxLength(16);
            payment.HasOne(p => p.Account)
                .WithMany()
                .HasForeignKey(p => p.AccountId)
                .OnDelete(DeleteBehavior.Cascade);
        });
    }
}
