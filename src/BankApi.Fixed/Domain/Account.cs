namespace BankApi.Fixed.Domain;

public class Account
{
    public int Id { get; set; }
    public required string AccountNumber { get; set; }
    public int OwnerId { get; set; }
    public User? Owner { get; set; }
    public AccountType Type { get; set; } = AccountType.Current;
    public string Currency { get; set; } = "EUR";
    public decimal Balance { get; set; }
    public AccountStatus Status { get; set; } = AccountStatus.Active;
    public DateTime OpenedAt { get; set; } = DateTime.UtcNow;

    /// <summary>Optimistic-concurrency token; replaced on every balance or status change.</summary>
    public Guid ConcurrencyStamp { get; set; } = Guid.NewGuid();

    public List<Card> Cards { get; set; } = [];
}

public enum AccountType
{
    Current,
    Savings
}

public enum AccountStatus
{
    Active,
    Frozen,
    Closed
}
