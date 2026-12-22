namespace BankApi.Fixed.Domain;

public class Transaction
{
    public int Id { get; set; }
    public int AccountId { get; set; }
    public Account? Account { get; set; }

    /// <summary>Signed amount: negative for debits, positive for credits.</summary>
    public decimal Amount { get; set; }

    public decimal BalanceAfter { get; set; }
    public TransactionType Type { get; set; }
    public required string Description { get; set; }
    public required string Reference { get; set; }
    public string? CounterpartyAccountNumber { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

public enum TransactionType
{
    Debit,
    Credit
}
