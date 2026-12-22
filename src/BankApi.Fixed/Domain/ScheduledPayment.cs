namespace BankApi.Fixed.Domain;

public class ScheduledPayment
{
    public int Id { get; set; }
    public int AccountId { get; set; }
    public Account? Account { get; set; }
    public required string PayeeName { get; set; }
    public required string PayeeAccountNumber { get; set; }
    public decimal Amount { get; set; }
    public PaymentFrequency Frequency { get; set; } = PaymentFrequency.Monthly;
    public DateOnly NextRunDate { get; set; }
    public string? Reference { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

public enum PaymentFrequency
{
    Once,
    Weekly,
    Monthly,
    Quarterly
}
