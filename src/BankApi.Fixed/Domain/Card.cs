namespace BankApi.Fixed.Domain;

public class Card
{
    public int Id { get; set; }
    public int AccountId { get; set; }
    public Account? Account { get; set; }

    /// <summary>Primary account number (PAN). Sensitive cardholder data.</summary>
    public required string CardNumber { get; set; }

    public required string CardholderName { get; set; }
    public int ExpiryMonth { get; set; }
    public int ExpiryYear { get; set; }
    public bool IsBlocked { get; set; }
}
