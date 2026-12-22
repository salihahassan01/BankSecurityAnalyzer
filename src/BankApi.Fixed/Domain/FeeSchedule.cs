namespace BankApi.Fixed.Domain;

public class FeeSchedule
{
    public decimal DomesticTransferFee { get; set; }
    public decimal InternationalTransferFee { get; set; }
    public decimal MonthlyAccountFee { get; set; }
    public decimal OverdraftInterestRate { get; set; }
    public DateOnly EffectiveFrom { get; set; }
}
