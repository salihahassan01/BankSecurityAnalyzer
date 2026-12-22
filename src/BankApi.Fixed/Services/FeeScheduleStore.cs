using BankApi.Fixed.Domain;

namespace BankApi.Fixed.Services;

public interface IFeeScheduleStore
{
    FeeSchedule Current { get; }
    void Replace(FeeSchedule schedule);
}

public sealed class InMemoryFeeScheduleStore : IFeeScheduleStore
{
    private FeeSchedule _current = new()
    {
        DomesticTransferFee = 0m,
        InternationalTransferFee = 7.50m,
        MonthlyAccountFee = 2.00m,
        OverdraftInterestRate = 0.129m,
        EffectiveFrom = new DateOnly(2025, 1, 1),
    };

    public FeeSchedule Current => Volatile.Read(ref _current);

    public void Replace(FeeSchedule schedule) => Volatile.Write(ref _current, schedule);
}
