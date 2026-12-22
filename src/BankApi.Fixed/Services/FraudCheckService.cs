using BankApi.Fixed.Domain;

namespace BankApi.Fixed.Services;

public interface IFraudCheckService
{
    Task AssessAsync(Account source, Account destination, decimal amount, CancellationToken ct);
}

/// <summary>
/// Stand-in for the external fraud-scoring provider. The network round trip is
/// simulated with a short delay so that request timing resembles production.
/// </summary>
public sealed class FraudCheckService(ILogger<FraudCheckService> logger) : IFraudCheckService
{
    private const decimal ManualReviewThreshold = 10_000m;
    private static readonly TimeSpan SimulatedLatency = TimeSpan.FromMilliseconds(40);

    public async Task AssessAsync(Account source, Account destination, decimal amount, CancellationToken ct)
    {
        await Task.Delay(SimulatedLatency, ct);

        if (amount >= ManualReviewThreshold)
        {
            logger.LogInformation("Transfer from account {SourceId} to {DestinationId} flagged for manual review", source.Id, destination.Id);
        }
    }
}
