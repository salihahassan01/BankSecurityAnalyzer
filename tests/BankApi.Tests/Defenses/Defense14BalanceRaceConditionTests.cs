using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-14 (VULN-14): optimistic concurrency stops double spending.</summary>
public sealed class Defense14BalanceRaceConditionTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    private const int ParallelRequests = 8;

    [Fact]
    public async Task Parallel_transfers_spend_the_balance_at_most_once()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var account = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);
        var fullBalance = account.Balance;

        using var start = new ManualResetEventSlim(false);
        var attempts = Enumerable.Range(0, ParallelRequests).Select(_ => Task.Run(async () =>
        {
            start.Wait();
            return await alice.PostAsJsonAsync("/api/transfers",
                new TransferRequest(account.Id, DemoUsers.BobCurrent, fullBalance, null));
        })).ToArray();
        start.Set();
        var responses = await Task.WhenAll(attempts);

        var succeeded = responses.Count(r => r.StatusCode == HttpStatusCode.OK);
        Assert.True(succeeded <= 1, $"{succeeded} transfers of the full balance succeeded.");
        Assert.All(responses.Where(r => r.StatusCode != HttpStatusCode.OK),
            r => Assert.Contains(r.StatusCode, new[] { HttpStatusCode.Conflict, HttpStatusCode.UnprocessableEntity }));
        var after = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);
        Assert.Equal(fullBalance - succeeded * fullBalance, after.Balance);
    }
}
