using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;
using BankApi.Fixed.Services;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-17 (VULN-17): unhandled exceptions return a generic problem document.</summary>
public sealed class Defense17ExceptionDetailsHiddenTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    private const string Secret = "Server=db;User Id=sa;Password=SuperSecret!";

    [Fact]
    public async Task Original_trigger_no_longer_fails()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var account = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);

        var response = await alice.GetAsync($"/api/transactions?accountId={account.Id}&search={Uri.EscapeDataString("'")}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Unexpected_exception_reveals_no_message_or_stack_trace()
    {
        var token = await factory.LoginAsync(DemoUsers.Alice);
        using var failing = factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddScoped<ITransactionService, ExplodingTransactionService>()));
        using var client = failing.CreateClient();
        client.DefaultRequestHeaders.Authorization = new("Bearer", token);

        var response = await client.GetAsync("/api/transactions?accountId=1&search=x");

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("SuperSecret", body);
        Assert.DoesNotContain("ExplodingTransactionService", body);
        Assert.DoesNotContain(" at ", body);
        Assert.Contains("traceId", body);
    }

    private sealed class ExplodingTransactionService : ITransactionService
    {
        public Task<IReadOnlyList<BankApi.Fixed.Dtos.TransactionDto>> SearchAsync(int userId, int accountId, string? searchTerm, CancellationToken ct) =>
            throw new InvalidOperationException("Cannot open database. " + Secret);

        public Task<IReadOnlyList<BankApi.Fixed.Dtos.TransactionDto>> FindByReferenceAsync(int userId, string reference, CancellationToken ct) =>
            throw new NotSupportedException();

        public Task<IReadOnlyList<BankApi.Fixed.Dtos.LedgerEntryDto>> GetLedgerAsync(int userId, int accountId, string? sort, CancellationToken ct) =>
            throw new NotSupportedException();
    }
}
