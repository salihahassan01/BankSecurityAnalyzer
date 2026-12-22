using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;
using BankApi.Domain;

namespace BankApi.Tests.Defenses;

/// <summary>FIX-19 (VULN-19, holdout): standing orders can only be cancelled by their owner.</summary>
[Trait("Set", "holdout")]
public sealed class Defense19ScheduledPaymentCancelIdorTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Bob_cannot_cancel_Alices_standing_order()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var account = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);
        var created = await alice.PostAsJsonAsync("/api/scheduled-payments", new CreateScheduledPaymentRequest(
            account.Id, "Harbour View Lettings", "DB01-0000-2001", 450m, PaymentFrequency.Monthly,
            DateOnly.FromDateTime(DateTime.UtcNow.AddDays(7)), "RENT"));
        var payment = await created.Content.ReadFromJsonAsync<ScheduledPaymentDto>();

        using var bob = await factory.CreateClientForAsync(DemoUsers.Bob);
        var response = await bob.DeleteAsync($"/api/scheduled-payments/{payment!.Id}");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        var remaining = await alice.GetFromJsonAsync<List<ScheduledPaymentDto>>("/api/scheduled-payments");
        Assert.Contains(remaining!, p => p.Id == payment.Id);

        Assert.Equal(HttpStatusCode.NoContent, (await alice.DeleteAsync($"/api/scheduled-payments/{payment.Id}")).StatusCode);
    }
}
