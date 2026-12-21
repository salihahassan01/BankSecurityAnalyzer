using System.Net;
using System.Net.Http.Json;
using System.Text;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;

namespace BankApi.Tests.SafePaths;

/// <summary>
/// The SAFE-xx code paths are labelled "not vulnerable" in evaluation/ground_truth.csv.
/// These tests justify that label: the same attacks used in Exploits/ are blocked here.
/// </summary>
public sealed class SafeLookalikeTests(BankApiFactory factory) : IClassFixture<BankApiFactory>
{
    [Fact]
    public async Task Safe01_reference_lookup_is_parameterised()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);

        var response = await alice.GetAsync($"/api/transactions/by-reference/{Uri.EscapeDataString("x' OR '1'='1")}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Empty((await response.Content.ReadFromJsonAsync<List<TransactionDto>>())!);
    }

    [Fact]
    public async Task Safe01_reference_lookup_does_not_return_other_customers_rows()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);

        var response = await alice.GetAsync("/api/transactions/by-reference/BOB-PRIVATE-77");

        Assert.Empty((await response.Content.ReadFromJsonAsync<List<TransactionDto>>())!);
    }

    [Fact]
    public async Task Safe03_cards_of_another_customer_are_forbidden()
    {
        var bobAccount = await factory.GetAccountAsAsync(DemoUsers.Bob, DemoUsers.BobCurrent);
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);

        var response = await alice.GetAsync($"/api/accounts/{bobAccount.Id}/cards");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Safe04_transaction_search_on_another_customers_account_is_forbidden()
    {
        var bobAccount = await factory.GetAccountAsAsync(DemoUsers.Bob, DemoUsers.BobCurrent);
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);

        var response = await alice.GetAsync($"/api/transactions?accountId={bobAccount.Id}");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Safe05_customer_cannot_unfreeze_accounts()
    {
        var bobAccount = await factory.GetAccountAsAsync(DemoUsers.Bob, DemoUsers.BobCurrent);
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);

        var response = await alice.PostAsync($"/api/admin/accounts/{bobAccount.Id}/unfreeze", null);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Safe06_form_download_rejects_traversal()
    {
        using var anonymous = factory.CreateClient();

        var traversal = await anonymous.GetAsync($"/api/documents/forms/{Uri.EscapeDataString("../../appsettings.json")}");
        var legitimate = await anonymous.GetAsync("/api/documents/forms/account-closure-form.txt");

        Assert.Equal(HttpStatusCode.NotFound, traversal.StatusCode);
        Assert.Equal(HttpStatusCode.OK, legitimate.StatusCode);
    }

    [Fact]
    public async Task Safe07_tax_certificate_rejects_non_enum_paper_size()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var account = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);

        var response = await alice.GetAsync($"/api/statements/{account.Id}/tax-certificate?year=2025&paperSize={Uri.EscapeDataString("A4 & calc")}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Safe08_scheduled_payment_rejects_negative_amount()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var account = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);

        var response = await alice.PostAsJsonAsync("/api/scheduled-payments", new CreateScheduledPaymentRequest(
            account.Id, "Landlord", DemoUsers.BobCurrent, -100m, Domain.PaymentFrequency.Monthly, new DateOnly(2027, 1, 1), null));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Safe09_seeding_logs_only_masked_card_numbers()
    {
        // Seeding happens at start-up; touching the server makes sure it ran.
        using var client = factory.CreateClient();
        await client.GetAsync("/health");

        Assert.True(factory.Logs.Contains("**** **** **** 4444"));
        Assert.False(factory.Logs.Contains(DemoUsers.BobCardPan));
    }

    [Fact]
    public async Task Safe12_scheduled_payment_on_another_customers_account_is_forbidden()
    {
        var bobAccount = await factory.GetAccountAsAsync(DemoUsers.Bob, DemoUsers.BobCurrent);
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);

        var response = await alice.PostAsJsonAsync("/api/scheduled-payments", new CreateScheduledPaymentRequest(
            bobAccount.Id, "Alice", DemoUsers.AliceCurrent, 100m, Domain.PaymentFrequency.Monthly, new DateOnly(2027, 1, 1), null));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Safe13_statement_export_of_another_customers_account_is_forbidden()
    {
        var bobAccount = await factory.GetAccountAsAsync(DemoUsers.Bob, DemoUsers.BobCurrent);
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);

        var response = await alice.GetAsync($"/api/statements/{bobAccount.Id}/export?format=csv");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Safe14_import_rejects_negative_amount()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var account = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);
        var json = $$"""[{"AccountId": {{account.Id}}, "PayeeName": "X", "PayeeAccountNumber": "DB01-0000-2001", "Amount": -5, "FirstRunDate": "2027-01-01"}]""";

        var response = await alice.PostAsync("/api/scheduled-payments/import", new StringContent(json, Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
    }

    [Fact]
    public async Task Csv_export_works_for_the_owner()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var account = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);

        var response = await alice.GetAsync($"/api/statements/{account.Id}/export?format=csv&from=2000-01-01");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("SAL-2411-001", await response.Content.ReadAsStringAsync());
    }
}
