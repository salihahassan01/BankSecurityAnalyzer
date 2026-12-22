using System.Net;
using System.Net.Http.Json;
using BankApi.Dtos;
using BankApi.Tests.Infrastructure;
using System.Text;

namespace BankApi.Tests.Defenses;

/// <summary>Would count instantiations if a deserializer honoured a client-supplied "$type".</summary>
public sealed class DefenseDeserializationCanary
{
    private static int _instances;

    public DefenseDeserializationCanary() => Interlocked.Increment(ref _instances);

    public static int Instances => Volatile.Read(ref _instances);

    public string? Payload { get; set; }
}

/// <summary>FIX-09 (VULN-09): System.Text.Json ignores "$type".</summary>
public sealed class Defense09DeserializationTests(FixedBankApiFactory factory) : IClassFixture<FixedBankApiFactory>
{
    [Fact]
    public async Task Import_does_not_instantiate_a_type_named_in_the_request()
    {
        using var alice = await factory.CreateClientForAsync(DemoUsers.Alice);
        var own = await alice.GetOwnAccountAsync(DemoUsers.AliceCurrent);
        var canaryType = typeof(DefenseDeserializationCanary).AssemblyQualifiedName!;
        var json = $$"""
            [{
              "AccountId": {{own.Id}},
              "PayeeName": "Utility Co",
              "PayeeAccountNumber": "DB01-0000-2001",
              "Amount": 42.50,
              "Frequency": "Monthly",
              "FirstRunDate": "2027-01-01",
              "Metadata": { "erp": { "$type": "{{canaryType}}", "Payload": "attacker-controlled" } }
            }]
            """;

        var response = await alice.PostAsync("/api/scheduled-payments/import", new StringContent(json, Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(0, DefenseDeserializationCanary.Instances);
    }
}
