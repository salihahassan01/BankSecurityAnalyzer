namespace BankApi.Tests.Infrastructure;

public sealed record DemoUser(string Email, string Password, string FullName);

/// <summary>Customers created by DbInitializer.</summary>
public static class DemoUsers
{
    public static readonly DemoUser Alice = new("alice@demobank.test", "Alice#2024!", "Alice Martin");
    public static readonly DemoUser Bob = new("bob@demobank.test", "Bob#2024!", "Bob Jensen");
    public static readonly DemoUser Admin = new("admin@demobank.test", "Admin#2024!", "Operations Admin");

    public const string AliceCurrent = "DB01-0000-1001";
    public const string AliceSavings = "DB01-0000-1002";
    public const string BobCurrent = "DB01-0000-2001";

    public const string AliceCardPan = "4111111111111111";
    public const string BobCardPan = "5555555555554444";
}
