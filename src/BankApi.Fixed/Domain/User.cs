namespace BankApi.Fixed.Domain;

public class User
{
    public int Id { get; set; }
    public required string Email { get; set; }
    public required string FullName { get; set; }
    public required string PasswordHash { get; set; }
    public string Role { get; set; } = Roles.Customer;
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>Consecutive failed logins since the last success or lockout.</summary>
    public int FailedLoginCount { get; set; }

    public DateTime? LockoutEndUtc { get; set; }

    public List<Account> Accounts { get; set; } = [];
}

public static class Roles
{
    public const string Customer = "Customer";
    public const string Admin = "Admin";
    public const string Support = "Support";

    /// <summary>Any member of staff (comma-separated list for [Authorize(Roles = ...)]).</summary>
    public const string Staff = Admin + "," + Support;
}
