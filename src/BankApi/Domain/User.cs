namespace BankApi.Domain;

public class User
{
    public int Id { get; set; }
    public required string Email { get; set; }
    public required string FullName { get; set; }
    public required string PasswordHash { get; set; }
    public string Role { get; set; } = Roles.Customer;
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public List<Account> Accounts { get; set; } = [];
}

public static class Roles
{
    public const string Customer = "Customer";
    public const string Admin = "Admin";
}
