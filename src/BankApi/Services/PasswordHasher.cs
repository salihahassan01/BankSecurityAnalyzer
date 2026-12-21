using System.Security.Cryptography;
using System.Text;

namespace BankApi.Services;

public interface IPasswordHasher
{
    string Hash(string password);
    bool Verify(string password, string storedHash);
}

public sealed class PasswordHasher : IPasswordHasher
{
    public string Hash(string password)
    {
        // VULN-10: Weak password hash - unsalted MD5 (CWE-328 / CWE-916)
        var digest = MD5.HashData(Encoding.UTF8.GetBytes(password));
        return Convert.ToHexStringLower(digest);
    }

    public bool Verify(string password, string storedHash) =>
        CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(Hash(password)),
            Encoding.ASCII.GetBytes(storedHash));
}
