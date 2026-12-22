using System.Security.Cryptography;
using BankApi.Domain;
using BankApi.Dtos;
using BankApi.Repositories;

namespace BankApi.Services;

public interface IAuthService
{
    Task<RegisteredUserDto> RegisterAsync(RegisterRequest request, CancellationToken ct);
    Task<AuthResponse> LoginAsync(LoginRequest request, CancellationToken ct);
    Task ChangePasswordAsync(int userId, ChangePasswordRequest request, CancellationToken ct);
}

public sealed class AuthService(
    IUserRepository users,
    IAccountRepository accounts,
    IPasswordHasher hasher,
    ITokenService tokens,
    ILogger<AuthService> logger) : IAuthService
{
    public async Task<RegisteredUserDto> RegisterAsync(RegisterRequest request, CancellationToken ct)
    {
        var email = request.Email.Trim().ToLowerInvariant();
        if (await users.EmailExistsAsync(email, ct))
        {
            throw new BusinessRuleException("An account with this email address already exists.");
        }

        var user = new User
        {
            Email = email,
            FullName = request.FullName.Trim(),
            PasswordHash = hasher.Hash(request.Password),
        };

        var account = new Account
        {
            AccountNumber = await GenerateAccountNumberAsync(ct),
            Owner = user,
            Balance = 0m,
        };

        users.Add(user);
        accounts.Add(account);
        await users.SaveChangesAsync(ct);

        logger.LogInformation("Registered user {UserId} with current account {AccountNumber}", user.Id, account.AccountNumber);
        return new RegisteredUserDto(user.Id, user.Email, account.AccountNumber);
    }

    public async Task<AuthResponse> LoginAsync(LoginRequest request, CancellationToken ct)
    {
        var user = await users.GetByEmailAsync(request.Email, ct);
        if (user is null || !hasher.Verify(request.Password, user.PasswordHash))
        {
            logger.LogWarning("Failed login attempt for {Email}", request.Email);
            throw new AuthenticationFailedException();
        }

        var response = tokens.CreateToken(user);
        // VULN-18: Sensitive information in log file - bearer token logged (CWE-532)
        logger.LogDebug("Issued access token {AccessToken} to user {UserId}", response.AccessToken, user.Id);
        return response;
    }

    public async Task ChangePasswordAsync(int userId, ChangePasswordRequest request, CancellationToken ct)
    {
        var user = await users.GetByIdAsync(userId, ct)
            ?? throw new NotFoundException("User was not found.");

        if (!hasher.Verify(request.CurrentPassword, user.PasswordHash))
        {
            // VULN-24: Sensitive information in log file - the whole request record (current and new password) is logged (CWE-532)
            logger.LogWarning("Password change rejected for user {UserId}: {@Request}", userId, request);
            throw new AuthenticationFailedException();
        }

        user.PasswordHash = hasher.Hash(request.NewPassword);
        await users.SaveChangesAsync(ct);
        logger.LogInformation("User {UserId} changed their password", userId);
    }

    private async Task<string> GenerateAccountNumberAsync(CancellationToken ct)
    {
        while (true)
        {
            var candidate = $"DB01-{RandomNumberGenerator.GetInt32(0, 10_000):D4}-{RandomNumberGenerator.GetInt32(0, 10_000):D4}";
            if (!await accounts.AccountNumberExistsAsync(candidate, ct))
            {
                return candidate;
            }
        }
    }
}
