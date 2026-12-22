using System.Security.Cryptography;
using BankApi.Fixed.Domain;
using BankApi.Fixed.Dtos;
using BankApi.Fixed.Repositories;

namespace BankApi.Fixed.Services;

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
    TimeProvider clock,
    ILogger<AuthService> logger) : IAuthService
{
    public const int MaxFailedLogins = 5;
    public static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(30);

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
        if (user is null)
        {
            // Same work as a real verification, so response time does not reveal which e-mails exist.
            hasher.Hash(request.Password);
            logger.LogWarning("Failed login attempt for an unknown account");
            throw new AuthenticationFailedException();
        }

        var now = clock.GetUtcNow().UtcDateTime;
        // FIX-12: per-account lockout after repeated failures (same generic error, so lockout does not reveal accounts).
        if (user.LockoutEndUtc > now)
        {
            logger.LogWarning("Login rejected for locked-out user {UserId}", user.Id);
            throw new AuthenticationFailedException();
        }

        if (!hasher.Verify(request.Password, user.PasswordHash))
        {
            user.FailedLoginCount++;
            if (user.FailedLoginCount >= MaxFailedLogins)
            {
                user.LockoutEndUtc = now.Add(LockoutDuration);
                user.FailedLoginCount = 0;
                logger.LogWarning("User {UserId} locked out after {Attempts} failed logins", user.Id, MaxFailedLogins);
            }

            await users.SaveChangesAsync(ct);
            logger.LogWarning("Failed login attempt for user {UserId}", user.Id);
            throw new AuthenticationFailedException();
        }

        if (user.FailedLoginCount != 0 || user.LockoutEndUtc is not null)
        {
            user.FailedLoginCount = 0;
            user.LockoutEndUtc = null;
            await users.SaveChangesAsync(ct);
        }

        var response = tokens.CreateToken(user);
        // FIX-18: the credential itself is never logged - only who received one and until when.
        logger.LogInformation("Issued access token to user {UserId}, expires {ExpiresAt:o}", user.Id, response.ExpiresAt);
        return response;
    }

    public async Task ChangePasswordAsync(int userId, ChangePasswordRequest request, CancellationToken ct)
    {
        var user = await users.GetByIdAsync(userId, ct)
            ?? throw new NotFoundException("User was not found.");

        if (!hasher.Verify(request.CurrentPassword, user.PasswordHash))
        {
            // FIX-24: log the event and the user, never the request body (it carries both passwords).
            logger.LogWarning("Password change rejected for user {UserId}: current password did not match", userId);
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
