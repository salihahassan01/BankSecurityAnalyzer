using System.ComponentModel.DataAnnotations;

namespace BankApi.Fixed.Dtos;

public sealed record RegisterRequest(
    [Required, EmailAddress, MaxLength(256)] string Email,
    [Required, MinLength(8), MaxLength(128)] string Password,
    [Required, MaxLength(200)] string FullName);

public sealed record LoginRequest(
    [Required] string Email,
    [Required] string Password);

public sealed record ChangePasswordRequest(
    [Required] string CurrentPassword,
    [Required, MinLength(8), MaxLength(128)] string NewPassword);

public sealed record AuthResponse(string AccessToken, DateTime ExpiresAt);

public sealed record RegisteredUserDto(int Id, string Email, string AccountNumber);
