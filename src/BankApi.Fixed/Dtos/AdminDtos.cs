using System.ComponentModel.DataAnnotations;

namespace BankApi.Fixed.Dtos;

public sealed record UserSummaryDto(int Id, string Email, string FullName, string Role, int AccountCount, DateTime CreatedAt);

/// <summary>Bulk freeze of accounts belonging to a branch/product range, e.g. "DB01-0000-2".</summary>
public sealed record FreezeAccountsRequest(
    [Required, MinLength(4), MaxLength(34), RegularExpression("^[A-Z0-9-]+$")] string AccountNumberPrefix,
    [Required, MaxLength(500)] string Reason);

public sealed record FreezeAccountsResult(int AccountsFrozen);
