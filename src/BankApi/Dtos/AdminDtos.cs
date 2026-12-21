using System.ComponentModel.DataAnnotations;

namespace BankApi.Dtos;

public sealed record UserSummaryDto(int Id, string Email, string FullName, string Role, int AccountCount, DateTime CreatedAt);

/// <summary>Bulk freeze of accounts belonging to a branch/product range, e.g. "DB01-0000-2".</summary>
public sealed record FreezeAccountsRequest(
    [Required, MaxLength(34)] string AccountNumberPrefix,
    [Required, MaxLength(500)] string Reason);

public sealed record FreezeAccountsResult(int AccountsFrozen);
