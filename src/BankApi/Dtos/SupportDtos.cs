namespace BankApi.Dtos;

public sealed record CustomerProfileDto(
    int Id,
    string Email,
    string FullName,
    DateTime CustomerSince,
    IReadOnlyList<AccountSummaryDto> Accounts);
