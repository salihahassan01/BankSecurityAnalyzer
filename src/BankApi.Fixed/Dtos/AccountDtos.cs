namespace BankApi.Fixed.Dtos;

public sealed record AccountSummaryDto(int Id, string AccountNumber, string Type, string Currency, decimal Balance, string Status);

public sealed record AccountDetailsDto(
    int Id,
    string AccountNumber,
    string Type,
    string Currency,
    decimal Balance,
    string Status,
    DateTime OpenedAt,
    string OwnerName,
    string OwnerEmail);

public sealed record CardDto(int Id, string MaskedNumber, string CardholderName, string Expiry, bool IsBlocked);
