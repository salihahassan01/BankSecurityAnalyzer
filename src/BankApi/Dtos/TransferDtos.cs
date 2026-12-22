namespace BankApi.Dtos;

public sealed record TransferRequest(
    int FromAccountId,
    string ToAccountNumber,
    decimal Amount,
    string? Reference);

public sealed record TransferResult(string Reference, decimal NewBalance, DateTime ExecutedAt);

public sealed record TransactionDto(
    int Id,
    int AccountId,
    decimal Amount,
    decimal BalanceAfter,
    string Type,
    string Description,
    string Reference,
    string? CounterpartyAccountNumber,
    DateTime CreatedAt);

public sealed record LedgerEntryDto(
    int Id,
    DateTime CreatedAt,
    string Description,
    string Reference,
    decimal Amount,
    decimal BalanceAfter);
