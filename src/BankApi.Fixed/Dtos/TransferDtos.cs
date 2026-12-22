using System.ComponentModel.DataAnnotations;

namespace BankApi.Fixed.Dtos;

public sealed record TransferRequest(
    int FromAccountId,
    [Required, MaxLength(34)] string ToAccountNumber,
    // FIX-13: positive, bounded amount enforced at model binding ([ApiController] returns 400).
    [Range(typeof(decimal), "0.01", "1000000")] decimal Amount,
    [MaxLength(64)] string? Reference);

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

/// <summary>Columns the ledger view may be sorted by.</summary>
public enum LedgerSortColumn
{
    CreatedAt,
    Amount,
    Reference,
    Description,
}
