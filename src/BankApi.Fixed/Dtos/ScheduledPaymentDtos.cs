using System.ComponentModel.DataAnnotations;
using BankApi.Fixed.Domain;

namespace BankApi.Fixed.Dtos;

public sealed record CreateScheduledPaymentRequest(
    int AccountId,
    [Required, MaxLength(200)] string PayeeName,
    [Required, MaxLength(34)] string PayeeAccountNumber,
    // SAFE-08: amount constrained by a validation attribute; [ApiController] rejects invalid models.
    [Range(typeof(decimal), "0.01", "100000")] decimal Amount,
    PaymentFrequency Frequency,
    DateOnly FirstRunDate,
    [MaxLength(64)] string? Reference);

public sealed record ScheduledPaymentDto(
    int Id,
    int AccountId,
    string PayeeName,
    string PayeeAccountNumber,
    decimal Amount,
    string Frequency,
    DateOnly NextRunDate,
    string? Reference);

/// <summary>
/// Line item of a bulk import file exported from a customer's accounting/ERP package.
/// </summary>
public sealed class ScheduledPaymentImportItem
{
    public int AccountId { get; set; }
    public string PayeeName { get; set; } = string.Empty;
    public string PayeeAccountNumber { get; set; } = string.Empty;
    public decimal Amount { get; set; }
    public PaymentFrequency Frequency { get; set; } = PaymentFrequency.Monthly;
    public DateOnly FirstRunDate { get; set; }
    public string? Reference { get; set; }

    /// <summary>Free-form tags carried over from the source system.</summary>
    public Dictionary<string, object>? Metadata { get; set; }
}
