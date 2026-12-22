using System.ComponentModel.DataAnnotations;

namespace BankApi.Fixed.Dtos;

/// <summary>Outgoing SEPA credit transfer to an account at another bank.</summary>
public sealed record ExternalPaymentRequest(
    int AccountId,
    [Required, RegularExpression("^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$")] string BeneficiaryIban,
    [Required, MaxLength(140)] string BeneficiaryName,
    [Range(typeof(decimal), "0.01", "1000000")] decimal Amount,
    [MaxLength(35)] string? RemittanceInformation);

public sealed record ExternalPaymentResult(string Reference, decimal NewBalance, DateTime SubmittedAt);
