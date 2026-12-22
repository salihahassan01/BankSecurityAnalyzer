using BankApi.Dtos;
using BankApi.Infrastructure;
using BankApi.Repositories;

namespace BankApi.Services;

public interface ICardService
{
    Task<CardDto> SetBlockedAsync(int userId, int cardId, bool blocked, CancellationToken ct);
}

public sealed class CardService(IAccountRepository accounts, ILogger<CardService> logger) : ICardService
{
    public async Task<CardDto> SetBlockedAsync(int userId, int cardId, bool blocked, CancellationToken ct)
    {
        // VULN-20: IDOR - card loaded by route id; the caller's id is only written to the audit log, never compared (CWE-639)
        var card = await accounts.GetCardAsync(cardId, ct)
            ?? throw new NotFoundException($"Card {cardId} was not found.");
        card.IsBlocked = blocked;

        await accounts.SaveChangesAsync(ct);
        logger.LogInformation("Card {CardId} {Action} by user {UserId}", card.Id, blocked ? "blocked" : "unblocked", userId);

        return new CardDto(
            card.Id,
            CardMasking.Mask(card.CardNumber),
            card.CardholderName,
            $"{card.ExpiryMonth:D2}/{card.ExpiryYear % 100:D2}",
            card.IsBlocked);
    }
}
