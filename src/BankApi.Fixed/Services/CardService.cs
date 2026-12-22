using BankApi.Fixed.Dtos;
using BankApi.Fixed.Infrastructure;
using BankApi.Fixed.Repositories;

namespace BankApi.Fixed.Services;

public interface ICardService
{
    Task<CardDto> SetBlockedAsync(int userId, int cardId, bool blocked, CancellationToken ct);
}

public sealed class CardService(IAccountRepository accounts, ILogger<CardService> logger) : ICardService
{
    public async Task<CardDto> SetBlockedAsync(int userId, int cardId, bool blocked, CancellationToken ct)
    {
        var card = await accounts.GetCardAsync(cardId, ct)
            ?? throw new NotFoundException($"Card {cardId} was not found.");
        // FIX-20: the card's account must belong to the caller.
        if (card.Account!.OwnerId != userId)
        {
            throw new ForbiddenException("You do not have access to this card.");
        }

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
