using BankApi.Fixed.Domain;
using BankApi.Fixed.Dtos;
using BankApi.Fixed.Infrastructure;
using BankApi.Fixed.Repositories;

namespace BankApi.Fixed.Services;

public interface IAccountService
{
    Task<IReadOnlyList<AccountSummaryDto>> ListForOwnerAsync(int ownerId, CancellationToken ct);
    Task<AccountDetailsDto> GetDetailsAsync(int accountId, CancellationToken ct);
    Task<int?> GetOwnerIdAsync(int accountId, CancellationToken ct);
    Task<IReadOnlyList<CardDto>> GetCardsAsync(int accountId, CancellationToken ct);
}

public sealed class AccountService(IAccountRepository accounts, ILogger<AccountService> logger) : IAccountService
{
    public async Task<IReadOnlyList<AccountSummaryDto>> ListForOwnerAsync(int ownerId, CancellationToken ct)
    {
        var owned = await accounts.ListByOwnerAsync(ownerId, ct);
        return owned.Select(ToSummary).ToList();
    }

    public async Task<AccountDetailsDto> GetDetailsAsync(int accountId, CancellationToken ct)
    {
        var account = await accounts.GetWithOwnerAsync(accountId, ct)
            ?? throw new NotFoundException($"Account {accountId} was not found.");

        return new AccountDetailsDto(
            account.Id,
            account.AccountNumber,
            account.Type.ToString(),
            account.Currency,
            account.Balance,
            account.Status.ToString(),
            account.OpenedAt,
            account.Owner!.FullName,
            account.Owner.Email);
    }

    public Task<int?> GetOwnerIdAsync(int accountId, CancellationToken ct) => accounts.GetOwnerIdAsync(accountId, ct);

    public async Task<IReadOnlyList<CardDto>> GetCardsAsync(int accountId, CancellationToken ct)
    {
        var cards = await accounts.ListCardsAsync(accountId, ct);
        foreach (var card in cards)
        {
            // FIX-15: only the masked PAN reaches the log.
            logger.LogInformation("Card {MaskedCard} (expires {Month}/{Year}) listed for account {AccountId}",
                CardMasking.Mask(card.CardNumber), card.ExpiryMonth, card.ExpiryYear, accountId);
        }

        return cards.Select(c => new CardDto(
            c.Id,
            CardMasking.Mask(c.CardNumber),
            c.CardholderName,
            $"{c.ExpiryMonth:D2}/{c.ExpiryYear % 100:D2}",
            c.IsBlocked)).ToList();
    }

    private static AccountSummaryDto ToSummary(Account a) =>
        new(a.Id, a.AccountNumber, a.Type.ToString(), a.Currency, a.Balance, a.Status.ToString());
}
