using BankApi.Fixed.Dtos;
using BankApi.Fixed.Repositories;

namespace BankApi.Fixed.Services;

public interface ICustomerSupportService
{
    Task<CustomerProfileDto> FindCustomerAsync(string email, CancellationToken ct);
}

public sealed class CustomerSupportService(IUserRepository users, IAccountRepository accounts) : ICustomerSupportService
{
    public async Task<CustomerProfileDto> FindCustomerAsync(string email, CancellationToken ct)
    {
        var user = await users.GetByEmailAsync(email, ct)
            ?? throw new NotFoundException("No customer is registered with this email address.");
        var owned = await accounts.ListByOwnerAsync(user.Id, ct);

        return new CustomerProfileDto(
            user.Id,
            user.Email,
            user.FullName,
            user.CreatedAt,
            owned.Select(a => new AccountSummaryDto(a.Id, a.AccountNumber, a.Type.ToString(), a.Currency, a.Balance, a.Status.ToString())).ToList());
    }
}
