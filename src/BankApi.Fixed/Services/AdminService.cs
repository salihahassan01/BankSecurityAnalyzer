using BankApi.Fixed.Data;
using BankApi.Fixed.Domain;
using BankApi.Fixed.Dtos;
using BankApi.Fixed.Repositories;
using Microsoft.EntityFrameworkCore;
using Newtonsoft.Json;

namespace BankApi.Fixed.Services;

public interface IAdminService
{
    Task<IReadOnlyList<UserSummaryDto>> ListUsersAsync(CancellationToken ct);
    Task<FreezeAccountsResult> FreezeAccountsAsync(FreezeAccountsRequest request, string performedBy, CancellationToken ct);
    Task<bool> UnfreezeAccountAsync(int accountId, string performedBy, CancellationToken ct);
    FeeSchedule UpdateFeeSchedule(string json, string performedBy);
}

public sealed class AdminService(
    BankDbContext db,
    IUserRepository users,
    IFeeScheduleStore feeSchedules,
    ILogger<AdminService> logger) : IAdminService
{
    public async Task<IReadOnlyList<UserSummaryDto>> ListUsersAsync(CancellationToken ct)
    {
        var all = await users.ListWithAccountsAsync(ct);
        return all.Select(u => new UserSummaryDto(u.Id, u.Email, u.FullName, u.Role, u.Accounts.Count, u.CreatedAt)).ToList();
    }

    public async Task<FreezeAccountsResult> FreezeAccountsAsync(FreezeAccountsRequest request, string performedBy, CancellationToken ct)
    {
        // FIX-02: LINQ ExecuteUpdate - the prefix is bound as a parameter of the StartsWith translation.
        var stamp = Guid.NewGuid();
        var affected = await db.Accounts
            .Where(a => a.AccountNumber.StartsWith(request.AccountNumberPrefix) && a.Status == AccountStatus.Active)
            .ExecuteUpdateAsync(s => s
                .SetProperty(a => a.Status, AccountStatus.Frozen)
                .SetProperty(a => a.ConcurrencyStamp, stamp), ct);

        logger.LogWarning("{Admin} froze {Count} accounts by account-number prefix", performedBy, affected);
        return new FreezeAccountsResult(affected);
    }

    public async Task<bool> UnfreezeAccountAsync(int accountId, string performedBy, CancellationToken ct)
    {
        // SAFE-02: ExecuteSqlRaw with {n} placeholders - EF Core sends the values as DbParameters.
        var affected = await db.Database.ExecuteSqlRawAsync(
            "UPDATE Accounts SET Status = {0} WHERE Id = {1} AND Status = {2}",
            [nameof(AccountStatus.Active), accountId, nameof(AccountStatus.Frozen)],
            ct);

        logger.LogWarning("{Admin} unfroze account {AccountId} (rows affected: {Count})", performedBy, accountId, affected);
        return affected == 1;
    }

    public FeeSchedule UpdateFeeSchedule(string json, string performedBy)
    {
        // SAFE-10: Newtonsoft.Json with TypeNameHandling.None - no attacker-chosen types.
        var schedule = JsonConvert.DeserializeObject<FeeSchedule>(json, new JsonSerializerSettings
        {
            TypeNameHandling = TypeNameHandling.None,
            MissingMemberHandling = MissingMemberHandling.Error,
        }) ?? throw new BusinessRuleException("Fee schedule body is empty.");

        if (schedule.DomesticTransferFee < 0 || schedule.InternationalTransferFee < 0 || schedule.MonthlyAccountFee < 0)
        {
            throw new BusinessRuleException("Fees cannot be negative.");
        }

        feeSchedules.Replace(schedule);
        logger.LogWarning("{Admin} replaced the fee schedule effective {EffectiveFrom}", performedBy, schedule.EffectiveFrom);
        return schedule;
    }
}
