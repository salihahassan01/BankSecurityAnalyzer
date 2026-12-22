using System.Security.Claims;
using BankApi.Fixed.Domain;
using BankApi.Fixed.Dtos;
using BankApi.Fixed.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BankApi.Fixed.Controllers;

[ApiController]
[Route("api/admin")]
// FIX-06: every action requires the Admin role (actions may tighten further, never loosen).
[Authorize(Roles = Roles.Admin)]
public sealed class AdminController(IAdminService admin) : ControllerBase
{
    private string CurrentOperator => User.FindFirstValue(ClaimTypes.Email) ?? "unknown";

    [HttpGet("users")]
    public async Task<ActionResult<IReadOnlyList<UserSummaryDto>>> ListUsers(CancellationToken ct)
    {
        return Ok(await admin.ListUsersAsync(ct));
    }

    [HttpPost("accounts/freeze")]
    public async Task<ActionResult<FreezeAccountsResult>> FreezeAccounts([FromBody] FreezeAccountsRequest request, CancellationToken ct)
    {
        return Ok(await admin.FreezeAccountsAsync(request, CurrentOperator, ct));
    }

    // SAFE-05: action-level role requirement - only administrators may unfreeze.
    [HttpPost("accounts/{id:int}/unfreeze")]
    [Authorize(Roles = Roles.Admin)]
    public async Task<IActionResult> UnfreezeAccount([FromRoute] int id, CancellationToken ct)
    {
        return await admin.UnfreezeAccountAsync(id, CurrentOperator, ct) ? NoContent() : NotFound();
    }

    [HttpPut("fee-schedule")]
    [Authorize(Roles = Roles.Admin)]
    public async Task<ActionResult<FeeSchedule>> UpdateFeeSchedule(CancellationToken ct)
    {
        using var reader = new StreamReader(Request.Body);
        var body = await reader.ReadToEndAsync(ct);
        return Ok(admin.UpdateFeeSchedule(body, CurrentOperator));
    }
}
