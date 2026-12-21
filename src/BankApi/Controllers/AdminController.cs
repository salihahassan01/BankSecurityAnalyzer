using System.Security.Claims;
using BankApi.Domain;
using BankApi.Dtos;
using BankApi.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BankApi.Controllers;

[ApiController]
[Route("api/admin")]
// VULN-06: Missing authorization - controller requires authentication only, not the Admin role (CWE-862)
[Authorize]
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
