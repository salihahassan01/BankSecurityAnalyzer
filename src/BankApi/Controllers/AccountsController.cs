using BankApi.Dtos;
using BankApi.Infrastructure;
using BankApi.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BankApi.Controllers;

[ApiController]
[Route("api/accounts")]
[Authorize]
public sealed class AccountsController(IAccountService accounts) : ControllerBase
{
    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<AccountSummaryDto>>> ListMine(CancellationToken ct)
    {
        return Ok(await accounts.ListForOwnerAsync(User.GetUserId(), ct));
    }

    [HttpGet("{id:int}")]
    public async Task<ActionResult<AccountDetailsDto>> GetById([FromRoute] int id, CancellationToken ct)
    {
        // VULN-05: IDOR - account details returned for any id, ownership never checked (CWE-639)
        var account = await accounts.GetDetailsAsync(id, ct);
        return Ok(account);
    }

    [HttpGet("{id:int}/cards")]
    public async Task<ActionResult<IReadOnlyList<CardDto>>> GetCards([FromRoute] int id, CancellationToken ct)
    {
        var ownerId = await accounts.GetOwnerIdAsync(id, ct);
        if (ownerId is null)
        {
            return NotFound();
        }

        // SAFE-03: ownership checked in the controller before data is returned.
        if (ownerId != User.GetUserId())
        {
            return Forbid();
        }

        return Ok(await accounts.GetCardsAsync(id, ct));
    }
}
