using BankApi.Fixed.Dtos;
using BankApi.Fixed.Infrastructure;
using BankApi.Fixed.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BankApi.Fixed.Controllers;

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
        var ownerId = await accounts.GetOwnerIdAsync(id, ct);
        if (ownerId is null)
        {
            return NotFound();
        }

        // FIX-05: ownership compared with the token's user id before anything is returned.
        if (ownerId != User.GetUserId())
        {
            return Forbid();
        }

        return Ok(await accounts.GetDetailsAsync(id, ct));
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
