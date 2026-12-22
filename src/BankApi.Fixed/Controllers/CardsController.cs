using BankApi.Fixed.Dtos;
using BankApi.Fixed.Infrastructure;
using BankApi.Fixed.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BankApi.Fixed.Controllers;

[ApiController]
[Route("api/cards")]
[Authorize]
public sealed class CardsController(ICardService cards) : ControllerBase
{
    /// <summary>Temporarily blocks (or unblocks) a card, e.g. when the customer has mislaid it.</summary>
    [HttpPut("{cardId:int}/status")]
    public async Task<ActionResult<CardDto>> UpdateStatus(
        [FromRoute] int cardId,
        [FromBody] UpdateCardStatusRequest request,
        CancellationToken ct)
    {
        return Ok(await cards.SetBlockedAsync(User.GetUserId(), cardId, request.Blocked, ct));
    }
}
