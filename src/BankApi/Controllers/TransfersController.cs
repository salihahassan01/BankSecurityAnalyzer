using BankApi.Dtos;
using BankApi.Infrastructure;
using BankApi.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace BankApi.Controllers;

[ApiController]
[Route("api/transfers")]
[Authorize]
[EnableRateLimiting(ServiceCollectionExtensions.TransferRateLimitPolicy)]
public sealed class TransfersController(ITransferService transfers) : ControllerBase
{
    [HttpPost]
    public async Task<ActionResult<TransferResult>> Create([FromBody] TransferRequest request, CancellationToken ct)
    {
        var result = await transfers.TransferAsync(User.GetUserId(), request, ct);
        return Ok(result);
    }
}
