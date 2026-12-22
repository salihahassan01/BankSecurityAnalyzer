using BankApi.Fixed.Dtos;
using BankApi.Fixed.Infrastructure;
using BankApi.Fixed.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace BankApi.Fixed.Controllers;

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
