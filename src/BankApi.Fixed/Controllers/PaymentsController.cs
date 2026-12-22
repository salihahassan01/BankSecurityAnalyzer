using BankApi.Fixed.Dtos;
using BankApi.Fixed.Infrastructure;
using BankApi.Fixed.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace BankApi.Fixed.Controllers;

[ApiController]
[Route("api/payments")]
[Authorize]
[EnableRateLimiting(ServiceCollectionExtensions.TransferRateLimitPolicy)]
public sealed class PaymentsController(IPaymentService payments) : ControllerBase
{
    [HttpPost("external")]
    public async Task<ActionResult<ExternalPaymentResult>> SubmitExternal([FromBody] ExternalPaymentRequest request, CancellationToken ct)
    {
        var result = await payments.SubmitExternalAsync(User.GetUserId(), request, ct);
        return StatusCode(StatusCodes.Status202Accepted, result);
    }
}
