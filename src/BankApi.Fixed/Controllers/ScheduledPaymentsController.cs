using BankApi.Fixed.Dtos;
using BankApi.Fixed.Infrastructure;
using BankApi.Fixed.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BankApi.Fixed.Controllers;

[ApiController]
[Route("api/scheduled-payments")]
[Authorize]
public sealed class ScheduledPaymentsController(IScheduledPaymentService payments) : ControllerBase
{
    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<ScheduledPaymentDto>>> ListMine(CancellationToken ct)
    {
        return Ok(await payments.ListForOwnerAsync(User.GetUserId(), ct));
    }

    [HttpPost]
    public async Task<ActionResult<ScheduledPaymentDto>> Create([FromBody] CreateScheduledPaymentRequest request, CancellationToken ct)
    {
        var created = await payments.CreateAsync(User.GetUserId(), request, ct);
        return StatusCode(StatusCodes.Status201Created, created);
    }

    /// <summary>Bulk import of standing orders exported from accounting software (JSON array).</summary>
    [HttpPost("import")]
    [RequestSizeLimit(1_048_576)]
    public async Task<IActionResult> Import(CancellationToken ct)
    {
        using var reader = new StreamReader(Request.Body);
        var body = await reader.ReadToEndAsync(ct);
        var imported = await payments.ImportAsync(User.GetUserId(), body, ct);
        return Ok(new { imported });
    }

    [HttpDelete("{id:int}")]
    public async Task<IActionResult> Cancel([FromRoute] int id, CancellationToken ct)
    {
        await payments.CancelAsync(User.GetUserId(), id, ct);
        return NoContent();
    }
}
