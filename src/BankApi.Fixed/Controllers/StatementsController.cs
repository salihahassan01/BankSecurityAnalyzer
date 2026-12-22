using BankApi.Fixed.Dtos;
using BankApi.Fixed.Infrastructure;
using BankApi.Fixed.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BankApi.Fixed.Controllers;

[ApiController]
[Route("api/statements")]
[Authorize]
public sealed class StatementsController(
    IAccountService accounts,
    IStatementExportService exporter,
    TimeProvider clock) : ControllerBase
{
    [HttpGet("{accountId:int}/export")]
    public async Task<IActionResult> Export(
        [FromRoute] int accountId,
        [FromQuery] DateOnly? from,
        [FromQuery] DateOnly? to,
        [FromQuery] string format = "csv",
        [FromQuery] string? title = null,
        CancellationToken ct = default)
    {
        // SAFE-13: ownership checked in the controller before the export runs.
        var ownerId = await accounts.GetOwnerIdAsync(accountId, ct);
        if (ownerId is null)
        {
            return NotFound();
        }

        if (ownerId != User.GetUserId())
        {
            return Forbid();
        }

        if (title is not null && (title.Length > 100 || title.Any(char.IsControl)))
        {
            return BadRequest("'title' must be at most 100 printable characters.");
        }

        var today = DateOnly.FromDateTime(clock.GetUtcNow().UtcDateTime);
        var periodEnd = to ?? today;
        var periodStart = from ?? periodEnd.AddMonths(-1);
        if (periodStart > periodEnd)
        {
            return BadRequest("'from' must be before 'to'.");
        }

        var file = format.ToLowerInvariant() switch
        {
            "csv" => await exporter.ExportCsvAsync(accountId, periodStart, periodEnd, ct),
            "pdf" => await exporter.ExportPdfAsync(accountId, periodStart, periodEnd, title ?? "Account statement", ct),
            _ => null,
        };

        return file is null
            ? BadRequest("Supported formats are 'csv' and 'pdf'.")
            : File(file.Content, file.ContentType, file.FileName);
    }

    [HttpGet("{accountId:int}/tax-certificate")]
    public async Task<IActionResult> TaxCertificate(
        [FromRoute] int accountId,
        [FromQuery] int year,
        [FromQuery] PaperSize paperSize = PaperSize.A4,
        CancellationToken ct = default)
    {
        var ownerId = await accounts.GetOwnerIdAsync(accountId, ct);
        if (ownerId is null)
        {
            return NotFound();
        }

        if (ownerId != User.GetUserId())
        {
            return Forbid();
        }

        var currentYear = clock.GetUtcNow().Year;
        if (year < 2000 || year > currentYear)
        {
            return BadRequest($"Year must be between 2000 and {currentYear}.");
        }

        var file = await exporter.GenerateTaxCertificateAsync(accountId, year, paperSize, ct);
        return File(file.Content, file.ContentType, file.FileName);
    }
}
