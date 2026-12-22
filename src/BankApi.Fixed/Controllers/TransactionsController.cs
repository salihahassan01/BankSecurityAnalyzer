using BankApi.Fixed.Dtos;
using BankApi.Fixed.Infrastructure;
using BankApi.Fixed.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BankApi.Fixed.Controllers;

[ApiController]
[Route("api/transactions")]
[Authorize]
public sealed class TransactionsController(ITransactionService transactions) : ControllerBase
{
    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<TransactionDto>>> Search(
        [FromQuery] int accountId,
        [FromQuery] string? search,
        CancellationToken ct)
    {
        return Ok(await transactions.SearchAsync(User.GetUserId(), accountId, search, ct));
    }

    [HttpGet("by-reference/{reference}")]
    public async Task<ActionResult<IReadOnlyList<TransactionDto>>> FindByReference([FromRoute] string reference, CancellationToken ct)
    {
        return Ok(await transactions.FindByReferenceAsync(User.GetUserId(), reference, ct));
    }

    /// <summary>Ledger view for the statement screen; <paramref name="sort"/> is the grid's sort expression, e.g. "Amount DESC".</summary>
    [HttpGet("ledger")]
    public async Task<ActionResult<IReadOnlyList<LedgerEntryDto>>> Ledger(
        [FromQuery] int accountId,
        [FromQuery] string? sort,
        CancellationToken ct)
    {
        return Ok(await transactions.GetLedgerAsync(User.GetUserId(), accountId, sort, ct));
    }
}
