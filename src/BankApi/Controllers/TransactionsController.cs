using BankApi.Dtos;
using BankApi.Infrastructure;
using BankApi.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BankApi.Controllers;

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
}
