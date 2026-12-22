using BankApi.Dtos;
using BankApi.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BankApi.Controllers;

/// <summary>Call-centre desk: identify a caller and see their products before verifying them.</summary>
[ApiController]
[Route("api/support")]
// VULN-21: Missing authorization - support desk lookup requires authentication only, not a staff role (CWE-862)
[Authorize]
public sealed class SupportController(ICustomerSupportService support) : ControllerBase
{
    [HttpGet("customers")]
    public async Task<ActionResult<CustomerProfileDto>> FindCustomer([FromQuery] string email, CancellationToken ct)
    {
        return Ok(await support.FindCustomerAsync(email, ct));
    }
}
