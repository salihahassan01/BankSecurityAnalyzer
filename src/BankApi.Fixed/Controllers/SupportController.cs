using BankApi.Fixed.Domain;
using BankApi.Fixed.Dtos;
using BankApi.Fixed.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BankApi.Fixed.Controllers;

/// <summary>Call-centre desk: identify a caller and see their products before verifying them.</summary>
[ApiController]
[Route("api/support")]
// FIX-21: restricted to bank staff (support desk and administrators).
[Authorize(Roles = Roles.Staff)]
public sealed class SupportController(ICustomerSupportService support) : ControllerBase
{
    [HttpGet("customers")]
    public async Task<ActionResult<CustomerProfileDto>> FindCustomer([FromQuery] string email, CancellationToken ct)
    {
        return Ok(await support.FindCustomerAsync(email, ct));
    }
}
