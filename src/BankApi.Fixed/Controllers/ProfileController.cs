using BankApi.Fixed.Dtos;
using BankApi.Fixed.Infrastructure;
using BankApi.Fixed.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace BankApi.Fixed.Controllers;

[ApiController]
[Route("api/profile")]
[Authorize]
public sealed class ProfileController(IAuthService auth) : ControllerBase
{
    [HttpPost("password")]
    [EnableRateLimiting(ServiceCollectionExtensions.CredentialRateLimitPolicy)]
    public async Task<IActionResult> ChangePassword([FromBody] ChangePasswordRequest request, CancellationToken ct)
    {
        await auth.ChangePasswordAsync(User.GetUserId(), request, ct);
        return NoContent();
    }
}
