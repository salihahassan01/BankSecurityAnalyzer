using BankApi.Dtos;
using BankApi.Infrastructure;
using BankApi.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace BankApi.Controllers;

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
