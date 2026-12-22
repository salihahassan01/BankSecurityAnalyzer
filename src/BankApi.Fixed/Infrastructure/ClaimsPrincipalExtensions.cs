using System.Globalization;
using System.Security.Claims;

namespace BankApi.Fixed.Infrastructure;

public static class ClaimsPrincipalExtensions
{
    /// <summary>Returns the authenticated customer's id from the access token.</summary>
    public static int GetUserId(this ClaimsPrincipal principal)
    {
        var value = principal.FindFirstValue(ClaimTypes.NameIdentifier)
            ?? throw new UnauthorizedAccessException("Access token does not contain a user identifier.");
        return int.Parse(value, CultureInfo.InvariantCulture);
    }
}
