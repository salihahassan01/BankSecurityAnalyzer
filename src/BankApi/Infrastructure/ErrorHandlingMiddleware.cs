using BankApi.Services;
using Microsoft.AspNetCore.Mvc;

namespace BankApi.Infrastructure;

public sealed class ErrorHandlingMiddleware(RequestDelegate next, ILogger<ErrorHandlingMiddleware> logger)
{
    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            await next(context);
        }
        catch (NotFoundException ex)
        {
            await WriteProblemAsync(context, StatusCodes.Status404NotFound, "Not found", ex.Message);
        }
        catch (ForbiddenException ex)
        {
            await WriteProblemAsync(context, StatusCodes.Status403Forbidden, "Forbidden", ex.Message);
        }
        catch (AuthenticationFailedException ex)
        {
            await WriteProblemAsync(context, StatusCodes.Status401Unauthorized, "Authentication failed", ex.Message);
        }
        catch (BusinessRuleException ex)
        {
            await WriteProblemAsync(context, StatusCodes.Status422UnprocessableEntity, "Request rejected", ex.Message);
        }
        catch (StatementGenerationException ex)
        {
            await WriteProblemAsync(context, StatusCodes.Status503ServiceUnavailable, "Statement service unavailable", ex.Message);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Unhandled exception for {Method} {Path}", context.Request.Method, context.Request.Path);
            // VULN-17: Information exposure through an error message (CWE-209) - full exception and stack trace returned.
            await WriteProblemAsync(context, StatusCodes.Status500InternalServerError, "An unexpected error occurred", ex.ToString());
        }
    }

    private static Task WriteProblemAsync(HttpContext context, int status, string title, string detail)
    {
        if (context.Response.HasStarted)
        {
            return Task.CompletedTask;
        }

        context.Response.Clear();
        context.Response.StatusCode = status;
        var problem = new ProblemDetails
        {
            Status = status,
            Title = title,
            Detail = detail,
            Instance = context.Request.Path,
        };
        problem.Extensions["traceId"] = context.TraceIdentifier;
        return context.Response.WriteAsJsonAsync(problem, options: null, contentType: "application/problem+json");
    }
}
