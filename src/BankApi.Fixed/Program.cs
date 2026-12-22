using BankApi.Fixed.Data;
using BankApi.Fixed.Infrastructure;
using Microsoft.AspNetCore.Authorization;

namespace BankApi.Fixed;

public class Program
{
    public static async Task Main(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);

        builder.Services.AddControllers();
        builder.Services.AddOpenApi();
        builder.Services.AddBankDatabase();
        builder.Services.AddBankServices(builder.Configuration);
        builder.Services.AddJwtAuthentication(builder.Configuration);
        // Fail closed: an endpoint without [Authorize] still requires an authenticated user unless it opts out.
        builder.Services.AddAuthorization(options =>
            options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
        builder.Services.AddBankRateLimiting();

        var app = builder.Build();

        app.UseMiddleware<ErrorHandlingMiddleware>();

        if (app.Environment.IsDevelopment())
        {
            app.MapOpenApi().AllowAnonymous();
            app.UseSwaggerUI(options => options.SwaggerEndpoint("/openapi/v1.json", "DemoBank API v1"));
        }

        app.UseAuthentication();
        app.UseRateLimiter();
        app.UseAuthorization();
        app.MapControllers();
        app.MapGet("/health", () => Results.Ok(new { status = "ok" })).AllowAnonymous();

        await DbInitializer.InitializeAsync(app.Services);
        await app.RunAsync();
    }
}
