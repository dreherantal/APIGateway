using APIGateway.Options;
using APIGateway.Services;
using Microsoft.Extensions.Options;

namespace APIGateway.Middleware;

public class AuthMiddleware(RequestDelegate next, ILogger<AuthMiddleware> logger, IOptions<APIOptions> _APIOptions)
{
    private readonly RequestDelegate _next = next;
    private readonly ILogger<AuthMiddleware> _logger = logger;
    private readonly List<string> publicEndpoints = _APIOptions.Value.PublicEndpoints;


    public async Task InvokeAsync(HttpContext context, IAccessTokenValidator accessTokenValidator)
    {
        string requestMethod = context.Request.Method;
        string requestPath = context.Request.Path;

        _logger.LogInformation("Incoming request: {Method} {Path}", context.Request.Method, context.Request.Path);

        if (publicEndpoints.Any(x => x.Contains(requestPath, StringComparison.OrdinalIgnoreCase)))
        {
            await _next(context);

            _logger.LogInformation("Endpoint is public");
        }
        else
        {
            _logger.LogInformation("Endpoint is protected");

            string? headerAuth = context.Request.Headers.Authorization;

            if (!string.IsNullOrEmpty(headerAuth))
            {
                var (success, userId, errorMessage) = accessTokenValidator.Validate(headerAuth.Replace("Bearer ", ""));

                if (success)
                {
                    context.Request.Headers["X-UserID"] = userId.ToString();

                    await _next(context);

                    _logger.LogInformation("Authenticated UserID: {UserID}", userId);
                }
                else
                {
                    await UnauthorizedResponseAsync(context);

                    _logger.LogWarning("An error occured while validating JWT: {Message}", errorMessage);
                }
            }
            else
            {
                await UnauthorizedResponseAsync(context);

                _logger.LogWarning("Authorization header is missing.");
            }

        }

    }
    private static async Task UnauthorizedResponseAsync(HttpContext context)
    {
        context.Response.StatusCode = 401;
        context.Response.ContentType = "text/plain";
        await context.Response.WriteAsync("Unauthorized");
    }
}

