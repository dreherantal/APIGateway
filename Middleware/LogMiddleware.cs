using Serilog.Context;


namespace APIGateway.Middleware;

public class LogMiddleware(RequestDelegate next, ILogger<LogMiddleware> logger)
{
    private readonly RequestDelegate _next = next;
    private readonly ILogger<LogMiddleware> _logger = logger;

    public async Task InvokeAsync(HttpContext context)
    {
        string correlationId = Guid.NewGuid().ToString();

        context.Request.Headers["X-Correlation-Id"] = correlationId;

        context.Response.Headers["X-Correlation-Id"] = correlationId;

        _logger.LogInformation("Adding correlationId {cId} to request, resonse header and logcontext.", correlationId);
                
        using (LogContext.PushProperty("CorrelationId", correlationId))
        {
            await _next(context);
        }

    }
}
