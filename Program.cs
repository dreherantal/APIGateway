using APIGateway.Middleware;
using APIGateway.Options;
using APIGateway.Services;
using Serilog;

var builder = WebApplication.CreateBuilder(args);

builder.Host.UseSerilog((context, services, configuration) =>
{
    configuration.ReadFrom.Configuration(context.Configuration);
});

var log = new LoggerConfiguration().Enrich.FromLogContext();


// Add services to the container.
// Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
builder.Services.AddOpenApi();

builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"));

builder.Services.AddOptions<APIOptions>().BindConfiguration("API")
.ValidateDataAnnotations().ValidateOnStart();

builder.Services.AddOptions<JWTOptions>().BindConfiguration("Token")
.ValidateDataAnnotations().ValidateOnStart();


builder.Services.AddScoped<IAccessTokenValidator, AccessTokenValidator>();

var app = builder.Build();

app.UseSerilogRequestLogging();

app.UseExceptionHandler(exceptionHandlerApp
    => exceptionHandlerApp.Run(async context
        => await Results.Problem()
                     .ExecuteAsync(context)));

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseHttpsRedirection();

app.UseMiddleware<LogMiddleware>();
app.UseMiddleware<AuthMiddleware>();

app.MapReverseProxy();

app.Run();

