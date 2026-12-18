using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Http.Extensions;
using TcConsole.Models;

namespace TcConsole.Services;

public static class PocApplication
{
    public static WebApplication Build(WebApplicationBuilder builder, PocOptions options,
        X509Certificate2? testTlsCertificate = null)
    {
        options.Validate();
        builder.WebHost.ConfigureKestrel(server =>
        {
            server.Limits.MaxRequestBodySize = 1_048_576;
            if (testTlsCertificate == null)
                server.ListenLocalhost(options.Port, listener => listener.UseHttps());
            else
                server.Listen(IPAddress.Loopback, 0, listener => listener.UseHttps(testTlsCertificate));
        });
        builder.Services.ConfigureHttpJsonOptions(json =>
        {
            json.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
            json.SerializerOptions.MaxDepth = 16;
        });
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton<PcPkiService>();
        var app = builder.Build();
        var transactions = app.Services.GetRequiredService<ILoggerFactory>()
            .CreateLogger("TcConsole.Transactions");
        // Only log known route labels. Never log request bodies, headers or query strings.
        string RouteLabel(PathString path) => path.Value switch
        {
            PocRoutes.GenerateKeys => "KEY_GENERATION",
            PocRoutes.AuthorizeEnrollment => "ENROLLMENT_SIGN_IN",
            PocRoutes.VerifyPc => "PC_VERIFICATION",
            PocRoutes.Login => "LOGIN",
            PocRoutes.AccountSignIn => "ACCOUNT_SIGN_IN",
            PocRoutes.Echo => "DATA_ECHO",
            "/poc/health" => "HEALTH",
            _ => PocRoutes.ApiTests.TryGetValue(path.Value ?? "", out var operation)
                ? "API_TEST_" + operation : "UNSUPPORTED_ENDPOINT"
        };
        app.Use(async (context, next) =>
        {
            string route = RouteLabel(context.Request.Path);
            string id = context.TraceIdentifier;
            transactions.LogInformation("[TC POC] {Time} {Id} {Route} START", DateTimeOffset.Now, id, route);
            context.Response.Headers.CacheControl = "no-store";
            try
            {
                if (context.Connection.RemoteIpAddress == null || !IPAddress.IsLoopback(context.Connection.RemoteIpAddress) || !context.Request.IsHttps)
                { context.Response.StatusCode = 403; return; }
                await next(context);
            }
            catch
            {
                transactions.LogError("[TC POC] {Time} {Id} {Route} ERROR", DateTimeOffset.Now, id, route);
                throw;
            }
            finally
            {
                transactions.LogInformation("[TC POC] {Time} {Id} {Route} END HTTP {Status}", DateTimeOffset.Now, id, route, context.Response.StatusCode);
            }
        });

        app.MapGet("/poc/health", () => Results.Ok(new
        {
            mode = "LOCAL POC ONLY",
            medicalCenterId = options.MedicalCenterId,
            restartRequiresRegistration = options.DatabasePath == null
        }));
        app.MapPost(PocRoutes.AuthorizeEnrollment, (HttpContext context, PcRegistrationRequest request, PcPkiService service) =>
        {
            try
            {
                service.AuthorizeEnrollment(request);
                transactions.LogInformation("[TC POC] {Id} ENROLLMENT_SIGN_IN APPROVED", context.TraceIdentifier);
                return Results.NoContent();
            }
            catch (UnauthorizedAccessException)
            {
                transactions.LogWarning("[TC POC] {Id} ENROLLMENT_SIGN_IN DENIED: representative authentication", context.TraceIdentifier);
                return Results.StatusCode(403);
            }
            catch (InvalidOperationException)
            {
                transactions.LogWarning("[TC POC] {Id} ENROLLMENT_SIGN_IN DENIED: MC or counter scope", context.TraceIdentifier);
                return Results.BadRequest();
            }
        });
        app.MapPost(PocRoutes.GenerateKeys, (HttpContext context, PcRegistrationRequest request, PcPkiService service) =>
        {
            try
            {
                var result = service.Register(request);
                transactions.LogInformation("[TC POC] {Id} KEY_GENERATION APPROVED: representative authenticated; certificate issued for MC {Mc}", context.TraceIdentifier, options.MedicalCenterId);
                return Results.Ok(result);
            }
            catch (UnauthorizedAccessException error) { transactions.LogWarning("[TC POC] {Id} KEY_GENERATION DENIED: representative authentication", context.TraceIdentifier); return Results.Json(new { message = error.Message }, statusCode: 403); }
            catch (InvalidOperationException error) { transactions.LogWarning("[TC POC] {Id} KEY_GENERATION DENIED: identity, activation or existing registration", context.TraceIdentifier); return Results.BadRequest(new { message = error.Message }); }
        });
        app.MapPost(PocRoutes.VerifyPc, (HttpContext context, PcVerificationRequest request, PcPkiService service) =>
        {
            var result = service.Verify(request);
            transactions.LogInformation("[TC POC] {Id} PC_VERIFICATION {Result}: {Reason}", context.TraceIdentifier, result.Approved ? "APPROVED" : "DENIED", result.Message);
            return Results.Ok(result);
        });
        app.MapPost(PocRoutes.AccountSignIn, async (HttpContext context, PcPkiService service) =>
        {
            string? role = service.LoginRole(await ReadBody(context));
            transactions.LogInformation("[TC POC] {Id} ACCOUNT_SIGN_IN {Result}", context.TraceIdentifier,
                role != null ? "SUCCESS" : "AUTHENTICATION_FAILED");
            return Results.Ok(role != null ? service.LoginSuccess(role) :
                PcPkiService.LoginFailure("LOCAL POC account or counter authentication failed."));
        });
        app.MapPost(PocRoutes.Login, async (HttpContext context, PcPkiService service) =>
        {
            try
            {
                byte[] body = await ReadBody(context);
                service.Consume(context.Request.Headers["X-PC-Approval"], context.Request.Headers["X-PC-Request-Nonce"],
                    context.Request.Method, context.Request.GetEncodedUrl(), body);
                string? role = service.LoginRole(body);
                transactions.LogInformation("[TC POC] {Id} LOGIN {Result}: PC approval checked", context.TraceIdentifier, role != null ? "SUCCESS" : "AUTHENTICATION_FAILED");
                return Results.Ok(role != null ? service.LoginSuccess(role) : PcPkiService.LoginFailure("LOCAL POC username/password did not match."));
            }
            catch (Exception error) when (error is InvalidOperationException or JsonException)
            { transactions.LogWarning("[TC POC] {Id} LOGIN DENIED: invalid PC approval or request", context.TraceIdentifier); return Results.Json(PcPkiService.LoginFailure(error.Message), statusCode: 403); }
        });
        app.MapPost(PocRoutes.Echo, async (HttpContext context, PcPkiService service) =>
        {
            try
            {
                byte[] body = await ReadBody(context);
                var identity = service.Consume(context.Request.Headers["X-PC-Approval"], context.Request.Headers["X-PC-Request-Nonce"],
                    context.Request.Method, context.Request.GetEncodedUrl(), body);
                transactions.LogInformation("[TC POC] {Id} DATA_ECHO ACCEPTED: approval and request match; MC {Mc}", context.TraceIdentifier, identity.MedicalCenterId);
                return Results.Ok(new { accepted = true, identity.MedicalCenterId, identity.MachineId, mode = "LOCAL POC ONLY" });
            }
            catch (Exception error) when (error is InvalidOperationException or JsonException)
            { transactions.LogWarning("[TC POC] {Id} DATA_ECHO DENIED: invalid PC approval or request", context.TraceIdentifier); return Results.Json(new { accepted = false, message = error.Message }, statusCode: 403); }
        });
        foreach (var test in PocRoutes.ApiTests)
        {
            string endpoint = test.Key;
            string operation = test.Value;
            app.MapPost(endpoint, async (HttpContext context, PcPkiService service) =>
            {
                try
                {
                    byte[] body = await ReadBody(context);
                    var identity = service.Consume(context.Request.Headers["X-PC-Approval"],
                        context.Request.Headers["X-PC-Request-Nonce"], context.Request.Method,
                        context.Request.GetEncodedUrl(), body);
                    if (service.LoginRole(body) == null)
                        throw new InvalidOperationException("Test account authentication failed.");
                    using var payload = JsonDocument.Parse(body);
                    var data = payload.RootElement.GetProperty("requestData");
                    if (data.ValueKind != JsonValueKind.Array || data.GetArrayLength() != 1 ||
                        !data[0].TryGetProperty("pocTest", out var marker) || marker.ValueKind != JsonValueKind.True)
                        throw new InvalidOperationException("This endpoint requires a simulated API test request.");
                    transactions.LogInformation("[TC POC] {Id} API_TEST {Operation} SUCCESS: signature, token and identity verified; MC {Mc}",
                        context.TraceIdentifier, operation, identity.MedicalCenterId);
                    return Results.Ok(new { accepted = true, simulation = true, endpoint, operation,
                        identity.MedicalCenterId, identity.MachineId });
                }
                catch (Exception error) when (error is InvalidOperationException or JsonException or KeyNotFoundException)
                {
                    transactions.LogWarning("[TC POC] {Id} API_TEST {Operation} DENIED: invalid approval, account or simulation",
                        context.TraceIdentifier, operation);
                    return Results.Json(new { accepted = false, simulation = true, message = error.Message }, statusCode: 403);
                }
            });
        }
        app.MapFallback(() => Results.NotFound(new { message = "LOCAL POC: this business API is not implemented. No real TC calls are forwarded." }));
        return app;
    }

    private static async Task<byte[]> ReadBody(HttpContext context)
    {
        using var output = new MemoryStream();
        byte[] buffer = new byte[8192];
        int count;
        while ((count = await context.Request.Body.ReadAsync(buffer, context.RequestAborted)) > 0)
        {
            if (output.Length + count > 1_048_576) throw new InvalidOperationException("POC request is too large.");
            output.Write(buffer, 0, count);
        }
        return output.ToArray();
    }
}
