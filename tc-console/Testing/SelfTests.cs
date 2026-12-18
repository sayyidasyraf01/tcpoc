using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using TcConsole.Models;
using TcConsole.Services;

namespace TcConsole.Testing;

public static class SelfTests
{
    private static int passed, failed;
    private const string Password = "LOCAL-SELF-TEST-ONLY";
    private const string Activation = "LOCAL-ENROLLMENT-SELF-TEST";
    private const string AdminPassword = "LOCAL-ADMIN-SELF-TEST-ONLY";

    public static int RunHttpOnly()
    {
        Test("Real localhost HTTPS API: enroll, sign, login and reject attacks", () => HttpScenario().GetAwaiter().GetResult());
        Console.WriteLine($"Passed: {passed}; Failed: {failed}");
        return failed == 0 ? 0 : 1;
    }

    public static int Run()
    {
        if (OperatingSystem.IsWindows())
            Test("Protected accounts survive restart; invalid scope and damaged file are rejected", SavedAccounts);
        Test("Two counters under one MC keep separate keys and approvals", () =>
        {
            var options = Options(["POC-PC-01", "POC-PC-02"]);
            using var service = new PcPkiService(options);
            var first = service.Register(RegistrationRequest());
            var secondRequest = RegistrationRequest();
            secondRequest.MachineId = "POC-PC-02";
            var second = service.Register(secondRequest);
            Assert(first.KeyId != second.KeyId);
            using var firstCert = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(first.PfxBase64),
                first.PfxPassword, X509KeyStorageFlags.EphemeralKeySet);
            using var secondCert = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(second.PfxBase64),
                second.PfxPassword, X509KeyStorageFlags.EphemeralKeySet);
            byte[] body = Body();
            var firstApproval = service.Verify(Sign(firstCert, first.KeyId, body, options));
            Assert(firstApproval.Approved);
            Assert(service.Verify(Sign(secondCert, second.KeyId, body, options, p => p.MachineId = "POC-PC-02")).Approved);
            Assert(!service.Verify(Sign(firstCert, first.KeyId, body, options, p => p.MachineId = "POC-PC-02")).Approved);
            secondRequest.MachineId = "UNLISTED";
            Throws(() => service.Register(secondRequest));
            var replacement = RegistrationRequest();
            replacement.ReplaceExisting = true;
            Assert(service.Register(replacement).KeyId != first.KeyId);
            Throws(() => service.Consume(firstApproval.ApprovalToken, firstApproval.RequestNonce, "POST", Target(options), body));
            Assert(service.Verify(Sign(secondCert, second.KeyId, body, options, p => p.MachineId = "POC-PC-02")).Approved);
        });
        Test("Registration rejects wrong activation code", () => {
            using var service = new PcPkiService(Options());
            var request = RegistrationRequest(); request.ActivationCode = "wrong";
            Throws(() => service.Register(request));
        });
        Test("Registration rejects another registered MC claim", () => {
            using var service = new PcPkiService(Options());
            var request = RegistrationRequest(); request.MedicalCenterId = 352;
            Throws(() => service.Register(request));
        });
        Test("MC_OPERATOR cannot generate PC keys even with the valid activation code", () => {
            using var service = new PcPkiService(Options());
            var request = RegistrationRequest(); request.UserName = "poc"; request.Password = PocOptions.HashBmsPassword(Password);
            ThrowsForbidden(() => service.Register(request));
        });
        Test("Missing admin credentials cannot generate PC keys", () => {
            using var service = new PcPkiService(Options());
            var request = RegistrationRequest(); request.UserName = ""; request.Password = "";
            ThrowsForbidden(() => service.Register(request));
        });
        Test("Admin username with wrong password cannot generate PC keys", () => {
            using var service = new PcPkiService(Options());
            var request = RegistrationRequest(); request.Password = PocOptions.HashBmsPassword("wrong");
            ThrowsForbidden(() => service.Register(request));
        });
        Test("Operator cannot become admin by using the admin's username", () => {
            using var service = new PcPkiService(Options());
            var request = RegistrationRequest(); request.Password = PocOptions.HashBmsPassword(Password);
            ThrowsForbidden(() => service.Register(request));
        });
        Test("Rejected operator request does not create a key or block the legitimate admin", () => {
            using var service = new PcPkiService(Options());
            var request = RegistrationRequest(); request.UserName = "poc"; request.Password = PocOptions.HashBmsPassword(Password);
            ThrowsForbidden(() => service.Register(request));
            var registration = service.Register(RegistrationRequest());
            Assert(!string.IsNullOrEmpty(registration.PfxBase64));
        });
        Test("TC key is RSA2048; PFX signs; public certificate has no private key", () => {
            using var fixture = new Fixture();
            using RSA? privateKey = fixture.Certificate.GetRSAPrivateKey();
            using var publicOnly = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(fixture.Registration.PublicCertificateBase64));
            Assert(privateKey?.KeySize == 2048 && !publicOnly.HasPrivateKey);
            byte[] bytes = Encoding.UTF8.GetBytes("test");
            byte[] signature = privateKey!.SignData(bytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using RSA? publicKey = publicOnly.GetRSAPublicKey();
            Assert(publicKey!.VerifyData(bytes, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        });
        Test("Private key delivery is not repeated", () => { using var f = new Fixture(); Throws(() => f.Service.Register(RegistrationRequest())); });
        if (OperatingSystem.IsWindows())
            Test("TC .NET10 PFX imports and signs in Windows PowerShell/.NET Framework", NetFrameworkCompatibility);
        Test("Valid proof creates 60-second approval and accepts matching data", () => {
            using var f = new Fixture(); byte[] body = Body();
            var response = f.Service.Verify(Sign(f.Certificate, f.Registration.KeyId, body, f.Options));
            Assert(response.Approved && response.ExpiresAtUnixSeconds == f.Clock.GetUtcNow().ToUnixTimeSeconds() + 60);
            var identity = f.Service.Consume(response.ApprovalToken, response.RequestNonce, "POST", Target(f.Options), body);
            Assert(identity.MedicalCenterId == 351 && identity.MachineId == "POC-PC-01");
        });
        Denied("Valid signature claiming another MC is denied", proof => proof.MedicalCenterId = 352);
        Denied("Valid signature claiming another PC is denied", proof => proof.MachineId = "OTHER-PC");
        Denied("Unknown key ID is denied", proof => proof.KeyId = "unknown");
        Denied("HTTP target is denied", proof => proof.TargetUri = "http://localhost:7443/tc/services/auth/authorize");
        Denied("Another origin is denied", proof => proof.TargetUri = "https://other.example.invalid:7443/tc/services/auth/authorize");
        Denied("Unimplemented API is denied", proof => proof.TargetUri = "https://localhost:7443/tc/services/reg/unknownOperation");
        Denied("GET proof is denied", proof => proof.Method = "GET");
        Denied("Stale timestamp is denied", proof => proof.IssuedAtUnixSeconds -= 120);
        Denied("Future timestamp is denied", proof => proof.IssuedAtUnixSeconds += 120);
        Denied("Invalid nonce is denied", proof => proof.Nonce = "invalid");
        Denied("Invalid body hash is denied", proof => proof.BodySha256 = "invalid");
        Test("Tampered signed proof fails real RSA verification", () => {
            using var f = new Fixture(); var request = Sign(f.Certificate, f.Registration.KeyId, Body(), f.Options);
            var proof = JsonSerializer.Deserialize<PcIdentityProof>(Convert.FromBase64String(request.Proof), PcPkiService.Json)!;
            proof.BodySha256 = PcPkiService.Hash(Encoding.UTF8.GetBytes("changed"));
            request.Proof = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(proof, PcPkiService.Json));
            Assert(!f.Service.Verify(request).Approved);
        });
        Test("Nonce replay is denied", () => {
            using var f = new Fixture(); var request = Sign(f.Certificate, f.Registration.KeyId, Body(), f.Options);
            Assert(f.Service.Verify(request).Approved && !f.Service.Verify(request).Approved);
        });
        Test("Malformed envelope is denied without approval", () => { using var f = new Fixture(); Assert(!f.Service.Verify(new PcVerificationRequest { Algorithm = "RSA-SHA256-PKCS1", Proof = "!", Signature = "!" }).Approved); });
        Test("Missing token is denied", () => { using var f = new Fixture(); Throws(() => f.Service.Consume(null, null, "POST", Target(f.Options), Body())); });
        Test("Token is single-use", () => {
            using var f = new Fixture(); byte[] body = Body(); var r = f.Service.Verify(Sign(f.Certificate, f.Registration.KeyId, body, f.Options));
            f.Service.Consume(r.ApprovalToken, r.RequestNonce, "POST", Target(f.Options), body);
            Throws(() => f.Service.Consume(r.ApprovalToken, r.RequestNonce, "POST", Target(f.Options), body));
        });
        Test("Expired token is denied using controlled clock", () => {
            using var f = new Fixture(); byte[] body = Body(); var r = f.Service.Verify(Sign(f.Certificate, f.Registration.KeyId, body, f.Options));
            f.Clock.Advance(TimeSpan.FromSeconds(61));
            Throws(() => f.Service.Consume(r.ApprovalToken, r.RequestNonce, "POST", Target(f.Options), body));
        });
        Test("Changed data is denied after preflight approval", () => {
            using var f = new Fixture(); var r = f.Service.Verify(Sign(f.Certificate, f.Registration.KeyId, Body(), f.Options));
            Throws(() => f.Service.Consume(r.ApprovalToken, r.RequestNonce, "POST", Target(f.Options), Encoding.UTF8.GetBytes("{}")));
        });
        Test("Token cannot move to another API", () => {
            using var f = new Fixture(); var r = f.Service.Verify(Sign(f.Certificate, f.Registration.KeyId, Body(), f.Options));
            Throws(() => f.Service.Consume(r.ApprovalToken, r.RequestNonce, "POST", new Uri(f.Options.Origin, PocRoutes.Echo).AbsoluteUri, Body()));
        });
        Test("Signed hash for another MC's body is rejected when data arrives", () => {
            using var f = new Fixture(); byte[] body = Body(mc: 352); var r = f.Service.Verify(Sign(f.Certificate, f.Registration.KeyId, body, f.Options));
            Assert(r.Approved); Throws(() => f.Service.Consume(r.ApprovalToken, r.RequestNonce, "POST", Target(f.Options), body));
        });
        Test("Business machine mismatch is rejected", () => {
            using var f = new Fixture(); byte[] body = Body(machine: "OTHER-PC"); var r = f.Service.Verify(Sign(f.Certificate, f.Registration.KeyId, body, f.Options));
            Assert(r.Approved); Throws(() => f.Service.Consume(r.ApprovalToken, r.RequestNonce, "POST", Target(f.Options), body));
        });
        Test("BMS login identifies the account role from verified credentials", () => {
            using var f = new Fixture();
            Assert(f.Service.LoginRole(Body()) == "MC_OPERATOR");
            Assert(f.Service.LoginRole(Body(password: AdminPassword, userName: "poc-admin")) == "MC_REPRESENTATIVE");
            Assert(f.Service.LoginRole(Body(password: Password, userName: "poc-admin")) == null);
            Assert(f.Service.LoginRole(Body(password: "wrong")) == null);
        });
        Test("BMS login response has expected role, MC and double-encoded logo", () => {
            using var f = new Fixture(); using var json = JsonDocument.Parse(JsonSerializer.Serialize(f.Service.LoginSuccess("MC_OPERATOR"), PcPkiService.Json));
            var user = json.RootElement.GetProperty("responseData")[0]; Assert(user.GetProperty("userRoles")[0].GetString() == "MC_OPERATOR");
            var mc = user.GetProperty("medicalCenter"); Assert(mc.GetProperty("medicalCenterId").GetInt64() == 351);
            string outer = mc.GetProperty("medicalCenterDocs")[0].GetProperty("imageContent").GetString()!;
            byte[] bmp = Convert.FromBase64String(Encoding.UTF8.GetString(Convert.FromBase64String(outer)));
            Assert(bmp.Length == 58 && bmp[0] == 'B' && bmp[1] == 'M');
        });
        Test("SQLite preserves enrollment and replay protection across restart", DatabaseRestart);
        Test("Real localhost HTTPS API: enroll, sign, login and reject attacks", () => HttpScenario().GetAwaiter().GetResult());
        Console.WriteLine($"Passed: {passed}; Failed: {failed}");
        return failed == 0 ? 0 : 1;
    }

    private static void DatabaseRestart()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("tc-pki-db-test-");
        try
        {
            string path = Path.Combine(directory.FullName, "registrations.db");
            PocOptions options = Options(databasePath: path);
            byte[] body = Body();
            PcRegistrationResponse registration;
            PcVerificationResponse approval;
            PcVerificationRequest proof;
            using (var original = new PcPkiService(options))
            {
                registration = original.Register(RegistrationRequest());
                using var originalCert = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(registration.PfxBase64),
                    registration.PfxPassword, X509KeyStorageFlags.EphemeralKeySet);
                proof = Sign(originalCert, registration.KeyId, body, options);
                approval = original.Verify(proof);
                Assert(approval.Approved);
            }

            using var certificate = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(registration.PfxBase64),
                registration.PfxPassword, X509KeyStorageFlags.EphemeralKeySet);
            using (var reopened = new PcPkiService(options))
            {
                Throws(() => reopened.Register(RegistrationRequest()));
                Throws(() => reopened.Consume(approval.ApprovalToken, approval.RequestNonce, "POST", Target(options), body));
                Assert(reopened.Verify(proof).Message == "Proof nonce has already been used.");
                var fresh = reopened.Verify(Sign(certificate, registration.KeyId, body, options));
                Assert(fresh.Approved);
                Assert(reopened.Consume(fresh.ApprovalToken, fresh.RequestNonce, "POST", Target(options), body).MachineId == "POC-PC-01");
                Assert(reopened.LoginRole(body) == "MC_OPERATOR");

                var replace = RegistrationRequest();
                replace.ReplaceExisting = true;
                Assert(reopened.Register(replace).KeyId != registration.KeyId);
            }

            using (var reopened = new PcPkiService(options))
                Assert(!reopened.Verify(Sign(certificate, registration.KeyId, body, options)).Approved);

            using var database = new Microsoft.Data.Sqlite.SqliteConnection(new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = Microsoft.Data.Sqlite.SqliteOpenMode.ReadOnly, Pooling = false
            }.ToString());
            database.Open();
            using var query = database.CreateCommand();
            query.CommandText = "SELECT public_certificate_der FROM pc_registrations;";
            using var publicCertificate = X509CertificateLoader.LoadCertificate((byte[])query.ExecuteScalar()!);
            Assert(!publicCertificate.HasPrivateKey);
        }
        finally { directory.Delete(recursive: true); }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void SavedAccounts()
    {
        var directory = Directory.CreateTempSubdirectory("tc-poc-accounts-");
        try
        {
            string databasePath = Path.Combine(directory.FullName, "pc.db");
            var options = Options(databasePath: databasePath);
            var store = new PocAccountStore(databasePath);
            Assert(store.Load(351, "poc", "poc-admin") == null);
            store.Save(options);
            var loaded = new PocAccountStore(databasePath).Load(351, "poc", "poc-admin")!;
            Assert(loaded.ActivationCode == Activation &&
                loaded.PasswordMd5Base64 == options.PasswordMd5Base64 &&
                loaded.AdminPasswordMd5Base64 == options.AdminPasswordMd5Base64);
            Throws(() => store.Load(352, "poc", "poc-admin"));
            Throws(() => store.Load(351, "other", "poc-admin"));
            using (var service = new PcPkiService(options))
                service.Register(RegistrationRequest());
            using (var restarted = new PcPkiService(new PocOptions
            {
                MedicalCenterId = 351, MachineId = options.MachineId, DatabasePath = databasePath,
                ActivationCode = loaded.ActivationCode, PasswordMd5Base64 = loaded.PasswordMd5Base64,
                AdminPasswordMd5Base64 = loaded.AdminPasswordMd5Base64
            }))
            {
                Assert(restarted.LoginRole(Body()) == "MC_OPERATOR");
                Assert(restarted.LoginRole(Body(password: AdminPassword, userName: "poc-admin")) == "MC_REPRESENTATIVE");
                Throws(() => restarted.Register(RegistrationRequest()));
            }
            for (int attempt = 0; attempt < 2; attempt++)
            {
                var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                listener.Stop();
                var output = new System.Collections.Concurrent.ConcurrentQueue<string>();
                var start = new ProcessStartInfo("dotnet")
                {
                    UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
                };
                foreach (string argument in new[] {
                    typeof(SelfTests).Assembly.Location,
                    "--Poc:DatabasePath=" + databasePath,
                    "--Poc:Port=" + port, "--Poc:MedicalCenterId=351",
                    "--Poc:UserName=poc", "--Poc:AdminUserName=poc-admin", "--Poc:MachineId=POC-PC-01"
                }) start.ArgumentList.Add(argument);
                using var process = new Process { StartInfo = start };
                process.OutputDataReceived += (_, e) => { if (e.Data != null) output.Enqueue(e.Data); };
                process.ErrorDataReceived += (_, e) => { if (e.Data != null) output.Enqueue(e.Data); };
                process.Start();
                process.StandardInput.Close();
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
                try
                {
                    for (int i = 0; i < 150 && !process.HasExited &&
                        !output.Any(line => line.Contains("Now listening on:")); i++)
                        Thread.Sleep(100);
                    Assert(!process.HasExited && output.Any(line => line.Contains("Now listening on:")) &&
                        output.Any(line => line.Contains("Interactive setup skipped.")) &&
                        !output.Any(line => line.Contains("Choose password") || line.Contains("Choose enrollment")));
                }
                finally
                {
                    if (!process.HasExited) process.Kill(entireProcessTree: true);
                    process.WaitForExit();
                }
            }
            byte[] encrypted = File.ReadAllBytes(databasePath + ".accounts.dpapi");
            Assert(!Encoding.UTF8.GetString(encrypted).Contains(Activation) &&
                !Encoding.UTF8.GetString(encrypted).Contains(options.PasswordMd5Base64));
            encrypted[0] ^= 255;
            File.WriteAllBytes(databasePath + ".accounts.dpapi", encrypted);
            Throws(() => store.Load(351, "poc", "poc-admin"));
        }
        finally { directory.Delete(recursive: true); }
    }

    private static async Task HttpScenario()
    {
        PocOptions options = Options();
        using RSA key = RSA.Create(2048);
        var csr = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder(); names.AddDnsName("localhost"); names.AddIpAddress(IPAddress.Loopback);
        csr.CertificateExtensions.Add(names.Build());
        using var generatedTls = csr.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        // Windows SChannel needs a non-ephemeral imported TLS key. DefaultKeySet
        // uses a temporary key container cleaned up on disposal; no store enrollment.
        string tlsPassword = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
        using var tls = X509CertificateLoader.LoadPkcs12(generatedTls.Export(X509ContentType.Pfx, tlsPassword), tlsPassword);
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [], EnvironmentName = "Development" });
        builder.Logging.ClearProviders();
        // Match the console's Warning default and explicit transaction override.
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Logging:LogLevel:Default"] = "Warning",
            ["Logging:LogLevel:TcConsole.Transactions"] = "Information"
        });
        var capturedLogs = new CapturedLogs();
        builder.Logging.AddProvider(capturedLogs);
        await using var app = PocApplication.Build(builder, options, tls);
        await app.StartAsync();
        try
        {
            string address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
            options.Port = new Uri(address).Port;
            using var handler = new HttpClientHandler {
                // Test-only explicit trust of this exact in-memory TLS certificate.
                // No OS store changes and no permissive global certificate callback.
                ServerCertificateCustomValidationCallback = (_, certificate, _, errors) => certificate != null &&
                    certificate.RawData.SequenceEqual(tls.RawData) && (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0
            };
            using var client = new HttpClient(handler) { BaseAddress = options.Origin, Timeout = TimeSpan.FromSeconds(10) };
            using (var health = await client.GetAsync("/poc/health")) Assert(health.IsSuccessStatusCode);
            async Task CheckAccount(byte[] body, string? role)
            {
                using var response = await client.PostAsync(PocRoutes.AccountSignIn, new ByteArrayContent(body));
                using var payload = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                Assert(payload.RootElement.GetProperty("responseHeader").GetProperty("responseStatus").GetString() ==
                    (role == null ? "FAILURE" : "SUCCESS"));
                if (role != null)
                    Assert(payload.RootElement.GetProperty("responseData")[0].GetProperty("userRoles")[0].GetString() == role);
            }
            await CheckAccount(Body(), "MC_OPERATOR");
            await CheckAccount(Body(password: AdminPassword, userName: "poc-admin"), "MC_REPRESENTATIVE");
            await CheckAccount(Body(password: "wrong"), null);
            await CheckAccount(Body(mc: 352), null);
            await CheckAccount(Body(machine: "OTHER-PC"), null);
            using (var unapproved = await client.PostAsync(PocRoutes.Echo, new ByteArrayContent(Body())))
                Assert(unapproved.StatusCode == HttpStatusCode.Forbidden);
            var otherMc = RegistrationRequest(); otherMc.MedicalCenterId = 352;
            using (var denied = await client.PostAsJsonAsync(PocRoutes.GenerateKeys, otherMc)) Assert(denied.StatusCode == HttpStatusCode.BadRequest);
            var operatorRequest = RegistrationRequest(); operatorRequest.UserName = "poc"; operatorRequest.Password = PocOptions.HashBmsPassword(Password);
            using (var denied = await client.PostAsJsonAsync(PocRoutes.AuthorizeEnrollment, operatorRequest))
                Assert(denied.StatusCode == HttpStatusCode.Forbidden);
            using (var denied = await client.PostAsJsonAsync(PocRoutes.AuthorizeEnrollment, otherMc))
                Assert(denied.StatusCode == HttpStatusCode.BadRequest);
            var representative = RegistrationRequest();
            representative.ActivationCode = "";
            using (var authorized = await client.PostAsJsonAsync(PocRoutes.AuthorizeEnrollment, representative))
                Assert(authorized.StatusCode == HttpStatusCode.NoContent);
            using (var denied = await client.PostAsJsonAsync(PocRoutes.GenerateKeys, operatorRequest)) {
                Assert(denied.StatusCode == HttpStatusCode.Forbidden);
                using var deniedBody = JsonDocument.Parse(await denied.Content.ReadAsStringAsync());
                Assert(!deniedBody.RootElement.TryGetProperty("pfxBase64", out _));
            }
            using (var forgedRole = await client.PostAsJsonAsync(PocRoutes.GenerateKeys, new {
                userName = "poc", password = PocOptions.HashBmsPassword(Password), medicalCenterId = 351,
                machineId = options.MachineId, activationCode = Activation, userRoles = new[] { "MC_REPRESENTATIVE" }
            })) Assert(forgedRole.StatusCode == HttpStatusCode.Forbidden);
            using var registrationResponse = await client.PostAsJsonAsync(PocRoutes.GenerateKeys, RegistrationRequest());
            Assert(registrationResponse.IsSuccessStatusCode);
            Assert(registrationResponse.Headers.CacheControl?.NoStore == true);
            var registration = (await registrationResponse.Content.ReadFromJsonAsync<PcRegistrationResponse>())!;
            using var pc = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(registration.PfxBase64), registration.PfxPassword, X509KeyStorageFlags.EphemeralKeySet);
            using (var duplicate = await client.PostAsJsonAsync(PocRoutes.GenerateKeys, RegistrationRequest())) Assert(duplicate.StatusCode == HttpStatusCode.BadRequest);
            byte[] body = Body();
            using var verify = await client.PostAsJsonAsync(PocRoutes.VerifyPc, Sign(pc, registration.KeyId, body, options));
            var approval = (await verify.Content.ReadFromJsonAsync<PcVerificationResponse>())!;
            Assert(approval.Approved);
            using (var login = await SendData(client, body, approval)) {
                Assert(login.IsSuccessStatusCode);
                using var payload = JsonDocument.Parse(await login.Content.ReadAsStringAsync());
                Assert(payload.RootElement.GetProperty("responseHeader").GetProperty("responseStatus").GetString() == "SUCCESS");
            }
            var echoProof = Sign(pc, registration.KeyId, body, options, p => p.TargetUri = new Uri(options.Origin, PocRoutes.Echo).AbsoluteUri);
            using var echoVerify = await client.PostAsJsonAsync(PocRoutes.VerifyPc, echoProof);
            var echoApproval = (await echoVerify.Content.ReadFromJsonAsync<PcVerificationResponse>())!;
            using (var echoRequest = new HttpRequestMessage(HttpMethod.Post, PocRoutes.Echo) { Content = new ByteArrayContent(body) })
            {
                echoRequest.Headers.Add("X-PC-Approval", echoApproval.ApprovalToken);
                echoRequest.Headers.Add("X-PC-Request-Nonce", echoApproval.RequestNonce);
                using var echo = await client.SendAsync(echoRequest);
                Assert(echo.IsSuccessStatusCode);
            }
            using (var replay = await SendData(client, body, approval)) Assert(replay.StatusCode == HttpStatusCode.Forbidden);
            using (var unsigned = await client.PostAsync(PocRoutes.Login, new ByteArrayContent(body))) Assert(unsigned.StatusCode == HttpStatusCode.Forbidden);
            var crossMc = Sign(pc, registration.KeyId, body, options, p => p.MedicalCenterId = 352);
            using (var response = await client.PostAsJsonAsync(PocRoutes.VerifyPc, crossMc)) Assert(!(await response.Content.ReadFromJsonAsync<PcVerificationResponse>())!.Approved);
            byte[] badPassword = Body(password: "wrong");
            using var verifiedBadPassword = await client.PostAsJsonAsync(PocRoutes.VerifyPc, Sign(pc, registration.KeyId, badPassword, options));
            var badPasswordApproval = (await verifiedBadPassword.Content.ReadFromJsonAsync<PcVerificationResponse>())!;
            using (var login = await SendData(client, badPassword, badPasswordApproval)) {
                using var payload = JsonDocument.Parse(await login.Content.ReadAsStringAsync());
                Assert(payload.RootElement.GetProperty("responseHeader").GetProperty("responseStatus").GetString() == "FAILURE");
            }
            foreach (var test in PocRoutes.ApiTests)
            {
                using (var unsignedTest = await client.PostAsync(test.Key, new ByteArrayContent(body)))
                    Assert(unsignedTest.StatusCode == HttpStatusCode.Forbidden);
                using var testJson = JsonDocument.Parse(body);
                byte[] simulated = JsonSerializer.SerializeToUtf8Bytes(new
                {
                    requestHeader = testJson.RootElement.GetProperty("requestHeader"),
                    requestData = new[] { new { pocTest = true, testId = Guid.NewGuid().ToString("N") } }
                }, PcPkiService.Json);
                var signed = Sign(pc, registration.KeyId, simulated, options,
                    proof => proof.TargetUri = new Uri(options.Origin, test.Key).AbsoluteUri);
                using var testVerification = await client.PostAsJsonAsync(PocRoutes.VerifyPc, signed);
                var testApproval = (await testVerification.Content.ReadFromJsonAsync<PcVerificationResponse>())!;
                Assert(testApproval.Approved);
                using var testRequest = new HttpRequestMessage(HttpMethod.Post, test.Key) { Content = new ByteArrayContent(simulated) };
                testRequest.Headers.Add("X-PC-Approval", testApproval.ApprovalToken);
                testRequest.Headers.Add("X-PC-Request-Nonce", testApproval.RequestNonce);
                using var result = await client.SendAsync(testRequest);
                Assert(result.IsSuccessStatusCode);
                using var resultJson = JsonDocument.Parse(await result.Content.ReadAsStringAsync());
                Assert(resultJson.RootElement.GetProperty("simulation").GetBoolean() &&
                    resultJson.RootElement.GetProperty("operation").GetString() == test.Value);
                Assert(capturedLogs.Text.Contains("API_TEST " + test.Value + " SUCCESS"));
            }
            using (var unknown = await client.PostAsync("/tc/services/reg/unknownOperation", new ByteArrayContent(body))) Assert(unknown.StatusCode == HttpStatusCode.NotFound);
            string logs = capturedLogs.Text;
            Assert(logs.Contains("KEY_GENERATION APPROVED") && logs.Contains("KEY_GENERATION DENIED") &&
                logs.Contains("ENROLLMENT_SIGN_IN APPROVED") && logs.Contains("ENROLLMENT_SIGN_IN DENIED") &&
                logs.Contains("ACCOUNT_SIGN_IN SUCCESS") && logs.Contains("ACCOUNT_SIGN_IN AUTHENTICATION_FAILED") &&
                logs.Contains("PC_VERIFICATION APPROVED") && logs.Contains("PC_VERIFICATION DENIED") &&
                logs.Contains("LOGIN SUCCESS") && logs.Contains("LOGIN AUTHENTICATION_FAILED") &&
                logs.Contains("DATA_ECHO ACCEPTED") && logs.Contains("UNSUPPORTED_ENDPOINT"));
            Assert(!logs.Contains(Password) && !logs.Contains(AdminPassword) && !logs.Contains(Activation) &&
                !logs.Contains(PocOptions.HashBmsPassword(AdminPassword)) && !logs.Contains(registration.PfxBase64) &&
                !logs.Contains(registration.PfxPassword) && !logs.Contains(approval.ApprovalToken!));
        }
        finally { await app.StopAsync(); }
    }

    private static void NetFrameworkCompatibility()
    {
        using var fixture = new Fixture();
        // Private-key payload crosses a local stdin pipe, never command-line arguments,
        // environment variables, logs or files. Import stays ephemeral in the child.
        const string script = """
            $ErrorActionPreference = 'Stop'
            $data = [Console]::In.ReadToEnd() | ConvertFrom-Json
            $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
                [Convert]::FromBase64String($data.pfxBase64), $data.pfxPassword,
                [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
            $private = $null
            $public = $null
            try {
                if (-not $cert.HasPrivateKey -or $cert.Thumbprint -ne $data.thumbprint) { throw 'PFX identity mismatch.' }
                $private = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
                $public = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
                if ($private.KeySize -lt 2048) { throw 'RSA key too small.' }
                $bytes = [Text.Encoding]::UTF8.GetBytes('TC-to-BMS-Framework48-compatibility')
                $signature = $private.SignData($bytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
                if (-not $public.VerifyData($bytes, $signature, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)) { throw 'Signature verification failed.' }
                [Console]::Out.Write('NETFRAMEWORK_RSA_SIGN_OK')
            }
            finally { if ($public) { $public.Dispose() }; if ($private) { $private.Dispose() }; $cert.Dispose() }
            """;
        var start = new ProcessStartInfo("powershell.exe") {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (string argument in new[] { "-NoProfile", "-NonInteractive", "-Command", script }) start.ArgumentList.Add(argument);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Cannot start .NET Framework compatibility check.");
        process.StandardInput.Write(JsonSerializer.Serialize(fixture.Registration, PcPkiService.Json));
        process.StandardInput.Close();
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> errors = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(15000)) { process.Kill(); throw new TimeoutException(".NET Framework compatibility check timed out."); }
        Assert(process.ExitCode == 0 && output.GetAwaiter().GetResult().Trim() == "NETFRAMEWORK_RSA_SIGN_OK");
        _ = errors.GetAwaiter().GetResult();
    }

    private static Task<HttpResponseMessage> SendData(HttpClient client, byte[] body, PcVerificationResponse approval)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, PocRoutes.Login) { Content = new ByteArrayContent(body) };
        request.Content.Headers.ContentType = new("application/json");
        request.Headers.Add("X-PC-Approval", approval.ApprovalToken);
        request.Headers.Add("X-PC-Request-Nonce", approval.RequestNonce);
        return client.SendAsync(request);
    }

    private static PcVerificationRequest Sign(X509Certificate2 certificate, string keyId, byte[] body, PocOptions options, Action<PcIdentityProof>? mutate = null)
    {
        var proof = new PcIdentityProof { Version = 1, KeyId = keyId, MedicalCenterId = 351, MachineId = "POC-PC-01", Method = "POST",
            TargetUri = Target(options), BodySha256 = PcPkiService.Hash(body), IssuedAtUnixSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            Nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)) };
        mutate?.Invoke(proof);
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(proof, PcPkiService.Json);
        using RSA? key = certificate.GetRSAPrivateKey();
        return new PcVerificationRequest { Algorithm = "RSA-SHA256-PKCS1", Proof = Convert.ToBase64String(bytes),
            Signature = Convert.ToBase64String(key!.SignData(bytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)) };
    }
    private static byte[] Body(long mc = 351, string machine = "POC-PC-01", string password = Password, string userName = "poc") => JsonSerializer.SerializeToUtf8Bytes(new {
        requestHeader = new { userName, password = PocOptions.HashBmsPassword(password), medicalCenterId = mc, counterId = machine, isAuthRequired = false }, requestData = Array.Empty<object>()
    }, PcPkiService.Json);
    private static string Target(PocOptions options) => new Uri(options.Origin, PocRoutes.Login).AbsoluteUri;
    private static PocOptions Options(string[]? machineIds = null, string? databasePath = null) => new() { MedicalCenterId = 351, MachineId = "POC-PC-01", MachineIds = machineIds ?? [], ActivationCode = Activation, PasswordMd5Base64 = PocOptions.HashBmsPassword(Password), AdminPasswordMd5Base64 = PocOptions.HashBmsPassword(AdminPassword), DatabasePath = databasePath };
    private static PcRegistrationRequest RegistrationRequest() => new() { UserName = "poc-admin", Password = PocOptions.HashBmsPassword(AdminPassword), MedicalCenterId = 351, MachineId = "POC-PC-01", ActivationCode = Activation };
    private static void Denied(string name, Action<PcIdentityProof> mutate) => Test(name, () => { using var f = new Fixture(); Assert(!f.Service.Verify(Sign(f.Certificate, f.Registration.KeyId, Body(), f.Options, mutate)).Approved); });
    private static void Test(string name, Action action) { try { action(); passed++; Console.WriteLine("PASS " + name); } catch (Exception error) { failed++; Console.WriteLine("FAIL " + name + ": " + error.GetType().Name + " " + error.Message + " | " + error.GetBaseException().Message); } }
    private static void Assert(bool condition) { if (!condition) throw new InvalidOperationException("Assertion failed."); }
    private static void Throws(Action action) { try { action(); } catch (InvalidOperationException) { return; } throw new Exception("Expected rejection."); }
    private static void ThrowsForbidden(Action action) { try { action(); } catch (UnauthorizedAccessException) { return; } throw new Exception("Expected admin authorization rejection."); }
    private sealed class CapturedLogs : ILoggerProvider, ILogger
    {
        private readonly System.Collections.Concurrent.ConcurrentQueue<string> messages = new();
        public string Text => string.Join("\n", messages);
        public ILogger CreateLogger(string categoryName) => this;
        public void Dispose() { }
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel level) => level >= LogLevel.Information;
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? error, Func<TState, Exception?, string> formatter)
        { if (IsEnabled(level)) messages.Enqueue(formatter(state, error)); }
    }
    private sealed class Clock : TimeProvider { private DateTimeOffset now = DateTimeOffset.UtcNow; public override DateTimeOffset GetUtcNow() => now; internal void Advance(TimeSpan span) => now += span; }
    private sealed class Fixture : IDisposable
    {
        internal PocOptions Options { get; } = SelfTests.Options();
        internal Clock Clock { get; } = new();
        internal PcPkiService Service { get; }
        internal PcRegistrationResponse Registration { get; }
        internal X509Certificate2 Certificate { get; }
        internal Fixture() { Service = new PcPkiService(Options, Clock); Registration = Service.Register(RegistrationRequest()); Certificate = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(Registration.PfxBase64), Registration.PfxPassword, X509KeyStorageFlags.EphemeralKeySet); }
        public void Dispose() { Certificate.Dispose(); Service.Dispose(); }
    }
}
