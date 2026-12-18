using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using TcConsole.Models;

namespace TcConsole.Services;

/// <summary>
/// Local simulation of TC: one MC with multiple approved PCs, real RSA signatures,
/// 60-second single-use tokens. SQLite retains public certificates and used nonces.
/// </summary>
public sealed class PcPkiService : IDisposable
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { MaxDepth = 16 };
    private readonly PocOptions options;
    private readonly TimeProvider clock;
    private readonly object sync = new();
    private readonly Dictionary<string, Ticket> tickets = new(StringComparer.Ordinal);
    private readonly PcRegistrationStore registrations;

    public PcPkiService(PocOptions options, TimeProvider? clock = null)
    {
        options.Validate();
        this.options = options;
        this.clock = clock ?? TimeProvider.System;
        registrations = new PcRegistrationStore(options);
    }

    public void AuthorizeEnrollment(PcRegistrationRequest request)
    {
        if (AccountRole(request.UserName, request.Password) != "MC_REPRESENTATIVE")
            throw new UnauthorizedAccessException("Only an authenticated MC_REPRESENTATIVE can register a PC.");
        if (request.MedicalCenterId != options.MedicalCenterId || !options.AllowsMachine(request.MachineId))
            throw new InvalidOperationException("Registration not authorized for this MC/PC.");
    }

    public PcRegistrationResponse Register(PcRegistrationRequest request)
    {
        lock (sync)
        {
            AuthorizeEnrollment(request);
            if (!SecretEquals(request.ActivationCode, options.ActivationCode))
                throw new InvalidOperationException("Registration not authorized for this MC/PC.");
            using RSA rsa = RSA.Create(2048);
            var csr = new CertificateRequest("CN=FWCMS PC PKI LOCAL POC ONLY", rsa,
                HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            csr.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            csr.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            using X509Certificate2 certificate = csr.CreateSelfSigned(clock.GetUtcNow().AddMinutes(-5), clock.GetUtcNow().AddDays(30));
            string password = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            byte[] pfx = certificate.Export(X509ContentType.Pfx, password);
            byte[] cer = certificate.Export(X509ContentType.Cert);
            var result = new PcRegistrationResponse
            {
                KeyId = Hash(cer),
                Thumbprint = certificate.Thumbprint,
                PfxBase64 = Convert.ToBase64String(pfx),
                PfxPassword = password,
                PublicCertificateBase64 = Convert.ToBase64String(cer),
                CertificateExpiresAtUtc = certificate.NotAfter.ToUniversalTime()
            };
            CryptographicOperations.ZeroMemory(pfx);
            if (!registrations.Save(request.MachineId, result.KeyId, cer, request.ReplaceExisting))
                throw new InvalidOperationException("PC already registered. Request replacement to issue a new key.");
            if (request.ReplaceExisting)
            {
                foreach (var key in tickets.Where(x => x.Value.Proof.MachineId == request.MachineId)
                    .Select(x => x.Key).ToArray())
                    tickets.Remove(key);
            }
            return result;
        }
    }

    public PcVerificationResponse Verify(PcVerificationRequest request)
    {
        PcIdentityProof? proof = null;
        try
        {
            if (request.Algorithm != "RSA-SHA256-PKCS1" || string.IsNullOrEmpty(request.Proof) ||
                request.Proof.Length > 24000 || string.IsNullOrEmpty(request.Signature) || request.Signature.Length > 2048)
                return Denied(null, "Invalid verification envelope.");
            byte[] proofBytes = Convert.FromBase64String(request.Proof);
            byte[] signature = Convert.FromBase64String(request.Signature);
            proof = JsonSerializer.Deserialize<PcIdentityProof>(proofBytes, Json);
            if (proof == null || proof.Version != 1 || proof.MedicalCenterId != options.MedicalCenterId ||
                !options.AllowsMachine(proof.MachineId) || proof.Method != "POST" || !AllowedTarget(proof.TargetUri) ||
                string.IsNullOrEmpty(proof.Nonce) || proof.Nonce.Length > 128 ||
                Convert.FromBase64String(proof.Nonce).Length != 32 || Convert.FromBase64String(proof.BodySha256).Length != 32)
                return Denied(proof?.Nonce, "MC, PC or request scope is not permitted.");

            lock (sync)
            {
                long now = clock.GetUtcNow().ToUnixTimeSeconds();
                Prune(now);
                byte[]? certificateBytes = registrations.FindCertificate(proof.MachineId, proof.KeyId);
                if (certificateBytes == null)
                    return Denied(proof.Nonce, "PC public key is not registered.");
                using var publicCertificate = X509CertificateLoader.LoadCertificate(certificateBytes);
                if (clock.GetUtcNow() < publicCertificate.NotBefore.ToUniversalTime() ||
                    clock.GetUtcNow() >= publicCertificate.NotAfter.ToUniversalTime())
                    return Denied(proof.Nonce, "PC certificate is not currently valid.");
                using RSA? publicKey = publicCertificate.GetRSAPublicKey();
                if (publicKey == null || !publicKey.VerifyData(proofBytes, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                    return Denied(proof.Nonce, "Invalid PC signature.");
                if (proof.IssuedAtUnixSeconds < now - 60 || proof.IssuedAtUnixSeconds > now + 30)
                    return Denied(proof.Nonce, "Proof timestamp is outside the permitted window.");
                if (tickets.Count >= 2048)
                    return Denied(proof.Nonce, "POC request limit reached. Retry after outstanding approvals expire.");

                var nonceStatus = registrations.RememberNonce(proof.Nonce, now);
                if (nonceStatus == PcRegistrationStore.NonceStatus.AlreadyUsed)
                    return Denied(proof.Nonce, "Proof nonce has already been used.");
                if (nonceStatus == PcRegistrationStore.NonceStatus.LimitReached)
                    return Denied(proof.Nonce, "POC request limit reached. Retry after outstanding approvals expire.");

                string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                long expiry = now + 60;
                tickets.Add(token, new Ticket(proof, expiry));
                return new PcVerificationResponse { Approved = true, RequestNonce = proof.Nonce,
                    ApprovalToken = token, ExpiresAtUnixSeconds = expiry, Message = "PC request approved by LOCAL POC." };
            }
        }
        catch (Exception error) when (error is FormatException or JsonException or CryptographicException or ArgumentException)
        {
            return Denied(null, "Malformed proof or signature.");
        }
    }

    public ConsumedApproval Consume(string? token, string? nonce, string method, string targetUri, byte[] body)
    {
        lock (sync)
        {
            long now = clock.GetUtcNow().ToUnixTimeSeconds();
            Prune(now);
            if (string.IsNullOrEmpty(token) || !tickets.Remove(token, out Ticket? ticket) || ticket.Expires <= now)
                throw new InvalidOperationException("PC approval is missing, expired or already used.");
            PcIdentityProof proof = ticket.Proof;
            if (nonce != proof.Nonce || method != proof.Method || targetUri != proof.TargetUri || Hash(body) != proof.BodySha256)
                throw new InvalidOperationException("Submitted data does not match the approved request.");
            if (registrations.FindCertificate(proof.MachineId, proof.KeyId) == null)
                throw new InvalidOperationException("The approved PC key is no longer registered.");

            // The preflight sees only a body hash. Business data must be checked here too.
            using JsonDocument payload = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 16 });
            if (!payload.RootElement.TryGetProperty("requestHeader", out JsonElement header) ||
                !header.TryGetProperty("medicalCenterId", out JsonElement mc) || !mc.TryGetInt64(out long actualMc) ||
                actualMc != proof.MedicalCenterId || !header.TryGetProperty("counterId", out JsonElement machine) ||
                machine.ValueKind != JsonValueKind.String || machine.GetString() != proof.MachineId)
                throw new InvalidOperationException("Business request MC/PC does not match the approved identity.");
            return new ConsumedApproval(proof.MedicalCenterId, proof.MachineId);
        }
    }

    public string? LoginRole(byte[] body)
    {
        try
        {
            using JsonDocument payload = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 16 });
            JsonElement header = payload.RootElement.GetProperty("requestHeader");
            if (!header.GetProperty("medicalCenterId").TryGetInt64(out long medicalCenterId) ||
                medicalCenterId != options.MedicalCenterId ||
                header.GetProperty("counterId").GetString() is not string machineId ||
                !options.AllowsMachine(machineId))
                return null;
            return AccountRole(header.GetProperty("userName").GetString(), header.GetProperty("password").GetString());
        }
        catch (Exception error) when (error is JsonException or KeyNotFoundException or InvalidOperationException)
        { return null; }
    }

    private string? AccountRole(string? userName, string? password)
    {
        // These accounts and MC membership are server-side configuration, never
        // roles supplied by the caller. Both remain scoped to options.MedicalCenterId.
        if (userName == options.AdminUserName && SecretEquals(password, options.AdminPasswordMd5Base64))
            return "MC_REPRESENTATIVE";
        if (userName == options.UserName && SecretEquals(password, options.PasswordMd5Base64))
            return "MC_OPERATOR";
        return null;
    }

    public object LoginSuccess(string role) => new
    {
        responseData = new[] { new {
            userName = role == "MC_REPRESENTATIVE" ? options.AdminUserName : options.UserName,
            userRoles = new[] { role },
            medicalCenter = new {
                medicalCenterAppId = "LOCAL-POC", medicalCenterId = options.MedicalCenterId,
                medicalCenterRegistrationId = "LOCAL-POC-ONLY", medicalCenterName = options.MedicalCenterName,
                addressLine1 = "LOCAL TEST ONLY", addressLine2 = "", addressLine3 = "", country = options.CountryCode,
                bioslSwitch = "OFF", bioAttendanceSwitch = "OFF", teleRadioSwitch = "OFF",
                medicalCenterDocs = new[] { new { imageContent = LogoForBms(), imageTypeCode = "MC_LOGO", documentPageNum = 1, stored = true } }
            },
            agents = Array.Empty<object>()
        } },
        responseHeader = new { responseStatus = "SUCCESS", responseMessage = "LOCAL POC authentication successful", responseCode = "RES_105" },
        jsonResponse = (object?)null
    };

    public static object LoginFailure(string message) => new {
        responseData = Array.Empty<object>(),
        responseHeader = new { responseStatus = "FAILURE", responseMessage = message, responseCode = "AUTH_101" },
        jsonResponse = (object?)null
    };

    private bool AllowedTarget(string value) => Uri.TryCreate(value, UriKind.Absolute, out Uri? uri) &&
        uri.Scheme == "https" && uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase) && uri.Port == options.Port &&
        uri.UserInfo == "" && uri.Fragment == "" && uri.Query == "" &&
        (uri.AbsolutePath == PocRoutes.Login || uri.AbsolutePath == PocRoutes.Echo ||
            PocRoutes.ApiTests.ContainsKey(uri.AbsolutePath));

    private void Prune(long now)
    {
        foreach (string key in tickets.Where(x => x.Value.Expires <= now).Select(x => x.Key).ToArray()) tickets.Remove(key);
    }

    private static PcVerificationResponse Denied(string? nonce, string message) =>
        new() { Approved = false, RequestNonce = nonce, Message = message };
    public static string Hash(byte[] bytes) => Convert.ToBase64String(SHA256.HashData(bytes));
    private static bool SecretEquals(string? first, string second) => first != null &&
        CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(first)), SHA256.HashData(Encoding.UTF8.GetBytes(second)));

    private static string LogoForBms()
    {
        // Valid 1x1 white BMP; existing BMS expects Base64(UTF8(Base64(image))).
        using var output = new MemoryStream();
        using var writer = new BinaryWriter(output);
        writer.Write((byte)'B'); writer.Write((byte)'M'); writer.Write(58); writer.Write(0); writer.Write(54);
        writer.Write(40); writer.Write(1); writer.Write(1); writer.Write((short)1); writer.Write((short)24);
        writer.Write(0); writer.Write(4); writer.Write(0); writer.Write(0); writer.Write(0); writer.Write(0);
        writer.Write(new byte[] { 255, 255, 255, 0 });
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(Convert.ToBase64String(output.ToArray())));
    }

    public void Dispose()
    {
        lock (sync)
        {
            registrations.Dispose();
            tickets.Clear();
        }
    }
    private sealed record Ticket(PcIdentityProof Proof, long Expires);
}
