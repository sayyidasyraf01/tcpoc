namespace TcConsole.Models;

// Private-key delivery is for this localhost POC only. Do not log this response.
public sealed class PcRegistrationResponse
{
    public string KeyId { get; set; } = "";
    public string Thumbprint { get; set; } = "";
    public string PfxBase64 { get; set; } = "";
    public string PfxPassword { get; set; } = "";
    public string PublicCertificateBase64 { get; set; } = "";
    public DateTimeOffset CertificateExpiresAtUtc { get; set; }
}
