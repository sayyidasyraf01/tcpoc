namespace TcConsole.Models;

public sealed class PcVerificationRequest
{
    public string Algorithm { get; set; } = "";
    public string Proof { get; set; } = "";
    public string Signature { get; set; } = "";
}
