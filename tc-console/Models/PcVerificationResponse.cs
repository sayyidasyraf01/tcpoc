namespace TcConsole.Models;

public sealed class PcVerificationResponse
{
    public bool Approved { get; set; }
    public string? RequestNonce { get; set; }
    public string? ApprovalToken { get; set; }
    public long? ExpiresAtUnixSeconds { get; set; }
    public string Message { get; set; } = "";
}
