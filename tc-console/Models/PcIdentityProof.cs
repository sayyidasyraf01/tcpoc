namespace TcConsole.Models;

public sealed class PcIdentityProof
{
    public int Version { get; set; }
    public string KeyId { get; set; } = "";
    public long MedicalCenterId { get; set; }
    public string MachineId { get; set; } = "";
    public string Method { get; set; } = "";
    public string TargetUri { get; set; } = "";
    public string BodySha256 { get; set; } = "";
    public long IssuedAtUnixSeconds { get; set; }
    public string Nonce { get; set; } = "";
}
