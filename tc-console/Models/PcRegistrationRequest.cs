namespace TcConsole.Models;

public sealed class PcRegistrationRequest
{
    public string UserName { get; set; } = "";
    // POC compatibility: Base64(MD5(UTF8(password))), as in existing BMS requests.
    // The server determines the user's role; clients cannot submit an admin role.
    public string Password { get; set; } = "";
    public long MedicalCenterId { get; set; }
    public string MachineId { get; set; } = "";
    public string ActivationCode { get; set; } = "";
    public bool ReplaceExisting { get; set; }
}
