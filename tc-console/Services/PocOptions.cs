using System.Security.Cryptography;
using System.Text;

namespace TcConsole.Services;

public sealed class PocOptions
{
    public int Port { get; set; } = 7443;
    public long MedicalCenterId { get; init; }
    public string MachineId { get; init; } = "";
    public string[] MachineIds { get; init; } = [];
    public string UserName { get; init; } = "poc";
    public string AdminUserName { get; init; } = "poc-admin";
    public string MedicalCenterName { get; init; } = "LOCAL PC PKI POC ONLY";
    public string CountryCode { get; init; } = "MMR";
    public string ActivationCode { get; init; } = "";
    public string PasswordMd5Base64 { get; init; } = "";
    public string AdminPasswordMd5Base64 { get; init; } = "";
    public string? DatabasePath { get; init; }
    public Uri Origin => new($"https://localhost:{Port}");

    public void Validate()
    {
        if (Port < 1024 || Port > 65535 || MedicalCenterId <= 0 || MedicalCenterId > int.MaxValue)
            throw new InvalidOperationException("Invalid POC port or MC ID.");
        IEnumerable<string> allowed = MachineIds.Length == 0 ? new[] { MachineId } : MachineIds;
        if (MachineIds.Length > 256 || allowed.Any(id =>
                string.IsNullOrWhiteSpace(id) || id.Length > 512 || id.StartsWith("PASTE_", StringComparison.Ordinal)))
            throw new InvalidOperationException("Set Poc:MachineIds (or Poc:MachineId) to the allowed BMS counter IDs.");
        if (string.IsNullOrWhiteSpace(UserName) || ActivationCode.Length < 12 || string.IsNullOrEmpty(PasswordMd5Base64))
            throw new InvalidOperationException("A POC user, password and activation code (at least 12 characters) are required.");
        if (string.IsNullOrWhiteSpace(AdminUserName) || AdminUserName == UserName ||
            string.IsNullOrEmpty(AdminPasswordMd5Base64) || AdminPasswordMd5Base64 == PasswordMd5Base64)
            throw new InvalidOperationException("Configure a separate MC_REPRESENTATIVE enrollment account and password.");
    }

    public bool AllowsMachine(string id) => MachineIds.Length == 0
        ? string.Equals(MachineId, id, StringComparison.Ordinal)
        : MachineIds.Contains(id, StringComparer.Ordinal);

    // Matches the existing BMS wire format. Not a production password-storage design.
    public static string HashBmsPassword(string password) =>
        Convert.ToBase64String(MD5.HashData(Encoding.UTF8.GetBytes(password)));
}
