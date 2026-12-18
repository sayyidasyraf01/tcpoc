namespace TcConsole.Models;

internal sealed class PocSavedAccounts
{
    public int Version { get; set; } = 1;
    public long MedicalCenterId { get; set; }
    public string UserName { get; set; } = "";
    public string AdminUserName { get; set; } = "";
    public string ActivationCode { get; set; } = "";
    public string PasswordMd5Base64 { get; set; } = "";
    public string AdminPasswordMd5Base64 { get; set; } = "";
}
