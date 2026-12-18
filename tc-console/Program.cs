using System.Text;
using TcConsole.Services;
using TcConsole.Testing;
using TcConsole.Models;

if (args.Contains("--http-self-test"))
{
    Environment.ExitCode = SelfTests.RunHttpOnly();
    return;
}

if (args.Contains("--self-test"))
{
    Environment.ExitCode = SelfTests.Run();
    return;
}

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory
});
// Framework request diagnostics may include URLs and query strings; keep the
// explicit POC events below as the source of console transaction details.
builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
var section = builder.Configuration.GetSection("Poc");
string machineId = section["MachineId"] ?? "";
string? configuredDatabase = section["DatabasePath"];
string databasePath = string.IsNullOrWhiteSpace(configuredDatabase)
    ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "FWCMS", "TcPcPkiPoc", "pc-registrations.db")
    : Path.GetFullPath(configuredDatabase, builder.Environment.ContentRootPath);

Console.WriteLine("LOCAL TC POC ONLY — no connection to real TC.");
if (!OperatingSystem.IsWindows())
    throw new PlatformNotSupportedException("Automatic POC account storage uses Windows DPAPI.");
long medicalCenterId = section.GetValue<long>("MedicalCenterId");
string userName = section["UserName"] ?? "poc";
string adminUserName = section["AdminUserName"] ?? "poc-admin";
var accountStore = new PocAccountStore(databasePath);
var accounts = accountStore.Load(medicalCenterId, userName, adminUserName);
bool firstSetup = accounts == null;
if (firstSetup)
{
    Console.WriteLine("First-time account setup. TC will remember these settings for the current Windows user.");
    string activationCode = ReadSecret("Choose enrollment code (at least 12 characters): ");
    string password = ReadSecret("Choose password for the local POC user (at least 8 characters): ");
    if (password.Length < 8) throw new InvalidOperationException("Use a POC password of at least eight characters.");
    string adminPassword = ReadSecret($"Choose password for MC_REPRESENTATIVE '{adminUserName}' (at least 8 characters): ");
    if (adminPassword.Length < 8) throw new InvalidOperationException("Use an admin password of at least eight characters.");
    accounts = new PocSavedAccounts
    {
        ActivationCode = activationCode,
        PasswordMd5Base64 = PocOptions.HashBmsPassword(password),
        AdminPasswordMd5Base64 = PocOptions.HashBmsPassword(adminPassword)
    };
}
var options = new PocOptions
{
    Port = section.GetValue("Port", 7443), MedicalCenterId = medicalCenterId,
    MachineId = machineId, MachineIds = section.GetSection("MachineIds").Get<string[]>() ?? [],
    UserName = userName,
    AdminUserName = adminUserName, AdminPasswordMd5Base64 = accounts!.AdminPasswordMd5Base64,
    MedicalCenterName = section["MedicalCenterName"] ?? "LOCAL PC PKI POC ONLY", CountryCode = section["CountryCode"] ?? "MMR",
    ActivationCode = accounts.ActivationCode, PasswordMd5Base64 = accounts.PasswordMd5Base64,
    DatabasePath = databasePath
};
options.Validate();
if (firstSetup)
    accountStore.Save(options);
Console.WriteLine(firstSetup ? "POC account setup saved securely." : "Saved POC accounts loaded. Interactive setup skipped.");
await using var app = PocApplication.Build(builder, options);
app.Services.GetRequiredService<PcPkiService>();
Console.WriteLine($"HTTPS: {options.Origin}; POC username: {options.UserName}; MC: {options.MedicalCenterId}");
Console.WriteLine($"PC registration database: {databasePath}");
Console.WriteLine($"PC-key enrollment admin: {options.AdminUserName} (MC_REPRESENTATIVE). Operator cannot request keys.");
Console.WriteLine("Sign in to BMS with either POC account. Representatives can enroll the PC from the Home Page.");
await app.RunAsync();

static string ReadSecret(string prompt)
{
    if (Console.IsInputRedirected) throw new InvalidOperationException("Start the POC interactively to enter its test secrets.");
    Console.Write(prompt);
    var value = new StringBuilder();
    while (true)
    {
        ConsoleKeyInfo key = Console.ReadKey(true);
        if (key.Key == ConsoleKey.Enter) { Console.WriteLine(); return value.ToString(); }
        if (key.Key == ConsoleKey.Backspace) { if (value.Length > 0) { value.Length--; Console.Write("\b \b"); } }
        else if (!char.IsControl(key.KeyChar) && value.Length < 256) { value.Append(key.KeyChar); Console.Write('*'); }
    }
}
