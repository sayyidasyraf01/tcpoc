using System.Security.Cryptography;
using System.Text.Json;
using System.Runtime.Versioning;
using TcConsole.Models;

namespace TcConsole.Services;

[SupportedOSPlatform("windows")]
internal sealed class PocAccountStore
{
    private readonly string path;

    internal PocAccountStore(string databasePath)
    {
        path = Path.GetFullPath(databasePath) + ".accounts.dpapi";
    }

    internal PocSavedAccounts? Load(long medicalCenterId, string userName, string adminUserName)
    {
        if (!File.Exists(path))
            return null;
        byte[] plaintext;
        try
        {
            plaintext = ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.CurrentUser);
        }
        catch (CryptographicException error)
        {
            throw new InvalidOperationException(
                "TC cannot read its saved accounts. Start TC with the Windows account that completed setup. Saved accounts were preserved.", error);
        }

        try
        {
            var accounts = JsonSerializer.Deserialize<PocSavedAccounts>(plaintext);
            if (accounts == null || accounts.Version != 1 || accounts.MedicalCenterId != medicalCenterId ||
                accounts.UserName != userName || accounts.AdminUserName != adminUserName)
                throw new InvalidOperationException("Saved TC accounts do not match this MC or configured usernames. Use the original configuration or a separate Poc:DatabasePath.");
            return accounts;
        }
        catch (JsonException error)
        {
            throw new InvalidOperationException("The saved TC accounts are invalid. Restore the account file from backup.", error);
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    internal void Save(PocOptions options)
    {
        options.Validate();
        var accounts = new PocSavedAccounts
        {
            MedicalCenterId = options.MedicalCenterId,
            UserName = options.UserName,
            AdminUserName = options.AdminUserName,
            ActivationCode = options.ActivationCode,
            PasswordMd5Base64 = options.PasswordMd5Base64,
            AdminPasswordMd5Base64 = options.AdminPasswordMd5Base64
        };
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(accounts);
        byte[] encrypted;
        try { encrypted = ProtectedData.Protect(plaintext, null, DataProtectionScope.CurrentUser); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }

        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string temporaryPath = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var file = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(encrypted);
                file.Flush(flushToDisk: true);
            }
            // A concurrent first startup must not replace the other process's accounts.
            File.Move(temporaryPath, path, overwrite: false);
        }
        finally
        {
            if (File.Exists(temporaryPath))
                File.Delete(temporaryPath);
        }
    }
}
