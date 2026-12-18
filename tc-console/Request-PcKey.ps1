[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][long]$MedicalCenterId,
    [Parameter(Mandatory=$true)][string]$MachineId,
    [string]$UserName = 'poc-admin',
    [Uri]$Server = 'https://localhost:7443',
    [string]$OutputDirectory = (Join-Path ([IO.Path]::GetTempPath()) ('TcPocPcIdentity-' + [Guid]::NewGuid().ToString('N')))
)

$ErrorActionPreference = 'Stop'
if ($Server.Scheme -ne 'https' -or $Server.Host -ne 'localhost') { throw 'This script supports HTTPS localhost POC only.' }
if (Test-Path -LiteralPath $OutputDirectory) { throw 'Choose a new output directory; existing files will not be overwritten.' }
$secret = Read-Host 'Enrollment code entered in the TC console' -AsSecureString
$adminSecret = Read-Host "Password for MC_REPRESENTATIVE '$UserName'" -AsSecureString
$secretPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
$adminPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($adminSecret)
try {
    $passwordBytes = [Text.Encoding]::UTF8.GetBytes([Runtime.InteropServices.Marshal]::PtrToStringBSTR($adminPointer))
    $md5 = [Security.Cryptography.MD5]::Create()
    try { $passwordHash = [Convert]::ToBase64String($md5.ComputeHash($passwordBytes)) }
    finally { $md5.Dispose(); [Array]::Clear($passwordBytes, 0, $passwordBytes.Length) }
    $requestBody = @{
        userName = $UserName
        password = $passwordHash
        medicalCenterId = $MedicalCenterId
        machineId = $MachineId
        activationCode = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($secretPointer)
    } | ConvertTo-Json
    # Normal certificate/hostname validation remains enabled.
    $reply = Invoke-RestMethod -Method Post -Uri ([Uri]::new($Server, '/tc/services/sec/generatePcKeys')) -ContentType 'application/json' -Body $requestBody
}
finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($secretPointer)
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($adminPointer)
    $secret.Dispose()
    $adminSecret.Dispose()
}

New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
$directory = (Resolve-Path -LiteralPath $OutputDirectory).Path
$pfxPath = Join-Path $directory 'pc-pki-poc.pfx'
$passwordPath = Join-Path $directory 'pfx-password.txt'
[IO.File]::WriteAllBytes($pfxPath, [Convert]::FromBase64String($reply.pfxBase64))
[IO.File]::WriteAllBytes((Join-Path $directory 'pc-pki-poc.cer'), [Convert]::FromBase64String($reply.publicCertificateBase64))
[IO.File]::WriteAllText($passwordPath, $reply.pfxPassword, [Text.UTF8Encoding]::new($false))
$metadata = [pscustomobject]@{
    Purpose = 'LOCAL POC ONLY; issued by tc-console'
    Thumbprint = $reply.thumbprint
    KeyId = $reply.keyId
    ExpiresAtUtc = $reply.certificateExpiresAtUtc
    PrivateKeyPfx = $pfxPath
    PasswordFile = $passwordPath
    InstalledInCertificateStore = $false
}
$metadata | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $directory 'metadata.json') -Encoding UTF8
$metadata
