# Dev-only helper: create a self-signed code-signing certificate and sign the
# VBS enclave DLL so it can be loaded by LoadEnclaveImageW.
#
# Prerequisite to LOAD the enclave: test signing must be enabled + a reboot:
#     bcdedit /set testsigning on   (admin)   then reboot
#
# This script itself does NOT require administrator privileges.
# Run:  powershell -ExecutionPolicy Bypass -File .\sign_enclave.ps1

$ErrorActionPreference = 'Stop'

$dll      = 'E:\VbsEnclave\x64\Debug\vbsenclave.dll'
$signtool = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.22621.0\x64\signtool.exe'
$pfx      = 'E:\VbsEnclave\VbsEnclaveDev.pfx'
$pw       = ConvertTo-SecureString 'pass123' -AsPlainText -Force

if (-not (Test-Path $dll))      { throw "Enclave DLL not found: $dll (build first)" }
if (-not (Test-Path $signtool)) { throw "signtool not found: $signtool" }

# 1. Reuse or create a self-signed code-signing certificate.
$cert = Get-ChildItem Cert:\CurrentUser\My -DnsName VbsEnclaveDev -ErrorAction SilentlyContinue |
        Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=VbsEnclaveDev' `
            -CertStoreLocation 'Cert:\CurrentUser\My' -KeyUsage DigitalSignature `
            -KeyLength 2048 -HashAlgorithm SHA256
    Write-Host "Created cert: $($cert.Subject)"
} else {
    Write-Host "Reusing cert: $($cert.Subject)"
}

# 2. Trust the cert for the current user (helps local validation; no admin needed).
foreach ($s in 'Root','TrustedPublisher') {
    $st = New-Object System.Security.Cryptography.X509Certificates.X509Store($s, 'CurrentUser')
    $st.Open('ReadWrite'); $st.Add($cert); $st.Close()
}

# 3. Export a PFX (so signtool can sign unambiguously) and sign the DLL.
if (Test-Path $pfx) { Remove-Item $pfx -Force }
Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $pw | Out-Null

& $signtool sign /fd SHA256 /v /f $pfx /p pass123 $dll

# 4. Report the resulting signature status.
Write-Host "`n=== Signature status ==="
Get-AuthenticodeSignature $dll | Format-List Status, StatusMessage, SignerCertificate
