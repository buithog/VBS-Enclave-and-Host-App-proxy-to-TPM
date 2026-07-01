# Run guide

Running the PoC requires three things on top of the built binaries: a **TPM 2.0**, a **signed
enclave image**, and a **test-signed VBS system**. None of these are needed to *build*.

## 1. Prerequisites for running

| Requirement | Why |
|-------------|-----|
| **TPM 2.0** present and ready | `HostTpmTransport` opens a TPM-2.0 TBS context and submits real TPM commands. (A TPM 2.0 simulator exposed to TBS also works — see `docs/INTEROP.md`.) |
| **VBS-capable Windows 11** | The host calls `IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS)` and creates a VBS enclave. |
| **Signed `vbsenclave.dll`** | Windows refuses to load an unsigned/untrusted enclave image. |
| **Test signing enabled** | Required when the enclave is developer-signed with a test/self-signed certificate. |

> If the TPM is provisioned with a non-empty **owner hierarchy password**, `TPM2_CreatePrimary`
> under `TPM_RH_OWNER` (used in this PoC, with an empty PW) will fail. Clear/reset the TPM or use
> a simulator with the default (empty) owner password.

## 2. Sign the enclave image

The build applies **VEIID protection** to `vbsenclave.dll`, but that is *not* code signing. You
must sign the DLL. The authoritative certificate/trust requirements for VBS enclaves are in the
**VBS Enclaves Development Guide**: <https://aka.ms/VBSEnclavesDevGuide>.

For local development with a self-signed test certificate:

```bat
:: 1. Create a test signing certificate (once)
makecert -r -pe -n "CN=VbsEnclaveDev" -ss PrivateCertStore VbsEnclaveDev.cer

:: 2. Sign the enclave DLL
signtool sign /fd SHA256 /s PrivateCertStore /n VbsEnclaveDev "x64\Debug\vbsenclave.dll"
```

(Exact cert attributes/attestation requirements for a *production* enclave are stricter — follow
the dev guide. For a PoC on a test-signed machine, a self-signed cert + `signtool` is enough to
get the image to load.)

## 3. Enable test signing and reboot

```bat
bcdedit /set testsigning on
shutdown /r /t 0
```

After reboot, the desktop shows a "Test Mode" watermark — that confirms test signing is on.

## 4. Run

The host loads `vbsenclave.dll` by **name** (`LoadEnclaveImageW(..., L"vbsenclave.dll")`), so the
DLL must be on the executable's load path — easiest is to place it next to the EXE:

```bat
cd /d E:\VbsEnclave\x64\Debug
:: ensure vbsenclave.dll is in this folder (it is, after build)
VbsEnclaveApp.exe
```

## 5. Expected output

On success:

```
=============================================================
TPM-over-VBS-Enclave PoC result:
  success        : YES
  recovered text : "HELLO TPM" (len=9)
  last TPM rc    : 0x00000000
  enclave diag   : PoC complete: plaintext recovered inside the enclave
  Host rule      : never parsed a TPM payload or saw plaintext
=============================================================
```

Exit code `0` on success, non-zero on failure.

## 6. Interpreting failures

The program prints a `last TPM rc` (the TPM response code from the last response parsed by the
enclave) and an `enclave diag` string. Map common values:

| `last TPM rc` | Meaning | Likely cause |
|---------------|---------|--------------|
| `0x00000000` | success | — |
| `0x00000100` | `TPM_RC_INITIALIZE` | TPM not initialized |
| `0x0000028B` | `TPM_RC_HANDLE` | key/session handle invalid (state mismatch) |
| `0x0000098D` | `TPM_RC_BAD_AUTH` | HMAC auth wrong (see `docs/INTEROP.md`) |
| `0x0000098E` | `TPM_RC_AUTH_FAIL` | HMAC auth wrong (DA-counted) |
| `0x00000226` | `TPM_RC_SCHEME` | RSA scheme / inScheme mismatch |
| `0x00000253` | `TPM_RC_SYMMETRIC` | symmetric alg mismatch in StartAuthSession |
| `0x00000184` | `TPM_RC_VALUE` | a constant/field value rejected (incl. salt OAEP label) |

If `success: NO` but `recovered text` is empty, the failure happened before plaintext recovery
(typically CreatePrimary or StartAuthSession). The `enclave diag` line names the failing phase.

See **`docs/INTEROP.md`** for the specific TPM wire details to check when a command is rejected.

## 7. A note on what the host can and cannot see

While the program runs, the host process (and therefore a debugger attached to it) can see the
contents of `ENCLAVE_HOST_INFO` — including the **opaque** TPM command/response buffers and the
final `RecoveredPlaintext`. That last field is intentional: it is the enclave *publishing* the
plaintext it recovered. What the host **never** sees:

- the salt, `nonceCaller`, `nonceTPM`, or the derived `sessionKey` (enclave-private statics);
- the RSA key's private part (inside the TPM);
- the plaintext in any transport buffer — it only ever travels AES-128-CFB-encrypted.

Do **not** attach a debugger to the enclave image in production; the enclave is built
`IMAGE_ENCLAVE_POLICY_DEBUGGABLE`, which weakens its protections and is intended for development
only.
