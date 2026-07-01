# PoC status & runtime findings

> Snapshot of where the TPM-over-VBS-Enclave PoC stands: what is verified, the
> blocking issue hit at runtime, and the next actions. Intended as a concise
> report for presenting success/failure status and the path forward.

## TL;DR

- **Code**: complete and **compiles clean** (0 errors / 0 warnings; both `vbsenclave.dll`
  and `VbsEnclaveApp.exe` build for x64 Debug).
- **Runtime on real TPM (AMD fTPM)**: the enclave **loads and runs**; `TPM2_CreatePrimary`
  **succeeds**; **`TPM2_StartAuthSession` is blocked by Windows TBS**
  (`TPM_E_COMMAND_BLOCKED 0x80280400`).
- **Net**: the PoC is **not yet end-to-end-verified on the physical TPM** because of a
  **Windows TBS policy block**, *not* because of a code or architecture problem.

## Component status

| Area | Status | Evidence |
|------|--------|----------|
| Build (x64 Debug) | ✅ Pass | Clean compile; VEIID applied; both targets produced |
| Enclave image loading | ✅ Pass (after dev-sign + test signing) | `LoadEnclaveImageW` succeeds; no more `BAD_EXE_FORMAT` |
| `TPM2_CreatePrimary` (owner, RSA-2048 unrestricted decrypt) | ✅ **Works on real TPM** | rc `0x00000000`; key created (handle returned) |
| `TPM2_StartAuthSession` (salted HMAC session) | ❌ **Blocked by Windows TBS** | rc `0x80280400` = `TPM_E_COMMAND_BLOCKED` |
| `TPM2_RSA_Decrypt` + parameter encryption | ⏳ Not reached | Depends on StartAuthSession |
| Plaintext recovery ("HELLO TPM") | ⏳ Not reached | Depends on RSA_Decrypt |

## The blocking issue: `TPM_E_COMMAND_BLOCKED` on `StartAuthSession`

**Symptom.** The enclave builds a spec-correct `TPM2_StartAuthSession` command and the
host forwards it via `Tbsip_Submit_Command`. TBS returns success from the API call but
delivers a 10-byte TPM error response:

```
80 01  00 00 00 0A  80 28 04 00      → tag=NO_SESSIONS, size=10, rc=0x80280400
```

`0x80280400` = **`TPM_E_COMMAND_BLOCKED`**. Per [Microsoft TBS Command Blocking][tbs-block],
Windows TBS maintains a **default block list** and a **local block list** of TPM commands
that user-mode applications are not allowed to send. TBS rejects the command **before it
ever reaches the TPM hardware**.

**Why it is not a code / architecture problem.**

- The `StartAuthSession` command structure was verified byte-for-byte against the TPM 2.0
  spec (`TPM_ST_SESSIONS` + PW auth for `tpmKey`, salted session, AES-128-CFB, SHA-256).
  See `docs/INTEROP.md`.
- `TPM2_CreatePrimary` — built with the *same* marshaling/transport machinery — **works**.
  So the TBS path, the enclave driver, signing, and the marshaling layer are all functional.
- A bad handle/parameter would surface as a TPM RC (e.g. `TPM_RC_HANDLE 0x028B`); a
  *block* surfaces as the TBS code `0x80280400`. We see the latter → it is a TBS-side policy
  decision.

**Environment observed.** TPM present/ready/owned; AMD fTPM 3.57.0.5; Windows 11 Home;
elevated (admin); no entries in the local blocklist registry key; `RestartPending=True`
persists. This is consistent with `StartAuthSession` being on the **default** Windows
blocked-commands list.

## Important scope clarification

> This block affects **only the PoC's raw-TBS path** (`Tbsip_Submit_Command`).

The production design does **not** send raw TPM commands via TBS. It uses **NGC / Windows
Hello through the NCrypt API** — the Windows-blessed, managed path — which is **not**
subject to this blocklist. Therefore:

- The block is a **PoC-validation environment issue**, not a flaw in the enclave-TPM-client
  architecture or the DSK-protection design.
- The VBS enclave secrecy property (session key / plaintext never in VTL0) is unaffected by
  this block; it is about *whether the PoC can drive a real TPM to demonstrate the property*.

## Next actions

| Option | What | Trade-off | Recommendation |
|--------|------|-----------|----------------|
| **A. Clear the Windows blocklist** | Group Policy (`gpedit.msc`) on Pro+/Enterprise; registry edit on Home. Enable "Ignore the default/local list of blocked TPM commands". | System-wide change; can affect BitLocker/Hello; Home has no `gpedit`; uncertain it unblocks `StartAuthSession`. | Only if running on the physical TPM is mandatory. |
| **B. TPM 2.0 simulator** *(recommended)* | Run a simulator (swtpm / Microsoft simulator); point the host transport at it (TCP socket) instead of TBS. | No TBS → no blocklist; deterministic; easy to debug. ~small host change; enclave unchanged. | **Best for PoC verification.** |
| C. Status quo | Keep trying on real TPM as-is. | Will keep failing at StartAuthSession. | Not viable. |

**Recommendation: Option B** for validating the PoC end-to-end, because it removes the
Windows-policy variable entirely and lets us verify the remaining TPM/crypto interop
deterministically. Option A only if the physical-TPM demonstration is a hard requirement.

## What remains to verify (once StartAuthSession runs)

After the block is bypassed, the remaining TPM interop points (documented in
[`docs/INTEROP.md`](INTEROP.md)) must be confirmed against the TPM/simulator:

1. Salt OAEP label `"SECRET"` and null-termination.
2. HMAC authorization nonce form (TPM2B size-prefixed).
3. AES-128-CFB IV selection (command = nonceTPM, response = nonceCaller).
4. Session-key sizing (48 bytes; AES key = first 16, HMAC key = full 48).
5. `TPM2_RSA_Decrypt` `inScheme` for OAEP (`0x0017 0x000B`).

## Definition of "PoC success"

The PoC succeeds when, end-to-end:

1. The enclave creates/loads a TPM RSA key.
2. The enclave opens an encrypting session whose key is secret from the host.
3. The enclave RSA-OAEP-encrypts `"HELLO TPM"`, sends `TPM2_RSA_Decrypt`, and
   AES-CFB-decrypts the response parameter.
4. The enclave recovers `"HELLO TPM"` in **enclave-private memory**, and the host only ever
   saw **opaque/encrypted** TPM buffers.

Currently blocked at step 2 (`StartAuthSession`).

[tbs-block]: https://learn.microsoft.com/en-us/windows/win32/tbs/command-blocking
