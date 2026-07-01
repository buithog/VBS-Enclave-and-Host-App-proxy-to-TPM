# TPM-over-VBS-Enclave PoC

A Virtualization-based security (VBS) enclave that acts as a **TPM 2.0 client**, talking to the
TPM through the host application acting as a **blind, untrusted transport proxy**.

The host forwards opaque TPM byte buffers to the TPM via TBS (`Tbsip_Submit_Command`) and relays
the opaque responses back. It **never** parses a payload, derives a session key, decrypts a
response, or sees plaintext. All TPM/crypto secrets live in enclave-private memory.

This builds on Microsoft's official VBS enclave sample (`Enclave Sample.sln`, MIT).

---

## What it demonstrates

1. The enclave creates an RSA-2048 decryption key in the TPM (`TPM2_CreatePrimary`).
2. The enclave opens an **encrypting HMAC session** (`TPM2_StartAuthSession`) salted to that key,
   so the session key is secret from the host.
3. The enclave RSA-OAEP-encrypts `"HELLO TPM"` to the key, then asks the TPM to `TPM2_RSA_Decrypt`
   it. Command/response parameters are encrypted with the session key (AES-128-CFB).
4. The enclave decrypts the response parameter and **recovers `"HELLO TPM"`**.
5. Cleanup (`TPM2_FlushContext`).

**Success criterion:** the TPM decrypts the blob and the enclave recovers the plaintext; the host
never sees the plaintext.

## Architecture (return-driven transport)

The installed VBS enclave SDK (10.0.22621.0) exposes **no** enclave→host callback (`CallHost`).
So the host and enclave cooperate with a simple pull loop:

```
   VBS Enclave (TPM client)           Host app (untrusted proxy)           TPM 2.0
   ─────────────────────────          ───────────────────────────          ───────
            │  builds TPM command into ENCLAVE_HOST_INFO.CommandBuffer
            │  sets Action = SUBMIT, returns
            │ <────────────────────────┤  CallEnclave(CallEnclaveTest, info)
            │                          │  info.Action == SUBMIT
            │                          │  Tbsip_Submit_Command(cmd → resp)
            │                          │──────────────────────────────────►│
            │                          │◄──────────────────────────────────│  opaque resp
            │                          │
            │  parses/decrypts resp,    │  CallEnclave(CallEnclaveTest, info) again
            │  advances state machine   │
            │ <────────────────────────┤
            │  ... repeat per TPM round-trip ...
            │  Action = DONE           │
            │ ────────────────────────►│  prints result
```

The host only ever sees **opaque** TPM byte buffers. Session secrets (nonceCaller, salt,
sessionKey, the RSA modulus, nonces) are stored in enclave-private statics and never appear in
`ENCLAVE_HOST_INFO`.

## Repository layout

| Path | Role |
|------|------|
| `shared/enclave_shared.h` | Transport contract: `ENCLAVE_HOST_INFO`, `ACTION_*`, `PHASE_*`, opaque buffers |
| `Test Enclave/tpm2_defs.h` | TPM 2.0 constants (command codes, alg IDs, attribute bits, …) |
| `Test Enclave/tpm_crypto.{h,cpp}` | Crypto layer (bcrypt): SHA256, HMAC-SHA256, AES-128-CFB, RSA-OAEP, KDFa, RNG |
| `Test Enclave/tpm_marshal.{h,cpp}` | Manual TPM2 command builders + response parsers + cpHash |
| `Test Enclave/tpm_session.{h,cpp}` | `TpmSession`: StartAuthSession, session-key derivation, param enc/dec, HMAC auth |
| `Test Enclave/enclave.cpp` | Enclave config, `DllMain`, `CallEnclaveTest` state-machine driver |
| `Test Enclave/vbsenclave.def` | Exports `CallEnclaveTest` |
| `Enclave Host/host_proxy.{h,cpp}` | `HostTpmTransport`: blind TBS-backed submit |
| `Enclave Host/enclapp.cpp` | Enclave lifecycle + driver loop + result reporting |
| `Enclave Sample.sln` | VS solution (both projects) |

## Documentation

- [`docs/BUILD.md`](docs/BUILD.md) — requirements & build steps (Debug/Release x64)
- [`docs/RUN.md`](docs/RUN.md) — signing, test-signing, running, expected output
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — transport, secret isolation, TPM-spec mapping
- [`docs/INTEROP.md`](docs/INTEROP.md) — TPM interop verification points & debugging

## Quick start

```bat
:: Build (x64 Debug)
msbuild "Enclave Sample.sln" /p:Configuration=Debug /p:Platform=x64

:: Run (requires a TPM 2.0 + signed enclave + test signing enabled; see docs/RUN.md)
x64\Debug\VbsEnclaveApp.exe
```

## Requirements

- Windows 11 (VBS-capable)
- Visual Studio 2022 17.9+ (workload: C++ desktop / build tools)
- Windows SDK 10.0.22621.0+ (`winenclave.h`, `tbs.h`, `bcrypt.h`, `vertdll.lib`)
- A TPM 2.0 (physical, or a TPM 2.0 simulator exposed to TBS)
- The enclave DLL **must be signed** before it will run (see `docs/RUN.md`)

## Status & limitations

- **Compile-verified**: the solution builds clean (0 errors / 0 warnings) for x64 Debug.
- **NOT runtime-verified** here: validating TPM interoperability requires a TPM 2.0, a signed
  enclave, and a test-signed VBS system. See `docs/INTEROP.md` for the exact points to check
  against a TPM/simulator.
- The enclave is configured `IMAGE_ENCLAVE_POLICY_DEBUGGABLE` — **do not ship this to production**.

## License

MIT (inherits the Microsoft sample license). See `LICENSE`.
