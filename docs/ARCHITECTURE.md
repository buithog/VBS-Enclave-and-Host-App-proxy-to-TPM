# Architecture

## 1. Roles

```
   ┌─────────────────────────┐   opaque TPM buffers   ┌──────────────────┐
   │   VBS Enclave           │ ◄────────────────────► │  Host process     │
   │   (the TPM CLIENT)      │   via ENCLAVE_HOST_INFO │  (untrusted       │
   │                         │                         │   transport proxy)│
   │  - builds TPM commands  │                         │  - Tbsip_Submit_  │
   │  - holds all secrets    │                         │    Command()      │
   │  - crypto: bcrypt       │                         │  - no parsing     │
   └─────────────────────────┘                         └────────┬──────────┘
                                                                │ TBS
                                                                ▼
                                                        ┌───────────────┐
                                                        │   TPM 2.0     │
                                                        └───────────────┘
```

- **Enclave** is the TPM client: it owns the protocol, holds every secret, performs all crypto.
- **Host** is a dumb pipe: it takes whatever bytes the enclave produced, hands them to TBS, and
  returns whatever bytes TBS produced. It is untrusted by design.

## 2. Why return-driven transport (no `CallHost`)

The natural mental model is "the enclave calls `host.Send(bytes)` synchronously." That API
**does not exist** in the installed VBS enclave SDK (10.0.22621.0). Dumping the enclave import
library confirms it:

```
$ dumpbin /symbols …/um/x64/vertdll.lib   # what the enclave can link
… imp_CallEnclave, imp_TerminateEnclave,
  imp_EnclaveGetAttestationReport, imp_EnclaveSealData, …   # NO CallHost
```

So the enclave cannot make a synchronous call into the host. Instead, the two sides use a
**return-driven (pull) loop** built on `CallEnclave` (host→enclave), which *is* available:

1. Host calls `CallEnclave(CallEnclaveTest, &info, TRUE, &out)`.
2. The enclave builds the next TPM command into `info.CommandBuffer`, sets `info.Action = ACTION_SUBMIT`,
   and **returns**.
3. The host sees `ACTION_SUBMIT`, calls `Tbsip_Submit_Command(info.CommandBuffer → info.ResponseBuffer)`,
   and calls `CallEnclave` **again**.
4. The enclave parses the response, advances its state machine, builds the next command (or finishes).
5. Repeat until `info.Action == ACTION_DONE`.

Because each `CallEnclaveTest` invocation is a fresh entry, the enclave keeps its continuation
state in an **enclave-private static** (`DemoState` in `Test Enclave/enclave.cpp`).

## 3. The transport contract (`shared/enclave_shared.h`)

```c
typedef struct {
    uint32_t Action;            // ACTION_INIT | ACTION_SUBMIT | ACTION_DONE
    uint32_t Phase;             // informational only (PHASE_*); not security-relevant

    uint8_t  CommandBuffer[4096];  uint32_t CommandLen;   // opaque, enclave→TPM
    uint8_t  ResponseBuffer[4096]; uint32_t ResponseLen;  // opaque, TPM→enclave
    uint32_t ResponseRc;           // TPM rc, filled by the enclave when parsing

    uint32_t DemoSuccess;
    char     RecoveredPlaintext[256];  // enclave publishes the recovered plaintext
    uint32_t PlaintextLen;
    char     Diagnostic[1024];
} ENCLAVE_HOST_INFO;
```

The host touches only `Action`, `CommandBuffer/Len`, `ResponseBuffer/Len` — and **only** to relay
them. `ResponseRc`, `DemoSuccess`, `RecoveredPlaintext`, `Diagnostic` are written by the enclave
and read by the host *after* completion.

## 4. Secret isolation

| Data | Location | Host can read? |
|------|----------|----------------|
| salt, nonceCaller, nonceTPM | enclave-private static (`TpmSession`) | **No** |
| sessionKey (AES+HMAC key) | enclave-private static | **No** |
| created key handle, RSA modulus, key Name | enclave-private static | **No** |
| OAEP blob of `"HELLO TPM"` | enclave-private static (briefly, then encrypted into the wire) | **No** |
| TPM command/response bytes | `ENCLAVE_HOST_INFO` buffers | Yes — but **opaque / encrypted** |
| recovered plaintext | `RecoveredPlaintext` in `ENCLAVE_HOST_INFO` | Yes — **intentionally published** by the enclave |

Critically: the plaintext `"HELLO TPM"` is never present in any transport buffer in the clear.
On the command side it is RSA-OAEP-encrypted (a TPM ciphertext the host cannot read without the
TPM's private key); on the response side it is AES-128-CFB-encrypted under the session key (which
the host cannot derive without the salt, which it cannot recover without the TPM's private key).

## 5. The TPM protocol (enclave-side state machine)

`CallEnclaveTest` runs **one step per invocation**:

| Step | Enclave action | TPM round-trip |
|------|----------------|----------------|
| 0 | build `TPM2_CreatePrimary` (owner hierarchy, PW empty) → RSA-2048 unrestricted decrypt key | #1 |
| 1 | parse `CreatePrimary` → store handle, modulus, **Name**; build `TPM2_StartAuthSession` (salt OAEP-wrapped to the key) | #2 |
| 2 | parse `StartAuthSession` → derive `sessionKey`; OAEP-encrypt `"HELLO TPM"` → blob; build `TPM2_RSA_Decrypt` (param-encrypted, HMAC auth) | #3 |
| 3 | parse `RSA_Decrypt` → AES-CFB-decrypt response param → recover plaintext; build `TPM2_FlushContext(key)` | #4 |
| 4 | parse flush; build `TPM2_FlushContext(session)` | #5 |
| 5 | parse flush; `DemoSuccess = 1`, `Action = DONE` | — |

## 6. The encrypting session (TPM-spec mapping)

References: TPM 2.0 Part 1 (Architecture), *A Practical Guide to TPM 2.0* (Springer, ch. 13/17).

**Session key.** The session is **salted, unbound** (`bind = TPM_RH_NULL`, `tpmKey` = the created
RSA key). The enclave generates a random salt, RSA-OAEP-wraps it to the key's public modulus, and
sends only the ciphertext. Only the TPM can recover the salt.

```
sessionKey = KDFa( SHA256,
                   seed = salt,
                   label = "ATH",
                   contextU = nonceTPM,
                   contextV = nonceCaller,
                   bits   = 384 )                 // = 48 bytes
```

Per-block HMAC input (Part 1, 11.4.10.3):
`HMAC(salt, counter32 ‖ "ATH" ‖ 0x00 ‖ nonceTPM ‖ nonceCaller ‖ bits32)`.

- First **16 bytes** of `sessionKey` → AES-128 key for parameter encryption.
- Full **48 bytes** → HMAC key for authorization (Part 1, 19.6.13).

**Parameter encryption (AES-128-CFB, full-block feedback).**

| Direction | Key | IV |
|-----------|-----|----|
| Encrypt a **command** parameter | `sessionKey[0..16]` | first 16 bytes of **nonceTPM** |
| Decrypt a **response** parameter | `sessionKey[0..16]` | first 16 bytes of **nonceCaller** |

Only the first TPM2B parameter of the command (the RSA ciphertext blob) / response (the decrypted
message) is encrypted — not their 2-byte size prefixes.

**HMAC authorization** for `TPM2_RSA_Decrypt`:
```
cpHash   = SHA256( cc_RSA_Decrypt ‖ Name(key) ‖ inScheme ‖ message(plaintext) ‖ label )
authHMAC = HMAC( sessionKey, cpHash ‖ nonceCaller(2B) ‖ nonceTPM(2B) ‖ attributes )
attributes = continueSession | decrypt | encrypt   (= 0x61)
```

**Why the host can't cheat.** The host sees: the OAEP-wrapped salt, both nonces, and the
AES-encrypted parameters. To derive `sessionKey` it needs the salt; to get the salt it must
unwrap the OAEP ciphertext, which needs the RSA private key, which never leaves the TPM.

## 7. Layers & responsibilities

| Layer | File(s) | Responsibility |
|-------|---------|----------------|
| Crypto | `tpm_crypto.{h,cpp}` | SHA256, HMAC-SHA256, KDFa, AES-128-CFB, RSA-OAEP, RNG — all `bcrypt.h` |
| Marshal | `tpm_marshal.{h,cpp}` | TPM2B/UINT writer+reader; `CreatePrimary`/`FlushContext` build+parse; header parsing |
| Session | `tpm_session.{h,cpp}` | `StartAuthSession` build+parse; `sessionKey` derivation; `RSA_Decrypt` build (HMAC + param-encrypt) + parse (param-decrypt) |
| Driver | `enclave.cpp` | `CallEnclaveTest` state machine; enclave-private state; OAEP-encrypts the PoC plaintext |
| Transport | `shared/enclave_shared.h`, `host_proxy.{h,cpp}` | The opaque contract + the blind TBS relay |
| Host | `enclapp.cpp` | Enclave lifecycle (`Create/Load/Init/CallEnclave`), driver loop, reporting |

## 8. Threat model & caveats

- The host is **fully untrusted** for confidentiality of TPM traffic; the design's goal is that it
  learns nothing beyond what is intentionally published.
- The enclave is `IMAGE_ENCLAVE_POLICY_DEBUGGABLE` — a debugger attached to the **enclave image**
  can read enclave-private memory. This is for development; **not** a production configuration.
- This is a **proof of concept**, not hardened: single-threaded, static state, minimal error
  recovery, no attestation integration.
