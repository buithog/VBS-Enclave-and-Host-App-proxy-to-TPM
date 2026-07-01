# TPM interop verification & debugging

The code is **compile-verified only**. TPM 2.0 wire serialization is unforgiving — a single
wrong byte fails the command silently. This page lists the exact points to confirm against a real
TPM or simulator, where each lives in the code, and how to debug.

## 0. Test against a TPM 2.0 simulator first

Iterating against a physical TPM is slow and risks DA lockout. Use a simulator:

- **Microsoft TPM 2.0 Simulator** (ships with the Windows SDK / HLK), or
- **IBM TPM 2.0 TCG simulator**.

Route the host's TBS traffic to the simulator, or point `HostTpmTransport` at a simulator socket
temporarily. Capture the raw command/response hex and diff against a known-good tool
(`tpm2-tools` / `tpm2-tss`, or `TSS.Net`) doing the same operation.

A useful oracle: run the **same** sequence with `tpm2-tools` and hex-dump its buffers, then
compare byte-for-byte with what the enclave produces.

```
tpm2_createprimary -C o -G rsa2048 -g sha256 …     # reference CreatePrimary
tpm2_startauthsession --tpm2-key-context … --session …
tpm2_rsaencrypt / tpm2_rsadecrypt …
```

## 1. TPM constants — VERIFIED

Cross-checked against `tpm2-tss` `tss2_tpm2_types.h`. These are correct:

| Constant | Value | Where |
|----------|-------|-------|
| `TPM_CC_StartAuthSession` | `0x00000147` | `tpm2_defs.h` |
| `TPM_CC_CreatePrimary` | `0x00000131` | `tpm2_defs.h` |
| `TPM_CC_RSA_Decrypt` | `0x00000159` | `tpm2_defs.h` |
| `TPM_CC_FlushContext` | `0x00000165` | `tpm2_defs.h` |
| `TPM_ALG_*` (RSA, SHA256, AES, CFB, OAEP, NULL, …) | see file | `tpm2_defs.h` |
| `TPM_RH_OWNER / NULL / PW`, `TPMA_SESSION_*`, `TPMA_OBJECT_*` | see file | `tpm2_defs.h` |

## 2. Salt OAEP label — VERIFY (highest risk)

`tpm_crypto.cpp::RsaOaepEncrypt` wraps the salt with OAEP label `"SECRET"` (Part 1,
"RSA Encryption of Salt"), passing **6 bytes** (no trailing NUL):

```cpp
static const char kLabel[] = TPM_SALT_OAEP_LABEL;   // "SECRET"
tpmc::RsaOaepEncrypt(modulus, modLen, kLabel, sizeof(kLabel)-1, salt, …);
```

`go-tpm` uses `"SECRET"` without a NUL and interoperates. **If `StartAuthSession` returns
`TPM_RC_VALUE`/`TPM_RC_HANDLE`**, the first thing to try is toggling the label length:

```cpp
// try with a trailing NUL instead:
tpmc::RsaOaepEncrypt(modulus, modLen, kLabel, sizeof(kLabel), salt, …);  // 7 bytes
```

Also confirm the **hash** for the salt OAEP matches the key's `nameAlg` (SHA-256 here). bcrypt is
told `pszAlgId = BCRYPT_SHA256_ALGORITHM`.

## 3. HMAC authorization nonce form — VERIFY

`tpm_session.cpp::ComputeAuthHmac` includes `nonceCaller` / `nonceTPM` in their **TPM2B**
(size-prefixed) form:

```cpp
HMAC(sessionKey, cpHash ‖ nonceCaller(2B) ‖ nonceTPM(2B) ‖ attributes)
```

This matches `tpm2-tss` `iesys_crypto_authHmac`. If you get `TPM_RC_BAD_AUTH` /
`TPM_RC_AUTH_FAIL` and everything else checks out, try the **raw** (no 2-byte size prefix) nonce
form as an experiment — edit `ComputeAuthHmac` to hash `nonceCaller`/`nonceTPM` bytes directly.

## 4. AES-CFB IV — VERIFY

`tpm_session.cpp`: command-param encryption uses `IV = nonceTPM[0..16]`; response-param decryption
uses `IV = nonceCaller[0..16]` (Part 1: command uses `nonceTPM`, response uses `nonceCaller`).

The IV is the **first 16 bytes** of the 32-byte SHA-256 nonce. If the TPM returns
`TPM_RC_INSUFFICIENT`/`TPM_RC_VALUE` on `RSA_Decrypt`, or the recovered plaintext is garbage,
double-check (a) which nonce feeds each direction, and (b) that bcrypt's `ChainingModeCFB` is
**CFB-128** (full-block feedback) — it is, by default.

Known-answer sanity check for the AES path: derive a fixed `sessionKey` + IV and compare
`Aes128CfbEncrypt` output against a reference (OpenSSL `EVP_aes_128_cfb128`) before trusting it.

## 5. Session key size — VERIFY

`sessionKeyLen = 48` (16 AES + 32 for HMAC). The AES key is `sessionKey[0..16]`; the **full 48
bytes** are the HMAC key (`tpm_session.h`). KDFa is asked for **384 bits**. If `RSA_Decrypt`
auth fails AND parameter decryption also fails, suspect the derived-key length / split.

`KDFa` itself: counter starts at 1, each block is
`HMAC(seed, ctr32 ‖ label ‖ 0x00 ‖ contextU ‖ contextV ‖ bits32)`, `contextU = nonceTPM`,
`contextV = nonceCaller`. Validate against a KDFa known-answer vector (e.g. the TCG KDFa test
vectors, or `tpm2-tss` `iesys_crypto_kdfa`).

## 6. `TPM2_RSA_Decrypt` inScheme — VERIFY

`tpm_session.cpp::SessionBuildRsaDecrypt` emits `inScheme = OAEP(0x0017) + hashAlg SHA256(0x000B)`
= **4 bytes** (`TPMT_RSA_DECRYPT` → `TPMS_SCHEME_HASH`). The blob is OAEP-encrypted with SHA-256
(empty label) on the enclave side, so they must agree. If the TPM reports `TPM_RC_SCHEME`, check
the 4-byte layout and that the key's own scheme is `TPM_ALG_NULL` (it is, in the template).

## 7. `CreatePrimary` template — VERIFY

`tpm_marshal.cpp::kRsaPublicBody` (fixed 20-byte `TPMT_PUBLIC`):

```
nameAlg=SHA256  attrs=0x00020072 (decrypt|fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth)
authPolicy(empty)  symmetric=NULL  scheme=NULL  keyBits=2048  exponent=0(=65537)  unique(empty)
```

If `CreatePrimary` returns `TPM_RC_ATTRIBUTES` / `TPM_RC_VALUE` / `TPM_RC_SYMMETRIC`, recheck the
attribute bits and the `symmetric=NULL`/`scheme=NULL` encoding (when an algorithm selector is
`NULL`, the trailing union arms marshal as **0 bytes**, so `TPMT_SYM_DEF(NULL)` is just the 2-byte
algorithm — see `tpm_marshal.cpp`).

The response parser (`ParseCreatePrimary`) computes the key **Name** as
`nameAlg(2) ‖ SHA256(TPMT_PUBLIC body)`. Cross-check the computed Name against the `name` field the
TPM returns at the end of the CreatePrimary response.

## 8. Parameter encryption scope — VERIFY

Only the **first TPM2B parameter** is encrypted: the RSA ciphertext `message` on the command side
(the 2-byte size prefix stays clear), and the returned `message` on the response side. `inScheme`
and `label` are not TPM2B-encryptable and stay clear. The cpHash is computed over the **plaintext**
parameters (Part 1), *before* in-place encryption (`SessionBuildRsaDecrypt` does cpHash then
encrypts — order matters).

## 9. `StartAuthSession` authorization — VERIFY

The command carries **one** PW auth block for `tpmKey` (the created key, empty password). If the
TPM rejects with `TPM_RC_AUTH_MISSING`, confirm the auth area is present and sized correctly
(`authorizationSize = 9`). Bind is `TPM_RH_NULL`; symmetric is AES-128-CFB (`0x0006 0x0080 0x0043`);
`authHash = SHA256`.

## Debugging workflow

1. **Hex-dump** every `CommandBuffer`/`ResponseBuffer` from the host loop (the host is allowed to
   *print* opaque bytes for debugging — just not to act on them). Tag each with the `Phase`.
2. Compare CreatePrimary/StartAuthSession buffers against `tpm2-tools` equivalents.
3. Once those two succeed (handle + sessionKey derived), focus on `RSA_Decrypt`.
4. If `RSA_Decrypt` returns `TPM_RC_BAD_AUTH`: recheck §3 (HMAC nonce form) and §5 (sessionKey).
5. If it succeeds but plaintext is garbage: recheck §4 (AES-CFB IV/direction) and §6.

## Reference sources

- TPM 2.0 Part 1 (Architecture): <https://trustedcomputinggroup.org/resource/tpm-library-specification/>
- *A Practical Guide to TPM 2.0* (Willis/Challener), Springer, ch. 13 (Sessions) & 17 (Decrypt/Encrypt)
- tpm2-tss type definitions & marshaling: <https://github.com/tpm2-software/tpm2-tss>
- go-tpm: <https://github.com/google/go-tpm>
