#pragma once

//
// tpm_session.h
//
// The HMAC/encrypting session that protects TPM command/response parameters.
//
// The session key is derived from a secret SALT (generated in the enclave and
// RSA-OAEP-wrapped to the created key's public modulus) so that the Host —
// which only ever relays the opaque transport buffers — cannot recover it.
// All members below live in enclave-private memory.
//

#include <stdint.h>
#include <stdbool.h>
#include "tpm2_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

// Enclave-private session state. The first 16 bytes of SessionKey are the
// AES-128 key; the full SessionKey is also the HMAC key.
typedef struct {
    bool     active;
    uint32_t handle;                       // sessionHandle (from StartAuthSession)

    uint8_t  nonceCaller[TPM_NONCE_SIZE_BYTES];
    uint32_t nonceCallerLen;
    uint8_t  nonceTPM[TPM_NONCE_SIZE_BYTES];
    uint32_t nonceTPMLen;

    uint8_t  salt[TPM_SALT_SIZE_BYTES];

    uint8_t  sessionKey[TPM_AES_128_KEY_BYTES + TPM_SHA256_DIGEST_SIZE];
    uint32_t sessionKeyLen;                // = 48 for AES-128 + SHA-256
} TpmSession;

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus

// Build a TPM2_StartAuthSession command. `keyModulus` is the public RSA
// modulus of the created key that will decrypt the salt (tpmKey). The salt is
// freshly generated and OAEP-wrapped (label "SECRET", SHA-256) in the enclave.
// `tpmKeyHandle` authorizes the created key (PW, empty).
bool SessionBuildStartAuth(TpmSession* s,
                           uint32_t tpmKeyHandle,
                           const uint8_t* keyModulus, uint32_t modLen,
                           uint8_t* outCmd, uint32_t cap, uint32_t* outLen);

// Parse a StartAuthSession response: store sessionHandle + nonceTPM and derive
// the session key = KDFa(SHA256, salt, "ATH", nonceTPM, nonceCaller, 384).
bool SessionFinishStartAuth(TpmSession* s, const uint8_t* resp, uint32_t respLen);

// Build a TPM2_RSA_Decrypt command authorized by the encrypting session:
//   - the input message (the OAEP-wrapped "HELLO TPM" blob) is parameter-
//     encrypted (AES-128-CFB, IV = nonceTPM) before being placed on the wire;
//   - the HMAC authorization is computed over the plaintext cpHash.
// `keyName`/`keyNameLen` is the Name of the RSA key (for the cpHash).
bool SessionBuildRsaDecrypt(TpmSession* s,
                            uint32_t keyHandle,
                            const uint8_t* keyName, uint32_t keyNameLen,
                            const uint8_t* blob, uint32_t blobLen,
                            uint8_t* outCmd, uint32_t cap, uint32_t* outLen);

// Parse a TPM2_RSA_Decrypt response: AES-CFB-decrypt the returned message
// parameter (IV = nonceCaller) and write the recovered plaintext.
bool SessionFinishRsaDecrypt(TpmSession* s,
                             const uint8_t* resp, uint32_t respLen,
                             uint8_t* plainOut, uint32_t cap, uint32_t* plainLen);

#endif
