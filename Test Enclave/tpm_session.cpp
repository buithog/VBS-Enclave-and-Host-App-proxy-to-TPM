//
// tpm_session.cpp — HMAC/encrypting TPM session (enclave side).
//
#include <winenclave.h>
#include <string.h>

#include "tpm_session.h"
#include "tpm_marshal.h"
#include "tpm_crypto.h"

// =====================================================================
//  Small local helpers
// =====================================================================
static void PutTpm2B(TpmWriter* w, const uint8_t* data, uint16_t len)
{
    TpmPut16(w, len);
    if (len) TpmPutBytes(w, data, len);
}

// AES key for parameter crypto = first 16 bytes of the session key.
static const uint8_t* SessionAesKey(const TpmSession* s) { return s->sessionKey; }
// IV = first 16 bytes of a (32-byte) nonce.
static const uint8_t* IvFromNonce(const uint8_t* nonce) { return nonce; }

// TPM HMAC authorization value (Part 1, 19.6.13):
//   HMAC(sessionKey, cpHash || nonceCaller(2B) || nonceTPM(2B) || attributes)
static void ComputeAuthHmac(const TpmSession* s,
                            const uint8_t cpHash[TPM_SHA256_DIGEST_SIZE],
                            uint8_t attributes,
                            uint8_t out32[TPM_SHA256_DIGEST_SIZE])
{
    // Build nonceCaller/nonceTPM in their TPM2B (size-prefixed) form.
    uint8_t nc2b[2 + TPM_NONCE_SIZE_BYTES];
    uint8_t nt2b[2 + TPM_NONCE_SIZE_BYTES];
    nc2b[0] = 0; nc2b[1] = (uint8_t)TPM_NONCE_SIZE_BYTES;
    nt2b[0] = 0; nt2b[1] = (uint8_t)TPM_NONCE_SIZE_BYTES;
    memcpy(nc2b + 2, s->nonceCaller, TPM_NONCE_SIZE_BYTES);
    memcpy(nt2b + 2, s->nonceTPM, TPM_NONCE_SIZE_BYTES);

    const uint8_t* parts[4] = { cpHash, nc2b, nt2b, &attributes };
    const uint32_t lens[4]  = { TPM_SHA256_DIGEST_SIZE,
                                (uint32_t)sizeof(nc2b),
                                (uint32_t)sizeof(nt2b),
                                1 };
    tpmc::HmacSha256Parts(s->sessionKey, s->sessionKeyLen,
                          parts, lens, 4, out32);
}

// =====================================================================
//  StartAuthSession
// =====================================================================
bool SessionBuildStartAuth(TpmSession* s,
                           uint32_t tpmKeyHandle,
                           const uint8_t* keyModulus, uint32_t modLen,
                           uint8_t* outCmd, uint32_t cap, uint32_t* outLen)
{
    s->active = false;

    // Fresh nonceCaller + salt, generated in the enclave.
    s->nonceCallerLen = TPM_NONCE_SIZE_BYTES;
    tpmc::Random(s->nonceCaller, s->nonceCallerLen);
    tpmc::Random(s->salt, TPM_SALT_SIZE_BYTES);

    // RSA-OAEP-wrap the salt to the created key's modulus.
    // Label "SECRET" (TPM 2.0 Part 1, "RSA Encryption of Salt").
    uint8_t encSalt[MAX_RSA_KEY_BYTES];
    uint32_t encSaltLen = 0;
    static const char kLabel[] = TPM_SALT_OAEP_LABEL; // "SECRET"
    if (!tpmc::RsaOaepEncrypt(keyModulus, modLen,
                              kLabel, (uint32_t)(sizeof(kLabel) - 1),
                              s->salt, TPM_SALT_SIZE_BYTES,
                              encSalt, sizeof(encSalt), &encSaltLen))
        return false;

    TpmWriter w;
    TpmWriterInit(&w, outCmd, cap);
    TpmPut16(&w, 0);                          // tag (patched)
    TpmPut32(&w, 0);                          // commandSize (patched)
    TpmPut32(&w, TPM_CC_StartAuthSession);
    TpmPut32(&w, tpmKeyHandle);               // handle: tpmKey

    // Auth for tpmKey: PW session, empty password (9 bytes).
    TpmPut32(&w, 9);
    TpmPut32(&w, TPM_RH_PW);
    TpmPut16(&w, 0);                          // nonceCaller.size = 0
    TpmPut8 (&w, 0x00);                       // attributes
    TpmPut16(&w, 0);                          // hmac.size = 0

    // Parameters.
    TpmPut32(&w, TPM_RH_NULL);                // bind = NULL (unbound session)
    PutTpm2B(&w, s->nonceCaller, (uint16_t)s->nonceCallerLen); // nonceCaller
    PutTpm2B(&w, encSalt, (uint16_t)encSaltLen);               // encryptedSalt
    TpmPut8 (&w, TPM_SE_HMAC);                // sessionType = HMAC
    // symmetric = AES-128-CFB: alg=AES(0x0006), keyBits=128(0x0080), mode=CFB(0x0043)
    TpmPut16(&w, TPM_ALG_AES);
    TpmPut16(&w, 128);
    TpmPut16(&w, TPM_ALG_CFB);
    TpmPut16(&w, TPM_ALG_SHA256);             // authHash

    if (!w.ok) return false;
    TpmFinalizeCommand(&w, TPM_ST_SESSIONS);
    *outLen = w.len;
    return w.ok;
}

bool SessionFinishStartAuth(TpmSession* s, const uint8_t* resp, uint32_t respLen)
{
    TpmReader r;
    TpmReaderInit(&r, resp, respLen);
    uint16_t tag; uint32_t paramSize;
    uint32_t rc = TpmParseResponseHeader(&r, &tag, &paramSize);
    if (rc != TPM_RC_SUCCESS) return false;

    s->handle = TpmGet32(&r);                 // sessionHandle
    if (tag == TPM_ST_SESSIONS) (void)TpmGet32(&r); // parameterSize

    // nonceTPM (TPM2B).
    uint16_t ntLen = TpmGet2B(&r, s->nonceTPM, sizeof(s->nonceTPM));
    if (!r.ok || ntLen == 0) return false;
    s->nonceTPMLen = ntLen;

    // sessionKey = KDFa(SHA256, salt, "ATH", nonceTPM, nonceCaller, 384 bits).
    //   contextU = nonceTPM, contextV = nonceCaller (TPM 2.0 Part 1, eq. 18/21).
    s->sessionKeyLen = TPM_AES_128_KEY_BYTES + TPM_SHA256_DIGEST_SIZE; // 48
    tpmc::KDFa(s->salt, TPM_SALT_SIZE_BYTES,
               "ATH", 3,
               s->nonceTPM, s->nonceTPMLen,
               s->nonceCaller, s->nonceCallerLen,
               s->sessionKeyLen * 8,
               s->sessionKey);
    s->active = true;
    return true;
}

// =====================================================================
//  RSA_Decrypt (HMAC session + parameter encryption)
// =====================================================================
bool SessionBuildRsaDecrypt(TpmSession* s,
                            uint32_t keyHandle,
                            const uint8_t* keyName, uint32_t keyNameLen,
                            const uint8_t* blob, uint32_t blobLen,
                            uint8_t* outCmd, uint32_t cap, uint32_t* outLen)
{
    if (!s->active || blobLen > 0xFFFF) return false;

    // Roll the caller nonce for this command.
    s->nonceCallerLen = TPM_NONCE_SIZE_BYTES;
    tpmc::Random(s->nonceCaller, s->nonceCallerLen);

    // ---- Build the command into outCmd, recording key offsets. ----------
    TpmWriter w;
    TpmWriterInit(&w, outCmd, cap);

    uint32_t authSizeOff = 0, hmacValOff = 0, msgValOff = 0;

    TpmPut16(&w, 0);                          // tag
    TpmPut32(&w, 0);                          // commandSize
    TpmPut32(&w, TPM_CC_RSA_Decrypt);
    TpmPut32(&w, keyHandle);                  // handle

    authSizeOff = w.len;
    TpmPut32(&w, 0);                          // authorizationSize (patched)

    // Authorization block (TPMS_AUTH_COMMAND).
    TpmPut32(&w, s->handle);                  // sessionHandle
    PutTpm2B(&w, s->nonceCaller, (uint16_t)s->nonceCallerLen); // nonceCaller
    TpmPut8 (&w, TPMA_SESSION_CONTINUESESSION | TPMA_SESSION_DECRYPT | TPMA_SESSION_ENCRYPT); // 0x61
    hmacValOff = w.len;
    TpmPut16(&w, TPM_SHA256_DIGEST_SIZE);     // hmac.size
    uint32_t hmacPlace = w.len;
    for (int i = 0; i < TPM_SHA256_DIGEST_SIZE; ++i) TpmPut8(&w, 0); // placeholder

    uint32_t authStart = authSizeOff + 4;
    uint32_t authEnd   = w.len;
    uint32_t authSize  = authEnd - authStart;

    // Parameters (plaintext form, used for cpHash):
    //   inScheme (OAEP + SHA256) + message(2B) + label(2B empty)
    uint32_t paramsStart = w.len;
    TpmPut16(&w, TPM_ALG_OAEP);               // inScheme selector
    TpmPut16(&w, TPM_ALG_SHA256);             // inScheme hashAlg
    TpmPut16(&w, (uint16_t)blobLen);          // message.size
    msgValOff = w.len;
    TpmPutBytes(&w, blob, blobLen);           // message.value (plaintext, encrypted later)
    TpmPut16(&w, 0);                          // label.size = 0
    uint32_t paramsEnd = w.len;

    if (!w.ok) return false;

    // Patch authorizationSize.
    outCmd[authSizeOff + 0] = (uint8_t)(authSize >> 24);
    outCmd[authSizeOff + 1] = (uint8_t)(authSize >> 16);
    outCmd[authSizeOff + 2] = (uint8_t)(authSize >> 8);
    outCmd[authSizeOff + 3] = (uint8_t)(authSize & 0xFF);

    // ---- cpHash = SHA256(cc || Name(key) || inScheme || message(plain) || label)
    tpmc::Sha256Hash h;
    uint32_t cc = TPM_CC_RSA_Decrypt;
    uint8_t ccBe[4] = { (uint8_t)(cc>>24),(uint8_t)(cc>>16),(uint8_t)(cc>>8),(uint8_t)(cc&0xFF) };
    h.Update(ccBe, 4);
    h.Update(keyName, keyNameLen);
    h.Update(outCmd + paramsStart, paramsEnd - paramsStart); // inScheme+message+label (plaintext)
    uint8_t cpHash[TPM_SHA256_DIGEST_SIZE];
    h.Finish(cpHash);

    // ---- HMAC authorization ----
    uint8_t authHmac[TPM_SHA256_DIGEST_SIZE];
    ComputeAuthHmac(s, cpHash,
                    TPMA_SESSION_CONTINUESESSION | TPMA_SESSION_DECRYPT | TPMA_SESSION_ENCRYPT,
                    authHmac);
    memcpy(outCmd + hmacPlace, authHmac, TPM_SHA256_DIGEST_SIZE);

    // ---- Finalize (patch tag + commandSize) ----
    TpmFinalizeCommand(&w, TPM_ST_SESSIONS);

    // ---- Parameter-encrypt the message value in place (AES-128-CFB, IV=nonceTPM).
    if (!tpmc::Aes128CfbEncrypt(SessionAesKey(s), IvFromNonce(s->nonceTPM),
                                outCmd + msgValOff, blobLen, outCmd + msgValOff))
        return false;

    *outLen = w.len;
    return true;
}

bool SessionFinishRsaDecrypt(TpmSession* s,
                             const uint8_t* resp, uint32_t respLen,
                             uint8_t* plainOut, uint32_t cap, uint32_t* plainLen)
{
    *plainLen = 0;
    TpmReader r;
    TpmReaderInit(&r, resp, respLen);
    uint16_t tag; uint32_t paramSize;
    uint32_t rc = TpmParseResponseHeader(&r, &tag, &paramSize);
    if (rc != TPM_RC_SUCCESS) return false;

    // RSA_Decrypt returns no handle. parameterSize follows the header.
    uint32_t pSize = TpmGet32(&r);
    if (!r.ok || pSize < 2) return false;

    // Response parameter: message (TPM2B_PUBLIC_KEY_RSA), value encrypted.
    uint16_t msgSize = TpmGet16(&r);
    uint32_t msgValOff = r.pos;
    if (!r.ok || msgSize > pSize - 2) return false;

    // Decrypt the message value in place (copy first to a scratch buffer).
    uint8_t scratch[MAX_RSA_KEY_BYTES];
    if (msgSize > sizeof(scratch)) return false;
    memcpy(scratch, resp + msgValOff, msgSize);
    if (!tpmc::Aes128CfbDecrypt(SessionAesKey(s), IvFromNonce(s->nonceCaller),
                                scratch, msgSize, scratch))
        return false;

    // The decrypted value IS the recovered plaintext (OAEP-stripped by TPM).
    if (msgSize > cap) return false;
    memcpy(plainOut, scratch, msgSize);
    *plainLen = msgSize;

    // Roll the TPM nonce from the response auth block (best-effort).
    uint32_t authOff = msgValOff + msgSize;
    if (authOff + 2 <= respLen) {
        TpmReader ar; TpmReaderInit(&ar, resp + authOff, respLen - authOff);
        uint16_t ntLen = TpmGet2B(&ar, s->nonceTPM, sizeof(s->nonceTPM));
        if (ar.ok && ntLen) s->nonceTPMLen = ntLen;
    }
    return true;
}
