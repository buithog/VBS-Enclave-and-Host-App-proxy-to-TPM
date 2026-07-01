#pragma once

//
// tpm_marshal.h
//
// Manual TPM 2.0 command/response serialization for the four commands used
// by this PoC: TPM2_CreatePrimary, TPM2_StartAuthSession, TPM2_RSA_Decrypt
// and TPM2_FlushContext. All wire layouts follow TPM 2.0 Part 2/Part 3 and
// were cross-checked against the tpm2-tss type definitions.
//
// Because the enclave only ever creates ONE object type (an RSA-2048
// unrestricted decryption key), the TPMT_PUBLIC / TPMS_RSA_PARMS structures
// are emitted as fixed byte sequences rather than via a generic union
// marshaler. The constants driving them live in tpm2_defs.h.
//

#include <stdint.h>
#include <stdbool.h>
#include "tpm2_defs.h"

// Wire tags.
#define TPM_ST_NO_SESSIONS 0x8001u
#define TPM_ST_SESSIONS    0x8002u

#ifdef __cplusplus
extern "C" {
#endif

// -------------------------------------------------------------------
//  Byte writer (encoder)
// -------------------------------------------------------------------
typedef struct {
    uint8_t* buf;
    uint32_t cap;
    uint32_t len;
    bool     ok;
} TpmWriter;

void TpmWriterInit(TpmWriter* w, uint8_t* buf, uint32_t cap);
void TpmPut8 (TpmWriter* w, uint8_t v);
void TpmPut16(TpmWriter* w, uint16_t v);
void TpmPut32(TpmWriter* w, uint32_t v);
void TpmPutBytes(TpmWriter* w, const void* data, uint32_t len);
// Emit a TPM2B (2-byte size + bytes).
void TpmPut2B(TpmWriter* w, const void* data, uint16_t len);

// -------------------------------------------------------------------
//  Byte reader (decoder)
// -------------------------------------------------------------------
typedef struct {
    const uint8_t* buf;
    uint32_t len;
    uint32_t pos;
    bool    ok;
} TpmReader;

void  TpmReaderInit(TpmReader* r, const uint8_t* buf, uint32_t len);
uint8_t  TpmGet8 (TpmReader* r);
uint16_t TpmGet16(TpmReader* r);
uint32_t TpmGet32(TpmReader* r);
// Read a TPM2B: copies up to outCap bytes into out, returns the TPM2B size.
uint16_t TpmGet2B(TpmReader* r, uint8_t* out, uint16_t outCap);

// -------------------------------------------------------------------
//  Command response header helpers
// -------------------------------------------------------------------

// Finalize a command already written into w (from offset 0): patch the tag
// (SESSIONS or NO_SESSIONS) and the total commandSize field.
void TpmFinalizeCommand(TpmWriter* w, uint16_t tag);

// Parse the common response header: tag, responseSize, responseCode.
// Returns the responseCode; sets *paramSizeOut to parameterSize (for SESSIONS
// responses) or 0. Positions the reader just past the header fields, ready to
// read returned handles. If the response is not SESSIONS, paramSize=0 and the
// reader is left after responseCode.
uint32_t TpmParseResponseHeader(TpmReader* r, uint16_t* tagOut, uint32_t* paramSizeOut);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
// -------------------------------------------------------------------
//  Higher-level builders / parsers (C++ helpers around the writers/readers)
// -------------------------------------------------------------------
namespace tpmm {

// CreatePrimary: builds a TPM2_CreatePrimary command that creates an
// unrestricted RSA-2048 decryption key under the owner hierarchy (empty PW).
// outCommand receives the full command; *outLen is its byte length.
// Returns true on success.
bool BuildCreatePrimary(uint8_t* outCommand, uint32_t cap, uint32_t* outLen);

// Result of parsing the CreatePrimary response.
struct CreatePrimaryResult {
    uint32_t rc;
    uint32_t handle;                 // created key handle
    uint8_t  modulus[MAX_RSA_KEY_BYTES];
    uint32_t modulusLen;             // 256 for RSA-2048
    uint8_t  name[2 + TPM_SHA256_DIGEST_SIZE]; // nameAlg || H(publicArea)
    uint32_t nameLen;
};
bool ParseCreatePrimary(const uint8_t* resp, uint32_t respLen, CreatePrimaryResult* out);

// FlushContext command for a single handle (PW-free, no auth: tag NO_SESSIONS).
bool BuildFlushContext(uint32_t handle, uint8_t* outCommand, uint32_t cap, uint32_t* outLen);

} // namespace tpmm
#endif
