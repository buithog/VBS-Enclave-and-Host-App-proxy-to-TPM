//
// tpm_marshal.cpp — manual TPM 2.0 serialization (enclave side).
//
#include <winenclave.h>
#include <string.h>

#include "tpm_marshal.h"
#include "tpm_crypto.h"

// =====================================================================
//  Writer
// =====================================================================
void TpmWriterInit(TpmWriter* w, uint8_t* buf, uint32_t cap)
{
    w->buf = buf; w->cap = cap; w->len = 0; w->ok = true;
}
void TpmPut8(TpmWriter* w, uint8_t v)
{
    if (w->len + 1 > w->cap) { w->ok = false; return; }
    w->buf[w->len++] = v;
}
void TpmPut16(TpmWriter* w, uint16_t v)
{
    TpmPut8(w, (uint8_t)(v >> 8));
    TpmPut8(w, (uint8_t)(v & 0xFF));
}
void TpmPut32(TpmWriter* w, uint32_t v)
{
    TpmPut8(w, (uint8_t)(v >> 24));
    TpmPut8(w, (uint8_t)(v >> 16));
    TpmPut8(w, (uint8_t)(v >> 8));
    TpmPut8(w, (uint8_t)(v & 0xFF));
}
void TpmPutBytes(TpmWriter* w, const void* data, uint32_t len)
{
    if (!w->ok) return;
    if (w->len + len > w->cap) { w->ok = false; return; }
    if (len) memcpy(w->buf + w->len, data, len);
    w->len += len;
}
void TpmPut2B(TpmWriter* w, const void* data, uint16_t len)
{
    TpmPut16(w, len);
    if (len) TpmPutBytes(w, data, len);
}

// =====================================================================
//  Reader
// =====================================================================
void TpmReaderInit(TpmReader* r, const uint8_t* buf, uint32_t len)
{
    r->buf = buf; r->len = len; r->pos = 0; r->ok = true;
}
uint8_t TpmGet8(TpmReader* r)
{
    if (r->pos + 1 > r->len) { r->ok = false; return 0; }
    return r->buf[r->pos++];
}
uint16_t TpmGet16(TpmReader* r)
{
    uint16_t hi = TpmGet8(r);
    uint16_t lo = TpmGet8(r);
    return (uint16_t)((hi << 8) | lo);
}
uint32_t TpmGet32(TpmReader* r)
{
    uint32_t b0 = TpmGet8(r), b1 = TpmGet8(r), b2 = TpmGet8(r), b3 = TpmGet8(r);
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
}
uint16_t TpmGet2B(TpmReader* r, uint8_t* out, uint16_t outCap)
{
    uint16_t sz = TpmGet16(r);
    if (sz > outCap) { r->pos += sz; r->ok = false; return sz; }
    if (sz) { memcpy(out, r->buf + r->pos, sz); r->pos += sz; }
    return sz;
}

// =====================================================================
//  Header helpers
// =====================================================================
void TpmFinalizeCommand(TpmWriter* w, uint16_t tag)
{
    if (!w->ok) return;
    // tag (offset 0) and commandSize (offset 2), big-endian.
    w->buf[0] = (uint8_t)(tag >> 8);
    w->buf[1] = (uint8_t)(tag & 0xFF);
    uint32_t sz = w->len;
    w->buf[2] = (uint8_t)(sz >> 24);
    w->buf[3] = (uint8_t)(sz >> 16);
    w->buf[4] = (uint8_t)(sz >> 8);
    w->buf[5] = (uint8_t)(sz & 0xFF);
}

uint32_t TpmParseResponseHeader(TpmReader* r, uint16_t* tagOut, uint32_t* paramSizeOut)
{
    *paramSizeOut = 0;
    *tagOut = TpmGet16(r);
    (void)TpmGet32(r);          // responseSize (== buffer length; ignored)
    uint32_t rc = TpmGet32(r);  // responseCode
    if (*tagOut == TPM_ST_SESSIONS) {
        // Sessions responses carry parameterSize AFTER the handles. The caller
        // reads any returned handles first, THEN calls... but the wire order is
        // tag/size/rc/[handles]/parameterSize. For commands with no returned
        // handle (e.g. StartAuthSession has a returned handle, RSA_Decrypt has
        // none), the position differs. We expose parameterSize only as a
        // best-effort: callers that need it parse handles themselves.
        // NOTE: handled by the specific parsers below; we do not consume it here.
    }
    return rc;
}

// =====================================================================
//  CreatePrimary (build + parse)
// =====================================================================
namespace tpmm {

// Fixed TPMT_PUBLIC body for an unrestricted RSA-2048 decryption key.
//   type=RSA; nameAlg=SHA256; attrs=decrypt|fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth;
//   authPolicy empty; symmetric=NULL; scheme=NULL; keyBits=2048; exponent=0(=65537);
//   unique (modulus) empty in the COMMAND (TPM generates it).
// NOTE: TPMT_PUBLIC starts with the `type` selector (TPMI_ALG_PUBLIC); omitting it
// makes the TPM read nameAlg as the type and reject with TPM_RC_TYPE.
static const uint8_t kRsaPublicBody[22] = {
    0x00, 0x01,                               // type = TPM_ALG_RSA
    0x00, 0x0B,                               // nameAlg = SHA256
    0x00, 0x02, 0x00, 0x72,                   // objectAttributes = 0x00020072
    0x00, 0x00,                               // authPolicy.size = 0
    0x00, 0x10,                               // symmetric.algorithm = NULL
    0x00, 0x10,                               // scheme = NULL
    0x08, 0x00,                               // keyBits = 2048
    0x00, 0x00, 0x00, 0x00,                   // exponent = 0 (=> 65537)
    0x00, 0x00,                               // unique.size = 0
};

bool BuildCreatePrimary(uint8_t* outCommand, uint32_t cap, uint32_t* outLen)
{
    TpmWriter w;
    TpmWriterInit(&w, outCommand, cap);

    TpmPut16(&w, 0);                 // tag (patched)
    TpmPut32(&w, 0);                 // commandSize (patched)
    TpmPut32(&w, TPM_CC_CreatePrimary);
    TpmPut32(&w, TPM_RH_OWNER);      // primaryHandle

    // Authorization area: one PW session (empty password) for the owner.
    TpmPut32(&w, 9);                 // authorizationSize = 4+2+1+2
    TpmPut32(&w, TPM_RH_PW);         // sessionHandle = PW
    TpmPut16(&w, 0);                 // nonceCaller.size = 0
    TpmPut8 (&w, 0x00);              // attributes (no continueSession)
    TpmPut16(&w, 0);                 // hmac.size = 0 (empty password)

    // inSensitive (TPM2B_SENSITIVE_CREATE): userAuth empty, data empty.
    TpmPut16(&w, 4);                 // inSensitive.size = 2+2
    TpmPut16(&w, 0);                 // userAuth.size = 0
    TpmPut16(&w, 0);                 // data.size = 0

    // inPublic (TPM2B_PUBLIC): size prefix + fixed body.
    TpmPut16(&w, sizeof(kRsaPublicBody));
    TpmPutBytes(&w, kRsaPublicBody, sizeof(kRsaPublicBody));

    // outsideInfo (TPM2B_DATA) empty.
    TpmPut16(&w, 0);
    // creationPCR (TPML_PCR_SELECTION): count = 0.
    TpmPut32(&w, 0);

    if (!w.ok) return false;
    TpmFinalizeCommand(&w, TPM_ST_SESSIONS);
    *outLen = w.len;
    return w.ok;
}

bool ParseCreatePrimary(const uint8_t* resp, uint32_t respLen, CreatePrimaryResult* out)
{
    memset(out, 0, sizeof(*out));
    TpmReader r;
    TpmReaderInit(&r, resp, respLen);

    uint16_t tag; uint32_t paramSize;
    out->rc = TpmParseResponseHeader(&r, &tag, &paramSize);
    if (out->rc != TPM_RC_SUCCESS) return true; // rc preserved for diagnostics

    out->handle = TpmGet32(&r);                 // returned object handle

    // For TPM_ST_SESSIONS, parameterSize follows the handle.
    uint32_t pSize = (tag == TPM_ST_SESSIONS) ? TpmGet32(&r) : 0;

    // outPublic (TPM2B_PUBLIC) begins here.
    uint32_t bodyStart = r.pos;
    uint16_t pubSize = TpmGet16(&r);            // outPublic.size
    if (pubSize < 22 || !r.ok) return false;

    const uint8_t* body = resp + r.pos;         // TPMT_PUBLIC bytes
    // body[0..1] = type (RSA); nameAlg follows at body[2..3].
    uint16_t nameAlg = (uint16_t)((body[2] << 8) | body[3]);

    // Walk to the modulus inside TPMS_RSA_PARMS / unique:
    //   type(2) + nameAlg(2) + attrs(4) + authPolicy(2B) +
    //   symmetric(2=NULL) + scheme(2=NULL) + keyBits(2) + exponent(4) + unique.size(2)
    uint32_t o = 2 + 2 + 4 + 2;                  // type+nameAlg+attrs+authPolicy(empty)
    o += 2 + 2 + 2 + 4;                          // symmetric+scheme+keyBits+exponent
    if (o + 2 > pubSize) return false;
    uint16_t modLen = (uint16_t)((body[o] << 8) | body[o + 1]);
    o += 2;
    if (modLen > MAX_RSA_KEY_BYTES || o + modLen > pubSize) return false;
    memcpy(out->modulus, body + o, modLen);
    out->modulusLen = modLen;

    // Name = nameAlg(2, BE) || H_nameAlg(TPMT_PUBLIC body).
    out->name[0] = (uint8_t)(nameAlg >> 8);
    out->name[1] = (uint8_t)(nameAlg & 0xFF);
    tpmc::Sha256(body, pubSize, out->name + 2);
    out->nameLen = 2 + TPM_SHA256_DIGEST_SIZE;

    (void)pSize; (void)paramSize; (void)bodyStart;
    return true;
}

// =====================================================================
//  FlushContext
// =====================================================================
bool BuildFlushContext(uint32_t handle, uint8_t* outCommand, uint32_t cap, uint32_t* outLen)
{
    TpmWriter w;
    TpmWriterInit(&w, outCommand, cap);
    TpmPut16(&w, 0);
    TpmPut32(&w, 0);
    TpmPut32(&w, TPM_CC_FlushContext);
    TpmPut32(&w, handle);             // flush handle (no authorization)
    if (!w.ok) return false;
    TpmFinalizeCommand(&w, TPM_ST_NO_SESSIONS);
    *outLen = w.len;
    return w.ok;
}

} // namespace tpmm
