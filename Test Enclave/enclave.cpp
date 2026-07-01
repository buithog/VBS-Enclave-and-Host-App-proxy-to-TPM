//*********************************************************
//
// Copyright (c) Microsoft. All rights reserved.
// This code is licensed under the MIT License (MIT).
// THIS CODE IS PROVIDED *AS IS* WITHOUT WARRANTY OF
// ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING ANY
// IMPLIED WARRANTIES OF FITNESS FOR A PARTICULAR
// PURPOSE, MERCHANTABILITY, OR NON-INFRINGEMENT.
//
//*********************************************************

//
// enclave.cpp
//
// Code that runs INSIDE the VBS enclave: it is the TPM client. It drives the
// full PoC across multiple CallEnclave() invocations (return-driven transport;
// see shared/enclave_shared.h) and keeps every TPM/crypto secret in
// enclave-private memory.
//
// PoC: encrypt "HELLO TPM" (RSA-OAEP) to a TPM-created key, ask the TPM to
// RSA-decrypt it over an encrypting session, and recover the plaintext in the
// enclave. The host only ever relays opaque TPM byte buffers.
//

#include <winenclave.h>
#include <wchar.h>
#include <string.h>
#include <stdio.h>

#include "../shared/enclave_shared.h"
#include "tpm2_defs.h"
#include "tpm_marshal.h"
#include "tpm_crypto.h"
#include "tpm_session.h"

// =====================================================================
//  VBS enclave configuration (debuggable — DO NOT SHIP TO PRODUCTION)
// =====================================================================
extern "C" const IMAGE_ENCLAVE_CONFIG __enclave_config = {
    sizeof(IMAGE_ENCLAVE_CONFIG),
    IMAGE_ENCLAVE_MINIMUM_CONFIG_SIZE,
    IMAGE_ENCLAVE_POLICY_DEBUGGABLE,
    0, 0, 0,
    { 0xFE, 0xFE },    // family id
    { 0x01, 0x01 },    // image id
    0,                 // version
    0,                 // SVN
    0x10000000,        // size
    16,                // number of threads
    IMAGE_ENCLAVE_FLAG_PRIMARY_IMAGE
};

// =====================================================================
//  Enclave-private state (NOT visible to the host)
// =====================================================================
namespace {

struct DemoState {
    uint32_t   step;          // 0..6 state-machine step (see RunStep)
    TpmSession session;
    uint32_t   keyHandle;
    uint8_t    keyModulus[MAX_RSA_KEY_BYTES];
    uint32_t   keyModulusLen;
    uint8_t    keyName[2 + TPM_SHA256_DIGEST_SIZE];
    uint32_t   keyNameLen;
    uint8_t    blob[MAX_RSA_KEY_BYTES];
    uint32_t   blobLen;
};

DemoState g_state;

void Log(ENCLAVE_HOST_INFO* info, const char* msg)
{
    if (info) {
        // NUL-terminated, truncated to the diagnostic buffer.
        size_t n = 0;
        while (n + 1 < sizeof(info->Diagnostic) && msg[n]) { info->Diagnostic[n] = msg[n]; n++; }
        info->Diagnostic[n] = 0;
    }
}

// Read the TPM responseCode (UINT32 BE at offset 6: after tag(2)+responseSize(4)).
uint32_t ReadRespRc(const ENCLAVE_HOST_INFO* info)
{
    if (!info || info->ResponseLen < 10) return 0xFFFFFFFFu;
    const uint8_t* b = info->ResponseBuffer;
    return ((uint32_t)b[6] << 24) | ((uint32_t)b[7] << 16) | ((uint32_t)b[8] << 8) | b[9];
}

// Write "<prefix> <hex bytes...>" into the diagnostic buffer (for response dumps).
void LogHex(ENCLAVE_HOST_INFO* info, const char* prefix, const uint8_t* data, uint32_t n)
{
    static const char hx[] = "0123456789ABCDEF";
    char* d = info->Diagnostic;
    uint32_t cap = (uint32_t)sizeof(info->Diagnostic), o = 0;
    while (o + 1 < cap && *prefix) d[o++] = *prefix++;
    if (o + 1 < cap) d[o++] = ' ';
    for (uint32_t i = 0; i < n && o + 3 < cap; ++i) {
        d[o++] = hx[(data[i] >> 4) & 0xF];
        d[o++] = hx[data[i] & 0xF];
        d[o++] = ' ';
    }
    d[o < cap ? o : cap - 1] = 0;
}

// Stage a command into the host-visible transport buffer and request submission.
void RequestSubmit(ENCLAVE_HOST_INFO* info, const uint8_t* cmd, uint32_t len)
{
    if (len > TPM_SHARED_BUFFER_SIZE) { info->Action = ACTION_DONE; return; }
    memcpy(info->CommandBuffer, cmd, len);
    info->CommandLen = len;
    info->Action = ACTION_SUBMIT;
}

} // namespace

// =====================================================================
//  One state-machine step per CallEnclaveTest invocation
// =====================================================================
static void RunStep(ENCLAVE_HOST_INFO* info)
{
    DemoState& st = g_state;

    switch (st.step) {

    // ---- Step 0: build TPM2_CreatePrimary -----------------------------
    case 0: {
        info->Phase = PHASE_CREATE_PRIMARY;
        uint8_t cmd[TPM_SHARED_BUFFER_SIZE];
        uint32_t len = 0;
        if (!tpmm::BuildCreatePrimary(cmd, sizeof(cmd), &len)) {
            Log(info, "build CreatePrimary failed"); info->DemoSuccess = 0; info->Action = ACTION_DONE; return;
        }
        RequestSubmit(info, cmd, len);
        st.step = 1;
        return;
    }

    // ---- Step 1: parse CreatePrimary, build StartAuthSession -----------
    case 1: {
        info->Phase = PHASE_STARTAUTH;
        tpmm::CreatePrimaryResult r;
        if (!tpmm::ParseCreatePrimary(info->ResponseBuffer, info->ResponseLen, &r)) {
            Log(info, "parse CreatePrimary failed"); info->DemoSuccess = 0; info->Action = ACTION_DONE; return;
        }
        info->ResponseRc = r.rc;
        if (r.rc != TPM_RC_SUCCESS) { Log(info, "CreatePrimary rc!=0"); info->DemoSuccess = 0; info->Action = ACTION_DONE; return; }
        st.keyHandle    = r.handle;
        st.keyModulusLen = r.modulusLen;
        memcpy(st.keyModulus, r.modulus, r.modulusLen);
        st.keyNameLen = r.nameLen;
        memcpy(st.keyName, r.name, r.nameLen);

        uint8_t cmd[TPM_SHARED_BUFFER_SIZE];
        uint32_t len = 0;
        if (!SessionBuildStartAuth(&st.session, st.keyHandle,
                                   st.keyModulus, st.keyModulusLen,
                                   cmd, sizeof(cmd), &len)) {
            Log(info, "build StartAuthSession failed"); info->DemoSuccess = 0; info->Action = ACTION_DONE; return;
        }
        RequestSubmit(info, cmd, len);
        st.step = 2;
        return;
    }

    // ---- Step 2: parse StartAuthSession, build RSA_Decrypt -------------
    case 2: {
        info->Phase = PHASE_RSA_DECRYPT;
        info->ResponseRc = ReadRespRc(info);
        if (!SessionFinishStartAuth(&st.session, info->ResponseBuffer, info->ResponseLen)) {
            // rc 0x80280400 = TBS TPM_E_COMMAND_BLOCKED. Dump the COMMAND bytes so we
            // can verify the StartAuthSession structure (rule out malformation vs a
            // genuine TBS policy block).
            LogHex(info, "StartAuth CMD bytes:", info->CommandBuffer,
                   info->CommandLen < 80 ? info->CommandLen : 80);
            info->DemoSuccess = 0; info->Action = ACTION_DONE; return;
        }

        // Encrypt the PoC plaintext to the TPM key (RSA-OAEP, empty label).
        static const char kPlain[] = "HELLO TPM";
        uint32_t plainLen = (uint32_t)(sizeof(kPlain) - 1);
        if (!tpmc::RsaOaepEncrypt(st.keyModulus, st.keyModulusLen,
                                  "", 0,
                                  kPlain, plainLen,
                                  st.blob, sizeof(st.blob), &st.blobLen)) {
            Log(info, "OAEP encrypt of plaintext failed"); info->DemoSuccess = 0; info->Action = ACTION_DONE; return;
        }

        uint8_t cmd[TPM_SHARED_BUFFER_SIZE];
        uint32_t len = 0;
        if (!SessionBuildRsaDecrypt(&st.session, st.keyHandle,
                                    st.keyName, st.keyNameLen,
                                    st.blob, st.blobLen,
                                    cmd, sizeof(cmd), &len)) {
            Log(info, "build RSA_Decrypt failed"); info->DemoSuccess = 0; info->Action = ACTION_DONE; return;
        }
        RequestSubmit(info, cmd, len);
        st.step = 3;
        return;
    }

    // ---- Step 3: parse RSA_Decrypt, recover plaintext, flush key -------
    case 3: {
        info->ResponseRc = ReadRespRc(info);
        uint8_t plain[MAX_RSA_KEY_BYTES];
        uint32_t plainLen = 0;
        if (!SessionFinishRsaDecrypt(&st.session, info->ResponseBuffer, info->ResponseLen,
                                     plain, sizeof(plain), &plainLen)) {
            LogHex(info, "RSA_Decrypt fail (rc shown on 'last TPM rc'):", info->ResponseBuffer,
                   info->ResponseLen < 48 ? info->ResponseLen : 48);
            info->DemoSuccess = 0; info->Action = ACTION_DONE; return;
        }
        // Publish the recovered plaintext (host may READ it here, but it was
        // never present in any transport buffer in the clear).
        uint32_t n = plainLen < sizeof(info->RecoveredPlaintext) - 1 ? plainLen : (uint32_t)sizeof(info->RecoveredPlaintext) - 1;
        memcpy(info->RecoveredPlaintext, plain, n);
        info->RecoveredPlaintext[n] = 0;
        info->PlaintextLen = n;

        info->Phase = PHASE_FLUSH_KEY;
        uint8_t cmd[TPM_SHARED_BUFFER_SIZE];
        uint32_t len = 0;
        if (!tpmm::BuildFlushContext(st.keyHandle, cmd, sizeof(cmd), &len)) {
            Log(info, "build FlushContext(key) failed"); info->DemoSuccess = 0; info->Action = ACTION_DONE; return;
        }
        RequestSubmit(info, cmd, len);
        st.step = 4;
        return;
    }

    // ---- Step 4: parse flush-key rc, flush session ---------------------
    case 4: {
        info->Phase = PHASE_FLUSH_SESSION;
        TpmReader r; TpmReaderInit(&r, info->ResponseBuffer, info->ResponseLen);
        uint16_t tag; uint32_t ps;
        info->ResponseRc = TpmParseResponseHeader(&r, &tag, &ps);

        uint8_t cmd[TPM_SHARED_BUFFER_SIZE];
        uint32_t len = 0;
        if (!tpmm::BuildFlushContext(st.session.handle, cmd, sizeof(cmd), &len)) {
            Log(info, "build FlushContext(session) failed"); info->DemoSuccess = 0; info->Action = ACTION_DONE; return;
        }
        RequestSubmit(info, cmd, len);
        st.step = 5;
        return;
    }

    // ---- Step 5: parse flush-session rc, finish ------------------------
    case 5: {
        info->Phase = PHASE_FINISH;
        TpmReader r; TpmReaderInit(&r, info->ResponseBuffer, info->ResponseLen);
        uint16_t tag; uint32_t ps;
        info->ResponseRc = TpmParseResponseHeader(&r, &tag, &ps);

        info->DemoSuccess = 1;
        Log(info, "PoC complete: plaintext recovered inside the enclave");
        info->Action = ACTION_DONE;
        st.step = 6;
        return;
    }

    default:
        info->Action = ACTION_DONE;
        return;
    }
}

// =====================================================================
//  DLL entry + exported enclave routine
// =====================================================================
extern "C" BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved)
{
    UNREFERENCED_PARAMETER(hInst);
    UNREFERENCED_PARAMETER(reserved);
    if (reason == DLL_PROCESS_ATTACH) {
        memset(&g_state, 0, sizeof(g_state));
    }
    return TRUE;
}

// Exported enclave entry (matches PENCLAVE_ROUTINE / vbsenclave.def).
// Context = pointer to an ENCLAVE_HOST_INFO in host memory. The host calls
// this repeatedly; each call advances the state machine by one TPM round-trip.
extern "C" void* CALLBACK CallEnclaveTest(void* Context)
{
    ENCLAVE_HOST_INFO* info = reinterpret_cast<ENCLAVE_HOST_INFO*>(Context);
    if (!info) return nullptr;

    if (info->Action == ACTION_INIT) {
        memset(&g_state, 0, sizeof(g_state));
    }
    RunStep(info);
    return (void*)(uintptr_t)info->Action;
}
