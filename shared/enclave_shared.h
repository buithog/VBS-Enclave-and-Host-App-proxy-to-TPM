#pragma once

//
// shared/enclave_shared.h
//
// Transport contract between the VBS Enclave (the TPM client) and the
// Host application (an untrusted, opaque TPM transport proxy).
//
// IMPORTANT — why this design (return-driven re-entrancy):
//
//   The installed VBS enclave SDK (10.0.22621.0) exposes NO synchronous
//   enclave->host call ("CallHost"). vertdll.lib only imports CallEnclave,
//   TerminateEnclave and the attestation/seal APIs. A synchronous callback
//   therefore cannot link. Instead the host and enclave cooperate via a
//   simple pull loop:
//
//       host:  while (info.Action == ACTION_SUBMIT) {
//                  CallEnclave(CallEnclaveTest, info, TRUE, &ret);
//                  if (info.Action == ACTION_SUBMIT)
//                      Tbsip_Submit_Command(info.CommandBuffer  -> info.ResponseBuffer);
//              }
//
//       enclave (per CallEnclaveTest invocation):
//                  build the next TPM command into CommandBuffer,
//                  set Action = ACTION_SUBMIT, return;
//                  (next invocation) parse ResponseBuffer, advance.
//
//   The host only ever sees OPAQUE TPM byte buffers. It never parses a
//   payload, never derives a session key, never decrypts a response and
//   never inspects plaintext. All TPM/crypto secrets (nonceCaller, salt,
//   sessionKey, the RSA key modulus, nonces) live in ENCLAVE-PRIVATE memory
//   and never appear in this struct.
//

#include <stdint.h>

// Size of the shared opaque TPM command/response transport buffers.
// A TPM2_StartAuthSession / RSA_Decrypt with an RSA-2048 key fits well
// within 4 KiB.
#define TPM_SHARED_BUFFER_SIZE 4096

// Action codes the enclave writes to ENCLAVE_HOST_INFO::Action.
//   ACTION_INIT    (0) initial state before the first CallEnclave.
//   ACTION_SUBMIT  (1) enclave filled CommandBuffer; host must TBS-submit it,
//                      write the response into ResponseBuffer, and call again.
//   ACTION_DONE    (2) enclave finished; host stops and reads the result block.
#define ACTION_INIT   0u
#define ACTION_SUBMIT 1u
#define ACTION_DONE   2u

// Enclave-internal phase, exposed only for host-side diagnostics/logging.
// The host MUST NOT branch its security-relevant logic on this value.
#define PHASE_RESET          0u
#define PHASE_CREATE_PRIMARY 1u
#define PHASE_STARTAUTH      2u
#define PHASE_RSA_DECRYPT    3u
#define PHASE_FLUSH_KEY      4u
#define PHASE_FLUSH_SESSION  5u
#define PHASE_FINISH         6u

#pragma pack(push, 1)
typedef struct _ENCLAVE_HOST_INFO {

    // --- Control / transport state (read+written by both sides) -----------
    uint32_t Action;   // ACTION_INIT / ACTION_SUBMIT / ACTION_DONE
    uint32_t Phase;    // informational only (see PHASE_* above)

    // --- Opaque TPM command (enclave -> host -> TPM) ----------------------
    uint8_t  CommandBuffer[TPM_SHARED_BUFFER_SIZE];
    uint32_t CommandLen;

    // --- Opaque TPM response (TPM -> host -> enclave) ---------------------
    //   ResponseRc: the TPM response code extracted from the response header
    //               (TPM_RC, 0 == success). Set by the enclave from the
    //               response buffer; the host only relays raw bytes.
    uint8_t  ResponseBuffer[TPM_SHARED_BUFFER_SIZE];
    uint32_t ResponseLen;
    uint32_t ResponseRc;

    // --- Result block (enclave -> host, after ACTION_DONE) ----------------
    //   Intentionally public: the whole point of the PoC is that the enclave
    //   recovered this plaintext itself; the host is allowed to READ it here,
    //   but it was never present in any TPM transport buffer in the clear.
    uint32_t DemoSuccess;              // 1 == PoC succeeded
    char     RecoveredPlaintext[256];  // NUL-terminated recovered plaintext
    uint32_t PlaintextLen;
    char     Diagnostic[1024];         // NUL-terminated enclave log/diagnostics

} ENCLAVE_HOST_INFO;
#pragma pack(pop)

// Enclave entry-point signature (matches PENCLAVE_ROUTINE).
// Context points to an ENCLAVE_HOST_INFO in host-accessible memory.
typedef void* (*PENCLAVE_ENTRY)(void* Context);
