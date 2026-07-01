//
// host_proxy.cpp — blind TBS-backed TPM transport (host side).
//
#include <windows.h>
#include <tbs.h>

#include "host_proxy.h"

#ifndef TBS_SUCCESS
#define TBS_SUCCESS 0
#endif

HostTpmTransport::HostTpmTransport() : m_hContext(nullptr) {}
HostTpmTransport::~HostTpmTransport() { Close(); }

bool HostTpmTransport::Open()
{
    TBS_CONTEXT_PARAMS2 params{};
    params.version      = TBS_CONTEXT_VERSION_TWO;
    params.includeTpm20 = 1;
    TBS_HCONTEXT h = nullptr;
    TBS_RESULT rc = Tbsi_Context_Create(
        reinterpret_cast<PCTBS_CONTEXT_PARAMS>(&params), &h);
    if (rc != TBS_SUCCESS) return false;
    m_hContext = h;
    return true;
}

void HostTpmTransport::Close()
{
    if (m_hContext) {
        Tbsip_Context_Close((TBS_HCONTEXT)m_hContext);
        m_hContext = nullptr;
    }
}

uint32_t HostTpmTransport::Submit(ENCLAVE_HOST_INFO* info)
{
    if (!m_hContext) return (uint32_t)0x80280001u; // TBS_E_INTERNAL_ERROR-ish nonzero

    UINT32 cbResult = TPM_SHARED_BUFFER_SIZE;
    TBS_RESULT rc = Tbsip_Submit_Command(
        (TBS_HCONTEXT)m_hContext,
        TBS_COMMAND_LOCALITY_ZERO,
        TBS_COMMAND_PRIORITY_NORMAL,
        info->CommandBuffer, info->CommandLen,
        info->ResponseBuffer, &cbResult);

    if (rc == TBS_SUCCESS) {
        info->ResponseLen = cbResult;
    }
    // Intentionally: do NOT inspect info->CommandBuffer or info->ResponseBuffer
    // contents, do NOT read info->ResponseRc from a parsed header (the enclave
    // does that), do NOT log payloads.
    return (uint32_t)rc;
}
