#pragma once

//
// host_proxy.h
//
// The Host's side of the TPM transport: a deliberately blind, untrusted
// proxy. It forwards the enclave's opaque TPM command buffer to the TPM via
// TBS (Tbsip_Submit_Command) and relays the opaque response back. It NEVER
// parses a payload, derives a key, decrypts a response, or inspects plaintext.
//

#include <windows.h>
#include <stdint.h>
#include "../shared/enclave_shared.h"

class HostTpmTransport {
public:
    HostTpmTransport();
    ~HostTpmTransport();

    // Create a TPM 2.0 TBS context.
    bool Open();
    void Close();

    // Submit info->CommandBuffer (info->CommandLen bytes) to the TPM and write
    // the opaque response into info->ResponseBuffer. Sets info->ResponseLen.
    // Returns the TBS result code (TBS_SUCCESS == 0). The host does not read
    // any byte of the buffers for any purpose other than relaying them.
    uint32_t Submit(ENCLAVE_HOST_INFO* info);

private:
    void* m_hContext; // TBS_HCONTEXT
};
