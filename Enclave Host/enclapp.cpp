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
// enclapp.cpp
//
// Host application. It:
//   1. Creates / loads / initializes a VBS enclave.
//   2. Runs the return-driven driver loop: call CallEnclaveTest, and whenever
//      the enclave asks (ACTION_SUBMIT), forward the opaque TPM command buffer
//      to the TPM via TBS (HostTpmTransport) and hand the opaque response back.
//   3. Reports the result the enclave published.
//
// The host is a pure, untrusted transport: it never parses a TPM payload,
// derives a key, decrypts a response, or inspects plaintext.
//

#include "precomp.h"   // windows.h, stdio.h, wil/resource.h, wil/result_macros.h
#include <wchar.h>

#include "../shared/enclave_shared.h"
#include "host_proxy.h"

static HRESULT RunTpmDemo()
{
    // --- Enclave lifecycle -----------------------------------------------
    if (!IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS)) {
        printf("VBS Enclave not supported on this system\n");
        return E_NOTIMPL;
    }

    constexpr ENCLAVE_CREATE_INFO_VBS CreateInfo{
        ENCLAVE_VBS_FLAG_DEBUG,
        { 0x10, 0x20, 0x30, 0x40, 0x41, 0x31, 0x21, 0x11 },
    };

    PVOID Enclave = CreateEnclave(GetCurrentProcess(), nullptr, 0x10000000, 0,
                                  ENCLAVE_TYPE_VBS, &CreateInfo,
                                  sizeof(ENCLAVE_CREATE_INFO_VBS), nullptr);
    RETURN_LAST_ERROR_IF_NULL(Enclave);

    auto cleanup = wil::scope_exit([&] {
        LOG_IF_WIN32_BOOL_FALSE(TerminateEnclave(Enclave, TRUE));
        LOG_IF_WIN32_BOOL_FALSE(DeleteEnclave(Enclave));
    });

    // Load the enclave module (suppress the critical-error dialog).
    {
        DWORD prev = GetThreadErrorMode();
        SetThreadErrorMode(prev | SEM_FAILCRITICALERRORS, nullptr);
        auto restore = wil::scope_exit([&] { SetThreadErrorMode(prev, nullptr); });
        RETURN_IF_WIN32_BOOL_FALSE(LoadEnclaveImageW(Enclave, L"vbsenclave.dll"));
    }

    ENCLAVE_INIT_INFO_VBS InitInfo{};
    InitInfo.Length = sizeof(ENCLAVE_INIT_INFO_VBS);
    InitInfo.ThreadCount = 1;
    RETURN_IF_WIN32_BOOL_FALSE(InitializeEnclave(GetCurrentProcess(), Enclave,
                                                 &InitInfo, InitInfo.Length, nullptr));

    auto Routine = reinterpret_cast<PENCLAVE_ROUTINE>(
        GetProcAddress(reinterpret_cast<HMODULE>(Enclave), "CallEnclaveTest"));
    RETURN_LAST_ERROR_IF_NULL(Routine);

    // --- Opaque TPM transport (host proxy) -------------------------------
    HostTpmTransport transport;
    if (!transport.Open()) {
        printf("Failed to open TBS context (TPM present & ready?)\n");
        return E_FAIL;
    }
    auto closeTransport = wil::scope_exit([&] { transport.Close(); });

    // --- Driver loop (return-driven) -------------------------------------
    ENCLAVE_HOST_INFO info{};
    info.Action = ACTION_INIT;

    for (;;) {
        void* out = nullptr;
        RETURN_IF_WIN32_BOOL_FALSE(CallEnclave(Routine, &info, TRUE, &out));

        if (info.Action != ACTION_SUBMIT)
            break; // ACTION_DONE (or error): enclave published the result

        // Forward the opaque buffer to the TPM and relay the opaque response.
        uint32_t tbs = transport.Submit(&info);
        if (tbs != 0) {
            printf("TBS submit failed: 0x%08X\n", tbs);
            return E_FAIL;
        }
    }

    // --- Report ----------------------------------------------------------
    printf("=============================================================\n");
    printf("TPM-over-VBS-Enclave PoC result:\n");
    printf("  success        : %s\n", info.DemoSuccess ? "YES" : "NO");
    printf("  recovered text : \"%s\" (len=%u)\n",
           info.RecoveredPlaintext, info.PlaintextLen);
    printf("  last TPM rc    : 0x%08X\n", info.ResponseRc);
    printf("  enclave diag   : %s\n", info.Diagnostic);
    printf("  Host rule      : never parsed a TPM payload or saw plaintext\n");
    printf("=============================================================\n");

    return info.DemoSuccess ? S_OK : E_FAIL;
}

int main([[maybe_unused]] int argc, [[maybe_unused]] char** argv)
{
    wil::SetResultLoggingCallback([](wil::FailureInfo const& failure) noexcept {
        wchar_t message[1024];
        wil::GetFailureLogString(message, ARRAYSIZE(message), failure);
        wprintf(L"Diagnostic message: %ls\n", message);
    });

    HRESULT hr = RunTpmDemo();
    if (hr == HRESULT_FROM_WIN32(ERROR_INVALID_IMAGE_HASH)) {
        wprintf(L"If you developer-signed the DLL, enable test signing (bcdedit /set testsigning on).\n");
    }
	Sleep(10000); // Give the user a moment to read the output before the console closes.    
    return SUCCEEDED(hr) ? EXIT_SUCCESS : EXIT_FAILURE;
}
