# Build guide

## Prerequisites

| Requirement | Detail |
|-------------|--------|
| OS | Windows 11, VBS-capable (build/run only; you can *compile* on Windows 10 too) |
| Toolchain | Visual Studio 2022 **17.9 or newer**, with the *Desktop development with C++* workload and MSVC v143 build tools |
| Windows SDK | **10.0.22621.0 or newer** — must provide `winenclave.h`, `ntenclv.h`, `tbs.h`, `bcrypt.h`, and the enclave import libs (`vertdll.lib`, `bcrypt.lib`, `ucrt_enclave`). |
| NuGet | The host project references `Microsoft.Windows.ImplementationLibrary` (WIL) 1.0.240122.1. It is already restored under `packages/`. If it is missing, VS will restore it on first open, or run `nuget restore "Enclave Sample.sln"`. |

> The repo was developed against **SDK 10.0.22621.0** (the only version installed in the dev
> environment). The original Microsoft sample README mentions `10.0.22621.3233`; the base `.0`
> build is sufficient for compilation.

## What gets built

| Project | Output | Notes |
|---------|--------|-------|
| `Test Enclave` | `x64\<Config>\vbsenclave.dll` | Runs **inside** the enclave. Links the enclave CRT (`libcmt`, `libvcruntime`, `ucrt_enclave`) + `vertdll.lib` + `bcrypt.lib`. Linker flags: `/INTEGRITYCHECK /ENCLAVE /GUARD:MIXED`. A **post-build step runs `veiid.exe`** to apply VEIID protection. |
| `Enclave Host` | `x64\<Config>\VbsEnclaveApp.exe` | C++/WIL console app. Links `onecore.lib` + `tbs.lib`. |

## Build from Visual Studio

1. `File ▸ Open ▸ Project/Solution` → `Enclave Sample.sln`.
2. Select configuration **Debug** or **Release**, platform **x64**.
3. `Build ▸ Build Solution` (or `Ctrl+Shift+B`).

## Build from the command line

From a **Developer Command Prompt for VS 2022** (or any shell with `msbuild` on `PATH`):

```bat
cd /d E:\VbsEnclave

:: Debug x64
msbuild "Enclave Sample.sln" /p:Configuration=Debug   /p:Platform=x64

:: Release x64
msbuild "Enclave Sample.sln" /p:Configuration=Release /p:Platform=x64

:: Clean rebuild
msbuild "Enclave Sample.sln" /t:Rebuild /p:Configuration=Debug /p:Platform=x64
```

From Git Bash:

```bash
MSBUILD="/c/Program Files/Microsoft Visual Studio/2022/<Edition>/MSBuild/Current/Bin/MSBuild.exe"
"$MSBUILD" "E:/VbsEnclave/Enclave Sample.sln" -p:Configuration=Debug -p:Platform=x64
```

## Verifying the build

After a successful build, `x64\Debug\` should contain:

```
VbsEnclaveApp.exe      host application
vbsenclave.dll         enclave image (VEIID applied)
vbsenclave.pdb / VbsEnclaveApp.pdb
```

A clean build produces **0 errors and 0 warnings**.

## Common build problems

| Symptom | Fix |
|---------|-----|
| `NuGet package(s) missing` | `nuget restore "Enclave Sample.sln"`, or open the solution once in VS. |
| `cannot open input file 'vertdll.lib'` / `'bcrypt.lib'` | The Windows SDK is not installed or the wrong SDK is selected. Install the 10.0.22621.0 SDK. |
| `fatal error C1083: cannot open include file 'winenclave.h'` | Same as above — SDK include path missing. |
| `veiid.exe` post-build failure | `veiid.exe` lives under the SDK's `bin\<arch>\`. Ensure the SDK *bin* path is present; it normally is when the SDK is installed. |
| `error C1010` (precompiled header) | Both projects are set to `PrecompiledHeader=NotUsing`. If you reintroduce PCH, every `.cpp` must either include the PCH header or be marked `NotUsing`. |

## Configurations

- **Debug** — `/MDd`-style debug CRT, full debug info, enclave is debuggable.
- **Release** — optimized, LTCG, `/GL`. The enclave image is still `IMAGE_ENCLAVE_POLICY_DEBUGGABLE`
  regardless of Debug/Release (change `__enclave_config` in `Test Enclave/enclave.cpp` for production).

`ARM64` is declared in the solution configurations but is **not tested** for this PoC.
