// The built-in C++ compiler, for scripts on a PC without Visual Studio.
//
// One-time setup, all into %APPDATA%\x90\toolchain, after you agree to Microsoft's license in x90:
//  - clang-cl + lld-link and clang's headers (LLVM, Apache-2.0 WITH LLVM-exception), packed by
//    tools/pack_llvm.py and downloaded from x90's GitHub release (kept out of x90.exe: it's ~61 MB);
//  - Microsoft's C/C++ runtime and STL and the Windows SDK: the same packages the Build Tools installer
//    fetches, straight from Visual Studio's package feed.
// Every file is checked against its SHA-256 and extracted without installing anything (no admin, nothing
// in Programs and Features).
//
// An installed Visual C++ is still used first when there is one (CppHook::EnsureEnv).
#pragma once
#include <cstdint>
#include <string>

namespace toolchain
{
// The LLVM version this x90 uses (23.1.7).
std::string LlvmVersion();
// Everything is downloaded and the compiler can be used. Cheap: fine every frame. False again after an
// x90 update that moves to a newer LLVM, until StartSetup fetches it (Microsoft's part is kept).
bool Ready();

// The one-time download (call it once the user has agreed to the license). Runs in the background;
// GetStatus shows how far it is. Does nothing if it's already running or done.
void StartSetup();
void Cancel();
struct Status
{
    bool working = false;
    bool failed = false;           // the last run stopped with `error`
    std::string stage;             // "Downloading the Windows SDK", ...
    std::string error;
    uint64_t done = 0, total = 0;  // bytes, while downloading (total 0: no byte count for this stage)
};
Status GetStatus();
// About how much the download is, for the setup button.
constexpr int kDownloadMB = 315;
constexpr int kDiskMB = 950;
// The license of what's downloaded: the Visual Studio Build Tools license (it covers the C++ runtime and
// the Windows SDK parts the Build Tools install).
constexpr const char* kLicenseUrl = "https://go.microsoft.com/fwlink/?LinkId=2327714";

// For a build (worker threads only: the first call after an x90 update unpacks the compiler, a few
// seconds). clang-cl.exe's path, an environment block (VAR=VAL\0...\0) with INCLUDE / LIB / PATH set,
// and the C++ runtime's version (14.52.37025: the -fms-compatibility-version clang needs is 19.52).
bool Prepare(std::string& clangCl, std::string& envBlock, std::string& msvcVersion, std::string& error);
// The header folders (C++ runtime, then the Windows SDK's ucrt / um / shared / winrt), ';'-separated,
// for the editor's completion. "" until Ready.
std::string IncludeDirs();
// Where it all lives: %APPDATA%\x90\toolchain.
std::wstring Root();
} // namespace toolchain
