#pragma once
#include <cstdint>
#include <string>
#include <vector>

// --- Injection method selection ---
enum class InjectMethod
{
    Auto,               // try each method in order until one works
    CreateRemoteThread, // classic CE-style: CreateRemoteThread(LoadLibraryW)
    NtCreateThreadEx,   // lower-level ntdll call, bypasses kernel32 hooks
    ThreadHijack,       // suspend an existing thread, redirect RIP to LoadLibrary, resume
    ManualMap,          // map the DLL manually without LoadLibrary (stealth, no module list entry)
    Count
};
inline const char* InjectMethodName(InjectMethod m)
{
    switch (m)
    {
    case InjectMethod::Auto:               return "Auto";
    case InjectMethod::CreateRemoteThread: return "CreateRemoteThread";
    case InjectMethod::NtCreateThreadEx:   return "NtCreateThreadEx";
    case InjectMethod::ThreadHijack:       return "Thread hijack";
    case InjectMethod::ManualMap:          return "Manual map";
    default:                               return "?";
    }
}

// Agent DLLs ship inside x90.exe as RCDATA resources (res/app.rc). This returns a path to load:
// `besideExe` next to x90.exe if present (a dev build), otherwise the embedded copy, written once to
// %APPDATA%\x90\agents\<stem>_<hash>.dll. Named by content hash, so a copy still loaded in some target is never
// overwritten by a newer x90.
bool EmbeddedDllPath(int resourceId, const wchar_t* besideExe, const wchar_t* stem, std::wstring& path,
                     std::string& error);

// Loads `dll` into the target. `method` picks the technique; Auto tries them in order.
// Returns true on success; `usedMethod` is set to whichever method actually worked (or the last one
// tried on failure). The original single-method signature is kept for internal/agent callers.
bool InjectDll(void* process, const std::wstring& dll, unsigned waitMs, std::string& error);
bool InjectDll(void* process, const std::wstring& dll, unsigned waitMs, InjectMethod method,
               InjectMethod& usedMethod, std::string& error);

// Unloads a DLL from the target without crashing it (eject.cpp). `dll` is its full path, or just a file
// name. True once it's gone (also if it wasn't loaded). If it can't go safely (it has threads running, say)
// it stays loaded, `error` says why and `unsafe` is set; `force` unloads it anyway. `waitMs`: how long each
// step in the target may take.
bool EjectDll(void* process, const std::wstring& dll, unsigned waitMs, std::string& error, bool force = false,
              bool* unsafe = nullptr);

// Full paths of the target's loaded modules, and whether `dll` (a full path or a file name) is one of them.
std::vector<std::wstring> LoadedDlls(void* process);
bool DllLoaded(void* process, const std::wstring& dll);
bool SameDll(const std::wstring& pathA, const std::wstring& pathB); // the same file, however it's spelled

// Opens the target with what injecting and talking to an agent needs (thread creation, memory,
// SYNCHRONIZE). nullptr with `error` set on failure.
void* OpenForInjection(unsigned long pid, std::string& error);

// Opens the named shared block an agent and x90 talk through, creating it when it doesn't exist yet
// (`created`: a new block, zero-filled). Returns the mapped view, or nullptr with `error` set.
void* MapSharedBlock(const wchar_t* name, size_t size, void*& mapping, bool& created, std::string& error);

// Text embedded in x90.exe as an RCDATA resource (res/app.rc), "" if missing.
std::string ResourceText(int resourceId);

// An RCDATA resource's bytes, unpacked if the build compressed it (tools/pack_res.ps1). False if missing.
bool ResourceBytes(int resourceId, std::vector<uint8_t>& out);
// A resource as stored (still packed, when it is). False if it isn't there.
bool ResourceRaw(int resourceId, const uint8_t*& data, size_t& size);
