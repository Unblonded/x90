#include "code/embedded.h"

#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <compressapi.h>
#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <cstring>
#include <algorithm>
#include <vector>
#include "code/pattern.h"
#include "core/paths.h"
#include "core/target.h"

#pragma comment(lib, "cabinet.lib")

// ---------------------------------------------------------------------------
// EmbeddedDllPath — extract agent DLLs from resources
// ---------------------------------------------------------------------------

bool EmbeddedDllPath(int resourceId, const wchar_t* besideExe, const wchar_t* stem, std::wstring& path,
                     std::string& error)
{
    wchar_t exePath[MAX_PATH];
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    std::wstring dir = exePath;
    size_t slash = dir.find_last_of(L"\\/");
    dir = slash == std::wstring::npos ? L"" : dir.substr(0, slash + 1);
    path = dir + besideExe;
    if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) return true;

    std::vector<uint8_t> bytes;
    if (!ResourceBytes(resourceId, bytes) || bytes.empty())
    {
        error = WideToUtf8(besideExe) + " is missing (not next to x90.exe and not embedded in it).";
        return false;
    }
    const uint8_t* data = bytes.data();
    const DWORD size = (DWORD)bytes.size();

    uint64_t hash = 1469598103934665603ull; // FNV-1a
    for (DWORD i = 0; i < size; i++) hash = (hash ^ data[i]) * 1099511628211ull;
    std::wstring outDir = DataDir() + L"\\agents";
    CreateDirectoryW(outDir.c_str(), nullptr);
    wchar_t name[96];
    swprintf(name, 96, L"\\%s_%016llx.dll", stem, (unsigned long long)hash);
    path = outDir + name;

    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fa) && fa.nFileSizeHigh == 0 && fa.nFileSizeLow == size)
        return true; // already written by an earlier run

    wchar_t part[128];
    swprintf(part, 128, L"\\%s_%016llx.%lu.part", stem, (unsigned long long)hash, GetCurrentProcessId());
    std::wstring partPath = outDir + part;
    HANDLE f = CreateFileW(partPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD wrote = 0;
    bool ok = f != INVALID_HANDLE_VALUE && WriteFile(f, data, size, &wrote, nullptr) && wrote == size;
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    if (ok) ok = MoveFileExW(partPath.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING) ||
                 GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
    if (!ok)
    {
        DeleteFileW(partPath.c_str());
        error = "Could not write an agent DLL to " + WideToUtf8(outDir.c_str()) + " (error " + std::to_string(GetLastError()) + ").";
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Helpers: write the DLL path into the target (shared by all methods)
// ---------------------------------------------------------------------------

static void* WriteDllPath(HANDLE proc, const std::wstring& dll, std::string& error)
{
    SIZE_T bytes = (dll.size() + 1) * sizeof(wchar_t);
    void* remote = VirtualAllocEx(proc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) { error = "VirtualAllocEx failed in the target."; return nullptr; }
    if (!WriteProcessMemory(proc, remote, dll.c_str(), bytes, nullptr))
    {
        error = "WriteProcessMemory failed in the target.";
        VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
        return nullptr;
    }
    return remote;
}

static HMODULE FindModuleByName(HANDLE proc, const wchar_t* dllName);

static bool WaitAndCheck(HANDLE th, void* remote, HANDLE proc, const std::wstring& dll, unsigned waitMs, std::string& error)
{
    bool finished = WaitForSingleObject(th, waitMs) == WAIT_OBJECT_0;
    DWORD code = 0;
    GetExitCodeThread(th, &code);
    CloseHandle(th);
    if (finished && remote) VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
    if (!finished) { error = "The target did not finish loading the DLL (frozen, or paused in a debugger?)."; return false; }
    // The exit code is only the low 32 bits of the HMODULE, which are 0 for a DLL loaded at a
    // 4 GB-aligned base: check the module list before calling that a failure.
    if (!code)
    {
        const size_t sep = dll.find_last_of(L"\\/");
        if (FindModuleByName(proc, sep == std::wstring::npos ? dll.c_str() : dll.c_str() + sep + 1)) return true;
    }
    if (!code) { error = "LoadLibrary failed inside the target (blocked by the game or anti-cheat, or a missing dependency)."; return false; }
    return true;
}

// ---------------------------------------------------------------------------
// Method 1: CreateRemoteThread (the classic CE method)
// ---------------------------------------------------------------------------

static bool Inject_CreateRemoteThread(HANDLE proc, const std::wstring& dll, unsigned waitMs, std::string& error)
{
    void* remote = WriteDllPath(proc, dll, error);
    if (!remote) return false;
    auto loadLib = (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    HANDLE th = CreateRemoteThread(proc, nullptr, 0, loadLib, remote, 0, nullptr);
    if (!th)
    {
        error = "CreateRemoteThread failed (error " + std::to_string(GetLastError()) + ").";
        VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
        return false;
    }
    return WaitAndCheck(th, remote, proc, dll, waitMs, error);
}

// ---------------------------------------------------------------------------
// Method 2: NtCreateThreadEx — lower-level, bypasses kernel32 hooks
// ---------------------------------------------------------------------------

typedef LONG(NTAPI* fnNtCreateThreadEx)(
    PHANDLE hThread, ACCESS_MASK desiredAccess, void* objectAttributes, HANDLE processHandle,
    LPTHREAD_START_ROUTINE startRoutine, void* argument, ULONG createFlags,
    SIZE_T zeroBits, SIZE_T stackSize, SIZE_T maximumStackSize, void* attributeList);

static bool Inject_NtCreateThreadEx(HANDLE proc, const std::wstring& dll, unsigned waitMs, std::string& error)
{
    static fnNtCreateThreadEx pNtCreateThreadEx = nullptr;
    if (!pNtCreateThreadEx)
    {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll) pNtCreateThreadEx = (fnNtCreateThreadEx)GetProcAddress(ntdll, "NtCreateThreadEx");
    }
    if (!pNtCreateThreadEx) { error = "NtCreateThreadEx not found in ntdll."; return false; }

    void* remote = WriteDllPath(proc, dll, error);
    if (!remote) return false;
    auto loadLib = (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");

    HANDLE th = nullptr;
    LONG status = pNtCreateThreadEx(&th, THREAD_ALL_ACCESS, nullptr, proc, loadLib, remote,
                                    0 /*flags*/, 0, 0, 0, nullptr);
    if (status != 0 || !th)
    {
        char hex[32]; snprintf(hex, sizeof(hex), "0x%08lX", (unsigned long)status);
        error = std::string("NtCreateThreadEx failed (NTSTATUS ") + hex + ").";
        VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
        return false;
    }
    return WaitAndCheck(th, remote, proc, dll, waitMs, error);
}

// ---------------------------------------------------------------------------
// Method 3: Thread hijack — suspend an existing thread, redirect RIP
// ---------------------------------------------------------------------------

static DWORD FindHijackableThread(DWORD pid)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    THREADENTRY32 te{ sizeof(te) };
    DWORD tid = 0;
    if (Thread32First(snap, &te))
    {
        do
        {
            if (te.th32OwnerProcessID == pid) { tid = te.th32ThreadID; break; }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return tid;
}

static bool Inject_ThreadHijack(HANDLE proc, const std::wstring& dll, unsigned waitMs, std::string& error)
{
    // Find the target's PID from the process handle.
    DWORD pid = GetProcessId(proc);
    if (!pid) { error = "Could not get the target's PID."; return false; }

    DWORD tid = FindHijackableThread(pid);
    if (!tid) { error = "No thread found in the target to hijack."; return false; }

    HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, tid);
    if (!thread) { error = "Could not open a thread in the target (error " + std::to_string(GetLastError()) + ")."; return false; }

    if (SuspendThread(thread) == (DWORD)-1)
    {
        error = "SuspendThread failed.";
        CloseHandle(thread);
        return false;
    }

    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(thread, &ctx))
    {
        error = "GetThreadContext failed.";
        ResumeThread(thread);
        CloseHandle(thread);
        return false;
    }

    void* remote = WriteDllPath(proc, dll, error);
    if (!remote) { ResumeThread(thread); CloseHandle(thread); return false; }

    auto loadLib = (uint64_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");

    // Write a shellcode stub that saves all volatile registers, calls LoadLibraryW,
    // restores the registers, and jumps back to the original RIP via an indirect jump
    // so that no register is left clobbered.
    uint8_t stub[128];
    int p = 0;
    // Save flags and all volatile registers (the call would trash them)
    stub[p++] = 0x9C;                                     // pushfq
    stub[p++] = 0x50;                                     // push rax
    stub[p++] = 0x51;                                     // push rcx
    stub[p++] = 0x52;                                     // push rdx
    stub[p++] = 0x41; stub[p++] = 0x50;                   // push r8
    stub[p++] = 0x41; stub[p++] = 0x51;                   // push r9
    stub[p++] = 0x41; stub[p++] = 0x52;                   // push r10
    stub[p++] = 0x41; stub[p++] = 0x53;                   // push r11
    // sub rsp, 0x28 (shadow space)
    stub[p++] = 0x48; stub[p++] = 0x83; stub[p++] = 0xEC; stub[p++] = 0x28;
    // mov rcx, imm64 (dll path)
    stub[p++] = 0x48; stub[p++] = 0xB9;
    memcpy(&stub[p], &remote, 8); p += 8;
    // mov rax, imm64 (LoadLibraryW)
    stub[p++] = 0x48; stub[p++] = 0xB8;
    memcpy(&stub[p], &loadLib, 8); p += 8;
    // call rax
    stub[p++] = 0xFF; stub[p++] = 0xD0;
    // add rsp, 0x28
    stub[p++] = 0x48; stub[p++] = 0x83; stub[p++] = 0xC4; stub[p++] = 0x28;
    // Restore all volatile registers and flags
    stub[p++] = 0x41; stub[p++] = 0x5B;                   // pop r11
    stub[p++] = 0x41; stub[p++] = 0x5A;                   // pop r10
    stub[p++] = 0x41; stub[p++] = 0x59;                   // pop r9
    stub[p++] = 0x41; stub[p++] = 0x58;                   // pop r8
    stub[p++] = 0x5A;                                     // pop rdx
    stub[p++] = 0x59;                                     // pop rcx
    stub[p++] = 0x58;                                     // pop rax
    stub[p++] = 0x9D;                                     // popfq
    // jmp qword ptr [rip+0] — indirect jump through the 8-byte address that follows,
    // so we return to the original RIP without clobbering any register.
    stub[p++] = 0xFF; stub[p++] = 0x25;
    stub[p++] = 0x00; stub[p++] = 0x00; stub[p++] = 0x00; stub[p++] = 0x00;
    uint64_t origRip = ctx.Rip;
    memcpy(&stub[p], &origRip, 8); p += 8;

    void* stubMem = VirtualAllocEx(proc, nullptr, (SIZE_T)p, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!stubMem)
    {
        error = "VirtualAllocEx failed for the hijack stub.";
        VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
        ResumeThread(thread);
        CloseHandle(thread);
        return false;
    }
    if (!WriteProcessMemory(proc, stubMem, stub, (SIZE_T)p, nullptr))
    {
        error = "Could not write the hijack stub to the target.";
        VirtualFreeEx(proc, stubMem, 0, MEM_RELEASE);
        VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
        ResumeThread(thread);
        CloseHandle(thread);
        return false;
    }

    // Redirect RIP to our stub and resume.
    ctx.Rip = (DWORD64)(uintptr_t)stubMem;
    if (!SetThreadContext(thread, &ctx))
    {
        error = "SetThreadContext failed (error " + std::to_string(GetLastError()) + ").";
        VirtualFreeEx(proc, stubMem, 0, MEM_RELEASE);
        VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
        ResumeThread(thread);
        CloseHandle(thread);
        return false;
    }
    ResumeThread(thread);

    // Wait for LoadLibrary to run by polling for the module to appear.
    bool found = false;
    DWORD start = GetTickCount();
    while (GetTickCount() - start < waitMs)
    {
        Sleep(50);
        HMODULE mods[512];
        DWORD needed = 0;
        if (EnumProcessModules(proc, mods, sizeof(mods), &needed))
        {
            int count = (int)(std::min<DWORD>(needed, sizeof(mods)) / sizeof(HMODULE)); // needed can exceed the array
            // Check if the DLL basename is now loaded.
            const wchar_t* dllSlash = wcsrchr(dll.c_str(), L'\\');
            const wchar_t* dllBase = dllSlash ? dllSlash + 1 : dll.c_str();
            for (int i = 0; i < count; i++)
            {
                wchar_t name[MAX_PATH];
                if (GetModuleFileNameExW(proc, mods[i], name, MAX_PATH))
                {
                    const wchar_t* s = wcsrchr(name, L'\\');
                    if (_wcsicmp(s ? s + 1 : name, dllBase) == 0) { found = true; break; }
                }
            }
        }
        if (found) break;
    }

    // The stub memory and dll-path memory leak a small amount (~128 bytes) since the thread resumes
    // from the original RIP and we can't safely free the stub while it might still be executing.
    // This is the same trade-off CE makes with thread hijacking.
    CloseHandle(thread);

    if (!found) { error = "Thread hijack: LoadLibrary did not appear to load the DLL within the timeout."; return false; }
    return true;
}

// ---------------------------------------------------------------------------
// Manual map internals (adapted from TheCruZ/Simple-Manual-Map-Injector)
// ---------------------------------------------------------------------------

#ifdef _WIN64
#define MMAP_CURRENT_ARCH IMAGE_FILE_MACHINE_AMD64
#else
#define MMAP_CURRENT_ARCH IMAGE_FILE_MACHINE_I386
#endif

namespace {

using fMM_LoadLibraryA       = HINSTANCE(WINAPI*)(const char*);
using fMM_GetProcAddress     = FARPROC(WINAPI*)(HMODULE, LPCSTR);
using fMM_DllEntryPoint      = BOOL(WINAPI*)(void*, DWORD, void*);
#ifdef _WIN64
using fMM_RtlAddFunctionTable = BOOL(WINAPIV*)(PRUNTIME_FUNCTION, DWORD, DWORD64);
using fMM_LdrpHandleTlsData   = long(NTAPI*)(void*, int);
#endif

struct MMapData
{
    fMM_LoadLibraryA   pLoadLibraryA;
    fMM_GetProcAddress pGetProcAddress;
#ifdef _WIN64
    fMM_RtlAddFunctionTable pRtlAddFunctionTable;
    fMM_LdrpHandleTlsData  pLdrpHandleTlsData;
#endif
    BYTE*     pbase;
    HINSTANCE hMod;
    DWORD     fdwReasonParam;
    LPVOID    reservedParam;
    BOOL      SEHSupport;
    BOOL      TLSSupport;
#ifdef _WIN64
    void* pCxxThrowStub;
    void* pRtlPcTrampoline;
#endif
};

#define MMAP_RELOC_FLAG32(RelInfo) ((RelInfo >> 0x0C) == IMAGE_REL_BASED_HIGHLOW)
#define MMAP_RELOC_FLAG64(RelInfo) ((RelInfo >> 0x0C) == IMAGE_REL_BASED_DIR64)
#ifdef _WIN64
#define MMAP_RELOC_FLAG MMAP_RELOC_FLAG64
#else
#define MMAP_RELOC_FLAG MMAP_RELOC_FLAG32
#endif

} // anonymous namespace

// The shellcode runs inside the target process — compiled with optimizations
// and runtime checks disabled so its bytes are position-independent.
#pragma runtime_checks("", off)
#pragma optimize("", off)

__declspec(safebuffers)
static void __stdcall MMapShellcode(MMapData* pData)
{
    if (!pData) return;

    BYTE* pBase = pData->pbase;
    auto* pOpt = &reinterpret_cast<IMAGE_NT_HEADERS*>(
        pBase + reinterpret_cast<IMAGE_DOS_HEADER*>((uintptr_t)pBase)->e_lfanew)->OptionalHeader;

    auto _LoadLibraryA   = pData->pLoadLibraryA;
    auto _GetProcAddress = pData->pGetProcAddress;
#ifdef _WIN64
    auto _RtlAddFunctionTable = pData->pRtlAddFunctionTable;
#endif
    auto _DllMain = reinterpret_cast<fMM_DllEntryPoint>(pBase + pOpt->AddressOfEntryPoint);

    // --- Base relocations ---
    BYTE* LocationDelta = pBase - pOpt->ImageBase;
    if (LocationDelta) {
        if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {
            auto* pRelocData = reinterpret_cast<IMAGE_BASE_RELOCATION*>(
                pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
            const auto* pRelocEnd = reinterpret_cast<IMAGE_BASE_RELOCATION*>(
                reinterpret_cast<uintptr_t>(pRelocData) + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size);
            while (pRelocData < pRelocEnd && pRelocData->SizeOfBlock) {
                UINT AmountOfEntries = (pRelocData->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                WORD* pRelativeInfo = reinterpret_cast<WORD*>(pRelocData + 1);
                for (UINT i = 0; i != AmountOfEntries; ++i, ++pRelativeInfo) {
                    if (MMAP_RELOC_FLAG(*pRelativeInfo)) {
                        UINT_PTR* pPatch = reinterpret_cast<UINT_PTR*>(
                            pBase + pRelocData->VirtualAddress + ((*pRelativeInfo) & 0xFFF));
                        *pPatch += reinterpret_cast<UINT_PTR>(LocationDelta);
                    }
                }
                pRelocData = reinterpret_cast<IMAGE_BASE_RELOCATION*>(
                    reinterpret_cast<BYTE*>(pRelocData) + pRelocData->SizeOfBlock);
            }
        }
    }

    // --- Resolve imports ---
    if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size) {
        auto* pImportDescr = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
            pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        while (pImportDescr->Name) {
            char* szMod = reinterpret_cast<char*>(pBase + pImportDescr->Name);
            HINSTANCE hDll = _LoadLibraryA(szMod);
            ULONG_PTR* pThunkRef = reinterpret_cast<ULONG_PTR*>(pBase + pImportDescr->OriginalFirstThunk);
            ULONG_PTR* pFuncRef  = reinterpret_cast<ULONG_PTR*>(pBase + pImportDescr->FirstThunk);
            if (!pImportDescr->OriginalFirstThunk) pThunkRef = pFuncRef;
            for (; *pThunkRef; ++pThunkRef, ++pFuncRef) {
                if (IMAGE_SNAP_BY_ORDINAL(*pThunkRef)) {
                    *pFuncRef = (ULONG_PTR)_GetProcAddress(hDll,
                        reinterpret_cast<char*>(*pThunkRef & 0xFFFF));
                } else {
                    auto* pImport = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(pBase + (*pThunkRef));
#ifdef _WIN64
                    // Char-by-char comparison (no string literals in target-side code).
                    const char* n = pImport->Name;
                    bool isCxxThrow =
                        pData->pCxxThrowStub &&
                        n[0]=='_' && n[1]=='C' && n[2]=='x' && n[3]=='x' &&
                        n[4]=='T' && n[5]=='h' && n[6]=='r' && n[7]=='o' &&
                        n[8]=='w' && n[9]=='E' && n[10]=='x' && n[11]=='c' &&
                        n[12]=='e' && n[13]=='p' && n[14]=='t' && n[15]=='i' &&
                        n[16]=='o' && n[17]=='n' && n[18]=='\0';
                    bool isRtlPc =
                        pData->pRtlPcTrampoline &&
                        n[0]=='R' && n[1]=='t' && n[2]=='l' && n[3]=='P' &&
                        n[4]=='c' && n[5]=='T' && n[6]=='o' && n[7]=='F' &&
                        n[8]=='i' && n[9]=='l' && n[10]=='e' && n[11]=='H' &&
                        n[12]=='e' && n[13]=='a' && n[14]=='d' && n[15]=='e' &&
                        n[16]=='r' && n[17]=='\0';
                    if (isCxxThrow) {
                        *pFuncRef = (ULONG_PTR)pData->pCxxThrowStub;
                    } else if (isRtlPc) {
                        *pFuncRef = (ULONG_PTR)pData->pRtlPcTrampoline;
                    } else
#endif
                    {
                        *pFuncRef = (ULONG_PTR)_GetProcAddress(hDll, pImport->Name);
                    }
                }
            }
            ++pImportDescr;
        }
    }

    // --- .pdata registration (before DllMain/TLS so exceptions work) ---
    bool EarlyEHRegFailed = false;
#ifdef _WIN64
    if (pData->SEHSupport) {
        auto excep0 = pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (excep0.Size) {
            if (!_RtlAddFunctionTable(
                reinterpret_cast<IMAGE_RUNTIME_FUNCTION_ENTRY*>(pBase + excep0.VirtualAddress),
                excep0.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY), (DWORD64)pBase)) {
                EarlyEHRegFailed = true;
            }
        }
        if (pData->pCxxThrowStub) {
            BYTE* stubBase = static_cast<BYTE*>(pData->pCxxThrowStub);
            _RtlAddFunctionTable(
                reinterpret_cast<IMAGE_RUNTIME_FUNCTION_ENTRY*>(stubBase + 0xA0),
                1, (DWORD64)stubBase);
        }
    }
#endif

    // --- TLS support ---
#ifdef _WIN64
    if (pData->TLSSupport && pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size
        && pData->pLdrpHandleTlsData) {
        auto* pTLS = reinterpret_cast<IMAGE_TLS_DIRECTORY*>(
            pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
        BYTE fakeEntry[0x200] = { 0 };
        *(void**)(fakeEntry + 0x30) = pBase;
        *(DWORD*)(fakeEntry + 0x40) = pOpt->SizeOfImage;
        pData->pLdrpHandleTlsData(fakeEntry, 1);
        auto* pCallback = reinterpret_cast<PIMAGE_TLS_CALLBACK*>(pTLS->AddressOfCallBacks);
        for (; pCallback && *pCallback; ++pCallback)
            (*pCallback)(pBase, DLL_PROCESS_ATTACH, nullptr);
    }
#endif

    // --- Call DllMain ---
    _DllMain(pBase, pData->fdwReasonParam, pData->reservedParam);

    if (EarlyEHRegFailed)
        pData->hMod = reinterpret_cast<HINSTANCE>(0x505050);
    else
        pData->hMod = reinterpret_cast<HINSTANCE>(pBase);
}

#pragma optimize("", on)
#pragma runtime_checks("", restore)

// ---------------------------------------------------------------------------
// Method 4: Manual map (adapted from TheCruZ/Simple-Manual-Map-Injector)
// ---------------------------------------------------------------------------

static bool Inject_ManualMap(HANDLE proc, const std::wstring& dll, unsigned waitMs, std::string& error)
{
    // Read the DLL file from disk
    HANDLE hFile = CreateFileW(dll.c_str(), GENERIC_READ, FILE_SHARE_READ,
                               nullptr, OPEN_EXISTING, 0, nullptr);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        error = "Could not open DLL file (error " + std::to_string(GetLastError()) + ").";
        return false;
    }
    DWORD fileSize = GetFileSize(hFile, nullptr);
    if (fileSize == INVALID_FILE_SIZE || fileSize < sizeof(IMAGE_DOS_HEADER))
    {
        error = "Invalid DLL file.";
        CloseHandle(hFile);
        return false;
    }
    std::vector<BYTE> fileBuf(fileSize);
    DWORD bytesRead = 0;
    if (!ReadFile(hFile, fileBuf.data(), fileSize, &bytesRead, nullptr) || bytesRead != fileSize)
    {
        error = "Could not read DLL file.";
        CloseHandle(hFile);
        return false;
    }
    CloseHandle(hFile);
    BYTE* pSrcData = fileBuf.data();

    // Validate PE headers
    if (reinterpret_cast<IMAGE_DOS_HEADER*>(pSrcData)->e_magic != 0x5A4D)
    {
        error = "Invalid DLL file (bad MZ signature).";
        return false;
    }
    auto* pOldNtHeader  = reinterpret_cast<IMAGE_NT_HEADERS*>(
        pSrcData + reinterpret_cast<IMAGE_DOS_HEADER*>(pSrcData)->e_lfanew);
    auto* pOldOptHeader  = &pOldNtHeader->OptionalHeader;
    auto* pOldFileHeader = &pOldNtHeader->FileHeader;

    if (pOldFileHeader->Machine != MMAP_CURRENT_ARCH)
    {
        error = "DLL architecture does not match (need "
#ifdef _WIN64
                "x64"
#else
                "x86"
#endif
                ").";
        return false;
    }

    // Allocate memory in the target for the full image
    BYTE* pTargetBase = reinterpret_cast<BYTE*>(
        VirtualAllocEx(proc, nullptr, pOldOptHeader->SizeOfImage,
                       MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!pTargetBase)
    {
        error = "VirtualAllocEx failed for manual map (error " + std::to_string(GetLastError()) + ").";
        return false;
    }
    DWORD oldp = 0;
    VirtualProtectEx(proc, pTargetBase, pOldOptHeader->SizeOfImage, PAGE_EXECUTE_READWRITE, &oldp);

    // Prepare the mapping data struct
    MMapData data{};
    data.pLoadLibraryA   = LoadLibraryA;
    data.pGetProcAddress = GetProcAddress;
#ifdef _WIN64
    data.pRtlAddFunctionTable = (fMM_RtlAddFunctionTable)RtlAddFunctionTable;

    // Pattern-scan ntdll for LdrpHandleTlsData (needed for static TLS)
    if (HMODULE hNtdll = GetModuleHandleA("ntdll.dll"))
    {
        DWORD64 hit = Pattern::ScanPatternInSection(
            hNtdll, ".text", "44 8D ? 09 [5-24] B2 01 48 8B ? 30 E8");
        if (hit)
        {
            DWORD64 padHit = Pattern::ScanBackward(hit - 0x400, 0x400, "CC CC CC");
            if (padHit)
            {
                BYTE* p = (BYTE*)padHit;
                while (*p == 0xCC) ++p;
                data.pLdrpHandleTlsData = (fMM_LdrpHandleTlsData)p;
            }
        }
    }
#endif
    data.pbase           = pTargetBase;
    data.fdwReasonParam  = DLL_PROCESS_ATTACH;
    data.reservedParam   = nullptr;
    data.SEHSupport      = TRUE;
    data.TLSSupport      = TRUE;

#ifdef _WIN64
    // Build _CxxThrowException replacement stub for C++ exception support
    data.pCxxThrowStub = nullptr;
    {
        HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
        FARPROC pRaiseEx = hK32 ? GetProcAddress(hK32, "RaiseException") : nullptr;
        void* stubMem = pRaiseEx
            ? VirtualAllocEx(proc, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
            : nullptr;
        if (stubMem)
        {
            BYTE blob[0xB0] = {};
            BYTE stub[] = {
                0x48, 0x83, 0xEC, 0x48,                                  // sub  rsp, 0x48
                0xC7, 0x44, 0x24, 0x20, 0x20, 0x05, 0x93, 0x19,          // mov  [rsp+0x20], EH_MAGIC
                0xC7, 0x44, 0x24, 0x24, 0x00, 0x00, 0x00, 0x00,          // mov  [rsp+0x24], 0
                0x48, 0x89, 0x4C, 0x24, 0x28,                            // mov  [rsp+0x28], rcx
                0x48, 0x89, 0x54, 0x24, 0x30,                            // mov  [rsp+0x30], rdx
                0x48, 0xB8, 0,0,0,0,0,0,0,0,                             // movabs rax, IMAGE_BASE (patched)
                0x48, 0x89, 0x44, 0x24, 0x38,                            // mov  [rsp+0x38], rax
                0xB9, 0x63, 0x73, 0x6D, 0xE0,                            // mov  ecx, 0xE06D7363
                0xBA, 0x01, 0x00, 0x00, 0x00,                            // mov  edx, 1
                0x41, 0xB8, 0x04, 0x00, 0x00, 0x00,                      // mov  r8d, 4
                0x4C, 0x8D, 0x4C, 0x24, 0x20,                            // lea  r9, [rsp+0x20]
                0x48, 0xB8, 0,0,0,0,0,0,0,0,                             // movabs rax, RaiseException (patched)
                0xFF, 0xD0,                                              // call rax
                0xCC,                                                    // int3
            };
            ULONG_PTR imageBase = (ULONG_PTR)pTargetBase;
            ULONG_PTR raiseExAddr = (ULONG_PTR)pRaiseEx;
            memcpy(stub + 32, &imageBase, 8);
            memcpy(stub + 68, &raiseExAddr, 8);
            memcpy(blob, stub, sizeof(stub));
            // UNWIND_INFO at 0x80
            blob[0x80] = 0x01; blob[0x81] = 0x04; blob[0x82] = 0x01; blob[0x83] = 0x00;
            blob[0x84] = 0x04; blob[0x85] = 0x82;
            // RUNTIME_FUNCTION at 0xA0
            DWORD beginAddr = 0, endAddr = (DWORD)sizeof(stub), unwindRva = 0x80;
            memcpy(blob + 0xA0, &beginAddr, 4);
            memcpy(blob + 0xA4, &endAddr, 4);
            memcpy(blob + 0xA8, &unwindRva, 4);
            if (WriteProcessMemory(proc, stubMem, blob, sizeof(blob), nullptr))
                data.pCxxThrowStub = stubMem;
        }

        // RtlPcToFileHeader trampoline (makes /MT static _CxxThrowException work)
        HMODULE hNtdll2 = GetModuleHandleW(L"ntdll.dll");
        FARPROC pOrigRtlPc = hNtdll2 ? GetProcAddress(hNtdll2, "RtlPcToFileHeader") : nullptr;
        if (pOrigRtlPc)
        {
            void* trMem = VirtualAllocEx(proc, nullptr, 0x1000,
                MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (trMem)
            {
                BYTE tr[0x40] = {};
                BYTE code[] = {
                    0x48, 0xB8, 0,0,0,0,0,0,0,0,     // movabs rax, pBase
                    0x48, 0x39, 0xC1,                 // cmp rcx, rax
                    0x72, 0x18,                       // jb not_ours
                    0x49, 0xB8, 0,0,0,0,0,0,0,0,     // movabs r8, pBase+SizeOfImage
                    0x4C, 0x39, 0xC1,                 // cmp rcx, r8
                    0x73, 0x09,                       // jae not_ours
                    0x48, 0x85, 0xD2,                 // test rdx, rdx
                    0x74, 0x03,                       // jz skip_store
                    0x48, 0x89, 0x02,                 // mov [rdx], rax
                    0xC3,                             // ret
                    0x48, 0xB8, 0,0,0,0,0,0,0,0,     // movabs rax, pOrigRtlPc
                    0xFF, 0xE0                        // jmp rax
                };
                ULONG_PTR imgBase  = (ULONG_PTR)pTargetBase;
                ULONG_PTR imgEnd   = imgBase + pOldOptHeader->SizeOfImage;
                ULONG_PTR origAddr = (ULONG_PTR)pOrigRtlPc;
                memcpy(code + 2,    &imgBase, 8);
                memcpy(code + 0x11, &imgEnd, 8);
                memcpy(code + 0x29, &origAddr, 8);
                memcpy(tr, code, sizeof(code));
                if (WriteProcessMemory(proc, trMem, tr, sizeof(tr), nullptr))
                    data.pRtlPcTrampoline = trMem;
            }
        }
    }
#endif

    // Helper: free the stubs we allocated in the target on any failure path.
    auto freeStubs = [&]() {
#ifdef _WIN64
        if (data.pCxxThrowStub)   VirtualFreeEx(proc, data.pCxxThrowStub, 0, MEM_RELEASE);
        if (data.pRtlPcTrampoline) VirtualFreeEx(proc, data.pRtlPcTrampoline, 0, MEM_RELEASE);
#endif
    };

    // Write PE header
    DWORD headerSize = std::min<DWORD>(pOldOptHeader->SizeOfHeaders, fileSize);
    if (!WriteProcessMemory(proc, pTargetBase, pSrcData, headerSize, nullptr))
    {
        error = "Could not write PE header to target (error " + std::to_string(GetLastError()) + ").";
        VirtualFreeEx(proc, pTargetBase, 0, MEM_RELEASE);
        freeStubs();
        return false;
    }

    // Write each section
    IMAGE_SECTION_HEADER* pSectionHeader = IMAGE_FIRST_SECTION(pOldNtHeader);
    for (UINT i = 0; i != pOldFileHeader->NumberOfSections; ++i, ++pSectionHeader)
    {
        if (pSectionHeader->SizeOfRawData)
        {
            if (!WriteProcessMemory(proc, pTargetBase + pSectionHeader->VirtualAddress,
                                    pSrcData + pSectionHeader->PointerToRawData,
                                    pSectionHeader->SizeOfRawData, nullptr))
            {
                error = "Could not map section to target (error " + std::to_string(GetLastError()) + ").";
                VirtualFreeEx(proc, pTargetBase, 0, MEM_RELEASE);
                freeStubs();
                return false;
            }
        }
    }

    // Allocate and write the mapping data struct
    BYTE* pMappingAlloc = reinterpret_cast<BYTE*>(
        VirtualAllocEx(proc, nullptr, sizeof(MMapData), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!pMappingAlloc)
    {
        error = "Could not allocate mapping data in target.";
        VirtualFreeEx(proc, pTargetBase, 0, MEM_RELEASE);
        freeStubs();
        return false;
    }
    if (!WriteProcessMemory(proc, pMappingAlloc, &data, sizeof(MMapData), nullptr))
    {
        error = "Could not write mapping data to target.";
        VirtualFreeEx(proc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(proc, pMappingAlloc, 0, MEM_RELEASE);
        freeStubs();
        return false;
    }

    // Allocate, write, and execute the shellcode
    void* pShellcode = VirtualAllocEx(proc, nullptr, 0x1000,
                                      MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!pShellcode)
    {
        error = "Could not allocate shellcode in target.";
        VirtualFreeEx(proc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(proc, pMappingAlloc, 0, MEM_RELEASE);
        freeStubs();
        return false;
    }
    if (!WriteProcessMemory(proc, pShellcode, MMapShellcode, 0x1000, nullptr))
    {
        error = "Could not write shellcode to target.";
        VirtualFreeEx(proc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(proc, pMappingAlloc, 0, MEM_RELEASE);
        VirtualFreeEx(proc, pShellcode, 0, MEM_RELEASE);
        freeStubs();
        return false;
    }

    HANDLE hThread = CreateRemoteThread(proc, nullptr, 0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(pShellcode), pMappingAlloc, 0, nullptr);
    if (!hThread)
    {
        error = "CreateRemoteThread failed for manual map (error " + std::to_string(GetLastError()) + ").";
        VirtualFreeEx(proc, pTargetBase, 0, MEM_RELEASE);
        VirtualFreeEx(proc, pMappingAlloc, 0, MEM_RELEASE);
        VirtualFreeEx(proc, pShellcode, 0, MEM_RELEASE);
        freeStubs();
        return false;
    }
    CloseHandle(hThread);

    // Poll until the shellcode signals completion via hMod
    HINSTANCE hCheck = NULL;
    DWORD tStart = GetTickCount();
    const DWORD kTimeout = (waitMs > 30000) ? waitMs : 30000;
    while (!hCheck)
    {
        DWORD exitcode = 0;
        GetExitCodeProcess(proc, &exitcode);
        if (exitcode != STILL_ACTIVE)
        {
            error = "Target process crashed during manual map (exit code 0x" +
                    std::to_string(exitcode) + ").";
            return false;
        }
        if (GetTickCount() - tStart > kTimeout)
        {
            error = "Manual map timed out (DllMain may be hung).";
            return false;
        }
        MMapData dataCheck{};
        ReadProcessMemory(proc, pMappingAlloc, &dataCheck, sizeof(dataCheck), nullptr);
        hCheck = dataCheck.hMod;
        if (hCheck == (HINSTANCE)0x404040)
        {
            error = "Manual map shellcode reported a bad mapping pointer.";
            VirtualFreeEx(proc, pTargetBase, 0, MEM_RELEASE);
            VirtualFreeEx(proc, pMappingAlloc, 0, MEM_RELEASE);
            VirtualFreeEx(proc, pShellcode, 0, MEM_RELEASE);
            freeStubs();
            return false;
        }
        if (hCheck == (HINSTANCE)0x505050)
            break; // SEH registration failed but DllMain ran
        Sleep(10);
    }

    // Post-injection cleanup: wipe PE header, unneeded sections, adjust protections
    std::vector<BYTE> zeroBuf(0x1000, 0);
    WriteProcessMemory(proc, pTargetBase, zeroBuf.data(), 0x1000, nullptr);

    pSectionHeader = IMAGE_FIRST_SECTION(pOldNtHeader);
    for (UINT i = 0; i != pOldFileHeader->NumberOfSections; ++i, ++pSectionHeader)
    {
        if (pSectionHeader->Misc.VirtualSize)
        {
            if (strcmp((char*)pSectionHeader->Name, ".rsrc") == 0 ||
                strcmp((char*)pSectionHeader->Name, ".reloc") == 0)
            {
                if (zeroBuf.size() < pSectionHeader->Misc.VirtualSize)
                    zeroBuf.resize(pSectionHeader->Misc.VirtualSize, 0);
                WriteProcessMemory(proc, pTargetBase + pSectionHeader->VirtualAddress,
                                   zeroBuf.data(), pSectionHeader->Misc.VirtualSize, nullptr);
            }
        }
    }

    pSectionHeader = IMAGE_FIRST_SECTION(pOldNtHeader);
    for (UINT i = 0; i != pOldFileHeader->NumberOfSections; ++i, ++pSectionHeader)
    {
        if (pSectionHeader->Misc.VirtualSize)
        {
            DWORD old = 0, newP = PAGE_READONLY;
            if (pSectionHeader->Characteristics & IMAGE_SCN_MEM_WRITE)
                newP = PAGE_READWRITE;
            else if (pSectionHeader->Characteristics & IMAGE_SCN_MEM_EXECUTE)
                newP = PAGE_EXECUTE_READ;
            VirtualProtectEx(proc, pTargetBase + pSectionHeader->VirtualAddress,
                             pSectionHeader->Misc.VirtualSize, newP, &old);
        }
    }
    {
        DWORD old = 0;
        VirtualProtectEx(proc, pTargetBase,
                         IMAGE_FIRST_SECTION(pOldNtHeader)->VirtualAddress, PAGE_READONLY, &old);
    }

    // Free shellcode and mapping data pages
    WriteProcessMemory(proc, pShellcode, zeroBuf.data(), 0x1000, nullptr);
    VirtualFreeEx(proc, pShellcode, 0, MEM_RELEASE);
    VirtualFreeEx(proc, pMappingAlloc, 0, MEM_RELEASE);

    return true;
}

// ---------------------------------------------------------------------------
// InjectDll — the main entry points
// ---------------------------------------------------------------------------

bool InjectDll(void* process, const std::wstring& dll, unsigned waitMs, std::string& error)
{
    InjectMethod used;
    return InjectDll(process, dll, waitMs, InjectMethod::CreateRemoteThread, used, error);
}

bool InjectDll(void* process, const std::wstring& dll, unsigned waitMs, InjectMethod method,
               InjectMethod& usedMethod, std::string& error)
{
    HANDLE proc = (HANDLE)process;

    if (method != InjectMethod::Auto)
    {
        usedMethod = method;
        switch (method)
        {
        case InjectMethod::CreateRemoteThread: return Inject_CreateRemoteThread(proc, dll, waitMs, error);
        case InjectMethod::NtCreateThreadEx:   return Inject_NtCreateThreadEx(proc, dll, waitMs, error);
        case InjectMethod::ThreadHijack:       return Inject_ThreadHijack(proc, dll, waitMs, error);
        case InjectMethod::ManualMap:          return Inject_ManualMap(proc, dll, waitMs, error);
        default: error = "Unknown injection method."; return false;
        }
    }

    // Auto mode: try each method in order. Stop on the first success.
    struct Try { InjectMethod m; bool (*fn)(HANDLE, const std::wstring&, unsigned, std::string&); };
    Try attempts[] = {
        { InjectMethod::CreateRemoteThread, Inject_CreateRemoteThread },
        { InjectMethod::NtCreateThreadEx,   Inject_NtCreateThreadEx },
        { InjectMethod::ThreadHijack,       Inject_ThreadHijack },
        // Manual map is excluded from Auto: it's opt-in only.
    };
    std::string lastError;
    for (auto& a : attempts)
    {
        std::string err;
        usedMethod = a.m;
        if (a.fn(proc, dll, waitMs, err)) return true;
        lastError = InjectMethodName(a.m) + std::string(": ") + err;
    }
    error = "All injection methods failed. Last: " + lastError;
    return false;
}

// ---------------------------------------------------------------------------
// EjectDll
// ---------------------------------------------------------------------------

// Returns the module whose file name matches `dllName`, or null if it isn't currently listed.
static HMODULE FindModuleByName(HANDLE proc, const wchar_t* dllName)
{
    HMODULE mods[1024];
    DWORD needed = 0;
    if (!EnumProcessModules(proc, mods, sizeof(mods), &needed)) return nullptr;
    int count = (int)(std::min<DWORD>(needed, sizeof(mods)) / sizeof(HMODULE)); // needed can exceed the array
    for (int i = 0; i < count; i++)
    {
        wchar_t name[MAX_PATH];
        if (GetModuleFileNameExW(proc, mods[i], name, MAX_PATH))
        {
            const wchar_t* slash = wcsrchr(name, L'\\');
            const wchar_t* base = slash ? slash + 1 : name;
            if (_wcsicmp(base, dllName) == 0) return mods[i];
        }
    }
    return nullptr;
}

bool EjectDll(void* process, const wchar_t* dllName, unsigned waitMs, std::string& error)
{
    HANDLE proc = (HANDLE)process;
    if (!FindModuleByName(proc, dllName)) { error = "Module not found in the target process."; return false; }

    auto freeLib = (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "FreeLibrary");

    // One load of a DLL can hold several references (loaded more than once, or pulled in by its own
    // dependents), and each one keeps DllMain from re-running on the next inject. Drop references
    // until the module is gone from the process, capped so a genuinely stuck module can't loop forever.
    for (int i = 0; i < 64; i++)
    {
        HMODULE found = FindModuleByName(proc, dllName);
        if (!found) return true; // fully unloaded

        HANDLE th = CreateRemoteThread(proc, nullptr, 0, freeLib, found, 0, nullptr);
        if (!th)
        {
            error = "CreateRemoteThread(FreeLibrary) failed (error " + std::to_string(GetLastError()) + ").";
            return false;
        }
        bool finished = WaitForSingleObject(th, waitMs) == WAIT_OBJECT_0;
        DWORD code = 0;
        GetExitCodeThread(th, &code);
        CloseHandle(th);
        if (!finished) { error = "The target did not finish unloading the DLL."; return false; }
        if (!code) { error = "FreeLibrary returned FALSE (the DLL may be pinned or still in use)."; return false; }
    }

    // Still listed after many drops: treat as success only if it actually went away.
    if (!FindModuleByName(proc, dllName)) return true;
    error = "The DLL is still loaded after repeated unloads (it may be pinned or still in use).";
    return false;
}

// ---------------------------------------------------------------------------
// OpenForInjection / MapSharedBlock / ResourceText
// ---------------------------------------------------------------------------

void* OpenForInjection(unsigned long pid, std::string& error)
{
    HANDLE h = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
                               PROCESS_VM_READ | SYNCHRONIZE,
                           FALSE, pid);
    if (!h) error = "Could not open the target (error " + std::to_string(GetLastError()) + ").";
    return h;
}

void* MapSharedBlock(const wchar_t* name, size_t size, void*& mapping, bool& created, std::string& error)
{
    created = false;
    HANDLE map = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name);
    if (!map)
    {
        map = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, (DWORD)((uint64_t)size >> 32),
                                 (DWORD)(size & 0xFFFFFFFF), name);
        created = map && GetLastError() != ERROR_ALREADY_EXISTS;
    }
    if (!map) { error = "Could not create the shared block."; return nullptr; }
    void* view = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, size);
    if (!view) { CloseHandle(map); error = "Could not map the shared block."; return nullptr; }
    mapping = map;
    return view;
}

std::string ResourceText(int resourceId)
{
    std::vector<uint8_t> data;
    return ResourceBytes(resourceId, data) ? std::string(data.begin(), data.end()) : std::string();
}

bool ResourceRaw(int resourceId, const uint8_t*& data, size_t& size)
{
    HRSRC res = FindResourceW(nullptr, MAKEINTRESOURCEW(resourceId), MAKEINTRESOURCEW(10) /*RT_RCDATA*/);
    HGLOBAL h = res ? LoadResource(nullptr, res) : nullptr;
    data = h ? (const uint8_t*)LockResource(h) : nullptr;
    size = res ? SizeofResource(nullptr, res) : 0;
    return data && size;
}

bool ResourceBytes(int resourceId, std::vector<uint8_t>& out)
{
    out.clear();
    HRSRC res = FindResourceW(nullptr, MAKEINTRESOURCEW(resourceId), MAKEINTRESOURCEW(10) /*RT_RCDATA*/);
    HGLOBAL h = res ? LoadResource(nullptr, res) : nullptr;
    const uint8_t* data = h ? (const uint8_t*)LockResource(h) : nullptr;
    const DWORD size = res ? SizeofResource(nullptr, res) : 0;
    if (!data || !size) return false;
    // tools/pack_res.ps1: "X90Z", u64 original size, one cabinet.dll LZMS buffer.
    if (size < 12 || memcmp(data, "X90Z", 4) != 0)
    {
        out.assign(data, data + size);
        return true;
    }
    uint64_t raw = 0;
    memcpy(&raw, data + 4, 8);
    if (raw > (1ull << 30)) return false;
    out.resize((size_t)raw);
    DECOMPRESSOR_HANDLE dec = nullptr;
    SIZE_T got = 0;
    const bool ok = CreateDecompressor(COMPRESS_ALGORITHM_LZMS, nullptr, &dec) &&
                    Decompress(dec, data + 12, size - 12, out.data(), out.size(), &got) && got == raw;
    if (dec) CloseDecompressor(dec);
    if (!ok) out.clear();
    return ok;
}
