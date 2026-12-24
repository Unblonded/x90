// Unloading a DLL from a running program without taking the program down.
//
// FreeLibrary just removes the DLL's code. If a thread is still running in it, or something still jumps
// into it, the program crashes on the next instruction ("name.dll_unloaded" in Windows' event log). So
// before freeing one:
//   * a DLL that exports x90_unload is asked to clean up first (every script DLL does, see memhook.h);
//   * any other DLL is looked at from outside: threads it started mean it can't go; jumps it wrote over the
//     program's code are put back from the program's own files, and threads inside it are waited for.
#include "code/embedded.h"

#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>
#include "core/target.h"

namespace
{
struct Module
{
    uint64_t base = 0;
    uint32_t size = 0;
    std::wstring path;
};
struct Range { uint64_t from, to; };

bool Read(HANDLE proc, uint64_t at, void* out, size_t n)
{
    SIZE_T got = 0;
    return ReadProcessMemory(proc, (LPCVOID)at, out, n, &got) && got == n;
}

using QueryThreadFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using QueryProcessFn = QueryThreadFn;
template <class Fn> Fn Ntdll(const char* name) { return (Fn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name); }

// Reads the loader's own list once, front to back. (EnumProcessModules + GetModuleFileNameEx walk it again
// for every single module, which takes long enough to notice in a program with hundreds.)
std::vector<Module> Modules(HANDLE proc)
{
    static const QueryProcessFn query = Ntdll<QueryProcessFn>("NtQueryInformationProcess");
    struct { LONG_PTR status; uint64_t peb; ULONG_PTR rest[4]; } basic{};
    uint64_t ldr = 0;
    std::vector<Module> out;
    if (!query || query(proc, 0 /*ProcessBasicInformation*/, &basic, sizeof(basic), nullptr) < 0 || !basic.peb ||
        !Read(proc, basic.peb + 0x18, &ldr, 8) || !ldr) return out;
    const uint64_t head = ldr + 0x10; // PEB_LDR_DATA::InLoadOrderModuleList
    for (int attempt = 0; attempt < 5; attempt++, Sleep(1))
    {
        out.clear();
        uint64_t at = 0;
        bool ok = Read(proc, head, &at, 8);
        while (ok && at != head && out.size() < 8192)
        {
            uint8_t e[0x58]; // LDR_DATA_TABLE_ENTRY
            Module m;
            uint16_t bytes = 0;
            uint64_t name = 0;
            if (!(ok = Read(proc, at, e, sizeof(e)))) break;
            memcpy(&at, e, 8);
            memcpy(&m.base, e + 0x30, 8);
            memcpy(&m.size, e + 0x40, 4);
            memcpy(&bytes, e + 0x48, 2);
            memcpy(&name, e + 0x50, 8);
            m.path.resize(bytes / 2);
            if (!m.path.empty() && !(ok = Read(proc, name, m.path.data(), m.path.size() * 2))) break;
            if (m.base) out.push_back(std::move(m));
        }
        if (ok && at == head) return out; // else it changed meanwhile
    }
    return out;
}

const wchar_t* FileName(const std::wstring& path)
{
    const size_t sep = path.find_last_of(L"\\/");
    return path.c_str() + (sep == std::wstring::npos ? 0 : sep + 1);
}

// The same file, however it is spelled (a short name, a different drive letter for the same folder, ...).
bool SameFile(const std::wstring& a, const std::wstring& b)
{
    if (_wcsicmp(a.c_str(), b.c_str()) == 0) return true;
    if (_wcsicmp(FileName(a), FileName(b)) != 0) return false;
    BY_HANDLE_FILE_INFORMATION i[2]{};
    const std::wstring* p[2] = { &a, &b };
    for (int k = 0; k < 2; k++)
    {
        HANDLE f = CreateFileW(p[k]->c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (f == INVALID_HANDLE_VALUE) return false;
        const bool ok = GetFileInformationByHandle(f, &i[k]) != 0;
        CloseHandle(f);
        if (!ok) return false;
    }
    return i[0].dwVolumeSerialNumber == i[1].dwVolumeSerialNumber && i[0].nFileIndexHigh == i[1].nFileIndexHigh &&
           i[0].nFileIndexLow == i[1].nFileIndexLow;
}

// `dll`: a full path, or just a file name.
bool FindLoaded(HANDLE proc, const std::wstring& dll, Module& out)
{
    const bool full = dll.find_first_of(L"\\/") != std::wstring::npos;
    for (Module& m : Modules(proc))
        if (full ? SameFile(m.path, dll) : _wcsicmp(FileName(m.path), dll.c_str()) == 0) { out = std::move(m); return true; }
    return false;
}

bool StillLoaded(HANDLE proc, const Module& m)
{
    for (const Module& x : Modules(proc))
        if (x.base == m.base) return _wcsicmp(x.path.c_str(), m.path.c_str()) == 0;
    return false;
}

bool Headers(HANDLE proc, const Module& m, IMAGE_NT_HEADERS64& nt, std::vector<IMAGE_SECTION_HEADER>& sections)
{
    IMAGE_DOS_HEADER dos;
    if (!Read(proc, m.base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0) return false;
    if (!Read(proc, m.base + dos.e_lfanew, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC || nt.FileHeader.NumberOfSections > 96) return false;
    sections.resize(nt.FileHeader.NumberOfSections);
    const uint64_t first = m.base + dos.e_lfanew + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    return sections.empty() || Read(proc, first, sections.data(), sections.size() * sizeof(IMAGE_SECTION_HEADER));
}

// The address of `name`, exported by the module, or 0.
uint64_t Export(HANDLE proc, const Module& m, const IMAGE_NT_HEADERS64& nt, const char* name)
{
    const IMAGE_DATA_DIRECTORY dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || dir.Size < sizeof(IMAGE_EXPORT_DIRECTORY) || dir.Size > (64u << 20)) return 0;
    std::vector<uint8_t> b(dir.Size);
    if (!Read(proc, m.base + dir.VirtualAddress, b.data(), b.size())) return 0;
    IMAGE_EXPORT_DIRECTORY ed;
    memcpy(&ed, b.data(), sizeof(ed));
    auto at = [&](uint32_t rva, size_t n) -> const uint8_t* { // the tables and names are inside the directory
        return rva >= dir.VirtualAddress && (uint64_t)rva - dir.VirtualAddress + n <= b.size() ? &b[rva - dir.VirtualAddress] : nullptr;
    };
    const size_t len = strlen(name) + 1;
    for (uint32_t i = 0; i < ed.NumberOfNames; i++)
    {
        uint32_t rva = 0, fn = 0;
        uint16_t ord = 0;
        const uint8_t* p = at(ed.AddressOfNames + i * 4, 4);
        if (!p) return 0;
        memcpy(&rva, p, 4);
        const uint8_t* s = at(rva, len);
        if (!s || memcmp(s, name, len) != 0) continue;
        if (!(p = at(ed.AddressOfNameOrdinals + i * 2, 2))) return 0;
        memcpy(&ord, p, 2);
        if (!(p = at(ed.AddressOfFunctions + ord * 4u, 4))) return 0;
        memcpy(&fn, p, 4);
        return at(fn, 1) ? 0 : m.base + fn; // inside the directory: forwarded to another DLL
    }
    return 0;
}

// The DLL being unloaded, with its code.
struct Target
{
    Module m;
    std::vector<Range> code;                 // its executable sections
    std::vector<std::vector<uint8_t>> bytes; // and what is in them
    bool script = false;                     // built with memhook.h
    uint64_t unloadFn = 0;                   // x90_unload

    bool InCode(uint64_t a) const
    {
        for (const Range& r : code) if (a >= r.from && a < r.to) return true;
        return false;
    }
    // Is `a` somewhere a call returns to?
    bool AfterCall(uint64_t a) const;
};

// Do the bytes just before `end` (at least 7) end in a call instruction?
bool EndsInCall(const uint8_t* end)
{
    if (end[-5] == 0xE8) return true;
    for (int k : { 2, 3, 4, 6, 7 }) // FF /2 with every length of operand
        if (end[-k] == 0xFF && ((end[-k + 1] >> 3) & 7) == 2) return true;
    return false;
}

bool Target::AfterCall(uint64_t a) const
{
    for (size_t i = 0; i < code.size(); i++)
        if (a >= code[i].from + 8 && a < code[i].to) return EndsInCall(&bytes[i][(size_t)(a - code[i].from)]);
    return false;
}

bool Describe(HANDLE proc, const Module& m, Target& t)
{
    IMAGE_NT_HEADERS64 nt;
    std::vector<IMAGE_SECTION_HEADER> sections;
    t.m = m;
    if (!Headers(proc, m, nt, sections)) return false;
    t.unloadFn = Export(proc, m, nt, "x90_unload");
    static const char kMark[] = "[x90 script loaded without x90"; // in every script DLL, also those built before x90_unload
    for (const IMAGE_SECTION_HEADER& s : sections)
    {
        if (!s.Misc.VirtualSize || s.Misc.VirtualSize > (256u << 20)) continue;
        const bool exec = (s.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        if (!exec && (strncmp((const char*)s.Name, ".rdata", 8) != 0 || s.Misc.VirtualSize > (8u << 20))) continue;
        std::vector<uint8_t> b(s.Misc.VirtualSize);
        if (!Read(proc, m.base + s.VirtualAddress, b.data(), b.size())) continue;
        if (!exec) { t.script |= std::search(b.begin(), b.end(), kMark, kMark + sizeof(kMark) - 1) != b.end(); continue; }
        t.code.push_back({ m.base + s.VirtualAddress, m.base + s.VirtualAddress + s.Misc.VirtualSize });
        t.bytes.push_back(std::move(b));
    }
    return true;
}

// ---------------------------------------------------------------------------------------- threads

std::vector<DWORD> ThreadIds(DWORD pid)
{
    std::vector<DWORD> ids;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return ids;
    THREADENTRY32 te{ sizeof(te) };
    for (BOOL ok = Thread32First(snap, &te); ok; ok = Thread32Next(snap, &te))
        if (te.th32OwnerProcessID == pid) ids.push_back(te.th32ThreadID);
    CloseHandle(snap);
    return ids;
}

constexpr DWORD kThreadAccess = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION | THREAD_TERMINATE | SYNCHRONIZE;

struct Look
{
    bool own = false;    // the DLL started it
    bool at = false;     // it is running in the DLL's code this moment
    bool inside = false; // or will return to it
};

// The DLLs a thread passes through before it reaches whoever started it.
bool IsRuntime(const std::wstring& path)
{
    const std::wstring n = FileName(path);
    for (const wchar_t* k : { L"ntdll.dll", L"kernel32.dll", L"kernelbase.dll", L"ucrtbase.dll", L"ucrtbased.dll", L"msvcrt.dll" })
        if (!_wcsicmp(n.c_str(), k)) return true;
    return !_wcsnicmp(n.c_str(), L"vcruntime", 9) || !_wcsnicmp(n.c_str(), L"msvcp", 5) || !_wcsnicmp(n.c_str(), L"concrt", 6);
}

Look LookAt(HANDLE proc, HANDLE th, const Target& t, const std::vector<Module>& mods)
{
    Look look;
    if (WaitForSingleObject(th, 0) == WAIT_OBJECT_0) return look;
    struct { LONG status; PVOID teb; PVOID pid, tid; ULONG_PTR affinity; LONG prio, base; } basic{};
    uint64_t start = 0, stack[2] = {}; // NT_TIB: StackBase, StackLimit
    static const QueryThreadFn query = Ntdll<QueryThreadFn>("NtQueryInformationThread");
    if (query)
    {
        query(th, 9 /*ThreadQuerySetWin32StartAddress*/, &start, sizeof(start), nullptr);
        query(th, 0 /*ThreadBasicInformation*/, &basic, sizeof(basic), nullptr);
    }
    look.own = start >= t.m.base && start < t.m.base + t.m.size;
    if (!basic.teb || !Read(proc, (uint64_t)basic.teb + 8, stack, sizeof(stack))) return look;

    if (SuspendThread(th) == (DWORD)-1) return look;
    alignas(16) CONTEXT cx{};
    cx.ContextFlags = CONTEXT_CONTROL;
    std::vector<uint64_t> words;
    if (GetThreadContext(th, &cx))
    {
        look.at = t.InCode(cx.Rip);
        if (cx.Rsp < stack[0] && cx.Rsp >= stack[1])
        {
            const uint64_t from = std::max<uint64_t>(cx.Rsp & ~7ull, stack[0] - std::min<uint64_t>(stack[0], 1u << 20));
            words.resize((size_t)((stack[0] - from) / 8));
            if (!Read(proc, from, words.data(), words.size() * 8)) words.clear();
        }
    }
    ResumeThread(th);

    look.inside = look.at;
    for (uint64_t w : words)
        if (t.AfterCall(w)) { look.inside = true; break; }
    // Who started it is the first code on its stack that isn't Windows' or the C runtime's.
    for (size_t i = words.size(), n = 0; !look.own && i-- > 0 && n < 4096; n++)
    {
        const uint64_t w = words[i];
        if (t.AfterCall(w)) { look.own = true; break; }
        const auto m = std::find_if(mods.begin(), mods.end(), [&](const Module& x) { return w >= x.base + 0x1000 && w < x.base + x.size; });
        uint8_t before[8];
        if (m == mods.end() || m->base == t.m.base || IsRuntime(m->path) || !Read(proc, w - 8, before, 8) || !EndsInCall(before + 8)) continue;
        break;
    }
    return look;
}

// Waits until none of the threads for which `busy` says so is left; returns how many still are.
template <class Busy>
int WaitThreads(HANDLE proc, DWORD pid, const Target& t, const std::vector<Module>& mods, DWORD ms, Busy busy)
{
    const ULONGLONG began = GetTickCount64();
    std::vector<DWORD> left = ThreadIds(pid);
    for (;;)
    {
        std::vector<DWORD> still;
        for (DWORD id : left)
        {
            HANDLE th = OpenThread(kThreadAccess, FALSE, id);
            if (!th) continue;
            if (busy(LookAt(proc, th, t, mods))) still.push_back(id);
            CloseHandle(th);
        }
        // Once seen outside, a thread isn't looked at again: nothing leads it back in.
        left = std::move(still);
        if (left.empty() || GetTickCount64() - began >= ms) return (int)left.size();
        Sleep(10);
    }
}

// ---------------------------------------------------------------------------------------- code it changed

// A module's file, to see what its code was before anyone changed it.
class FileImage
{
public:
    FileImage(const Module& m) : m_loadedAt(m.base)
    {
        HANDLE f = CreateFileW(m.path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (f == INVALID_HANDLE_VALUE) return;
        LARGE_INTEGER size{};
        GetFileSizeEx(f, &size);
        m_size = (uint64_t)size.QuadPart;
        HANDLE map = CreateFileMappingW(f, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (map) m_view = (const uint8_t*)MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0);
        if (map) CloseHandle(map);
        CloseHandle(f);
        const auto* dos = At<IMAGE_DOS_HEADER>(0);
        if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return;
        const auto* nt = At<IMAGE_NT_HEADERS64>((uint32_t)dos->e_lfanew);
        if (!nt || nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return;
        const uint64_t first = dos->e_lfanew + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader;
        for (uint32_t i = 0; i < nt->FileHeader.NumberOfSections; i++)
            if (const auto* s = At<IMAGE_SECTION_HEADER>(first + i * sizeof(IMAGE_SECTION_HEADER))) m_sections.push_back(*s);
        m_delta = (int64_t)(m.base - nt->OptionalHeader.ImageBase);
        m_reloc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    }
    ~FileImage() { if (m_view) UnmapViewOfFile(m_view); }
    FileImage(const FileImage&) = delete;
    FileImage& operator=(const FileImage&) = delete;

    // What the loader put at `address`.
    bool Original(uint64_t address, uint8_t* out, uint32_t n) const
    {
        const uint32_t rva = (uint32_t)(address - m_loadedAt);
        const uint8_t* p = Rva(rva, n);
        if (!p) return false;
        memcpy(out, p, n);
        for (uint32_t at = 0; m_delta && at + 8 <= m_reloc.Size;)
        {
            const uint8_t* block = Rva(m_reloc.VirtualAddress + at, 8);
            if (!block) return false;
            uint32_t page = 0, size = 0;
            memcpy(&page, block, 4);
            memcpy(&size, block + 4, 4);
            if (size < 8 || size > m_reloc.Size - at) break;
            if (page < rva + n && page + 0x1000 + 8 > rva)
            {
                const uint8_t* e = Rva(m_reloc.VirtualAddress + at + 8, size - 8);
                for (uint32_t i = 0; e && i + 2 <= size - 8; i += 2)
                {
                    uint16_t v = 0;
                    memcpy(&v, e + i, 2);
                    const uint32_t field = page + (v & 0xFFF);
                    if ((v >> 12) != IMAGE_REL_BASED_DIR64 || field + 8 <= rva || field >= rva + n) continue;
                    const uint8_t* q = Rva(field, 8);
                    if (!q) return false;
                    uint64_t value = 0;
                    memcpy(&value, q, 8);
                    value += (uint64_t)m_delta;
                    for (uint32_t k = 0; k < 8; k++)
                        if (field + k >= rva && field + k < rva + n) out[field + k - rva] = (uint8_t)(value >> (8 * k));
                }
            }
            at += size;
        }
        return true;
    }

private:
    template <class T> const T* At(uint64_t offset) const
    {
        return m_view && offset + sizeof(T) <= m_size ? (const T*)(m_view + offset) : nullptr;
    }
    const uint8_t* Rva(uint32_t rva, uint32_t n) const
    {
        for (const IMAGE_SECTION_HEADER& s : m_sections)
            if (rva >= s.VirtualAddress && (uint64_t)rva + n <= (uint64_t)s.VirtualAddress + s.SizeOfRawData &&
                (uint64_t)s.PointerToRawData + (rva - s.VirtualAddress) + n <= m_size)
                return m_view + s.PointerToRawData + (rva - s.VirtualAddress);
        return nullptr;
    }
    uint64_t m_loadedAt = 0, m_size = 0;
    const uint8_t* m_view = nullptr;
    std::vector<IMAGE_SECTION_HEADER> m_sections;
    IMAGE_DATA_DIRECTORY m_reloc{};
    int64_t m_delta = 0;
};

// A place in the program's code that leads into the DLL.
struct Patch
{
    uint64_t at = 0;
    std::vector<uint8_t> now, was; // `was` is empty when it couldn't be worked out
};

// If the bytes at `address` are a jump, where to (0 if not). `len`: how long it is.
uint64_t JumpTarget(HANDLE proc, uint64_t address, const uint8_t* b, size_t n, uint32_t& len)
{
    if (n >= 5 && b[0] == 0xE9)
    {
        int32_t rel = 0;
        memcpy(&rel, b + 1, 4);
        len = 5;
        return address + 5 + (int64_t)rel;
    }
    if (n >= 6 && b[0] == 0xFF && b[1] == 0x25)
    {
        int32_t rel = 0;
        memcpy(&rel, b + 2, 4);
        uint64_t to = 0;
        len = rel == 0 ? 14 : 6;
        return Read(proc, address + 6 + (int64_t)rel, &to, 8) ? to : 0;
    }
    if (n >= 12 && b[0] == 0x48 && b[1] >= 0xB8 && b[1] <= 0xBF) // mov reg, imm64, then jmp reg or push reg; ret
    {
        const uint8_t reg = b[1] - 0xB8;
        uint64_t to = 0;
        memcpy(&to, b + 2, 8);
        len = 12;
        if ((b[10] == 0xFF && b[11] == 0xE0 + reg) || (b[10] == 0x50 + reg && b[11] == 0xC3)) return to;
    }
    return 0;
}

bool Executable(HANDLE proc, uint64_t a)
{
    MEMORY_BASIC_INFORMATION mbi{};
    return VirtualQueryEx(proc, (LPCVOID)a, &mbi, sizeof(mbi)) && mbi.State == MEM_COMMIT &&
           (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) && !(mbi.Protect & PAGE_GUARD);
}

// Looks through the code of every other module, in the pages someone has written to (Windows gives those
// their own copy), for jumps that end up in the DLL. Hooking libraries jump there through a small piece
// of memory of their own.
std::vector<Patch> FindPatches(HANDLE proc, const Target& t, const std::vector<Module>& mods)
{
    std::vector<Patch> found;
    std::unordered_map<uint64_t, bool> exec; // by 64 KB region
    for (const Module& m : mods)
    {
        if (m.base == t.m.base) continue;
        IMAGE_NT_HEADERS64 nt;
        std::vector<IMAGE_SECTION_HEADER> sections;
        if (!Headers(proc, m, nt, sections)) continue;
        std::unique_ptr<FileImage> file;
        for (const IMAGE_SECTION_HEADER& s : sections)
        {
            if (!(s.Characteristics & IMAGE_SCN_MEM_EXECUTE) || !s.Misc.VirtualSize) continue;
            const uint64_t from = m.base + s.VirtualAddress, to = from + s.Misc.VirtualSize;
            std::vector<PSAPI_WORKING_SET_EX_INFORMATION> pages((size_t)((to - from + 0xFFF) >> 12));
            for (size_t i = 0; i < pages.size(); i++) pages[i].VirtualAddress = (PVOID)(from + (i << 12));
            if (pages.empty() || !QueryWorkingSetEx(proc, pages.data(), (DWORD)(pages.size() * sizeof(pages[0])))) continue;
            auto own = [&](size_t i) { return pages[i].VirtualAttributes.Valid && !pages[i].VirtualAttributes.Shared; };
            for (size_t i = 0; i < pages.size(); i++)
            {
                if (!own(i)) continue;
                size_t end = i + 1;
                while (end < pages.size() && end - i < 1024 && own(end)) end++;
                const uint64_t at = from + (i << 12), stop = std::min(to, from + (end << 12));
                std::vector<uint8_t> b((size_t)(std::min(to, stop + 32) - at));
                const size_t scan = (size_t)(stop - at);
                i = end - 1;
                if (!Read(proc, at, b.data(), b.size())) continue;
                for (size_t k = 0; k < scan; k++)
                {
                    if (b[k] != 0xE9 && !(b[k] == 0xFF && k + 1 < b.size() && b[k + 1] == 0x25) && b[k] != 0x48) continue;
                    uint32_t len = 0;
                    uint64_t dest = JumpTarget(proc, at + k, &b[k], b.size() - k, len);
                    if (!dest) continue;
                    // Follow it through whatever memory of its own the hook goes by.
                    for (int hop = 0; hop < 4 && dest && !t.InCode(dest); hop++)
                    {
                        const bool image = std::any_of(mods.begin(), mods.end(), [&](const Module& x) { return dest >= x.base && dest < x.base + x.size; });
                        const auto known = exec.find(dest >> 16);
                        const bool ok = !image && (known != exec.end() ? known->second : (exec[dest >> 16] = Executable(proc, dest)));
                        uint8_t next[16];
                        uint32_t unused = 0;
                        dest = ok && Read(proc, dest, next, sizeof(next)) ? JumpTarget(proc, dest, next, sizeof(next), unused) : 0;
                    }
                    if (!dest || !t.InCode(dest)) continue;

                    Patch p;
                    p.at = at + k;
                    if (!file) file = std::make_unique<FileImage>(m);
                    // The jump, and the filler after it, for as long as it differs from the file.
                    const uint32_t have = (uint32_t)std::min<size_t>(b.size() - k, 64), before = (uint32_t)std::min<size_t>(k, 16);
                    std::vector<uint8_t> orig(before + have);
                    if (file->Original(p.at - before, orig.data(), before + have))
                    {
                        uint32_t n = std::min(len, have);
                        if (len == 14 && !memcmp(&b[k + 6], &orig[before + 6], 8)) n = 6; // its pointer is elsewhere
                        while (n < have && n < 40 && b[k + n] != orig[before + n]) n++;
                        // Around it the code has to be what the file says, or the file isn't what was loaded
                        // (a packed program).
                        int same = 0, all = 0;
                        for (uint32_t j = 0; j < before; j++, all++) same += b[k - before + j] == orig[j];
                        for (uint32_t j = n; j < std::min(have, n + 16); j++, all++) same += b[k + j] == orig[before + j];
                        if (memcmp(&b[k], &orig[before], n) == 0) { k += len - 1; continue; } // always was like this
                        p.now.assign(b.begin() + k, b.begin() + k + n);
                        if (same * 4 >= all * 3) p.was.assign(orig.begin() + before, orig.begin() + before + n);
                    }
                    k += std::max<size_t>(p.now.size(), 1) - 1;
                    found.push_back(std::move(p));
                }
            }
        }
    }
    return found;
}

// Writes them with every thread held still, once none is in the middle of one.
bool WritePatches(HANDLE proc, DWORD pid, const std::vector<Patch>& patches, bool undo)
{
    if (patches.empty()) return true;
    bool ok = true;
    for (int attempt = 0; attempt < 50; attempt++)
    {
        std::vector<HANDLE> held;
        for (DWORD id : ThreadIds(pid))
            if (HANDLE th = OpenThread(kThreadAccess, FALSE, id))
            {
                if (SuspendThread(th) != (DWORD)-1) held.push_back(th);
                else CloseHandle(th);
            }
        bool clear = true;
        for (HANDLE th : held)
        {
            alignas(16) CONTEXT cx{};
            cx.ContextFlags = CONTEXT_CONTROL;
            if (!GetThreadContext(th, &cx)) continue;
            for (const Patch& p : patches) clear &= !(cx.Rip > p.at && cx.Rip < p.at + p.now.size());
        }
        if (clear || attempt == 49)
        {
            for (const Patch& p : patches)
            {
                const std::vector<uint8_t>& b = undo ? p.was : p.now;
                DWORD old = 0;
                SIZE_T wrote = 0;
                if (!VirtualProtectEx(proc, (LPVOID)p.at, b.size(), PAGE_EXECUTE_READWRITE, &old)) { ok = false; continue; }
                ok &= WriteProcessMemory(proc, (LPVOID)p.at, b.data(), b.size(), &wrote) && wrote == b.size();
                VirtualProtectEx(proc, (LPVOID)p.at, b.size(), old, &old);
                FlushInstructionCache(proc, (LPCVOID)p.at, b.size());
            }
            clear = true;
        }
        for (HANDLE th : held) { ResumeThread(th); CloseHandle(th); }
        if (clear) break;
        Sleep(1);
    }
    return ok;
}

// ---------------------------------------------------------------------------------------- running things there

bool Closed(HANDLE proc) { return WaitForSingleObject(proc, 0) == WAIT_OBJECT_0; }

enum class Ran { Ok, Failed, TimedOut, Closed };
Ran RunRemote(HANDLE proc, uint64_t fn, uint64_t arg, DWORD ms, DWORD& code, std::string& error)
{
    HANDLE th = CreateRemoteThread(proc, nullptr, 0, (LPTHREAD_START_ROUTINE)fn, (LPVOID)arg, 0, nullptr);
    if (!th)
    {
        const DWORD e = GetLastError();
        if (Closed(proc)) { error = "The program has closed."; return Ran::Closed; }
        error = "Couldn't start a thread in the program (error " + std::to_string(e) + ").";
        return Ran::Failed;
    }
    const HANDLE either[2] = { th, proc };
    const DWORD w = WaitForMultipleObjects(2, either, FALSE, ms);
    code = 0;
    GetExitCodeThread(th, &code);
    CloseHandle(th);
    if (Closed(proc)) { error = "The program closed while the DLL was unloading."; return Ran::Closed; }
    return w == WAIT_OBJECT_0 ? Ran::Ok : Ran::TimedOut;
}

bool WaitUnloaded(HANDLE proc, const Module& m, DWORD ms)
{
    for (const ULONGLONG began = GetTickCount64();;)
    {
        if (!StillLoaded(proc, m)) return true;
        if (GetTickCount64() - began >= ms) return false;
        Sleep(10);
    }
}

std::string Threads(int n) { return n == 1 ? "a thread" : std::to_string(n) + " threads"; }
} // namespace

std::vector<std::wstring> LoadedDlls(void* process)
{
    std::vector<std::wstring> out;
    for (Module& m : Modules((HANDLE)process)) out.push_back(std::move(m.path));
    return out;
}

bool DllLoaded(void* process, const std::wstring& dll)
{
    Module m;
    return FindLoaded((HANDLE)process, dll, m);
}

bool SameDll(const std::wstring& a, const std::wstring& b) { return SameFile(a, b); }

bool EjectDll(void* process, const std::wstring& dll, unsigned waitMs, std::string& error, bool force, bool* unsafe)
{
    const HANDLE proc = (HANDLE)process;
    if (unsafe) *unsafe = false;
    Target t;
    Module m;
    if (Closed(proc)) { error = "The program has closed."; return false; }
    if (!FindLoaded(proc, dll, m)) return true; // it unloaded itself already
    if (!Describe(proc, m, t)) { error = "Couldn't read the DLL in the program's memory."; return false; }
    const DWORD pid = GetProcessId(proc);
    const std::string name = WideToUtf8(FileName(m.path));
    const std::vector<Module> mods = Modules(proc);
    DWORD code = 0;

    // It cleans up after itself.
    if (t.unloadFn)
    {
        switch (RunRemote(proc, t.unloadFn, 0, waitMs, code, error))
        {
        case Ran::Ok: break;
        case Ran::TimedOut:
            error = name + " hasn't finished cleaning up (its x90_unload is still running). Is the program paused? Try again in a moment.";
            return false;
        default: return false;
        }
        if (code == 2)
        {
            if (WaitUnloaded(proc, m, waitMs)) return true;
            error = Closed(proc) ? "The program closed while the DLL was unloading."
                                 : name + " said it would unload itself, but it's still loaded.";
            return false;
        }
        if (!code && !force)
        {
            error = t.script ? "Code in " + name + " is still running, in a call that hasn't returned (a message box in a HOOK, "
                               "say). Its HOOKs are off; try again once it has."
                             : name + " said it can't unload right now.";
            if (unsafe) *unsafe = true;
            return false;
        }
        // It may have only told its threads to stop.
        if (code == 1 && !t.script) WaitThreads(proc, pid, t, mods, 2000, [](const Look& l) { return l.own || l.at; });
    }
    // Any other DLL. (Scripts built before x90_unload existed clean up when they are freed.)
    std::vector<Patch> patches;
    if (!t.script)
    {
        // Threads it started may be about to end by themselves.
        const int own = WaitThreads(proc, pid, t, mods, 500, [](const Look& l) { return l.own; });
        if (own && !force)
        {
            error = name + " still has " + Threads(own) + " running, so unloading it now would crash the program. Use its own "
                           "unload key if it has one, or export x90_unload from it (see the docs).";
            if (unsafe) *unsafe = true;
            return false;
        }
        patches = FindPatches(proc, t, mods);
        const int stuck = (int)std::count_if(patches.begin(), patches.end(), [](const Patch& p) { return p.was.empty(); });
        if (stuck && !force)
        {
            error = "The program's code still jumps into " + name + " in " + std::to_string(stuck) + (stuck == 1 ? " place" : " places") +
                    " x90 can't put back, so unloading it now would crash the program.";
            if (unsafe) *unsafe = true;
            return false;
        }
        patches.erase(std::remove_if(patches.begin(), patches.end(), [](const Patch& p) { return p.was.empty(); }), patches.end());
        WritePatches(proc, pid, patches, true);
        if (own && force)
            for (DWORD id : ThreadIds(pid))
                if (HANDLE th = OpenThread(kThreadAccess, FALSE, id))
                {
                    if (LookAt(proc, th, t, mods).own && TerminateThread(th, 0)) WaitForSingleObject(th, 1000);
                    CloseHandle(th);
                }
        if (WaitThreads(proc, pid, t, mods, 2000, [](const Look& l) { return l.inside; }) && !force)
        {
            WritePatches(proc, pid, patches, false); // as it was
            error = "The program is still busy inside " + name + ", so unloading it now would crash it. Try again in a moment.";
            if (unsafe) *unsafe = true;
            return false;
        }
    }

    // One DLL can hold several references (loaded more than once, or by another DLL), and only the last one
    // unloads it. Capped, so a pinned one can't loop forever.
    const uint64_t freeLib = (uint64_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "FreeLibrary");
    for (int i = 0; i < 64; i++)
    {
        const Ran r = RunRemote(proc, freeLib, m.base, waitMs, code, error);
        if (r == Ran::TimedOut)
            error = name + " hasn't finished unloading: its DllMain (or a global's destructor) is still running. Is the program paused?";
        if (r != Ran::Ok) return false;
        if (!StillLoaded(proc, m)) return true;
        if (!code) { error = "Windows wouldn't free " + name + "."; return false; }
    }
    error = name + " is still loaded: it's pinned, or another DLL uses it.";
    return false;
}
