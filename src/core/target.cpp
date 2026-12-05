#include "core/target.h"
#include "core/values.h"

#include <tlhelp32.h>
#include <dwmapi.h>
#pragma comment(lib, "dwmapi.lib")
#include <algorithm>
#include <cctype>
#include <cstring>
#include <iterator>

std::string WideToUtf8(const wchar_t* w)
{
    if (!w || !*w) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    std::string s(len > 0 ? len - 1 : 0, '\0');
    if (len > 1) WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), len, nullptr, nullptr);
    return s;
}

std::wstring Utf8ToWide(const std::string& s)
{
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), w.data(), n);
    return w;
}

std::string ProtectToString(DWORD p)
{
    std::string s;
    switch (p & 0xFF)
    {
    case PAGE_NOACCESS: s = "---"; break;
    case PAGE_READONLY: s = "R--"; break;
    case PAGE_READWRITE: s = "RW-"; break;
    case PAGE_WRITECOPY: s = "RC-"; break;
    case PAGE_EXECUTE: s = "--X"; break;
    case PAGE_EXECUTE_READ: s = "R-X"; break;
    case PAGE_EXECUTE_READWRITE: s = "RWX"; break;
    case PAGE_EXECUTE_WRITECOPY: s = "RCX"; break;
    default: s = p ? "???" : ""; break;
    }
    if (p & PAGE_GUARD) s += " G";
    if (p & PAGE_NOCACHE) s += " NC";
    if (p & PAGE_WRITECOMBINE) s += " WC";
    return s;
}

std::string StateToString(DWORD s)
{
    switch (s)
    {
    case MEM_COMMIT: return "Commit";
    case MEM_RESERVE: return "Reserve";
    case MEM_FREE: return "Free";
    default: return "?";
    }
}

std::string TypeToString(DWORD t)
{
    switch (t)
    {
    case MEM_IMAGE: return "Image";
    case MEM_MAPPED: return "Mapped";
    case MEM_PRIVATE: return "Private";
    default: return "";
    }
}

bool IsReadable(DWORD p)
{
    if (p & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    return (p & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                 PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

bool IsWritable(DWORD p)
{
    if (p & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    return (p & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

bool IsExecutable(DWORD p)
{
    return (p & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

bool EnableDebugPrivilege()
{
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return false;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    bool ok = LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege",&tp.Privileges[0].Luid) &&
              AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
              GetLastError() == ERROR_SUCCESS;
    CloseHandle(token);
    return ok;
}

bool IsElevated()
{
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION e{};
    DWORD sz = 0;
    bool r = GetTokenInformation(token, TokenElevation, &e, sizeof(e), &sz) && e.TokenIsElevated;
    CloseHandle(token);
    return r;
}

static bool QueryIs64(HANDLE h)
{
    BOOL wow = FALSE;
    if (!IsWow64Process(h, &wow)) return true;
    return !wow;
}

// Each process's main window title: the first visible, titled, unowned top-level window it has
// (what the taskbar would show).
static BOOL CALLBACK CollectWindowTitle(HWND hwnd, LPARAM lp)
{
    auto& titles = *(std::vector<std::pair<DWORD, std::string>>*)lp;
    if (!IsWindowVisible(hwnd) || GetWindow(hwnd, GW_OWNER)) return TRUE;
    if (GetWindowLongW(hwnd, GWL_EXSTYLE) & WS_EX_TOOLWINDOW) return TRUE;
    BOOL cloaked = FALSE; // hidden UWP / other-desktop windows
    if (SUCCEEDED(DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) && cloaked) return TRUE;
    wchar_t buf[256];
    if (GetWindowTextW(hwnd, buf, 256) <= 0) return TRUE;
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    titles.push_back({ pid, WideToUtf8(buf) });
    return TRUE;
}

std::vector<ProcessInfo> Process::Enumerate()
{
    std::vector<ProcessInfo> list;
    std::vector<std::pair<DWORD, std::string>> titles;
    EnumWindows(CollectWindowTitle, (LPARAM)&titles);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return list;
    PROCESSENTRY32W pe{ sizeof(pe) };
    if (Process32FirstW(snap, &pe))
    {
        do
        {
            ProcessInfo info;
            info.pid = pe.th32ProcessID;
            info.parentPid = pe.th32ParentProcessID;
            info.threads = pe.cntThreads;
            info.name = WideToUtf8(pe.szExeFile);
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (h)
            {
                info.is64 = QueryIs64(h);
                wchar_t path[MAX_PATH];
                DWORD len = MAX_PATH;
                if (QueryFullProcessImageNameW(h, 0, path, &len)) info.path = WideToUtf8(path);
                CloseHandle(h);
            }
            else
            {
                info.accessible = false;
            }
            for (const auto& t : titles)
            {
                if (t.first != info.pid) continue;
                info.title = t.second;
                break;
            }
            if (info.pid != 0) list.push_back(std::move(info));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return list;
}

bool Process::Open(DWORD pid, std::string& error)
{
    Close();
    DWORD access = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                   PROCESS_QUERY_INFORMATION | PROCESS_SUSPEND_RESUME;
    HANDLE h = OpenProcess(access, FALSE, pid);
    if (!h)
    {
        // Fall back to read-only access.
        h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!h)
        {
            error = "OpenProcess failed (error " + std::to_string(GetLastError()) + "). Try running as administrator.";
            return false;
        }
    }
    m_handle = h;
    m_pid = pid;
    m_is64 = QueryIs64(h);

    wchar_t path[MAX_PATH * 2];
    DWORD len = (DWORD)std::size(path);
    if (QueryFullProcessImageNameW(h, 0, path, &len))
    {
        std::string full = WideToUtf8(path);
        size_t slash = full.find_last_of("\\/");
        m_name = slash == std::string::npos ? full : full.substr(slash + 1);
    }
    else
    {
        m_name = "pid " + std::to_string(pid);
    }
    RefreshModules();
    return true;
}

void Process::Close()
{
    m_symbols.Stop(); // uses the handle
    if (m_handle)
    {
        if (m_suspended) Resume();
        CloseHandle(m_handle);
    }
    m_handle = nullptr;
    m_pid = 0;
    m_name.clear();
    m_suspended = false;
    {
        std::lock_guard<std::mutex> lock(m_modMutex);
        m_modules.clear();
    }
    std::lock_guard<std::mutex> lock(m_stackMutex);
    m_stackTops.clear();
    m_stackTopsTick = 0;
}

bool Process::IsAlive() const
{
    if (!m_handle) return false;
    DWORD code = 0;
    return GetExitCodeProcess(m_handle, &code) && code == STILL_ACTIVE;
}

size_t Process::Read(uint64_t address, void* buffer, size_t size, std::vector<uint8_t>* valid) const
{
    if (valid) valid->assign(size, 0);
    if (!m_handle || size == 0) return 0;

    SIZE_T got = 0;
    if (ReadProcessMemory(m_handle, (LPCVOID)address, buffer, size, &got) && got == size)
    {
        if (valid) valid->assign(size, 1);
        return size;
    }

    // Partial: go page by page.
    memset(buffer, 0, size);
    size_t total = 0;
    uint64_t cur = address;
    uint64_t end = address + size;
    while (cur < end)
    {
        uint64_t pageEnd = (cur & ~0xFFFull) + 0x1000;
        size_t chunk = (size_t)(std::min(pageEnd, end) - cur);
        uint8_t* dst = (uint8_t*)buffer + (cur - address);
        SIZE_T r = 0;
        if (ReadProcessMemory(m_handle, (LPCVOID)cur, dst, chunk, &r) && r == chunk)
        {
            total += chunk;
            if (valid) memset(valid->data() + (cur - address), 1, chunk);
        }
        cur += chunk;
    }
    return total;
}

bool Process::ReadExact(uint64_t address, void* buffer, size_t size) const
{
    SIZE_T got = 0;
    return m_handle && ReadProcessMemory(m_handle, (LPCVOID)address, buffer, size, &got) && got == size;
}

bool Process::ReadPointer(uint64_t address, uint64_t& out) const
{
    out = 0;
    if (m_is64) return ReadExact(address, &out, 8);
    uint32_t v = 0;
    if (!ReadExact(address, &v, 4)) return false;
    out = v;
    return true;
}

bool Process::Write(uint64_t address, const void* buffer, size_t size) const
{
    if (!m_handle) return false;
    SIZE_T w = 0;
    if (WriteProcessMemory(m_handle, (LPVOID)address, buffer, size, &w) && w == size) return true;

    DWORD old = 0;
    if (!VirtualProtectEx(m_handle, (LPVOID)address, size, PAGE_EXECUTE_READWRITE, &old)) return false;
    bool ok = WriteProcessMemory(m_handle, (LPVOID)address, buffer, size, &w) && w == size;
    VirtualProtectEx(m_handle, (LPVOID)address, size, old, &old);
    if (ok) FlushInstructionCache(m_handle, (LPCVOID)address, size);
    return ok;
}

std::vector<RegionInfo> Process::QueryRegions(bool committedOnly) const
{
    std::vector<RegionInfo> out;
    if (!m_handle) return out;
    uint64_t addr = 0;
    MEMORY_BASIC_INFORMATION mbi;
    while (addr < MaxAddress() && VirtualQueryEx(m_handle, (LPCVOID)addr, &mbi, sizeof(mbi)) == sizeof(mbi))
    {
        RegionInfo r;
        r.base = (uint64_t)mbi.BaseAddress;
        r.size = mbi.RegionSize;
        r.allocBase = (uint64_t)mbi.AllocationBase;
        r.state = mbi.State;
        r.protect = mbi.Protect;
        r.type = mbi.Type;
        if (!committedOnly || r.state == MEM_COMMIT) out.push_back(r);
        uint64_t next = r.base + r.size;
        if (next <= addr) break;
        addr = next;
    }
    return out;
}

bool Process::QueryRegion(uint64_t address, RegionInfo& r) const
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!m_handle || VirtualQueryEx(m_handle, (LPCVOID)address, &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    r.base = (uint64_t)mbi.BaseAddress;
    r.size = mbi.RegionSize;
    r.allocBase = (uint64_t)mbi.AllocationBase;
    r.state = mbi.State;
    r.protect = mbi.Protect;
    r.type = mbi.Type;
    return true;
}

void Process::RefreshModules()
{
    std::vector<ModuleInfo> mods;
    HANDLE snap = INVALID_HANDLE_VALUE;
    for (int tries = 0; tries < 5 && snap == INVALID_HANDLE_VALUE; tries++)
    {
        snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, m_pid);
        if (snap == INVALID_HANDLE_VALUE && GetLastError() != ERROR_BAD_LENGTH) break;
    }
    if (snap != INVALID_HANDLE_VALUE)
    {
        MODULEENTRY32W me{ sizeof(me) };
        if (Module32FirstW(snap, &me))
        {
            do
            {
                ModuleInfo m;
                m.name = WideToUtf8(me.szModule);
                m.path = WideToUtf8(me.szExePath);
                m.base = (uint64_t)me.modBaseAddr;
                m.size = me.modBaseSize;
                mods.push_back(std::move(m));
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }
    std::sort(mods.begin(), mods.end(), [](const ModuleInfo& a, const ModuleInfo& b) { return a.base < b.base; });
    if (m_symbols.Running()) m_symbols.Sync(mods);
    std::lock_guard<std::mutex> lock(m_modMutex);
    m_modules = std::move(mods);
}

std::vector<ModuleInfo> Process::Modules() const
{
    std::lock_guard<std::mutex> lock(m_modMutex);
    return m_modules;
}

bool Process::ModuleFromAddress(uint64_t address, ModuleInfo& out) const
{
    std::lock_guard<std::mutex> lock(m_modMutex);
    auto it = std::upper_bound(m_modules.begin(), m_modules.end(), address,
                               [](uint64_t a, const ModuleInfo& m) { return a < m.base; });
    if (it == m_modules.begin()) return false;
    --it;
    if (address < it->base + it->size)
    {
        out = *it;
        return true;
    }
    return false;
}

std::string Process::Symbolize(uint64_t address) const
{
    ModuleInfo m;
    if (ModuleFromAddress(address, m))
    {
        // The name as it is, never quoted: the parser matches loaded module names whole, dashes,
        // spaces and all.
        return m.name + "+" + ToHex(address - m.base);
    }
    return ToHex(address, m_is64 ? 16 : 8);
}

static bool IEquals(const std::string& a, const std::string& b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++)
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return false;
    return true;
}

bool Process::FindModule(const std::string& rawName, ModuleInfo& out) const
{
    // Accept the quoted form Symbolize gives names with dashes or spaces ("my-game.dll").
    std::string name = rawName;
    if (name.size() >= 2 && name.front() == '"' && name.back() == '"') name = name.substr(1, name.size() - 2);
    std::lock_guard<std::mutex> lock(m_modMutex);
    for (const auto& m : m_modules)
    {
        if (IEquals(m.name, name))
        {
            out = m;
            return true;
        }
    }
    return false;
}

namespace
{
struct ThreadBasicInfo // THREAD_BASIC_INFORMATION
{
    LONG exitStatus;
    PVOID tebBaseAddress;
    struct { HANDLE process, thread; } clientId;
    ULONG_PTR affinityMask;
    LONG priority;
    LONG basePriority;
};
typedef LONG(NTAPI* NtQueryInformationThreadFn)(HANDLE, ULONG, PVOID, ULONG, PULONG);
} // namespace

std::vector<uint64_t> Process::ThreadStackTops() const
{
    std::vector<uint64_t> tops;
    if (!m_handle) return tops;
    static auto query = (NtQueryInformationThreadFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread");
    if (!query) return tops;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return tops;
    // The kernel32 a WOW64 game's threads run through is the 32-bit one, below 4 GB.
    ModuleInfo k32;
    bool haveK32 = false;
    {
        std::lock_guard<std::mutex> lock(m_modMutex);
        for (const auto& m : m_modules)
            if (_stricmp(m.name.c_str(), "kernel32.dll") == 0 && m.base + m.size - 1 <= MaxAddress())
            {
                k32 = m;
                haveK32 = true;
                break;
            }
    }
    THREADENTRY32 te{ sizeof(te) };
    for (BOOL ok = Thread32First(snap, &te); ok; ok = Thread32Next(snap, &te))
    {
        if (te.th32OwnerProcessID != m_pid) continue;
        HANDLE th = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
        if (!th) th = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID);
        uint64_t top = 0;
        if (th)
        {
            ThreadBasicInfo tbi{};
            if (query(th, 0 /*ThreadBasicInformation*/, &tbi, sizeof(tbi), nullptr) >= 0 && tbi.tebBaseAddress)
            {
                const uint64_t teb = (uint64_t)tbi.tebBaseAddress;
                if (m_is64)
                    ReadExact(teb + 8, &top, 8); // NT_TIB64.StackBase
                else
                {
                    uint32_t t32 = 0; // a WOW64 thread's 32-bit TEB sits 0x2000 past its 64-bit one
                    if (ReadExact(teb + 0x2000 + 4, &t32, 4)) top = t32; // NT_TIB32.StackBase
                }
            }
            CloseHandle(th);
        }
        // Windows starts each thread a random distance below StackBase, so StackBase itself doesn't keep
        // the thread's frames at a fixed offset across runs. Anchor at the outermost return address into
        // kernel32 (BaseThreadInitThunk calling the thread's start routine) instead: everything the
        // thread's own code keeps on its stack sits a fixed distance below that. Falls back to StackBase.
        if (top && haveK32)
        {
            const int ps = PointerSize();
            uint8_t buf[0x1000];
            const uint64_t lo = top - sizeof(buf);
            if (ReadExact(lo, buf, sizeof(buf)))
                for (int off = (int)sizeof(buf) - ps; off >= 0; off -= ps)
                {
                    uint64_t v = 0;
                    memcpy(&v, buf + off, ps);
                    if (v >= k32.base && v < k32.base + k32.size)
                    {
                        top = lo + off;
                        break;
                    }
                }
        }
        // Keep a slot for a thread we can't read, so later threads keep their numbers.
        tops.push_back(top);
    }
    CloseHandle(snap);
    return tops;
}

bool Process::ThreadStackTop(int index, uint64_t& out) const
{
    if (index < 0) return false;
    std::lock_guard<std::mutex> lock(m_stackMutex);
    const ULONGLONG now = GetTickCount64();
    if (m_stackTops.empty() || now - m_stackTopsTick > 1000)
    {
        m_stackTops = ThreadStackTops();
        m_stackTopsTick = now;
    }
    if (index >= (int)m_stackTops.size() || !m_stackTops[index]) return false;
    out = m_stackTops[index];
    return true;
}

typedef LONG(NTAPI* NtProcFn)(HANDLE);

static NtProcFn GetNtFn(const char* name)
{
    return (NtProcFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name);
}

bool Process::Suspend()
{
    static NtProcFn fn = GetNtFn("NtSuspendProcess");
    if (!m_handle || !fn || m_suspended) return false;
    if (fn(m_handle) >= 0) m_suspended = true;
    return m_suspended;
}

bool Process::Resume()
{
    static NtProcFn fn = GetNtFn("NtResumeProcess");
    if (!m_handle || !fn || !m_suspended) return false;
    if (fn(m_handle) >= 0) m_suspended = false;
    return !m_suspended;
}

// ---------------------------------------------------------------------------
// Address expression evaluator

namespace
{
struct ExprParser
{
    const Process& proc;
    const std::string& s;
    size_t pos = 0;
    std::string error;

    void SkipWs()
    {
        while (pos < s.size() && isspace((unsigned char)s[pos])) pos++;
    }

    bool Fail(const std::string& msg)
    {
        if (error.empty()) error = msg;
        return false;
    }

    bool ParseExpr(uint64_t& out)
    {
        if (!ParseTerm(out)) return false;
        for (;;)
        {
            SkipWs();
            if (pos >= s.size() || (s[pos] != '+' && s[pos] != '-')) return true;
            char op = s[pos++];
            uint64_t rhs;
            if (!ParseTerm(rhs)) return false;
            out = op == '+' ? out + rhs : out - rhs;
        }
    }

    bool ParseTerm(uint64_t& out)
    {
        if (!ParseFactor(out)) return false;
        for (;;)
        {
            SkipWs();
            if (pos >= s.size() || s[pos] != '*') return true;
            pos++;
            uint64_t rhs;
            if (!ParseFactor(rhs)) return false;
            out *= rhs;
        }
    }

    // After a module's name: "!Function" is a debug symbol in it. 0 = no '!', 1 = resolved, -1 = failed.
    int SymbolAfter(const std::string& module, uint64_t& out)
    {
        if (pos >= s.size() || s[pos] != '!') return 0;
        const size_t b = ++pos;
        while (pos < s.size() && (isalnum((unsigned char)s[pos]) || strchr("_@?$:~", s[pos]))) pos++;
        if (pos == b)
        {
            Fail("Expected a function name after '!'");
            return -1;
        }
        std::string err;
        if (!proc.Symbols().AddressOf(module, s.substr(b, pos - b), out, &err))
        {
            Fail(err);
            return -1;
        }
        return 1;
    }

    bool ParseFactor(uint64_t& out)
    {
        SkipWs();
        if (pos >= s.size()) return Fail("Unexpected end of expression");
        char c = s[pos];
        if (c == '[')
        {
            pos++;
            uint64_t inner;
            if (!ParseExpr(inner)) return false;
            SkipWs();
            if (pos >= s.size() || s[pos] != ']') return Fail("Missing ']'");
            pos++;
            if (!proc.ReadPointer(inner, out)) return Fail("Cannot read pointer at " + ToHex(inner));
            return true;
        }
        if (c == '(')
        {
            pos++;
            if (!ParseExpr(out)) return false;
            SkipWs();
            if (pos >= s.size() || s[pos] != ')') return Fail("Missing ')'");
            pos++;
            return true;
        }
        if (c == '"')
        {
            size_t end = s.find('"', pos + 1);
            if (end == std::string::npos) return Fail("Missing closing quote");
            std::string name = s.substr(pos + 1, end - pos - 1);
            pos = end + 1;
            ModuleInfo m;
            if (!proc.FindModule(name, m)) return Fail("Module '" + name + "' isn't loaded in this process");
            out = m.base;
            return true;
        }
        // A loaded module's name, written as it is: dashes, spaces and all (test-prog.exe,
        // "My Game.exe"). The longest name that matches here and isn't followed by more of a word.
        // (Skipped for a plain hex number, the common case, so this doesn't copy the list for it.)
        size_t peek = pos;
        while (peek < s.size() && isxdigit((unsigned char)s[peek])) peek++;
        const bool plainHex = peek > pos && (peek == s.size() || !(isalnum((unsigned char)s[peek]) || s[peek] == '_' ||
                                                                 s[peek] == '.' || s[peek] == ' ' || s[peek] == '-'));
        if (!plainHex)
        {
            size_t bestLen = 0;
            uint64_t bestBase = 0;
            std::string bestName;
            for (const ModuleInfo& mi : proc.Modules())
            {
                const size_t n = mi.name.size();
                if (n <= bestLen || pos + n > s.size() || _strnicmp(s.c_str() + pos, mi.name.c_str(), n) != 0) continue;
                const char next = pos + n < s.size() ? s[pos + n] : 0;
                if (isalnum((unsigned char)next) || next == '_' || next == '.') continue;
                bestLen = n;
                bestBase = mi.base;
                bestName = mi.name;
            }
            if (bestLen)
            {
                pos += bestLen;
                const int sym = SymbolAfter(bestName, out);
                if (sym < 0) return false;
                if (sym == 0) out = bestBase;
                return true;
            }
        }

        size_t start = pos;
        while (pos < s.size() && (isalnum((unsigned char)s[pos]) || s[pos] == '_' || s[pos] == '.' || s[pos] == '#')) pos++;
        if (pos == start) return Fail(std::string("Unexpected '") + c + "'");
        // test-prog.exe: a dash between two words that aren't numbers is part of the name.
        pos = DashedNameEnd(s, start, pos);
        std::string tok = s.substr(start, pos - start);

        // kernel32!CreateFileW: the module may be written without its extension.
        if (pos < s.size() && s[pos] == '!')
        {
            ModuleInfo sm;
            if (!proc.FindModule(tok, sm) && !proc.FindModule(tok + ".dll", sm) && !proc.FindModule(tok + ".exe", sm))
                return Fail("Module '" + tok + "' isn't loaded in this process");
            return SymbolAfter(sm.name, out) > 0;
        }

        // A module name that isn't loaded (yet): say so, rather than "unknown symbol".
        if (tok.find('-') != std::string::npos ||
            (tok.size() > 4 && (_stricmp(tok.c_str() + tok.size() - 4, ".exe") == 0 ||
                                _stricmp(tok.c_str() + tok.size() - 4, ".dll") == 0)))
        {
            ModuleInfo dm;
            if (!proc.FindModule(tok, dm)) return Fail("Module '" + tok + "' isn't loaded in this process");
        }
        ModuleInfo m;
        if (proc.FindModule(tok, m))
        {
            out = m.base;
            return true;
        }
        // THREADSTACKn: the top of the n-th thread's stack (pointer scan bases).
        if (tok.size() > 11 && _strnicmp(tok.c_str(), "THREADSTACK", 11) == 0 &&
            tok.find_first_not_of("0123456789", 11) == std::string::npos)
        {
            const int n = atoi(tok.c_str() + 11);
            if (!proc.ThreadStackTop(n, out)) return Fail("No thread " + tok.substr(11) + " in the target");
            return true;
        }
        if (tok[0] == '#')
        {
            out = strtoull(tok.c_str() + 1, nullptr, 10);
            return true;
        }
        if (ParseHexU64(tok, out)) return true;
        return Fail("Unknown symbol '" + tok + "'");
    }
};
} // namespace

bool EvaluateAddress(const Process& proc, const std::string& expr, uint64_t& out, std::string* error)
{
    ExprParser p{ proc, expr };
    uint64_t v = 0;
    bool ok = p.ParseExpr(v);
    if (ok)
    {
        p.SkipWs();
        if (p.pos != expr.size()) ok = p.Fail("Unexpected trailing characters");
    }
    if (!ok)
    {
        if (error) *error = p.error;
        return false;
    }
    out = v;
    return true;
}

static bool IsNumberWord(const std::string& w)
{
    // A number in an expression: hex (with or without 0x), or #decimal.
    size_t i = 0;
    if (w.size() > 1 && w[0] == '#') i = 1;
    else if (w.size() > 2 && w[0] == '0' && (w[1] == 'x' || w[1] == 'X')) i = 2;
    if (i >= w.size()) return false;
    for (; i < w.size(); i++)
        if (!isxdigit((unsigned char)w[i])) return false;
    return true;
}

size_t DashedNameEnd(const std::string& s, size_t start, size_t end)
{
    auto wordChar = [&](size_t i) { return isalnum((unsigned char)s[i]) || s[i] == '_' || s[i] == '.' || s[i] == '#'; };
    size_t lastWord = start; // where the word just before the next '-' begins
    while (end + 1 < s.size() && s[end] == '-' && wordChar(end + 1))
    {
        size_t r = end + 1;
        while (r < s.size() && wordChar(r)) r++;
        if (IsNumberWord(s.substr(lastWord, end - lastWord)) || IsNumberWord(s.substr(end + 1, r - end - 1)))
            break; // game.exe-10, 1000-game.exe: a minus
        lastWord = end + 1;
        end = r;
    }
    return end;
}

std::string UnquoteModuleNames(const std::string& expr)
{
    if (expr.find('"') == std::string::npos) return expr;
    std::string out;
    for (size_t i = 0; i < expr.size(); i++)
    {
        const size_t end = expr[i] == '"' ? expr.find('"', i + 1) : std::string::npos;
        if (end != std::string::npos && end > i + 1)
        {
            out.append(expr, i + 1, end - i - 1); // the name, without its quotes
            i = end;
        }
        else out += expr[i];
    }
    return out;
}

std::string UnquoteHookModules(const std::string& source)
{
    if (source.find("\\\"") == std::string::npos) return source; // nothing escaped anywhere
    std::string out;
    size_t i = 0;
    while (i < source.size())
    {
        size_t at = std::string::npos;
        for (const char* key : { "HOOK(\"", "Original(\"" })
        {
            const size_t k = source.find(key, i);
            if (k != std::string::npos && (at == std::string::npos || k < at)) at = k + strlen(key);
        }
        if (at == std::string::npos) break;
        // The literal's value (only \" and \\ escapes make sense in an address), up to its closing quote.
        std::string value;
        size_t e = at;
        for (; e < source.size() && source[e] != '"' && source[e] != '\n'; e++)
        {
            if (source[e] == '\\' && e + 1 < source.size()) e++;
            value += source[e];
        }
        out.append(source, i, at - i);
        if (e >= source.size() || source[e] != '"') // unterminated: leave the rest as it is
        {
            i = at;
            continue;
        }
        std::string fixed;
        for (char c : UnquoteModuleNames(value))
        {
            if (c == '"' || c == '\\') fixed += '\\';
            fixed += c;
        }
        out += fixed;
        i = e; // from the closing quote on
    }
    out.append(source, i, std::string::npos);
    return out;
}
