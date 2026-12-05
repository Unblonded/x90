#include "core/symbols.h"
#include "core/target.h"

#include <dbghelp.h>
#include <winhttp.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cwctype>

#pragma comment(lib, "dbghelp.lib")
#pragma comment(lib, "winhttp.lib")

namespace
{
std::wstring Lower(std::wstring s)
{
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}

std::string LowerA(std::string s)
{
    for (auto& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

// "kernel32.dll" -> "kernel32": DbgHelp names modules by their file name without the extension.
std::string ModuleStem(const std::string& name)
{
    const size_t dot = name.find_last_of('.');
    return dot == std::string::npos ? name : name.substr(0, dot);
}

bool MakeDirs(const std::wstring& dir)
{
    if (dir.empty()) return false;
    if (CreateDirectoryW(dir.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS) return true;
    const size_t slash = dir.find_last_of(L"\\/");
    if (slash == std::wstring::npos || slash == 0) return false;
    if (!MakeDirs(dir.substr(0, slash))) return false;
    return CreateDirectoryW(dir.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS;
}

bool FileExists(const std::wstring& path)
{
    const DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

// The PDB a loaded module was built with, from its CodeView debug record in the target's memory.
struct PdbId
{
    std::string file; // "ntdll.pdb"
    std::string key;  // GUID + age, as the symbol server names the folder
};

bool ReadPdbId(HANDLE process, uint64_t base, PdbId& out)
{
    auto read = [&](uint64_t a, void* p, size_t n) {
        SIZE_T got = 0;
        return ReadProcessMemory(process, (LPCVOID)(uintptr_t)a, p, n, &got) && got == n;
    };
    IMAGE_DOS_HEADER dos;
    if (!read(base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    const uint64_t nt = base + (uint32_t)dos.e_lfanew;
    DWORD sig = 0;
    WORD magic = 0;
    if (!read(nt, &sig, 4) || sig != IMAGE_NT_SIGNATURE) return false;
    const uint64_t opt = nt + 4 + sizeof(IMAGE_FILE_HEADER);
    if (!read(opt, &magic, 2)) return false;
    IMAGE_DATA_DIRECTORY dd{};
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        IMAGE_OPTIONAL_HEADER64 oh;
        if (!read(opt, &oh, sizeof(oh)) || oh.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_DEBUG) return false;
        dd = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    }
    else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
    {
        IMAGE_OPTIONAL_HEADER32 oh;
        if (!read(opt, &oh, sizeof(oh)) || oh.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_DEBUG) return false;
        dd = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    }
    else return false;
    if (!dd.VirtualAddress || dd.Size < sizeof(IMAGE_DEBUG_DIRECTORY)) return false;
    const size_t count = std::min<size_t>(dd.Size / sizeof(IMAGE_DEBUG_DIRECTORY), 32);
    std::vector<IMAGE_DEBUG_DIRECTORY> dirs(count);
    if (!read(base + dd.VirtualAddress, dirs.data(), count * sizeof(IMAGE_DEBUG_DIRECTORY))) return false;
    for (const auto& d : dirs)
    {
        if (d.Type != IMAGE_DEBUG_TYPE_CODEVIEW || !d.AddressOfRawData || d.SizeOfData < 24) continue;
        struct
        {
            DWORD sig;
            GUID guid;
            DWORD age;
            char name[MAX_PATH];
        } cv{};
        const size_t n = std::min<size_t>(d.SizeOfData, sizeof(cv));
        if (!read(base + d.AddressOfRawData, &cv, n) || cv.sig != 'SDSR') continue; // "RSDS"
        cv.name[sizeof(cv.name) - 1] = 0;
        std::string file = cv.name;
        const size_t slash = file.find_last_of("\\/");
        if (slash != std::string::npos) file = file.substr(slash + 1);
        if (file.empty()) continue;
        char key[64];
        snprintf(key, sizeof(key), "%08lX%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%lX", cv.guid.Data1, cv.guid.Data2,
                 cv.guid.Data3, cv.guid.Data4[0], cv.guid.Data4[1], cv.guid.Data4[2], cv.guid.Data4[3], cv.guid.Data4[4],
                 cv.guid.Data4[5], cv.guid.Data4[6], cv.guid.Data4[7], cv.age);
        out.file = file;
        out.key = key;
        return true;
    }
    return false;
}

// An exported name in a loaded module, from its export table in the target's memory. A forwarded
// export ("KERNELBASE.Sleep") comes back in `forward` instead, with false.
bool ExportAddress(HANDLE process, uint64_t base, const std::string& name, uint64_t& out, std::string* forward)
{
    auto read = [&](uint64_t a, void* p, size_t n) {
        SIZE_T got = 0;
        return ReadProcessMemory(process, (LPCVOID)(uintptr_t)a, p, n, &got) && got == n;
    };
    IMAGE_DOS_HEADER dos;
    if (!read(base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    const uint64_t opt = base + (uint32_t)dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER);
    WORD magic = 0;
    if (!read(opt, &magic, 2)) return false;
    IMAGE_DATA_DIRECTORY dd{};
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        IMAGE_OPTIONAL_HEADER64 oh;
        if (!read(opt, &oh, sizeof(oh)) || oh.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) return false;
        dd = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    }
    else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
    {
        IMAGE_OPTIONAL_HEADER32 oh;
        if (!read(opt, &oh, sizeof(oh)) || oh.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) return false;
        dd = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    }
    else return false;
    if (!dd.VirtualAddress || dd.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) return false;
    IMAGE_EXPORT_DIRECTORY ed;
    if (!read(base + dd.VirtualAddress, &ed, sizeof(ed)) || ed.NumberOfNames > 65536 || ed.NumberOfFunctions > 65536) return false;
    std::vector<DWORD> names(ed.NumberOfNames), funcs(ed.NumberOfFunctions);
    std::vector<WORD> ords(ed.NumberOfNames);
    if (names.empty() || funcs.empty() || !read(base + ed.AddressOfNames, names.data(), names.size() * 4) ||
        !read(base + ed.AddressOfNameOrdinals, ords.data(), ords.size() * 2) ||
        !read(base + ed.AddressOfFunctions, funcs.data(), funcs.size() * 4))
        return false;
    std::vector<char> buf(name.size() + 1);
    for (size_t i = 0; i < names.size(); i++)
    {
        if (!read(base + names[i], buf.data(), buf.size()) || memcmp(buf.data(), name.c_str(), buf.size()) != 0) continue;
        if (ords[i] >= funcs.size()) return false;
        const DWORD rva = funcs[ords[i]];
        if (rva >= dd.VirtualAddress && rva < dd.VirtualAddress + dd.Size)
        {
            char fwd[256] = {};
            SIZE_T got = 0;
            ReadProcessMemory(process, (LPCVOID)(uintptr_t)(base + rva), fwd, sizeof(fwd) - 1, &got);
            if (forward) *forward = fwd;
            return false;
        }
        out = base + rva;
        return true;
    }
    return false;
}

// GET https://msdl.microsoft.com/download/symbols/<file>/<key>/<file> into `dest`.
bool HttpDownload(const std::wstring& path, const std::wstring& dest, const std::atomic<bool>& stop)
{
    bool ok = false;
    HINTERNET s = WinHttpOpen(L"x90-symbols/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                              WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s) return false;
    WinHttpSetTimeouts(s, 10000, 10000, 15000, 30000);
    HINTERNET c = WinHttpConnect(s, L"msdl.microsoft.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
    HINTERNET r = c ? WinHttpOpenRequest(c, L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                         WINHTTP_FLAG_SECURE)
                    : nullptr;
    if (r && WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(r, nullptr))
    {
        DWORD status = 0, len = sizeof(status);
        WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status,
                            &len, WINHTTP_NO_HEADER_INDEX);
        if (status == 200)
        {
            const std::wstring part = dest + L".part";
            HANDLE f = CreateFileW(part.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (f != INVALID_HANDLE_VALUE)
            {
                std::vector<char> buf(64 * 1024);
                ok = true;
                for (;;)
                {
                    DWORD got = 0;
                    if (stop || !WinHttpReadData(r, buf.data(), (DWORD)buf.size(), &got)) { ok = false; break; }
                    if (!got) break;
                    DWORD wrote = 0;
                    if (!WriteFile(f, buf.data(), got, &wrote, nullptr) || wrote != got) { ok = false; break; }
                }
                CloseHandle(f);
                if (ok) ok = MoveFileExW(part.c_str(), dest.c_str(), MOVEFILE_REPLACE_EXISTING) != 0;
                if (!ok) DeleteFileW(part.c_str());
            }
        }
    }
    if (r) WinHttpCloseHandle(r);
    if (c) WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
    return ok;
}
} // namespace

void SymbolTable::Start(HANDLE process, const std::wstring& cacheDir, bool download)
{
    Stop();
    m_process = process;
    m_cacheDir = cacheDir;
    m_download = download;
    {
        std::lock_guard<std::mutex> lock(m_dbgMutex);
        SymSetOptions(SYMOPT_UNDNAME | SYMOPT_FAIL_CRITICAL_ERRORS | SYMOPT_NO_PROMPTS | SYMOPT_AUTO_PUBLICS |
                      SYMOPT_INCLUDE_32BIT_MODULES | SYMOPT_CASE_INSENSITIVE);
        if (!SymInitializeW(m_process, L"", FALSE)) return;
    }
    m_stop = false;
    m_running = true;
    m_thread = std::thread([this] { Worker(); });
}

void SymbolTable::Stop()
{
    if (!m_running) return;
    m_stop = true;
    m_queueCv.notify_all();
    if (m_thread.joinable()) m_thread.join();
    {
        std::lock_guard<std::mutex> lock(m_dbgMutex);
        SymCleanup(m_process);
    }
    m_running = false;
    std::lock_guard<std::mutex> q(m_queueMutex);
    m_queue.clear();
    m_seen.clear();
    std::lock_guard<std::mutex> i(m_infoMutex);
    m_loaded.clear();
    m_current.clear();
    std::lock_guard<std::mutex> c(m_cacheMutex);
    m_cache.clear();
    m_nameCache.clear();
}

void SymbolTable::Sync(const std::vector<ModuleInfo>& modules)
{
    if (!m_running) return;
    wchar_t win[MAX_PATH] = L"";
    GetWindowsDirectoryW(win, MAX_PATH);
    const std::wstring winDir = Lower(win) + L"\\";
    bool added = false;
    {
        std::lock_guard<std::mutex> lock(m_queueMutex);
        for (const auto& m : modules)
        {
            if (!m_seen.insert(m.base).second) continue;
            Job j;
            j.name = m.name;
            j.path = m.path;
            j.base = m.base;
            j.size = m.size;
            j.system = Lower(Utf8ToWide(m.path)).rfind(winDir, 0) == 0;
            // The game's own modules first: those are the ones you're likely looking at.
            if (j.system) m_queue.push_back(std::move(j));
            else m_queue.push_front(std::move(j));
            added = true;
        }
    }
    if (added) m_queueCv.notify_all();
}

void SymbolTable::Worker()
{
    for (;;)
    {
        Job j;
        {
            std::unique_lock<std::mutex> lock(m_queueMutex);
            m_queueCv.wait(lock, [&] { return m_stop || !m_queue.empty(); });
            if (m_stop) return;
            j = std::move(m_queue.front());
            m_queue.pop_front();
        }
        {
            std::lock_guard<std::mutex> lock(m_infoMutex);
            m_current = j.name;
        }
        LoadModule(j);
        {
            std::lock_guard<std::mutex> lock(m_infoMutex);
            m_current.clear();
            m_currentDownloading = false;
        }
        // Names that weren't there before may be now.
        std::lock_guard<std::mutex> lock(m_cacheMutex);
        m_cache.clear();
        m_nameCache.clear();
    }
}

bool SymbolTable::DownloadPdb(const Job& j, std::wstring& dir)
{
    PdbId id;
    if (!ReadPdbId(m_process, j.base, id)) return false;
    const std::wstring file = Utf8ToWide(id.file), key = Utf8ToWide(id.key);
    dir = m_cacheDir + L"\\" + file + L"\\" + key;
    const std::wstring dest = dir + L"\\" + file;
    if (FileExists(dest)) return true;
    if (!MakeDirs(dir)) return false;
    {
        std::lock_guard<std::mutex> lock(m_infoMutex);
        m_currentDownloading = true;
    }
    return HttpDownload(L"/download/symbols/" + file + L"/" + key + L"/" + file, dest, m_stop);
}

void SymbolTable::LoadModule(const Job& j)
{
    const std::wstring path = Utf8ToWide(j.path);
    const size_t slash = path.find_last_of(L"\\/");
    std::wstring search = slash == std::wstring::npos ? L"" : path.substr(0, slash);
    std::wstring pdbDir;
    if (m_download && j.system && !m_cacheDir.empty() && DownloadPdb(j, pdbDir)) search = pdbDir + L";" + search;
    if (m_stop) return;

    Loaded l;
    l.name = j.name;
    l.base = j.base;
    l.size = j.size;
    {
        std::lock_guard<std::mutex> lock(m_dbgMutex);
        SymSetSearchPathW(m_process, search.c_str());
        SymLoadModuleExW(m_process, nullptr, path.c_str(), nullptr, j.base, (DWORD)j.size, nullptr, 0);
        IMAGEHLP_MODULEW64 mi{};
        mi.SizeOfStruct = sizeof(mi);
        if (SymGetModuleInfoW64(m_process, j.base, &mi)) l.pdb = mi.SymType == SymPdb;
    }
    std::lock_guard<std::mutex> lock(m_infoMutex);
    m_loaded.push_back(std::move(l));
}

bool SymbolTable::NameAt(uint64_t address, std::string& name, uint64_t* disp) const
{
    if (!m_running || !address) return false;
    {
        std::lock_guard<std::mutex> lock(m_cacheMutex);
        auto it = m_cache.find(address);
        if (it != m_cache.end())
        {
            if (!it->second.found) return false;
            name = it->second.name;
            if (disp) *disp = it->second.disp;
            return true;
        }
    }
    std::unique_lock<std::mutex> dbg(m_dbgMutex, std::try_to_lock);
    if (!dbg.owns_lock()) return false; // loading a module: ask again next frame
    alignas(SYMBOL_INFO) char buf[sizeof(SYMBOL_INFO) + MAX_SYM_NAME];
    SYMBOL_INFO* si = (SYMBOL_INFO*)buf;
    si->SizeOfStruct = sizeof(SYMBOL_INFO);
    si->MaxNameLen = MAX_SYM_NAME;
    DWORD64 d = 0;
    CacheEntry e;
    // A name only where it's certainly right: inside the function's known size, or exactly at an
    // export (exports have no size, and the nearest one below can be far away).
    if (SymFromAddr(m_process, address, &d, si) && (si->Size ? d < si->Size : d == 0))
    {
        std::string mod;
        {
            std::lock_guard<std::mutex> lock(m_infoMutex);
            for (const auto& l : m_loaded)
                if (address >= l.base && address < l.base + l.size) mod = l.name;
        }
        e.found = true;
        e.name = (mod.empty() ? "" : mod + "!") + std::string(si->Name, si->NameLen);
        e.disp = d;
    }
    dbg.unlock();
    std::lock_guard<std::mutex> lock(m_cacheMutex);
    if (m_cache.size() > 100000) m_cache.clear();
    m_cache[address] = e;
    if (!e.found) return false;
    name = e.name;
    if (disp) *disp = e.disp;
    return true;
}

bool SymbolTable::AddressOf(const std::string& module, const std::string& name, uint64_t& out, std::string* error) const
{
    if (!m_running)
    {
        if (error) *error = "Debug symbols are off (Settings > Debugger)";
        return false;
    }
    const std::string key = LowerA(ModuleStem(module)) + "!" + name;
    {
        std::lock_guard<std::mutex> lock(m_cacheMutex);
        auto it = m_nameCache.find(key);
        if (it != m_nameCache.end())
        {
            if (!it->second.first && error) *error = "No symbol " + module + "!" + name;
            out = it->second.second;
            return it->second.first;
        }
    }
    std::unique_lock<std::mutex> dbg(m_dbgMutex, std::try_to_lock);
    if (!dbg.owns_lock())
    {
        if (error) *error = "Symbols are still loading";
        return false;
    }
    alignas(SYMBOL_INFO) char buf[sizeof(SYMBOL_INFO) + MAX_SYM_NAME];
    SYMBOL_INFO* si = (SYMBOL_INFO*)buf;
    si->SizeOfStruct = sizeof(SYMBOL_INFO);
    si->MaxNameLen = MAX_SYM_NAME;
    const std::string full = ModuleStem(module) + "!" + name;
    bool found = SymFromName(m_process, full.c_str(), si) != FALSE;
    dbg.unlock();
    // A module whose symbols haven't loaded yet: don't remember the miss.
    bool loaded = false;
    uint64_t base = 0;
    {
        std::lock_guard<std::mutex> lock(m_infoMutex);
        for (const auto& l : m_loaded)
            if (_stricmp(ModuleStem(l.name).c_str(), ModuleStem(module).c_str()) == 0)
            {
                loaded = true;
                base = l.base;
            }
    }
    // The PDB may call it something else (kernel32's Sleep is "SleepStub" there): the export table.
    if (!found && base)
    {
        uint64_t a = 0;
        std::string fwd;
        if (ExportAddress(m_process, base, name, a, &fwd))
        {
            found = true;
            si->Address = a;
        }
        else if (!fwd.empty() && fwd.find('.') != std::string::npos && fwd[fwd.find('.') + 1] != '#')
        {
            // Forwarded ("KERNELBASE.Sleep"): look it up in that module, once (no forward chains).
            const size_t dot = fwd.find('.');
            const std::string fmod = fwd.substr(0, dot), fname = fwd.substr(dot + 1);
            std::lock_guard<std::mutex> lock(m_infoMutex);
            for (const auto& l : m_loaded)
                if (_stricmp(ModuleStem(l.name).c_str(), fmod.c_str()) == 0 && ExportAddress(m_process, l.base, fname, a, nullptr))
                {
                    found = true;
                    si->Address = a;
                    break;
                }
        }
    }
    if (found || loaded)
    {
        std::lock_guard<std::mutex> lock(m_cacheMutex);
        m_nameCache[key] = { found, found ? (uint64_t)si->Address : 0 };
    }
    if (!found)
    {
        if (error) *error = loaded ? "No symbol " + module + "!" + name : "Symbols for " + module + " aren't loaded yet";
        return false;
    }
    out = si->Address;
    return true;
}

std::vector<SymbolTable::Found> SymbolTable::Search(const std::string& module, const std::string& text, size_t max,
                                                    bool* truncated) const
{
    std::vector<Found> out;
    if (truncated) *truncated = false;
    if (!m_running || (module.empty() && text.empty())) return out;
    // DbgHelp's wildcards: "*" any run of characters. A typed * or ? passes through.
    const std::string mask = (module.empty() ? std::string("*") : ModuleStem(module)) + "!*" + text + "*";
    struct Ctx
    {
        std::vector<Found>* out;
        std::vector<uint64_t> bases;
        std::set<std::pair<uint64_t, std::string>> seen;
        size_t max;
        bool truncated = false;
    } ctx{ &out, {}, {}, max };
    {
        std::lock_guard<std::mutex> dbg(m_dbgMutex);
        if (!m_running) return out;
        SymEnumSymbols(
            m_process, 0, mask.c_str(),
            [](PSYMBOL_INFO si, ULONG, PVOID user) -> BOOL {
                Ctx& c = *(Ctx*)user;
                if (c.out->size() >= c.max)
                {
                    c.truncated = true;
                    return FALSE;
                }
                std::string name(si->Name, si->NameLen);
                if (!c.seen.insert({ si->Address, name }).second) return TRUE; // a function and its public
                Found f;
                f.name = std::move(name);
                f.address = si->Address;
                f.size = si->Size;
                c.out->push_back(std::move(f));
                c.bases.push_back(si->ModBase);
                return TRUE;
            },
            &ctx);
    }
    if (truncated) *truncated = ctx.truncated;
    // Module names, and whether each one is code (in executable memory).
    {
        std::lock_guard<std::mutex> lock(m_infoMutex);
        for (size_t i = 0; i < out.size(); i++)
            for (const auto& l : m_loaded)
                if (l.base == ctx.bases[i]) out[i].module = l.name;
    }
    uint64_t regionStart = 0, regionEnd = 0;
    bool regionCode = false;
    std::vector<size_t> order(out.size());
    for (size_t i = 0; i < order.size(); i++) order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) { return out[a].address < out[b].address; });
    for (size_t i : order)
    {
        Found& f = out[i];
        if (f.address < regionStart || f.address >= regionEnd)
        {
            MEMORY_BASIC_INFORMATION mbi{};
            regionCode = false;
            if (VirtualQueryEx(m_process, (LPCVOID)(uintptr_t)f.address, &mbi, sizeof(mbi)))
            {
                regionStart = (uint64_t)mbi.BaseAddress;
                regionEnd = regionStart + mbi.RegionSize;
                regionCode = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
            }
            else regionStart = regionEnd = 0;
        }
        f.code = regionCode;
    }
    return out;
}

std::vector<std::string> SymbolTable::LoadedModules() const
{
    std::lock_guard<std::mutex> lock(m_infoMutex);
    std::vector<std::string> names;
    for (const auto& l : m_loaded) names.push_back(l.name);
    return names;
}

std::string SymbolTable::Status() const
{
    if (!m_running) return "Off";
    size_t queued;
    {
        std::lock_guard<std::mutex> lock(m_queueMutex);
        queued = m_queue.size();
    }
    std::lock_guard<std::mutex> lock(m_infoMutex);
    size_t pdbs = 0;
    for (const auto& l : m_loaded) pdbs += l.pdb;
    std::string s = std::to_string(m_loaded.size()) + " modules, " + std::to_string(pdbs) + " with PDBs";
    if (!m_current.empty())
        s += " - loading " + m_current + (m_currentDownloading ? " (downloading its PDB)" : "") +
             (queued ? ", " + std::to_string(queued) + " to go" : "");
    return s;
}
