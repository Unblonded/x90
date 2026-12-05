#pragma once
// Debug symbols for the attached process: function names from PDBs (the module's own, next to it or
// where its build put it) and from each DLL's exports, and optionally Windows' own PDBs downloaded
// from Microsoft's public symbol server into a local cache. Modules load on a worker thread; lookups
// never wait for it (a module still loading just has no names yet).
#include <windows.h>

#include <atomic>
#include <cstdint>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

struct ModuleInfo;

class SymbolTable
{
public:
    ~SymbolTable() { Stop(); }

    // `cacheDir`: where downloaded PDBs go. `download`: fetch Windows' PDBs from Microsoft.
    void Start(HANDLE process, const std::wstring& cacheDir, bool download);
    void Stop();
    bool Running() const { return m_running; }
    // Loads the modules it hasn't seen yet (call whenever the module list changes).
    void Sync(const std::vector<ModuleInfo>& modules);

    // "kernel32.dll!CreateFileW" for an address inside a known function, with the distance from its
    // start in `disp`. False when there's no name (or the table is busy loading).
    bool NameAt(uint64_t address, std::string& name, uint64_t* disp = nullptr) const;
    // The address of "module!name" (module as listed: "kernel32.dll", or without ".dll").
    bool AddressOf(const std::string& module, const std::string& name, uint64_t& out, std::string* error = nullptr) const;

    // Names containing `text` (any case; * and ? are wildcards) in `module` ("" = every module), at most
    // `max` (`truncated` says there were more). Waits for the loader, so call it off the UI thread.
    struct Found
    {
        std::string module, name;
        uint64_t address = 0;
        uint32_t size = 0;
        bool code = false; // in executable memory (a function), else data
    };
    std::vector<Found> Search(const std::string& module, const std::string& text, size_t max, bool* truncated = nullptr) const;
    std::vector<std::string> LoadedModules() const; // modules whose names are loaded

    // "Loading ntdll.dll (downloading)", "38 modules, 12 with PDBs", ...
    std::string Status() const;

private:
    struct Job
    {
        std::string name, path;
        uint64_t base = 0, size = 0;
        bool system = false; // under the Windows folder: Microsoft has its PDB
    };
    void Worker();
    void LoadModule(const Job& j);
    bool DownloadPdb(const Job& j, std::wstring& dir);

    HANDLE m_process = nullptr;
    std::wstring m_cacheDir;
    bool m_download = false;
    std::atomic<bool> m_running{ false };
    std::atomic<bool> m_stop{ false };
    std::thread m_thread;

    mutable std::mutex m_dbgMutex; // DbgHelp isn't thread-safe: every call goes through this
    mutable std::mutex m_queueMutex;
    std::condition_variable m_queueCv;
    std::deque<Job> m_queue;
    std::set<uint64_t> m_seen; // module bases queued or loaded

    struct Loaded
    {
        std::string name;
        uint64_t base = 0, size = 0;
        bool pdb = false;
    };
    mutable std::mutex m_infoMutex;
    std::vector<Loaded> m_loaded;
    std::string m_current;       // module being loaded now
    bool m_currentDownloading = false;

    // Lookups repeat every frame (the disassembly redraws): remember the answers.
    struct CacheEntry
    {
        std::string name;
        uint64_t disp = 0;
        bool found = false;
    };
    mutable std::mutex m_cacheMutex;
    mutable std::unordered_map<uint64_t, CacheEntry> m_cache;
    mutable std::unordered_map<std::string, std::pair<bool, uint64_t>> m_nameCache; // "module!name" -> found, address
};
