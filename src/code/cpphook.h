#pragma once
#include "core/target.h"
#include "code/cpphook_ipc.h"

#include <windows.h>
#include <atomic>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

// Compiles the C++ you type in the "C++ Hooks" window into a DLL, injects it into the target, and
// bridges to it through a shared-memory block (cpphook_ipc.h). Each HOOK("address") { ... } in the
// source runs on every hit of that address; main (or OnRun) runs when you press Run. Recompiling hot-swaps them.
//
// Building and injecting run on a background thread, so the UI never waits on the compiler.
class CppHook
{
public:
    // A HOOK("expr") found in a source file.
    struct HookDecl { std::string expr; int line = 0; };
    // Every HOOK("...") in `source`, in order, skipping comments and other string literals. False
    // (with "line N: ...") when one is malformed or two name the same text.
    static bool ParseHooks(const std::string& source, std::vector<HookDecl>& out, std::string& error);

    // A hooked address handed to a build: the detour's code-cave entry points for that HOOK.
    struct Site
    {
        std::string expr;
        uint64_t address = 0, trampoline = 0, skipTo = 0;
        uint32_t flags = 0;
        uint64_t cave = 0;             // the detour's cave, and the bytes its jump replaced: published in the
        std::vector<uint8_t> original; // shared block so a later x90 can take the hook over
    };

    // Channel 0 is the C++ Hooks window; each cheat-table script uses its own (see MappingName).
    explicit CppHook(uint32_t channel = 0) : m_channel(channel) {}
    // x90 closing: let go of the game but leave the script running in it (see Release).
    ~CppHook() { Release(); }
    uint32_t Channel() const { return m_channel; }

    // Is a C++ compiler reachable: Visual C++ (cl.exe, found through vswhere), else the built-in one once
    // it's set up (toolchain.h)? Never blocks. `whyNot` starts with kNoCompiler when there's none.
    bool Available(std::string& whyNot) const;
    static constexpr const char* kNoCompiler = "No C++ compiler";
    static void WarmUp();    // start looking for the compiler in the background (x90 calls it at startup)
    static bool Searching(); // the first search hasn't finished yet
    // The compiler's own header folders (MSVC, then the Windows SDK's ucrt / um / shared / winrt),
    // ';'-separated, for the editor's completion. "" until the compiler has been found. Never blocks.
    static std::string SystemIncludeDirs();
    // Where to get it: the free Build Tools installer (pick "Desktop development with C++").
    static constexpr const char* kBuildToolsUrl = "https://visualstudio.microsoft.com/visual-cpp-build-tools/";

    // The script's name (its tab or cheat-table entry). Builds go to %APPDATA%\x90\builds\<name>, and the
    // last good one is kept there as <name>.dll, to use outside x90 too. Set it before building.
    void SetName(const std::string& name) { m_name = name; }
    // That <name>.dll, once a build succeeded ("" before).
    std::string DllPath() const;
    // %APPDATA%\x90\builds
    static std::string BuildsRoot();

    // Opens the target and creates the shared block. Safe to call repeatedly for the same pid.
    bool Attach(const Process& proc, std::string& error);
    void Detach();  // stops the script's command loop (its HOOKs are removed by the caller) and lets go
    void Release(); // lets go but leaves the script running in the game, for a later x90 to pick up
    // Is a script from an earlier x90 still loaded in `pid` on this channel (block ready, a build loaded)?
    static bool LiveInGame(DWORD pid, uint32_t channel);
    bool Attached() const { return m_block != nullptr; }
    DWORD Pid() const { return m_pid; }

    // Starts compile + inject in the background, with one site per HOOK (already detoured, in the
    // order ParseHooks returned them). Poll with FinishApply each frame.
    bool StartApply(const Process& proc, const std::vector<Site>& sites, const std::string& source,
                    std::string& error);
    // Compile only, to check the code: nothing is injected and no process is needed. Finishes through
    // FinishApply like a build; CheckOnly() tells the two apart.
    bool StartCompile(const std::string& source, std::string& error);
    bool CheckOnly() const { return m_checkOnly; }
    bool Busy() const { return m_busy.load(); }
    const char* Stage() const { return m_stage.load(); } // what the background build is doing
    // Once a build finishes: returns true (once) with its result. thunks[i] is where site i's detour
    // should now jump (0 = leave it on its trampoline). `log` is tidy compiler output on failure.
    bool FinishApply(bool& ok, std::string& log, std::vector<uint64_t>& thunks);

    // Asks the loaded build to run main (argv from `args`) or OnRun(args). Output arrives through DrainOutput.
    bool StartRun(const std::string& args, std::string& error);
    bool Running() const { return m_block && m_block->runAck != m_block->runGen; }

    // Appends new Print() output from the target (non-blocking; skips a frame if the target holds the lock).
    void DrainOutput(std::string& out);
    // The loaded build's Watch() values, in the order first set.
    struct WatchValue { std::string name, text; uint32_t type = 0; uint64_t bits = 0, updates = 0; };
    std::vector<WatchValue> Watches() const;
    int64_t Hits(int slot) const { return m_block && slot >= 0 && slot < (int)cpphookipc::kMaxSites ? m_block->hits[slot] : 0; }
    uint32_t LoadGen() const { return m_block ? m_block->loadGen : 0; }
    bool Loaded() const { return m_block && m_block->ready; }
    const std::string& BuildDir() const { return m_buildDir; }
    cpphookipc::Block* SharedBlock() const { return m_block; }

    // First "line N:" in a tidied compiler log, or 0.
    static int FirstErrorLine(const std::string& log);

    // Parses `source` with the compiler (cl /Zs: no code is generated, nothing is linked or injected) and
    // returns its raw output. Blocks for a second or so: worker threads only. False if cl couldn't run
    // (or was stopped after a minute without finishing).
    // `extraIncludes`: more ';'-separated header folders (a project's own).
    bool CheckSyntax(const std::string& source, std::string& output, std::string& file, const std::string& extraIncludes = "");

    // Extra folders and libraries for every build, ';'-separated (Settings > C++ Hooks). The common
    // Windows libraries (user32, gdi32, ...) are always linked, and %APPDATA%\x90\include and \lib are
    // always searched.
    // smallDll: link the C runtime dynamically (/MD, about 40 KB instead of 175 KB), so the DLL only loads in
    // games that have the VC++ runtime (vcruntime140.dll) themselves.
    struct BuildOptions { std::string includeDirs, libDirs, libs; bool warnings = true; bool smallDll = false; int menuKey = 0x2D; }; // warnings off: /W0; menuKey: the in-game menu's key in <name>.dll
    // Writes the in-game menu's key into a built script DLL (used when it's loaded without x90). False
    // if the file can't be changed (loaded in a game) or isn't a script DLL.
    static bool SetDllMenuKey(const std::string& dll, int vk);
    static void SetBuildOptions(const BuildOptions& o);
    static BuildOptions GetBuildOptions();

    // Where a HOOK goes, for a DLL that hooks by itself: enough to bake into memhook_sites.h, without the
    // game (x90 master keeps these between builds, so a project builds with its HOOKs when the game is closed).
    struct SiteRecipe
    {
        std::string expr, module;
        uint64_t rva = 0, moduleSize = 0;
        std::vector<uint8_t> original; // the whole instructions the hook's jump replaces
        uint32_t firstLen = 0;         // the hooked instruction's length
        uint32_t flags = 0;            // cpphookipc::kSite*
    };
    // A detoured site -> its recipe. False with `why` when it can't work without x90.
    static bool DescribeSite(const Process& proc, const Site& s, SiteRecipe& out, std::string& why);
    // memhook_sites.h for these recipes. Notes the ones it leaves out in `notes`.
    static std::string SitesHeader(const std::vector<SiteRecipe>& recipes, std::string& notes);

    // A whole project (x90 master): every source file compiled into one DLL. Blocks: worker threads only.
    struct ProjectBuild
    {
        std::string dir;                  // the project folder; sources are relative to it
        std::vector<std::string> sources; // .cpp / .c files
        std::string objDir;               // intermediates (created)
        std::string outDll;               // the finished DLL
        std::string sitesHeader;          // memhook_sites.h (SitesHeader)
        std::string includeDirs, libDirs, libs, defines; // the project's own (';'-separated; relative to dir)
        bool usesGui = false;             // carry the in-game menu (UsesScriptGui)
        BuildOptions opt;
    };
    // `log` keeps the compiler's "file(line): error ..." lines as they are.
    bool BuildProject(const ProjectBuild& pb, std::string& log);
    // Does this code draw script GUI (Checkbox, SliderInt, ...)? Then its DLL carries the in-game menu.
    static bool UsesScriptGui(const std::string& source);

private:
    void ApplyWorker(std::vector<Site> sites, std::string source, std::string sitesHeader);
    bool Compile(const std::string& source, std::string& dllPath, std::string& log, const std::string& sitesHeader);
    // memhook_sites.h for a build: each HOOK's module, offset, original bytes and relocation fixups, so the
    // DLL can hook by itself when it's loaded without x90 (another injector). Notes what it can't bake in `notes`.
    static std::string StandaloneSites(const Process& proc, const std::vector<Site>& sites, std::string& notes);
    bool FindCompiler(std::string& vcvars, bool wait = false) const; // wait: worker threads only
    bool EnsureEnv(std::string& error) const; // cache the toolchain env + cl.exe path (once)
    void UseBuildDir();                       // m_buildDir = BuildsRoot()\<name>, created

    std::string m_name;
    std::string m_standaloneNotes; // StandaloneSites' notes for the running build (set before its thread starts)
    mutable std::mutex m_dllMutex;
    std::string m_dllPath;

    uint32_t m_channel = 0;
    DWORD m_pid = 0;
    HANDLE m_process = nullptr;
    HANDLE m_mapping = nullptr;
    cpphookipc::Block* m_block = nullptr;
    std::string m_buildDir;
    int m_build = 0;
    mutable std::string m_envBlock; // VAR=VAL\0...\0 from vcvars, reused for every build
    mutable std::string m_clPath;   // full path to cl.exe (or the built-in clang-cl.exe)
    mutable std::string m_clangFlags; // the built-in clang-cl: what it needs on top of cl's command line ("" for cl)

    std::thread m_thread;
    std::atomic<bool> m_busy{ false };
    std::atomic<const char*> m_stage{ "" };
    std::mutex m_resultMutex;
    bool m_haveResult = false;
    bool m_checkOnly = false; // the running / last finished job was StartCompile
    bool m_resultOk = false;
    std::string m_resultLog;
    std::vector<uint64_t> m_resultThunks;
};

// Checks C++ in the background while it's edited: once the text has stayed the same for a moment, the
// compiler parses it (CppHook::CheckSyntax) and its errors and warnings come back by line.
class CppLinter
{
public:
    struct Diag
    {
        int line = 0;       // 1-based line in the source
        bool error = true;  // false: a warning
        std::string text;   // "C2065: 'hp': undeclared identifier"
    };
    CppLinter();
    ~CppLinter();
    CppLinter(const CppLinter&) = delete;
    CppLinter& operator=(const CppLinter&) = delete;

    // Call every frame the editor is drawn (cheap). Starts a check of `source` once it has been the same
    // for `idleMs` and differs from the last one checked.
    void Update(const std::string& source, unsigned idleMs = 900);
    // More header folders for the check (a project's, and the file's own folder). ';'-separated.
    void SetIncludeDirs(const std::string& dirs) { std::lock_guard<std::mutex> l(m_lock); m_extraIncludes = dirs; }
    std::vector<Diag> Diags() const; // from the last finished check
    bool Checking() const { return m_busy.load(); }

    // cl output -> problems in `file` by line (problems in included headers go on line 1).
    static std::vector<Diag> ParseOutput(const std::string& output, const std::string& file);

private:
    CppHook m_hook;                 // its compiler environment and a scratch folder of its own
    mutable std::mutex m_lock;
    std::vector<Diag> m_diags;
    std::string m_pending, m_checked, m_extraIncludes;
    unsigned long long m_changedAt = 0;
    std::thread m_thread;
    std::atomic<bool> m_busy{ false };
};
