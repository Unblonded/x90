// Loads and unloads DLLs in a small busy "game" over and over, and checks the game survives it, runs its
// own code again afterwards, and really is rid of the DLL.
//
//   unload_test.exe                run every case (one game process each)
//   unload_test.exe <case> ...     only these
//   unload_test.exe sites          print memhook_sites.h for this exe (the build script uses it)
//   unload_test.exe host <name>    the game (started by the test itself)
//
// The DLLs come from unload_dlls.cpp, one per case; build_unload_test.ps1 builds everything.
#include <windows.h>
#include <psapi.h>
#include <cstdint>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>
#include "code/embedded.h"

#pragma comment(lib, "user32.lib")

std::string WideToUtf8(const wchar_t* w) // core/target.cpp has the real one; paths here are plain
{
    std::string s;
    for (; *w; w++) s += *w < 128 ? (char)*w : '?';
    return s;
}

// ---------------------------------------------------------------------------------------- the game
// sub rsp,28h / mov eax,ecx / add eax,1 / add rsp,28h / ret: the HOOKs take the first 6 bytes.
#pragma section(".hot", execute, read)
extern "C" __declspec(dllexport) __declspec(allocate(".hot")) const unsigned char g_tick[32] = {
    0x48, 0x83, 0xEC, 0x28, 0x8B, 0xC1, 0x83, 0xC0, 0x01, 0x48, 0x83, 0xC4, 0x28, 0xC3, 0xCC, 0xCC };
constexpr unsigned kStolen = 6;

struct State
{
    volatile LONG64 ticks;   // calls the game made
    volatile LONG64 hooked;  // of those, how many a DLL changed (+1000)
    volatile LONG wrong;     // calls that returned anything else
    volatile LONG quit;
    volatile LONG patched;   // OnEnable sets it, OnDisable clears it
    volatile LONG enables, disables;
    volatile LONG destroyed; // destructors that ran in a stopped thread
    volatile LONG alive;     // bumped by the DLL's own threads
    volatile LONG blocked, release; // a HOOK is in HostBlock; let it out
    volatile DWORD64 crashAt, crashBase;
    volatile DWORD crashCode;
};
extern "C" __declspec(dllexport) State* g_state = nullptr;

extern "C" __declspec(dllexport) void HostBlock()
{
    g_state->blocked = 1;
    while (!g_state->release) Sleep(1);
    g_state->blocked = 0;
}

static LONG WINAPI OnCrash(EXCEPTION_POINTERS* ep)
{
    g_state->crashAt = (DWORD64)ep->ExceptionRecord->ExceptionAddress;
    g_state->crashCode = ep->ExceptionRecord->ExceptionCode;
    TerminateProcess(GetCurrentProcess(), 0xDEAD);
    return EXCEPTION_EXECUTE_HANDLER;
}

static int Host(const wchar_t* map)
{
    HANDLE m = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, map);
    g_state = m ? (State*)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(State)) : nullptr;
    if (!g_state) return 2;
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    SetUnhandledExceptionFilter(OnCrash);
    const auto tick = (int (*)(int))(const void*)g_tick;
    std::vector<std::thread> t;
    for (int i = 0; i < 4; i++)
        t.emplace_back([tick, i] {
            for (int n = i; !g_state->quit; n++)
            {
                const int r = tick(n & 0xFFFF), want = (n & 0xFFFF) + 1;
                if (r == want + 1000) InterlockedIncrement64(&g_state->hooked);
                else if (r != want) InterlockedIncrement(&g_state->wrong);
                InterlockedIncrement64(&g_state->ticks);
                if ((n & 0x3FFF) == 0) Sleep(1); // a real game's threads don't run flat out either
            }
        });
    for (auto& x : t) x.join();
    return 0;
}

// ---------------------------------------------------------------------------------------- the test
static std::wstring g_dir;
static int g_failed = 0;

// x90's EjectDll, or a bare FreeLibrary as other tools do; Self: the DLL goes by itself; Stuck: EjectDll has
// to say no while a HOOK is in a call that doesn't return, and work once it has.
enum How { Eject, Raw, Self, Stuck };
struct Case
{
    const char* name;
    const wchar_t* dll;
    How how;
    int rounds;
    int runMs;         // how long the DLL stays loaded
    bool hooks;        // it changes the game's results while loaded
    bool refuse;       // EjectDll must say no and leave it loaded, with the game fine
    bool toggles;      // it has OnEnable / OnDisable
};

static const Case kCases[] = {
    // Script DLLs (memhook.h), unloaded by x90.
    { "hooks",          L"t_hooks.dll",     Eject, 15, 60, true,  false, true },
    { "early",          L"t_hooks.dll",     Eject, 15, 0,  false, false, false },
    { "loopmain",       L"t_loopmain.dll",  Eject, 4, 120, true,  false, true },
    { "spinmain",       L"t_spinmain.dll",  Eject, 3, 120, true,  false, false },
    { "threads",        L"t_threads.dll",   Eject, 4, 120, true,  false, false },
    { "waits",          L"t_waits.dll",     Eject, 3, 120, true,  false, false },
    { "globalthread",   L"t_global.dll",    Eject, 4, 120, true,  false, false },
    { "slowhook",       L"t_slowhook.dll",  Eject, 3, 500, false, false, false },
    { "hanghook",       L"t_hanghook.dll",  Eject, 2, 500, false, false, false },
    { "stuckhook",      L"t_stuckhook.dll", Stuck, 1, 500, false, false, false },
    { "join",           L"t_join.dll",      Eject, 4, 120, true,  false, true },
    { "enableloop",     L"t_enableloop.dll", Eject, 2, 120, true, false, false },
    { "self",           L"t_self.dll",      Self, 5, 0,   true,  false, false },
    { "locks",          L"t_locks.dll",     Eject, 4, 120, true,  false, false },
    { "print",          L"t_print.dll",     Eject, 4, 120, true,  false, false },
    // The same DLLs, unloaded by another tool.
    { "hooks-raw",        L"t_hooks.dll",     Raw, 15, 60, true,  false, true },
    { "early-raw",        L"t_hooks.dll",     Raw, 15, 0,  false, false, false },
    { "loopmain-raw",     L"t_loopmain.dll",  Raw, 4, 120, true,  false, true },
    { "spinmain-raw",     L"t_spinmain.dll",  Raw, 3, 120, true,  false, false },
    { "threads-raw",      L"t_threads.dll",   Raw, 4, 120, true,  false, false },
    { "waits-raw",        L"t_waits.dll",     Raw, 3, 120, true,  false, false },
    { "globalthread-raw", L"t_global.dll",    Raw, 4, 120, true,  false, false },
    { "slowhook-raw",     L"t_slowhook.dll",  Raw, 3, 500, false, false, false },
    { "join-raw",         L"t_join.dll",      Raw, 4, 120, true,  false, true },
    { "locks-raw",        L"t_locks.dll",     Raw, 4, 120, true,  false, false },
    { "print-raw",        L"t_print.dll",     Raw, 4, 120, true,  false, false },
    // Anyone's DLLs, unloaded by x90.
    { "plain",          L"p_plain.dll",     Eject, 3, 60, false, false, false }, // no threads left, no hooks
    { "tidy",           L"p_tidy.dll",      Eject, 6, 60, true,  false, false }, // takes its hook off in DllMain
    { "looping",        L"p_looping.dll",   Eject, 1, 120, true,  true, false },  // a thread and a hook, no way to stop it
    { "forgotten",      L"p_forgotten.dll", Eject, 6, 60, true,  false, false },  // a hook it never takes off
    { "export1",        L"p_export1.dll",   Eject, 4, 120, true,  false, false }, // x90_unload: "free me now"
    { "export2",        L"p_export2.dll",   Eject, 4, 120, true,  false, false }, // x90_unload: "I'll go by myself"
};

static bool Loaded(HANDLE p, const std::wstring& path)
{
    HMODULE mods[512];
    DWORD need = 0;
    if (!EnumProcessModules(p, mods, sizeof(mods), &need)) return false;
    for (DWORD i = 0; i < need / sizeof(HMODULE) && i < 512; i++)
    {
        wchar_t n[MAX_PATH];
        if (GetModuleFileNameExW(p, mods[i], n, MAX_PATH) && !_wcsicmp(n, path.c_str())) return true;
    }
    return false;
}

static HMODULE Find(HANDLE p, const std::wstring& path)
{
    HMODULE mods[512];
    DWORD need = 0;
    if (!EnumProcessModules(p, mods, sizeof(mods), &need)) return nullptr;
    for (DWORD i = 0; i < need / sizeof(HMODULE) && i < 512; i++)
    {
        wchar_t n[MAX_PATH];
        if (GetModuleFileNameExW(p, mods[i], n, MAX_PATH) && !_wcsicmp(n, path.c_str())) return mods[i];
    }
    return nullptr;
}

static bool Run(const Case& c)
{
    wchar_t map[64];
    swprintf_s(map, L"Local\\x90_unload_test_%lu_%hs", GetCurrentProcessId(), c.name);
    HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, sizeof(State), map);
    State* s = (State*)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(State));
    memset((void*)s, 0, sizeof(*s));
    wchar_t exe[MAX_PATH];
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring cmd = L"\"" + std::wstring(exe) + L"\" host " + map;
    STARTUPINFOW si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    std::string fail;
    char buf[256];
    const std::wstring dll = g_dir + c.dll;
    const ULONGLONG began = GetTickCount64();
    ULONGLONG slowest = 0;
    auto dead = [&] { return WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0; };
    auto crashed = [&](const char* when) {
        if (!dead()) return false;
        DWORD code = 0;
        GetExitCodeProcess(pi.hProcess, &code);
        snprintf(buf, sizeof(buf), "the game crashed %s (exit 0x%lX, exception 0x%lX)", when, code, s->crashCode);
        fail = buf;
        return true;
    };
    for (int i = 0; i < 200 && !s->ticks; i++) Sleep(10);
    if (!s->ticks) fail = "the game didn't start";

    int done = 0;
    for (; done < c.rounds && fail.empty(); done++)
    {
        std::string err;
        const LONG64 hookedBefore = s->hooked;
        if (!InjectDll(pi.hProcess, dll, 10000, err)) { crashed("while loading") || (fail = "inject: " + err, true); break; }
        if (c.hooks)
        {
            // Wait for it to be up, then let it run.
            for (int i = 0; i < 300 && s->hooked == hookedBefore && !dead(); i++) Sleep(10);
            if (!dead() && s->hooked == hookedBefore) { fail = "its hook never ran"; break; }
        }
        Sleep(c.runMs);
        if (crashed("while the DLL was loaded")) break;

        const ULONGLONG t0 = GetTickCount64();
        bool ok;
        if (c.how == Eject) ok = EjectDll(pi.hProcess, dll.c_str(), 15000, err);
        else if (c.how == Self)
        {
            for (int i = 0; i < 500 && Loaded(pi.hProcess, dll); i++) Sleep(10);
            ok = true;
        }
        else if (c.how == Stuck)
        {
            if (!s->blocked) { fail = "no HOOK got stuck"; break; }
            ok = EjectDll(pi.hProcess, dll.c_str(), 15000, err);
            if (ok || !Loaded(pi.hProcess, dll)) { fail = "it was unloaded with a HOOK still in it"; break; }
            printf("    said: %s\n", err.c_str());
            s->release = 1;
            Sleep(50);
            ok = EjectDll(pi.hProcess, dll.c_str(), 15000, err);
        }
        else
        {
            auto fl = (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "FreeLibrary");
            HANDLE th = CreateRemoteThread(pi.hProcess, nullptr, 0, fl, Find(pi.hProcess, dll), 0, nullptr);
            ok = th && WaitForSingleObject(th, 15000) == WAIT_OBJECT_0;
            if (!ok) err = "FreeLibrary didn't return";
            if (th) CloseHandle(th);
        }
        const ULONGLONG took = GetTickCount64() - t0;
        if (took > slowest) slowest = took;
        for (int i = 0; i < 40 && !dead(); i++) Sleep(5); // a leftover thread or jump shows up right away
        if (crashed("after unloading")) break;
        const bool still = Loaded(pi.hProcess, dll);
        if (c.refuse)
        {
            if (ok || !still) { fail = "it was unloaded, though it can't be safely"; break; }
            printf("    said: %s\n", err.c_str());
            continue;
        }
        if (!ok) { fail = "eject: " + err; break; }
        if (still) { fail = "the DLL is still loaded"; break; }
        const LONG64 h = s->hooked, k = s->ticks;
        Sleep(30);
        if (s->ticks == k) { fail = "the game froze"; break; }
        if (s->hooked != h) { fail = "its hook still runs"; break; }
        // The game's function is what it was.
        unsigned char now[sizeof(g_tick)] = {};
        const auto rva = (const char*)g_tick - (const char*)GetModuleHandleW(nullptr);
        ReadProcessMemory(pi.hProcess, (const char*)Find(pi.hProcess, exe) + rva, now, sizeof(now), nullptr);
        if (memcmp(now, g_tick, sizeof(now))) { fail = "the game's code wasn't put back"; break; }
        if (c.toggles && (s->enables != done + 1 || s->disables != done + 1 || s->patched))
        {
            snprintf(buf, sizeof(buf), "OnEnable ran %ld times and OnDisable %ld in %d loads", s->enables, s->disables, done + 1);
            fail = buf;
            break;
        }
        const LONG a = s->alive;
        Sleep(30);
        if (s->alive != a) { fail = "one of its threads still runs"; break; }
    }
    if (fail.empty() && s->wrong) { snprintf(buf, sizeof(buf), "%ld calls returned the wrong value", s->wrong); fail = buf; }
    s->quit = 1;
    if (fail.empty() && !c.refuse && WaitForSingleObject(pi.hProcess, 3000) != WAIT_OBJECT_0) fail = "the game didn't quit normally";
    TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    printf("%-18s %s  %d/%d rounds, slowest unload %llu ms, %.1f s%s%s\n", c.name, fail.empty() ? "ok  " : "FAIL", done, c.rounds, slowest,
           (GetTickCount64() - began) / 1000.0, fail.empty() ? "" : "  - ", fail.c_str());
    fflush(stdout);
    if (!fail.empty()) g_failed++;
    return fail.empty();
}

static void PrintSites()
{
    const auto rva = (unsigned long long)((const char*)g_tick - (const char*)GetModuleHandleW(nullptr));
    printf("#pragma once\nnamespace memhook::alone\n{\ninline const unsigned char kOrig0[] = { ");
    for (unsigned i = 0; i < kStolen; i++) printf("0x%02X,", g_tick[i]);
    printf(" };\ninline const Recipe kRecipeList[] = {\n    { \"game+tick\", \"unload_test.exe\", 0x%llXull, %u, 4, 1, 1u, kOrig0, nullptr, 0u },\n};\n"
           "#define MEMHOOK_ALONE_SITES 1\ninline const Recipe* const kRecipes = kRecipeList;\ninline const unsigned kRecipeCount = 1;\n}\n",
           rva, kStolen);
}

int wmain(int argc, wchar_t** argv)
{
    if (argc > 2 && !wcscmp(argv[1], L"host")) return Host(argv[2]);
    if (argc > 1 && !wcscmp(argv[1], L"sites")) { PrintSites(); return 0; }
    wchar_t exe[MAX_PATH];
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    g_dir = exe;
    g_dir.resize(g_dir.find_last_of(L'\\') + 1);
    g_dir += L"unload_dlls\\";
    int ran = 0;
    for (const Case& c : kCases)
    {
        bool want = argc < 2;
        for (int i = 1; i < argc; i++) want |= std::wstring(argv[i]) == std::wstring(c.name, c.name + strlen(c.name));
        if (want) { Run(c); ran++; }
    }
    printf("%d of %d cases passed\n", ran - g_failed, ran);
    return g_failed ? 1 : 0;
}
