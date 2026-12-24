// The DLLs unload_test.exe loads and unloads: compiled once per case (/DT_HOOKS, /DP_TIDY, ...).
//   T_*  script DLLs, written the way people write them, with memhook.h
//   P_*  ordinary DLLs that know nothing of x90
#if defined(T_HOOKS) || defined(T_LOOPMAIN) || defined(T_SPINMAIN) || defined(T_THREADS) || defined(T_WAITS) || \
    defined(T_GLOBAL) || defined(T_SLOWHOOK) || defined(T_HANGHOOK) || defined(T_STUCKHOOK) || defined(T_JOIN) || \
    defined(T_ENABLELOOP) || defined(T_SELF) || defined(T_LOCKS) || defined(T_PRINT)
#include "memhook.h"
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#pragma comment(lib, "synchronization.lib")
using namespace memhook;

struct State
{
    volatile LONG64 ticks, hooked;
    volatile LONG wrong, quit, patched, enables, disables, destroyed, alive;
};
static State& Game() { static State& s = **(State**)GetProcAddress(GetModuleHandleW(nullptr), "g_state"); return s; }
struct Tidy { ~Tidy() { InterlockedIncrement(&Game().destroyed); } };
static void Beat() { InterlockedIncrement(&Game().alive); }

#if defined(T_SLOWHOOK)
// Every so often a hit sleeps on the game's thread.
HOOK("game+tick") { static std::atomic<int> n{ 0 }; if (++n % 5000 == 0) Sleep(900); }
#elif defined(T_HANGHOOK)
// One hit never ends: unloading has to get the game's thread out of it.
HOOK("game+tick") { static std::atomic<int> n{ 0 }; if (++n == 2000) for (volatile int i = 0;; i = i + 1) {} }
#elif defined(T_STUCKHOOK)
// One hit goes into a call of the game's that doesn't return for a while.
HOOK("game+tick")
{
    static std::atomic<int> n{ 0 };
    if (++n == 2000) ((void (*)())GetProcAddress(GetModuleHandleW(nullptr), "HostBlock"))();
}
#else
HOOK("game+tick") { ctx.rcx = (uint32_t)ctx.rcx + 1000; }
#endif

#if defined(T_HOOKS)
void OnEnable() { InterlockedIncrement(&Game().enables); Game().patched = 1; }
void OnDisable() { InterlockedIncrement(&Game().disables); Game().patched = 0; }
#elif defined(T_LOOPMAIN)
void OnEnable() { InterlockedIncrement(&Game().enables); Game().patched = 1; }
void OnDisable() { InterlockedIncrement(&Game().disables); Game().patched = 0; }
int main()
{
    while (true) { Tidy t; Beat(); Sleep(10); }
}
#elif defined(T_SPINMAIN)
int main()
{
    for (volatile unsigned i = 0;; i = i + 1) if ((i & 0xFFFF) == 0) Beat();
}
#elif defined(T_THREADS)
void OnEnable()
{
    std::thread([] { std::string big(100000, 'x'); while (true) { Tidy t; Beat(); Sleep(50); } }).detach();
    std::thread([] { while (true) { Beat(); std::this_thread::sleep_for(std::chrono::milliseconds(20)); } }).detach();
    std::thread([] { Sleep(INFINITE); }).detach();
    std::thread([] { while (true) { try { Beat(); Sleep(5); throw 1; } catch (...) {} } }).detach();
    CreateRemoteThread([] { while (true) { Beat(); Sleep(3600000); } });
    CloseHandle(CreateThread(nullptr, 0, [](LPVOID) -> DWORD { for (;;) { Beat(); Sleep(1); } }, nullptr, 0, nullptr));
}
#elif defined(T_WAITS)
static std::mutex g_m;
static std::condition_variable g_cv;
void OnEnable()
{
    std::thread([] { std::unique_lock<std::mutex> l(g_m); g_cv.wait(l, [] { return false; }); }).detach();
    std::thread([] { WaitForSingleObject(CreateEventW(nullptr, TRUE, FALSE, nullptr), INFINITE); }).detach();
    std::thread([] {
        HANDLE h[2] = { CreateEventW(nullptr, TRUE, FALSE, nullptr), CreateEventW(nullptr, TRUE, FALSE, nullptr) };
        WaitForMultipleObjects(2, h, TRUE, INFINITE);
    }).detach();
    std::thread([] { MSG m; while (GetMessageW(&m, nullptr, 0, 0) > 0) DispatchMessageW(&m); Beat(); }).detach();
    std::thread([] { int v = 1, w = 1; while (true) WaitOnAddress(&v, &w, 4, INFINITE); }).detach();
}
#elif defined(T_GLOBAL)
// A joinable global std::thread, told to stop by the destructor of the object that owns it.
struct Owner
{
    std::atomic<bool> stop{ false };
    std::thread t{ [this] { while (!stop) { Beat(); Sleep(5); } } };
    ~Owner() { stop = true; if (t.joinable()) t.join(); }
};
static Owner g_owner;
#elif defined(T_JOIN)
// Written properly: OnDisable tells its thread to stop and waits for it.
static std::atomic<bool> g_run{ false };
static std::thread g_t;
void OnEnable()
{
    InterlockedIncrement(&Game().enables);
    Game().patched = 1;
    g_run = true;
    g_t = std::thread([] { while (g_run) { Beat(); std::this_thread::sleep_for(std::chrono::milliseconds(20)); } });
}
void OnDisable()
{
    g_run = false;
    g_t.join();
    Game().patched = 0;
    InterlockedIncrement(&Game().disables);
}
#elif defined(T_ENABLELOOP)
void OnEnable() { while (true) { Beat(); Sleep(10); } }
#elif defined(T_SELF)
// Unloads itself, the way ordinary DLLs do.
int main()
{
    for (int i = 0; i < 20; i++) { Beat(); Sleep(10); }
    FreeLibraryAndExitThread((HMODULE)&__ImageBase, 0);
}
#elif defined(T_LOCKS)
// Threads that sleep and wait with a mutex in hand, others blocked on it, and a destructor that wants it.
static std::mutex g_a, g_b;
static std::condition_variable g_cv;
struct Last { ~Last() { std::lock_guard<std::mutex> l(g_b); } } g_last;
void OnEnable()
{
    std::thread([] { while (true) { std::lock_guard<std::mutex> l(g_a); Beat(); Sleep(30); } }).detach();
    for (int i = 0; i < 3; i++) std::thread([] { while (true) { std::lock_guard<std::mutex> l(g_a); Beat(); } }).detach();
    for (int i = 0; i < 3; i++) std::thread([] { while (true) { std::unique_lock<std::mutex> l(g_b); g_cv.wait(l); } }).detach();
    std::thread([] { while (true) { { std::lock_guard<std::mutex> l(g_b); } g_cv.notify_all(); Sleep(1); } }).detach();
}
#elif defined(T_PRINT)
// Printing as fast as it goes, from two threads.
void OnEnable() { std::thread([] { for (int i = 0;; i++) printf("%d\n", i); }).detach(); }
int main() { for (int i = 0;; i++) { Print("main %d\n", i); if (i % 100 == 0) Beat(); } }
#endif

#else
// ------------------------------------------------------------------------------------- ordinary DLLs
#include <windows.h>
#include <cstdint>
#include <cstring>

static HMODULE g_self;
static uint8_t* g_at;
static uint8_t g_was[14];
static uint8_t* g_tramp;
static int (*g_original)(int);
static volatile long g_stop = 0;

static int Detour(int x) { return g_original(x) + 1000; }

// jmp [rip] over the first 14 bytes of the game's function (it's exactly 14 long), like a hooking library.
static void Hook()
{
    g_at = (uint8_t*)GetProcAddress(GetModuleHandleW(nullptr), "g_tick");
    memcpy(g_was, g_at, sizeof(g_was));
    g_tramp = (uint8_t*)VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    memcpy(g_tramp, g_was, sizeof(g_was));
    g_original = (int (*)(int))g_tramp;
    // Through a relay outside the DLL, as MinHook does.
    uint8_t* relay = g_tramp + 32;
    const uint64_t to = (uint64_t)&Detour, r = (uint64_t)relay;
    relay[0] = 0xFF; relay[1] = 0x25; memset(relay + 2, 0, 4); memcpy(relay + 6, &to, 8);
    alignas(16) uint8_t jmp[16];
    memcpy(jmp, g_at, 16);
    jmp[0] = 0xFF; jmp[1] = 0x25; memset(jmp + 2, 0, 4); memcpy(jmp + 6, &r, 8);
    DWORD old;
    VirtualProtect(g_at, 16, PAGE_EXECUTE_READWRITE, &old);
    LONG64 cmp[2];
    memcpy(cmp, g_at, 16);
    _InterlockedCompareExchange128((volatile LONG64*)g_at, ((LONG64*)jmp)[1], ((LONG64*)jmp)[0], cmp);
    VirtualProtect(g_at, 16, old, &old);
}

static void Unhook()
{
    if (!g_at) return;
    alignas(16) uint8_t was[16];
    memcpy(was, g_at, 16);
    memcpy(was, g_was, sizeof(g_was));
    DWORD old;
    VirtualProtect(g_at, 16, PAGE_EXECUTE_READWRITE, &old);
    LONG64 cmp[2];
    memcpy(cmp, g_at, 16);
    _InterlockedCompareExchange128((volatile LONG64*)g_at, ((LONG64*)was)[1], ((LONG64*)was)[0], cmp);
    VirtualProtect(g_at, 16, old, &old);
    g_at = nullptr;
    Sleep(60); // calls still inside
}

#if defined(P_LOOPING) || defined(P_EXPORT1) || defined(P_EXPORT2)
static DWORD WINAPI Main(LPVOID)
{
    Hook();
    while (!g_stop) Sleep(50);
#if defined(P_EXPORT2)
    Unhook();
    FreeLibraryAndExitThread(g_self, 0);
#else
    return 0;
#endif
}
#endif

#if defined(P_EXPORT1)
static HANDLE g_thread;
extern "C" __declspec(dllexport) DWORD WINAPI x90_unload(LPVOID)
{
    g_stop = 1;
    WaitForSingleObject(g_thread, 5000);
    Unhook();
    return 1; // done: free me
}
#elif defined(P_EXPORT2)
extern "C" __declspec(dllexport) DWORD WINAPI x90_unload(LPVOID)
{
    g_stop = 1;
    return 2; // its own thread cleans up and frees it
}
#endif

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        g_self = h;
#if defined(P_TIDY) || defined(P_FORGOTTEN)
        Hook();
#elif defined(P_EXPORT1)
        g_thread = CreateThread(nullptr, 0, Main, nullptr, 0, nullptr);
#elif defined(P_LOOPING) || defined(P_EXPORT2)
        CloseHandle(CreateThread(nullptr, 0, Main, nullptr, 0, nullptr));
#endif
    }
#if defined(P_TIDY)
    if (reason == DLL_PROCESS_DETACH) Unhook();
#endif
    return TRUE;
}
#endif
