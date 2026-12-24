// memhook.h - what your code in the "Scripts" window (and in C++ cheat-table scripts) can use.
//
//   HOOK("game.exe+1A2B30") { ... }
//       Runs every time the game reaches that instruction, just BEFORE it runs, on the game's thread.
//       The address is any x90 address expression (game.exe+1A2B30, [[game.exe+5F00]+10]+8, ...).
//       Inside, `ctx` holds the registers at that point; change them and the game sees the change:
//         Mem<int>(ctx.rax) -= 20;   // game memory as a variable (int, float, double, uint8_t, ...)
//         ctx.rcx = 5;               // a register (rax..r15; rsp is read-only)
//         ctx.xmm[1].f = 2.0f;       // float registers xmm0-15 (.f float, .d double)
//         ctx.Skip();                // don't run the hooked instruction; everything after it still runs
//         ctx.Return(1);             // only on a function's FIRST instruction: return 1 without running it
//         ctx.Arg<int>(0)            // only on a function's first instruction: its first argument
//
//   int main(int argc, char** argv)   runs when you press Run (F6), like a program's main: argv[1]...
//                                 are the words in the params box (argv[0] is "script"). int main() works too,
//                                 and a non-zero return value shows in the output.
//   void OnRun(const char* args)  the older way, still supported: the params box as one string.
//   void OnEnable() / OnDisable() cheat-table scripts: run when the script is switched on / off.
//                                 A DLL on its own: run when it is loaded / unloaded.
//
// Helpers, usable anywhere:
//   Print("hp=%d\n", hp)          text in the output pane, from any thread
//   Watch("hp", hp)               the latest value in the Watch table (cheap enough for every hit)
//   Mem<T>(addr)                  game memory as a variable: read it, assign it, +=, -=, ++, ...
//   Read<T>(addr), Write<T>(addr, v)   the same as functions; a bad address never crashes
//   Ptr(base, 0x10, 0x138)        follows a pointer chain: [[base]+10]+138 (0 if a link is null)
//   Module("game.exe")            a module's base address (0 if it isn't loaded)
//   Fn<int(int, int)>(addr)(2, 3) calls a function in the game
//   Original("game.exe+55A0")     a HOOKed function without your hook, for Fn<>
//   Keep<int>("kills")            a variable that keeps its value when you rebuild (F5 again):
//                                   static int& kills = Keep<int>("kills");  kills++;
//   CreateRemoteThread([] { ... }) starts a guarded worker thread in this process; returns its HANDLE
//
// Your code can't take the game down. Whatever goes wrong in a HOOK - a bad pointer, a throw, a
// divide by zero, endless recursion, a stack buffer overrun, abort(), exit(), std::terminate, a loop
// that never ends - is stopped: that hit's register changes are undone, the game runs its own code,
// and the output says what happened. A HOOK that keeps failing (or hangs) is switched off until you
// rebuild. OnRun / OnEnable / OnDisable, the threads you start (CreateThread, std::thread) and your
// global variables' constructors are guarded the same way. What it can't undo: memory you wrote
// before the failure, and wrong values you hand back to the game.
//
// Unloading the DLL is safe at any time: OnDisable runs, the HOOKs come off, and main and your threads are
// ended, also ones that loop forever. A rebuild (F5) ends the old build's main and threads the same way.
//
// This header is generated next to your code; you don't edit it.
#pragma once
#include <windows.h>
#include <intrin.h>
#include <malloc.h>
#include <csignal>
#include <cstdlib>
#include <cstddef>
#include <cstdint>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <algorithm>
#include <exception>
#include <source_location>
#include <vector>
#include <initializer_list>
#include <type_traits>
#include <functional>
#include <memory>
#include "cpphook_ipc.h"
#if __has_include("overlay_ipc.h")
#include "overlay_ipc.h" // the in-game menu, for a DLL loaded without x90
#define MEMHOOK_HAS_MENU 1
#endif

extern "C" IMAGE_DOS_HEADER __ImageBase;
extern "C" void __cdecl __report_gsfailure(ULONG_PTR stack_cookie); // the C runtime's (see shield::RedirectGsFailure)

namespace memhook
{
// ------------------------------------------------------------------------------------- the shield (state)
// Everything that runs your code goes through RunGuarded() (further down). Each thread that does gets
// a ThreadRec: the innermost Guard it is running under, so a failure can jump straight back to it.
namespace shield
{
enum Trip : long { TripNone = 0, TripException, TripHang, TripAbort, TripExit, TripCorrupt,
                   TripStop,         // this DLL is unloading (or a newer build took over)
                   TripThreadExit }; // a thread your code started called ExitThread: `code` is its exit code

struct alignas(16) Guard
{
    CONTEXT resume;            // where a failure lands: in RunGuarded, just after it captured this
    Guard* prev;               // the guard this one is nested in
    volatile long tripped;     // a Trip once something went wrong
    volatile DWORD code;       // the exception code (TripException / TripCorrupt)
    volatile ULONGLONG deadline; // GetTickCount64() value past which it counts as hung, 0 = it may take forever
    long hook;                 // 1: a HOOK on a game thread (the watchdog may stop it if it never ends)
};

// A lock your code took, so that stopping it gives the lock back (see DropLocks).
struct HeldLock { void* lock; const Guard* guard; long kind; };

struct ThreadRec
{
    volatile LONG tid;         // 0 = free slot
    Guard* volatile top;       // innermost guard running on this thread, or null
    volatile long noBreak;     // > 0 while our own code holds a lock: the watchdog keeps out
    volatile long inVeh;       // the vectored handler is busy on this thread
    volatile long own;         // 1 = this library's own thread, 2 = one your code started, 0 = the game's
    volatile long crt;         // the C runtime started it: how it ends (see HookFreeLibraryAndExitThread)
    volatile long hooks;       // HOOKs this thread is inside
    volatile long noStop;      // this thread is doing the unloading: it isn't stopped itself
    void* volatile waitAddr;   // what it waits on, for waking it: WaitOnAddress,
    void* volatile waitCv;     // a condition variable,
    volatile long waitMsg;     // or window messages
    volatile long heldCount;
    HeldLock held[16];
    CONTEXT walk;              // scratch for the vectored handler (kept off the stack)
};
constexpr int kThreads = 256;
inline ThreadRec g_threads[kThreads];
inline thread_local ThreadRec* t_rec = nullptr;

// This thread's record, claimed on first use (null if all are taken: then only the __try guards).
inline ThreadRec* Rec();
// Ends the code this thread runs here if the DLL is unloading.
inline void StopHere();

// Brackets the places that hold one of our spinlocks: the watchdog never stops a thread in one.
struct NoBreak
{
    ThreadRec* r = t_rec;
    NoBreak() { if (r) InterlockedIncrement(&r->noBreak); }
    ~NoBreak() { if (r) InterlockedDecrement(&r->noBreak); }
    NoBreak(const NoBreak&) = delete;
    NoBreak& operator=(const NoBreak&) = delete;
};
} // namespace shield
// ------------------------------------------------------------------------------------- memory

namespace detail
{
inline bool Copy(void* dst, const void* src, size_t n)
{
    __try { memcpy(dst, src, n); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
} // namespace detail

template <class T> inline T Read(uint64_t addr)
{
    static_assert(std::is_trivially_copyable_v<T>, "Read<T>: T must be a plain value type");
    T v{};
    if (!detail::Copy(&v, (const void*)(uintptr_t)addr, sizeof(T))) v = T{};
    return v;
}

// Writes straight away when the page is writable; otherwise unprotects it for the write (code, say).
template <class T> inline bool Write(uint64_t addr, T v)
{
    static_assert(std::is_trivially_copyable_v<T>, "Write<T>: T must be a plain value type");
    void* p = (void*)(uintptr_t)addr;
    if (detail::Copy(p, &v, sizeof(T))) return true;
    DWORD old;
    if (!VirtualProtect(p, sizeof(T), PAGE_EXECUTE_READWRITE, &old)) return false;
    const bool ok = detail::Copy(p, &v, sizeof(T));
    VirtualProtect(p, sizeof(T), old, &old);
    FlushInstructionCache(GetCurrentProcess(), p, sizeof(T));
    return ok;
}

// Game memory used like a variable: `Mem<int>(a) -= 20`, `float hp = Mem<float>(a)`.
template <class T> struct Ref
{
    uint64_t addr;
    explicit Ref(uint64_t a) : addr(a) {}
    Ref(const Ref&) = default;
    operator T() const { return Read<T>(addr); }
    T Get() const { return Read<T>(addr); }
    Ref& operator=(T v) { Write<T>(addr, v); return *this; }
    Ref& operator=(const Ref& o) { return *this = o.Get(); }
    Ref& operator+=(T v) { return *this = (T)(Get() + v); }
    Ref& operator-=(T v) { return *this = (T)(Get() - v); }
    Ref& operator*=(T v) { return *this = (T)(Get() * v); }
    Ref& operator/=(T v) { return *this = (T)(Get() / v); }
    Ref& operator|=(T v) { return *this = (T)(Get() | v); }
    Ref& operator&=(T v) { return *this = (T)(Get() & v); }
    Ref& operator^=(T v) { return *this = (T)(Get() ^ v); }
    Ref& operator%=(T v) { return *this = (T)(Get() % v); }
    Ref& operator<<=(int n) { return *this = (T)(Get() << n); }
    Ref& operator>>=(int n) { return *this = (T)(Get() >> n); }
    Ref& operator++() { return *this += (T)1; }
    Ref& operator--() { return *this -= (T)1; }
    T operator++(int) { T v = Get(); *this = (T)(v + 1); return v; }
    T operator--(int) { T v = Get(); *this = (T)(v - 1); return v; }
};
template <class T> inline Ref<T> Mem(uint64_t addr) { return Ref<T>(addr); }
template <class T, class P> inline Ref<T> Mem(P* p) { return Ref<T>((uint64_t)(uintptr_t)p); }

inline uint64_t Ptr(uint64_t addr) { return addr; }
template <class... Rest> inline uint64_t Ptr(uint64_t base, int64_t offset, Rest... rest)
{
    const uint64_t p = Read<uint64_t>(base);
    return p ? Ptr(p + (uint64_t)offset, rest...) : 0;
}

inline uint64_t Module(const char* name = nullptr) { return (uint64_t)(uintptr_t)GetModuleHandleA(name); }

template <class Sig> inline Sig* Fn(uint64_t addr) { return reinterpret_cast<Sig*>((uintptr_t)addr); }

// ------------------------------------------------------------------------------------- registers

union Xmm
{
    float f;          // as a float
    double d;         // as a double
    uint64_t u;       // raw low 64 bits
    float fs[4];
    double ds[2];
    uint8_t bytes[16];
};

// The registers at a HOOK. The thunk below fills and reloads this by offset: keep the layout.
struct Context
{
    uint64_t rax, rcx, rdx, rbx;
    uint64_t rsp;           // read-only: rsp at the hook ([rsp] = return address on a function's first instruction)
    uint64_t rbp, rsi, rdi;
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
    uint64_t rflags;
    uint64_t action;        // what happens after your code: 0 run the instruction, 1 Skip(), 2 Return()
    Xmm xmm[16];

    // Don't run the hooked instruction. The code after it runs as usual.
    void Skip() { action = 1; }

    // Return from the function straight away, without running it. Only on a function's first
    // instruction (anywhere else the original runs instead, and the output says why).
    void Return() { action = 2; }
    template <class T> void Return(T v)
    {
        if constexpr (std::is_same_v<T, float>) xmm[0].f = v;
        else if constexpr (std::is_floating_point_v<T>) xmm[0].d = (double)v;
        else if constexpr (std::is_pointer_v<T>) rax = (uint64_t)(uintptr_t)v;
        else rax = (uint64_t)v;
        action = 2;
    }

    // Argument i (0-based) on a function's first instruction, Windows x64 calling convention.
    template <class T> T Arg(int i) const
    {
        if (i < 4)
        {
            if constexpr (std::is_same_v<T, float>) return xmm[i].f;
            else if constexpr (std::is_floating_point_v<T>) return (T)xmm[i].d;
            else
            {
                const uint64_t r = i == 0 ? rcx : i == 1 ? rdx : i == 2 ? r8 : r9;
                if constexpr (std::is_pointer_v<T>) return (T)(uintptr_t)r;
                else return (T)r;
            }
        }
        return Read<T>(rsp + 8 + 8 * (uint64_t)i); // past the return address and the 4 home slots
    }
};
static_assert(offsetof(Context, rsp) == 0x20 && offsetof(Context, r8) == 0x40, "Context layout");
static_assert(offsetof(Context, rflags) == 0x80 && offsetof(Context, action) == 0x88, "Context layout");
static_assert(offsetof(Context, xmm) == 0x90 && sizeof(Context) == 0x190, "Context layout");

// ------------------------------------------------------------------------------------- output

inline cpphookipc::Block* g_block = nullptr;
// Loaded without x90 (by another injector): no host drains the log, so Print() goes to the debugger
// (OutputDebugString) and to <dll name>.log beside the DLL instead.
inline bool g_alone = false;
inline HANDLE g_aloneLog = INVALID_HANDLE_VALUE;
inline HANDLE g_aloneMap = nullptr;  // its block, named so the in-game menu can open it
inline uint32_t g_aloneChannel = 0;
// The key that shows the in-game menu when loaded without x90. x90 writes the key into the built DLL
// file (it finds the two marker words), so it can change without a rebuild.
inline volatile uint32_t g_menuCfg[4] = { 0x4D303958u /*X90M*/, 0x2159454Bu /*KEY!*/, 0x2D /*Insert*/, 0 };
inline uint32_t g_loadGen = 0; // this build's loadGen: once a newer build claims the block, stop writing Watch()
// This build's copy of the published sites. The host rewrites blk->sites for the next build while
// this one's HOOKs are still running, so Original() and the shield's messages must not read it live.
inline char g_siteExpr[cpphookipc::kMaxSites][cpphookipc::kExprMax] = {};
inline uint64_t g_siteTramp[cpphookipc::kMaxSites] = {};
inline uint32_t g_siteCount = 0;
inline uint64_t g_siteCave[cpphookipc::kMaxSites] = {};  // each site's cave: its slot (cave + 8) jumps to the thunk
inline uint64_t g_siteThunk[cpphookipc::kMaxSites] = {}; // the thunk this build put there

// Appends text as it is to the window's output (no formatting; '\r' dropped). Safe from any thread:
// a tiny spinlock guards the shared buffer.
inline void PrintRaw(const char* s, size_t n)
{
    cpphookipc::Block* b = g_block;
    if (!b || !s) return;
    shield::NoBreak nb;
    while (InterlockedCompareExchange(&b->logLock, 1, 0) != 0) YieldProcessor();
    if (g_alone)
    {
        char buf[512];
        size_t k = 0;
        auto flush = [&]() {
            if (!k) return;
            buf[k] = 0;
            OutputDebugStringA(buf);
            DWORD wrote;
            if (g_aloneLog != INVALID_HANDLE_VALUE) ::WriteFile(g_aloneLog, buf, (DWORD)k, &wrote, nullptr);
            k = 0;
        };
        for (size_t i = 0; i < n; i++)
        {
            if (s[i] == '\r') continue;
            buf[k++] = s[i];
            if (k == sizeof(buf) - 1) flush();
        }
        flush();
        InterlockedExchange(&b->logLock, 0);
        return;
    }
    for (size_t i = 0; i < n; i++)
    {
        if (s[i] == '\r') continue;
        if (b->logLen < cpphookipc::kLogMax) b->log[b->logLen++] = s[i];
        else b->logDropped++;
    }
    InterlockedExchange(&b->logLock, 0);
}

// printf-style append to the window's output.
inline void PrintText(const char* fmt, ...)
{
    if (!g_block) return;
    char line[2048];
    va_list ap; va_start(ap, fmt);
    int n = _vsnprintf_s(line, sizeof(line), _TRUNCATE, fmt, ap);
    va_end(ap);
    if (n < 0) n = (int)strlen(line);
    PrintRaw(line, (size_t)n);
    shield::StopHere();
}

// printf-style. A Mem<T>(...) argument is passed as its value, so Print("%d", Mem<int>(a)) works, and a
// std::string as its text for %s (passing the object itself to printf would print garbage).
namespace detail
{
template <class T> struct IsRef : std::false_type {};
template <class T> struct IsRef<Ref<T>> : std::true_type {};
} // namespace detail
template <class T> inline auto PrintArg(const T& v)
{
    if constexpr (detail::IsRef<T>::value) return v.Get();
    else if constexpr (requires { (const char*)v.c_str(); }) return (const char*)v.c_str();
    else return v;
}
template <class... A> inline void Print(const char* fmt, A... args) { PrintText(fmt, PrintArg(args)...); }

// The Watch slot for `name`, claimed on first use (nullptr once all of them are taken).
inline cpphookipc::Watch* WatchSlot(const char* name)
{
    using namespace cpphookipc;
    Block* b = g_block;
    if (!b || !name || !*name || b->loadGen != g_loadGen) return nullptr;
    auto find = [&]() -> Watch* {
        uint32_t n = b->watchCount;
        if (n > kMaxWatches) n = kMaxWatches;
        for (uint32_t i = 0; i < n; i++)
            if (!strncmp(b->watches[i].name, name, sizeof(b->watches[i].name) - 1)) return &b->watches[i];
        return nullptr;
    };
    if (Watch* w = find()) return w;
    shield::NoBreak nb;
    while (InterlockedCompareExchange(&b->logLock, 1, 0) != 0) YieldProcessor();
    Watch* w = find(); // another thread may have claimed it meanwhile
    if (!w && b->watchCount < kMaxWatches)
    {
        w = &b->watches[b->watchCount];
        strncpy_s(w->name, name, _TRUNCATE);
        w->type = 0;
        w->updates = 0;
        MemoryBarrier();
        b->watchCount = b->watchCount + 1;
    }
    InterlockedExchange(&b->logLock, 0);
    static volatile long warned = 0;
    if (!w && InterlockedExchange(&warned, 1) == 0)
        PrintText("[Watch(\"%s\"): all %u Watch names are in use, so it isn't shown. Reuse names, or show fewer values.]\n",
                  name, kMaxWatches);
    return w;
}

// Shows `v` under `name` in the window's Watch table, live.
template <class T> inline void Watch(const char* name, T v)
{
    cpphookipc::Watch* w = WatchSlot(name);
    if (!w) return;
    uint64_t bits = 0;
    uint32_t type;
    if constexpr (std::is_same_v<T, bool>) { type = 4; bits = v ? 1 : 0; }
    else if constexpr (std::is_floating_point_v<T>) { type = 3; double d = (double)v; memcpy(&bits, &d, 8); }
    else if constexpr (std::is_pointer_v<T>) { type = 5; bits = (uint64_t)(uintptr_t)v; }
    else if constexpr (std::is_signed_v<T>) { type = 1; bits = (uint64_t)(int64_t)v; }
    else { type = 2; bits = (uint64_t)v; }
    w->bits = bits;
    w->type = type;
    InterlockedIncrement64((volatile LONG64*)&w->updates);
}
template <class T> inline void Watch(const char* name, Ref<T> v) { Watch(name, v.Get()); }

// The trampoline of the HOOK written with exactly this text: calling it runs the original code.
inline uint64_t Original(const char* hookExpr)
{
    if (!g_block || !hookExpr) return 0;
    for (uint32_t i = 0; i < g_siteCount; i++)
        if (!strncmp(g_siteExpr[i], hookExpr, cpphookipc::kExprMax)) return g_siteTramp[i];
    return 0;
}

// ------------------------------------------------------------------------------------- Script GUI
// Declare controls for x90's Script GUI window. Each function claims a persistent slot by label; the
// host renders an ImGui widget for it and writes user changes back to shared memory.
//
//   static int& god = Checkbox("God mode");
//   static float& speed = SliderFloat("Speed", 0.1f, 10.0f, 1.0f);
//   static int& weapon = Combo("Weapon", "Pistol\0Rifle\0Shotgun\0");
//   if (Button("Teleport")) { ... }   // true the frame the user clicks it
//   Text("Kills: %d", kills);         // a line of text, printf-style; updates in place
//   Separator();
//   Header("Movement");               // a heading
//
// Values survive rebuilds (F5): the slot's data lives in shared memory, found by label each time.
// The initial value goes in the first time a label is used (per game run); after that the value is
// the user's, so calling these on every hit is fine.

inline cpphookipc::GuiWidget* GuiSlot(const char* label, cpphookipc::GuiType type)
{
    using namespace cpphookipc;
    Block* b = g_block;
    if (!b || !label || !*label) return nullptr;
    auto find = [&]() -> GuiWidget* {
        uint32_t n = b->guiCount;
        if (n > kMaxGui) n = kMaxGui;
        for (uint32_t i = 0; i < n; i++)
            if (!strncmp(b->gui[i].label, label, sizeof(b->gui[i].label) - 1)) return &b->gui[i];
        return nullptr;
    };
    if (GuiWidget* w = find()) { w->type = type; return w; }
    shield::NoBreak nb;
    while (InterlockedCompareExchange(&b->logLock, 1, 0) != 0) YieldProcessor();
    GuiWidget* w = find();
    if (!w && b->guiCount < kMaxGui)
    {
        w = &b->gui[b->guiCount];
        memset(w, 0, sizeof(GuiWidget));
        strncpy_s(w->label, label, _TRUNCATE);
        w->type = type;
        MemoryBarrier();
        b->guiCount = b->guiCount + 1;
    }
    InterlockedExchange(&b->logLock, 0);
    static volatile long warned = 0;
    if (!w && InterlockedExchange(&warned, 1) == 0)
        PrintText("[Script GUI: all %u controls are in use, so \"%s\" wasn't added (it keeps a default value). Controls "
                  "from code you removed only go away when the game restarts.]\n", kMaxGui, label);
    return w;
}

// True the first time a slot is used in this run of the game: that's when the script's initial value goes in.
// From then on the value is the user's, whatever it is (0 included), and it survives rebuilds.
inline bool GuiFirst(cpphookipc::GuiWidget* w)
{
    if (w->flags & cpphookipc::kGuiFlagInit) return false;
    w->flags |= cpphookipc::kGuiFlagInit;
    return true;
}

inline int& Checkbox(const char* label, bool initial = false)
{
    static int fallback = 0;
    cpphookipc::GuiWidget* w = GuiSlot(label, cpphookipc::kGuiCheckbox);
    if (!w) return fallback;
    if (GuiFirst(w)) w->ival = initial ? 1 : 0;
    return w->ival;
}

inline int& SliderInt(const char* label, int mn, int mx, int initial = 0)
{
    static int fallback = 0;
    cpphookipc::GuiWidget* w = GuiSlot(label, cpphookipc::kGuiSliderInt);
    if (!w) return fallback;
    if (mn > mx) std::swap(mn, mx);
    w->imin = mn;
    w->imax = mx;
    if (GuiFirst(w)) w->ival = initial;
    if (w->ival < mn) w->ival = mn;
    if (w->ival > mx) w->ival = mx;
    return w->ival;
}

inline float& SliderFloat(const char* label, float mn, float mx, float initial = 0.0f)
{
    static float fallback = 0;
    cpphookipc::GuiWidget* w = GuiSlot(label, cpphookipc::kGuiSliderFloat);
    if (!w) return fallback;
    if (mn > mx) std::swap(mn, mx);
    w->fmin = mn;
    w->fmax = mx;
    if (GuiFirst(w)) w->fval = initial;
    if (w->fval < mn) w->fval = mn;
    if (w->fval > mx) w->fval = mx;
    return w->fval;
}

inline bool Button(const char* label)
{
    cpphookipc::GuiWidget* w = GuiSlot(label, cpphookipc::kGuiButton);
    if (!w) return false;
    uint32_t c = w->clicks;
    if (c != w->dllSeen) { w->dllSeen = c; return true; }
    return false;
}

namespace detail
{
// Text()'s first argument: the format, plus where in your code the call is (filled in for you).
struct TextAt
{
    const char* fmt;
    std::source_location at;
    TextAt(const char* f, std::source_location a = std::source_location::current()) : fmt(f), at(a) {}
};
} // namespace detail

// A line of text, printf-style: Text("HP %d / %d", hp, maxHp). Each Text() call in your code is one
// line that is updated in place, so live values are fine (up to 127 characters).
template <class... A> inline void Text(detail::TextAt t, A... args)
{
    char key[32];
    _snprintf_s(key, sizeof(key), _TRUNCATE, "##text@%u:%u", (unsigned)t.at.line(), (unsigned)t.at.column());
    cpphookipc::GuiWidget* w = GuiSlot(key, cpphookipc::kGuiText);
    if (!w) return;
    char line[sizeof(w->text)] = {};
    if constexpr (sizeof...(A) == 0) strncpy_s(line, t.fmt ? t.fmt : "", _TRUNCATE); // no args: "100%" stays as it is
    else _snprintf_s(line, sizeof(line), _TRUNCATE, t.fmt ? t.fmt : "", PrintArg(args)...);
    if (strncmp(w->text, line, sizeof(line))) memcpy(w->text, line, sizeof(line));
}

// Named after where it is in your code, so calling it on every hit reuses the same slot.
inline void Separator(std::source_location at = std::source_location::current())
{
    char buf[32];
    _snprintf_s(buf, sizeof(buf), _TRUNCATE, "##sep@%u:%u", (unsigned)at.line(), (unsigned)at.column());
    GuiSlot(buf, cpphookipc::kGuiSeparator);
}

inline void Header(const char* label)
{
    GuiSlot(label, cpphookipc::kGuiHeader);
}

inline int& InputInt(const char* label, int initial = 0)
{
    static int fallback = 0;
    cpphookipc::GuiWidget* w = GuiSlot(label, cpphookipc::kGuiInputInt);
    if (!w) return fallback;
    if (GuiFirst(w)) w->ival = initial;
    return w->ival;
}

inline float& InputFloat(const char* label, float initial = 0.0f)
{
    static float fallback = 0;
    cpphookipc::GuiWidget* w = GuiSlot(label, cpphookipc::kGuiInputFloat);
    if (!w) return fallback;
    if (GuiFirst(w)) w->fval = initial;
    return w->fval;
}

// items: "Pistol\0Rifle\0Shotgun\0" - each item ends in \0, and the list ends in an extra \0 (a string
// literal adds that last one itself).
inline int& Combo(const char* label, const char* items, int initial = 0)
{
    static int fallback = 0;
    cpphookipc::GuiWidget* w = GuiSlot(label, cpphookipc::kGuiCombo);
    if (!w) return fallback;
    if (items)
    {
        char list[sizeof(w->text)] = {};
        for (size_t n = 0; n + 2 < sizeof(list) && (items[n] || items[n + 1]); n++) list[n] = items[n];
        if (memcmp(w->text, list, sizeof(list))) memcpy(w->text, list, sizeof(list)); // always ends in \0\0
    }
    if (GuiFirst(w)) w->ival = initial;
    return w->ival;
}

// Returns the colour as float[3] (R, G, B from 0 to 1) that follows the user's edits.
inline float* ColorEdit(const char* label, float r = 1, float g = 1, float b = 1)
{
    static float fallback[3] = { 1, 1, 1 };
    cpphookipc::GuiWidget* w = GuiSlot(label, cpphookipc::kGuiColorEdit);
    if (!w) return fallback;
    if (GuiFirst(w)) { w->fval = r; w->fval2 = g; w->fval3 = b; }
    static_assert(offsetof(cpphookipc::GuiWidget, fval2) == offsetof(cpphookipc::GuiWidget, fval) + sizeof(float) &&
                  offsetof(cpphookipc::GuiWidget, fval3) == offsetof(cpphookipc::GuiWidget, fval) + 2 * sizeof(float),
                  "R, G, B must be next to each other");
    return &w->fval;
}

// Controls tied to your own variables, ImGui style:
//
//   bool god = false;          // the variable's value is the control's starting value
//   int speed = 5;
//   void SetUpMenu()           // x90 calls this once when the script loads
//   {
//       Checkbox("God mode", &god);
//       SliderInt("Speed", &speed, 1, 10);
//   }
//   HOOK("game.exe+1234") { if (god) ctx.Skip(); }
//
// The menu and the variable stay the same both ways: ticking the box sets `god`, and setting `god` in
// code ticks the box. After a rebuild the variable takes the user's last choice again. The variable has
// to live as long as the script (a global or a static, not a local). Each returns the current value.
namespace detail
{
struct Binding
{
    cpphookipc::GuiWidget* w;
    void* var;
    char kind; // 'b' bool, 'i' int, 'f' float
    int32_t lastI;
    float lastF;
};
inline Binding g_bind[cpphookipc::kMaxGui] = {};
inline volatile long g_bindCount = 0;
inline volatile long g_bindLock = 0;

inline int32_t VarI(const Binding& b) { return b.kind == 'b' ? (*(volatile bool*)b.var ? 1 : 0) : *(volatile int32_t*)b.var; }
inline void SetVarI(const Binding& b, int32_t v)
{
    if (b.kind == 'b') *(volatile bool*)b.var = v != 0;
    else *(volatile int32_t*)b.var = v;
}

// first: the slot is new in this run of the game, so the variable's value goes in; otherwise the
// variable takes the slot's value (the user's choice, kept across rebuilds).
inline void Bind(cpphookipc::GuiWidget* w, void* var, char kind, bool first)
{
    while (InterlockedCompareExchange(&g_bindLock, 1, 0) != 0) YieldProcessor();
    Binding* b = nullptr;
    for (long i = 0; i < g_bindCount; i++)
        if (g_bind[i].w == w) { b = &g_bind[i]; break; }
    const bool fresh = !b;
    if (!b && g_bindCount < (long)cpphookipc::kMaxGui) b = &g_bind[g_bindCount];
    if (b)
    {
        const bool sameVar = !fresh && b->var == var;
        b->w = w;
        b->var = var;
        b->kind = kind;
        if (!sameVar)
        {
            if (kind == 'f')
            {
                if (first) w->fval = *(volatile float*)var;
                else *(volatile float*)var = w->fval;
                b->lastF = w->fval;
            }
            else
            {
                if (first) w->ival = VarI(*b);
                else SetVarI(*b, w->ival);
                b->lastI = w->ival;
            }
        }
        if (fresh)
        {
            MemoryBarrier();
            g_bindCount = g_bindCount + 1;
        }
    }
    InterlockedExchange(&g_bindLock, 0);
}
} // namespace detail

// Copies changes between the menu and the variables tied to it: whichever side changed since last time
// wins. x90 runs this every few milliseconds; call it yourself to see a change at once.
inline void SyncBindings()
{
    using namespace detail;
    while (InterlockedCompareExchange(&g_bindLock, 1, 0) != 0) YieldProcessor();
    for (long i = 0; i < g_bindCount; i++)
    {
        Binding& b = g_bind[i];
        if (b.kind == 'f')
        {
            const float c = *(volatile float*)b.var, m = b.w->fval;
            if (c != b.lastF) { b.w->fval = c; b.lastF = c; }
            else if (m != b.lastF) { *(volatile float*)b.var = m; b.lastF = m; }
        }
        else
        {
            const int32_t c = VarI(b), m = b.w->ival;
            if (c != b.lastI) { b.w->ival = c; b.lastI = c; }
            else if (m != b.lastI) { SetVarI(b, m); b.lastI = m; }
        }
    }
    InterlockedExchange(&g_bindLock, 0);
}

template <class T>
    requires std::is_same_v<T, bool> || std::is_same_v<T, int>
inline bool Checkbox(const char* label, T* v)
{
    cpphookipc::GuiWidget* w = GuiSlot(label, cpphookipc::kGuiCheckbox);
    if (w && v) detail::Bind(w, (void*)v, std::is_same_v<T, bool> ? 'b' : 'i', GuiFirst(w));
    return v && *v;
}

template <class T>
    requires std::is_same_v<T, int>
inline int SliderInt(const char* label, T* v, int mn, int mx)
{
    if (!v) return 0;
    if (mn > mx) std::swap(mn, mx);
    cpphookipc::GuiWidget* w = GuiSlot(label, cpphookipc::kGuiSliderInt);
    if (!w) return *v;
    w->imin = mn;
    w->imax = mx;
    detail::Bind(w, (void*)v, 'i', GuiFirst(w));
    return *v;
}

template <class T>
    requires std::is_same_v<T, float>
inline float SliderFloat(const char* label, T* v, float mn, float mx)
{
    if (!v) return 0;
    if (mn > mx) std::swap(mn, mx);
    cpphookipc::GuiWidget* w = GuiSlot(label, cpphookipc::kGuiSliderFloat);
    if (!w) return *v;
    w->fmin = mn;
    w->fmax = mx;
    detail::Bind(w, (void*)v, 'f', GuiFirst(w));
    return *v;
}

template <class T>
    requires std::is_same_v<T, int>
inline int InputInt(const char* label, T* v)
{
    if (!v) return 0;
    if (cpphookipc::GuiWidget* w = GuiSlot(label, cpphookipc::kGuiInputInt)) detail::Bind(w, (void*)v, 'i', GuiFirst(w));
    return *v;
}

template <class T>
    requires std::is_same_v<T, float>
inline float InputFloat(const char* label, T* v)
{
    if (!v) return 0;
    if (cpphookipc::GuiWidget* w = GuiSlot(label, cpphookipc::kGuiInputFloat)) detail::Bind(w, (void*)v, 'f', GuiFirst(w));
    return *v;
}

// Combo("Weapon", &weapon, "Pistol\0Rifle\0Shotgun\0"): `weapon` is the chosen item's index.
template <class T>
    requires std::is_same_v<T, int>
inline int Combo(const char* label, T* v, const char* items)
{
    if (!v) return 0;
    Combo(label, items, *v); // the item list; the variable's value goes in the first time
    if (cpphookipc::GuiWidget* w = GuiSlot(label, cpphookipc::kGuiCombo)) detail::Bind(w, (void*)v, 'i', false);
    return *v;
}

// ------------------------------------------------------------------------------------- AOB scans
// Aob("48 8B 05 ?? ?? ?? ?? 89", "game.exe") finds a byte pattern in the game's memory, from your code.
// Same syntax as x90's AOB Scan: ?? (or ?) any byte, 4? / ?8 a nibble, | where the result points.
namespace detail
{
struct AobPat
{
    uint8_t bytes[512], mask[512];
    int len = 0, at = 0, anchor = -1; // anchor: first byte with no wildcard
    bool ok = false;
};

inline int HexNibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline void ParseAob(const char* s, AobPat& p)
{
    p = AobPat{};
    if (!s) return;
    while (*s)
    {
        const char c = *s;
        if (c == ' ' || c == '\t' || c == ',') { s++; continue; }
        if (c == '|') { p.at = p.len; s++; continue; }
        if (p.len >= (int)sizeof(p.bytes)) return;
        uint8_t b = 0, m = 0;
        if (c == '?' && (s[1] == '?' || !s[1] || s[1] == ' ' || s[1] == '|')) { s += s[1] == '?' ? 2 : 1; }
        else
        {
            const int hi = c == '?' ? -2 : HexNibble(c), lo = s[1] == '?' ? -2 : HexNibble(s[1]);
            if (hi == -1 || lo == -1) return; // not hex
            if (hi >= 0) { b |= (uint8_t)(hi << 4); m |= 0xF0; }
            if (lo >= 0) { b |= (uint8_t)lo; m |= 0x0F; }
            s += 2;
        }
        if (m == 0xFF && p.anchor < 0) p.anchor = p.len;
        p.bytes[p.len] = b;
        p.mask[p.len] = m;
        p.len++;
    }
    p.ok = p.len > 0 && p.at <= p.len;
}

// Matches in [p, p+n) (one readable region), up to `cap` of them into out. A page that goes away
// mid-scan just ends the region.
inline size_t ScanRegion(const AobPat& a, const uint8_t* p, size_t n, uint64_t* out, size_t cap)
{
    size_t found = 0;
    if (n < (size_t)a.len) return 0;
    __try
    {
        const size_t last = n - a.len;
        const int an = a.anchor < 0 ? 0 : a.anchor;
        for (size_t i = 0; i <= last && found < cap; i++)
        {
            if (a.anchor >= 0)
            {
                const void* hit = memchr(p + i + an, a.bytes[an], last - i + 1);
                if (!hit) break;
                i = (const uint8_t*)hit - p - an;
            }
            int k = 0;
            while (k < a.len && ((p[i + k] ^ a.bytes[k]) & a.mask[k]) == 0) k++;
            if (k == a.len) out[found++] = (uint64_t)(uintptr_t)(p + i) + a.at;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}
    return found;
}

inline bool Readable(DWORD protect)
{
    if (protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    return (protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                       PAGE_EXECUTE_WRITECOPY)) != 0;
}

// module: a loaded module's name (its whole image), nullptr the game's .exe, "*" all readable memory.
inline std::vector<uint64_t> AobSearch(const char* pattern, const char* module, size_t limit)
{
    std::vector<uint64_t> out;
    AobPat a;
    ParseAob(pattern, a);
    if (!a.ok || !limit) return out;
    uint64_t start = 0, end = 0x7FFFFFFFFFFFull;
    const bool all = module && module[0] == '*' && !module[1];
    if (!all)
    {
        HMODULE h = GetModuleHandleA(module);
        if (!h) return out;
        const auto* dos = (const IMAGE_DOS_HEADER*)h;
        const auto* nt = (const IMAGE_NT_HEADERS64*)((const uint8_t*)h + dos->e_lfanew);
        start = (uint64_t)(uintptr_t)h;
        end = start + nt->OptionalHeader.SizeOfImage;
    }
    // Never this DLL or this thread's stack (the parsed pattern sits there).
    const uint64_t selfLo = (uint64_t)(uintptr_t)&__ImageBase;
    const uint64_t selfHi = selfLo + ((const IMAGE_NT_HEADERS64*)((const uint8_t*)&__ImageBase + __ImageBase.e_lfanew))->OptionalHeader.SizeOfImage;
    ULONG_PTR stLo = 0, stHi = 0;
    GetCurrentThreadStackLimits(&stLo, &stHi);
    uint64_t chunk[64];
    for (uint64_t at = start; at < end && out.size() < limit;)
    {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery((void*)(uintptr_t)at, &mbi, sizeof(mbi))) break;
        const uint64_t lo = (uint64_t)(uintptr_t)mbi.BaseAddress, hi = std::min<uint64_t>(lo + mbi.RegionSize, end);
        const uint64_t from = lo > at ? lo : at;
        at = lo + mbi.RegionSize;
        if (mbi.State != MEM_COMMIT || !Readable(mbi.Protect) || hi <= from) continue;
        if (from < selfHi && hi > selfLo) continue;
        if (from < stHi && hi > stLo) continue;
        // In slices, so matches that straddle a slice edge are still seen (slices overlap by len-1).
        for (uint64_t s = from; s < hi && out.size() < limit;)
        {
            const size_t n = (size_t)std::min<uint64_t>(hi - s, 1u << 20);
            const size_t want = std::min<size_t>(sizeof(chunk) / sizeof(chunk[0]), limit - out.size());
            uint64_t pos = s;
            for (;;)
            {
                const size_t got = ScanRegion(a, (const uint8_t*)(uintptr_t)pos, (size_t)(s + n - pos), chunk, want);
                for (size_t i = 0; i < got && out.size() < limit; i++) out.push_back(chunk[i]);
                if (got < want || out.size() >= limit) break;
                pos = chunk[got - 1] - a.at + 1; // more in this slice than fit in `chunk`
            }
            if (s + n >= hi) break;
            s += n - (a.len > 1 ? a.len - 1 : 0);
        }
    }
    return out;
}

inline volatile long g_badAob = 0;
inline void BadAob(const char* pattern)
{
    AobPat a;
    ParseAob(pattern, a);
    if (!a.ok && InterlockedExchange(&g_badAob, 1) == 0)
        PrintText("[Aob(\"%s\"): that isn't a pattern - write bytes like \"48 8B 05 ?? ?? ?? ??\".]\n", pattern ? pattern : "");
}
} // namespace detail

// The first place `pattern` matches (with its | offset), 0 if none. module: a module name ("game.exe",
// "engine.dll"), nullptr for the game's .exe, "*" for all of the game's readable memory (slow).
inline uint64_t Aob(const char* pattern, const char* module = nullptr)
{
    std::vector<uint64_t> r = detail::AobSearch(pattern, module, 1);
    if (r.empty()) detail::BadAob(pattern);
    return r.empty() ? 0 : r[0];
}

// Every place it matches, in address order (at most `limit`).
inline std::vector<uint64_t> AobAll(const char* pattern, const char* module = nullptr, size_t limit = 1000)
{
    std::vector<uint64_t> r = detail::AobSearch(pattern, module, limit);
    if (r.empty()) detail::BadAob(pattern);
    return r;
}

// Where a 32-bit relative offset at `addr` points: addr + 4 + offset. For the rel32 of a call / jmp
// (Rel32(Aob("E8 | ?? ?? ?? ?? 48 8B"))) or a RIP-relative operand at the end of an instruction
// (Rel32(Aob("48 8B 05 | ?? ?? ?? ??")) is the variable that mov reads).
inline uint64_t Rel32(uint64_t addr) { return addr ? addr + 4 + (int64_t)Read<int32_t>(addr) : 0; }

// ------------------------------------------------------------------------------------- HOOK()

using HookFn = void (*)(Context&);
struct HookDef { const char* expr; HookFn fn; int line; };
constexpr int kMaxHooks = 64;
inline HookDef g_hooks[kMaxHooks];
inline int g_hookCount = 0;
struct Registrar
{
    Registrar(const char* expr, HookFn fn, int line)
    {
        if (g_hookCount < kMaxHooks) g_hooks[g_hookCount++] = { expr, fn, line };
    }
};
} // namespace memhook

#define MEMHOOK_CAT2(a, b) a##b
#define MEMHOOK_CAT(a, b) MEMHOOK_CAT2(a, b)
#define MEMHOOK_DEFINE(expr, fn)                                                   \
    static void fn(memhook::Context& ctx);                                         \
    static memhook::Registrar MEMHOOK_CAT(fn, _reg)(expr, fn, __LINE__);           \
    static void fn(memhook::Context& ctx)
#define HOOK(expr) MEMHOOK_DEFINE(expr, MEMHOOK_CAT(memhook_hook_, __COUNTER__))

// Entry points. /alternatename makes each optional: leave one out and it falls back to an empty default.
// A project of several .cpp files (x90 master) defines MEMHOOK_NO_IMPL in all of them and includes this
// header once more without it (x90_main.cpp), so these definitions and the entry point exist once. The code
// may have its own DllMain: the C runtime calls it as usual.
extern "C" void OnRun(const char* args);
extern "C" int memhook_UserMain(int argc, char** argv);
extern "C" void OnEnable();
extern "C" void OnDisable();
extern "C" void SetUpMenu(); // optional: put the in-game menu's controls here; runs once when the script loads
extern "C" void memhook_DefaultOnRun(const char*);
extern "C" int memhook_NoMain(int, char**);
extern "C" void memhook_DefaultOnToggle();
#ifndef MEMHOOK_NO_IMPL
extern "C" void memhook_DefaultOnRun(const char*) {}
#pragma comment(linker, "/alternatename:OnRun=memhook_DefaultOnRun")
// int main(int argc, char** argv) - or int main() - runs on Run (F6) like a program's main. It can't be
// declared here (main can't be declared twice with different parameters), so it is reached through
// memhook_UserMain: that name falls back to `main`, and `main` (if the code has none) to memhook_NoMain.
extern "C" __declspec(noinline) int memhook_NoMain(int, char**)
{
    static volatile int unique = 0x6D61696E; // a body of its own, so the linker never folds it into another function
    return unique;
}
#pragma comment(linker, "/alternatename:memhook_UserMain=main")
#pragma comment(linker, "/alternatename:main=memhook_NoMain")
extern "C" void memhook_DefaultOnToggle() {}
#pragma comment(linker, "/alternatename:OnEnable=memhook_DefaultOnToggle")
#pragma comment(linker, "/alternatename:OnDisable=memhook_DefaultOnToggle")
#pragma comment(linker, "/alternatename:SetUpMenu=memhook_DefaultOnToggle")
#endif // MEMHOOK_NO_IMPL
#ifndef MEMHOOK_CHANNEL
#define MEMHOOK_CHANNEL 0 // x90 passes /DMEMHOOK_CHANNEL=<n> for cheat-table scripts
#endif

// ------------------------------------------------------------------------------------- Keep()
namespace memhook
{
namespace keep
{
// A small shared-memory store in the game, one per tab / script, that outlives each build's DLL: the
// first build opens it and never closes that handle, so it lasts until the game exits; later builds
// find it by name.
struct Entry { char name[48]; uint32_t size, offset; };
constexpr uint32_t kMagic = 0x5045454B; // "KEEP"
constexpr uint32_t kEntries = 256;
constexpr uint32_t kBytes = 256 * 1024;
struct Store { volatile LONG magic, lock; uint32_t count, used; Entry entries[kEntries]; };
constexpr uint32_t kDataStart = (sizeof(Store) + 63) & ~63u;
inline Store* volatile g_store = nullptr;

inline Store* Get()
{
    if (Store* s = g_store) return s;
    wchar_t name[80];
    swprintf_s(name, L"Local\\x90_keep_%lu_%u", GetCurrentProcessId(), (unsigned)MEMHOOK_CHANNEL);
    bool created = false;
    HANDLE h = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name);
    if (!h)
    {
        h = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, kBytes, name);
        created = h && GetLastError() != ERROR_ALREADY_EXISTS;
    }
    if (!h) return nullptr;
    Store* s = (Store*)MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, kBytes);
    if (!created) CloseHandle(h); // the build that created it holds it open (and never closes it)
    if (!s) return nullptr;
    InterlockedCompareExchange(&s->magic, (LONG)kMagic, 0); // new pages are zero: mark it once
    // Two threads racing here map it twice; both views see the same memory, so either is fine.
    g_store = s;
    return s;
}

// When the shared store is full: memory of this build for `name` (with `size`), the same block on every
// call. fresh = it was just made (the caller puts the initial value in). Null if out of memory.
struct LocalVar { char name[48]; uint32_t size; void* data; LocalVar* next; };
inline LocalVar* volatile g_locals = nullptr;
inline volatile LONG g_localLock = 0;
inline void* Local(const char* name, size_t size, size_t align, bool& fresh)
{
    fresh = false;
    if (!name) name = "";
    shield::NoBreak nb;
    while (InterlockedCompareExchange(&g_localLock, 1, 0) != 0) YieldProcessor();
    void* out = nullptr;
    for (LocalVar* v = g_locals; v && !out; v = v->next)
        if (v->size == size && !strncmp(v->name, name, sizeof(v->name) - 1)) out = v->data;
    if (!out)
    {
        if (LocalVar* v = (LocalVar*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(LocalVar)))
        {
            v->data = _aligned_malloc(size, align < 16 ? 16 : align);
            if (v->data)
            {
                strncpy_s(v->name, name, _TRUNCATE);
                v->size = (uint32_t)size;
                v->next = g_locals;
                g_locals = v;
                out = v->data;
                fresh = true;
            }
            else HeapFree(GetProcessHeap(), 0, v);
        }
    }
    InterlockedExchange(&g_localLock, 0);
    return out;
}
} // namespace keep

// A variable that survives rebuilds: the first call creates `name` with `initial`, every later call
// (this build or any later one, until the game exits) gets the same memory back. Keep the reference
// in a static so the lookup runs once per build:
//     static int& kills = Keep<int>("kills");
//     static float& best = Keep<float>("best", 100.0f);
// T must be plain data (numbers, structs of them, game addresses as uint64_t): pointers into your own
// code or std::string don't survive the old build being unloaded. A name is matched with its size, so
// changing a struct's layout starts it fresh.
template <class T> inline T& Keep(const char* name, const T& initial = T{})
{
    static_assert(std::is_trivially_copyable_v<T>, "Keep<T>: T must be plain data (no std::string, vector, ...)");
    static_assert(sizeof(T) <= keep::kBytes / 4, "Keep<T>: T is too big");
    using namespace keep;
    Store* s = Get();
    char* data = s ? (char*)s + kDataStart : nullptr;
    T* found = nullptr;
    if (s && name && *name)
    {
        shield::NoBreak nb;
        while (InterlockedCompareExchange(&s->lock, 1, 0) != 0) YieldProcessor();
        const uint32_t n = s->count < kEntries ? s->count : kEntries;
        for (uint32_t i = 0; i < n && !found; i++)
            if (s->entries[i].size == sizeof(T) && !strncmp(s->entries[i].name, name, sizeof(Entry::name) - 1))
                found = (T*)(data + s->entries[i].offset);
        if (!found && n < kEntries)
        {
            const uint32_t align = alignof(T) > 16 ? (uint32_t)alignof(T) : 16;
            const uint32_t off = (s->used + align - 1) & ~(align - 1);
            if (off + sizeof(T) <= kBytes - kDataStart)
            {
                Entry& e = s->entries[n];
                strncpy_s(e.name, name, _TRUNCATE);
                e.size = (uint32_t)sizeof(T);
                e.offset = off;
                found = (T*)(data + off);
                memcpy((void*)found, &initial, sizeof(T));
                s->used = off + (uint32_t)sizeof(T);
                MemoryBarrier();
                s->count = n + 1;
            }
        }
        InterlockedExchange(&s->lock, 0);
    }
    if (found) return *found;
    // No room (or no name): a variable of this build only, still one per name, and a note in the output.
    bool fresh = false;
    if (T* local = (T*)keep::Local(name, sizeof(T), alignof(T), fresh))
    {
        if (fresh)
        {
            memcpy((void*)local, &initial, sizeof(T));
            PrintText("[Keep(\"%s\"): the store is full, so it resets when you rebuild]\n", name ? name : "");
        }
        return *local;
    }
    static T fallback = initial; // out of memory: the last resort, shared by every such name of this type
    return fallback;
}
} // namespace memhook

namespace memhook
{
// ------------------------------------------------------------------------------------- the shield
// Your code runs inside RunGuarded(). A failure there - an exception, a C runtime abort, an exit, a
// hang the watchdog notices - lands back in RunGuarded, which reports it instead of letting the
// game go down. The pieces:
//   * __try/__except around the call: exceptions, unwound the normal way;
//   * a vectored handler for the rare exception whose stack is too wrecked to unwind: it jumps
//     straight back to the guard's saved registers instead;
//   * this DLL's imports of ExitProcess, TerminateProcess, ExitThread, CreateThread, ... rerouted
//     (only for this DLL), and the C runtime's abort / terminate / invalid-argument handlers set,
//     so that the ways the runtime ends a process land in the guard too;
//   * a watchdog thread that stops a HOOK stuck for kHangMs (an endless loop on a game thread).
namespace shield
{
inline cpphookipc::Block* volatile g_bootBlock = nullptr; // for reports before the worker is up

inline const uint8_t* ImageStart() { return (const uint8_t*)&__ImageBase; }
inline size_t ImageSize()
{
    const auto* nt = (const IMAGE_NT_HEADERS64*)(ImageStart() + __ImageBase.e_lfanew);
    return nt->OptionalHeader.SizeOfImage;
}
inline bool InThisDll(uint64_t a) { return a >= (uint64_t)ImageStart() && a < (uint64_t)ImageStart() + ImageSize(); }

inline volatile long g_crtReady = 0; // set once the C runtime is initialised

// ---- unloading: FreeLibrary while the game keeps running
// Nothing may still be running in this DLL, or lead into it, when its code goes away. Shutdown() (below)
// sees to that: it calls your OnDisable, ends this DLL's threads, puts the game's code back and waits for
// the game's threads to leave your HOOKs. x90 calls it through the exported x90_unload before it frees the
// DLL; if another tool just frees it, DllMain does.
//
// Every way into this DLL that others hold (a HOOK's thunk, a thread's first function, the exception
// handler) goes through a gate: a few instructions in memory that is never freed, which count who is
// inside and, once the gate is closed, turn back whoever comes late.
enum GateKind { GateHook, GateThread, GateVeh, GateKinds };
struct Gate { volatile LONG closed; volatile LONG inside; };
inline Gate* g_gates = nullptr; // [GateKinds]
inline void* g_threadGate = nullptr;
inline void* g_vehGate = nullptr;

inline volatile long g_stopping = 0;     // unloading: everything of this DLL ends
inline volatile long g_userStopping = 0; // your code ends, in main and in its threads (also when a newer build takes over)
inline HANDLE g_stopEvent = nullptr;     // signalled with g_stopping
inline HANDLE g_userStopEvent = nullptr; // signalled with g_userStopping
inline volatile long g_down = 0;         // Shutdown: 1 = under way, 2 = finished
inline volatile long g_enabled = 0;      // 1 = OnEnable is running, 2 = it ran, 3 = too late for it (unloading)
inline bool g_loaderLock = false;        // it runs in DllMain, where no thread can finish exiting
inline volatile long g_leftCount = 0;    // threads that left this DLL since then (for a join() in that state)
inline volatile LONG g_left[256];
inline PVOID g_veh = nullptr;

inline void OnTerminate();
inline void InstallThreadHandlers()
{
#ifndef _DLL
    if (g_crtReady) std::set_terminate(OnTerminate); // the C runtime keeps this per thread
#endif
    // Small DLL (/MD): the C runtime is the game's too, so its handlers are left alone. This DLL's own
    // calls to exit / abort / terminate are rerouted instead (PatchImports).
}

inline ThreadRec* Rec()
{
    if (ThreadRec* r = t_rec) return r;
    const LONG tid = (LONG)GetCurrentThreadId();
    for (int i = 0; i < kThreads; i++)
        if (InterlockedCompareExchange(&g_threads[i].tid, tid, 0) == 0)
        {
            ThreadRec* r = &g_threads[i];
            r->top = nullptr;
            r->noBreak = 0;
            r->inVeh = 0;
            r->own = r->crt = r->hooks = r->noStop = r->waitMsg = r->heldCount = 0;
            r->waitAddr = r->waitCv = nullptr;
            t_rec = r;
            InstallThreadHandlers();
            return r;
        }
    return nullptr;
}

inline void ReleaseRec()
{
    ThreadRec* r = t_rec;
    if (!r) return;
    t_rec = nullptr;
    r->top = nullptr;
    if (g_down && r->own) g_left[(uint32_t)InterlockedIncrement(&g_leftCount) % 256] = r->tid;
    r->own = 0;
    InterlockedExchange(&r->tid, 0);
}

// Abandons whatever this thread is running under its innermost guard and resumes that guard with
// `why`. Returns only if this thread isn't running guarded code.
inline void Escape(long why, DWORD code = 0)
{
    ThreadRec* r = t_rec;
    Guard* g = r ? r->top : nullptr;
    if (!g) return;
    g->code = code;
    g->tripped = why;
    r->noBreak = 0;
    RtlRestoreContext(&g->resume, nullptr);
}

// True once the code this thread runs has to end because the DLL is unloading.
inline bool MustStop(const ThreadRec* r)
{
    return r && r->top && !r->noStop && !r->noBreak && (r->own ? g_userStopping : g_stopping);
}
inline void StopHere() { if (MustStop(t_rec)) Escape(TripStop); }

inline void DropLocks(ThreadRec* r, const Guard* g, bool unlock);

inline int Filter(DWORD code, Guard* g)
{
    g->code = code; // nothing more here: on a stack overflow this runs with almost no stack left
    return EXCEPTION_EXECUTE_HANDLER;
}

using GuardedFn = void (*)(void*);

// The padding keeps a stack buffer overrun in your code from reaching RunGuarded's own frame.
__declspec(noinline) inline void CallPadded(GuardedFn fn, void* arg)
{
    volatile char* pad = (volatile char*)_alloca(4096);
    pad[0] = 0;
    fn(arg);
    pad[4095] = 0;
}

// Runs fn(arg) on this thread. TripNone if it finished, else what stopped it (details in g->code).
// hook = 1: a HOOK on a game thread. limitMs: how long it may take before the watchdog stops it, 0 = forever.
__declspec(noinline) inline long RunGuarded(Guard* g, GuardedFn fn, void* arg, long hook, DWORD limitMs = 0)
{
    ThreadRec* r = Rec();
    g->prev = r ? r->top : nullptr;
    g->hook = hook;
    g->code = 0;
    g->tripped = TripNone;
    g->deadline = limitMs ? GetTickCount64() + limitMs : 0;
    RtlCaptureContext(&g->resume);
    // A failure resumes right here a second time, with g->tripped set.
    long trip = g->tripped;
    if (trip == TripNone)
    {
        if (r) r->top = g;
        __try { CallPadded(fn, arg); }
        __except (Filter(GetExceptionCode(), g)) { trip = TripException; }
    }
    if (r) r->top = g->prev;
    if (r && r->heldCount) DropLocks(r, g, trip != TripNone);
    if (trip == TripException && g->code == EXCEPTION_STACK_OVERFLOW) _resetstkoflw(); // re-arm the guard page
    return trip;
}

inline bool StackLeft(size_t need)
{
    ULONG_PTR lo = 0, hi = 0;
    GetCurrentThreadStackLimits(&lo, &hi);
    const ULONG_PTR sp = (ULONG_PTR)_AddressOfReturnAddress();
    return sp > lo && sp - lo >= need;
}

// What stopped a guard, in words, into `out`.
inline const char* Describe(long trip, DWORD code, char* out, size_t n)
{
    const char* what = "";
    switch (code)
    {
    case 0xC0000005: what = " (access violation: a bad pointer)"; break;
    case 0xC0000094: what = " (integer divide by zero)"; break;
    case 0xC0000095: what = " (integer overflow)"; break;
    case 0xC00000FD: what = " (stack overflow: endless recursion or a huge local array)"; break;
    case 0xC000001D: what = " (illegal instruction)"; break;
    case 0xC0000096: what = " (privileged instruction)"; break;
    case 0x80000002: what = " (misaligned data)"; break;
    case 0xC0000409: what = " (stack buffer overrun: writing past the end of a local array)"; break;
    case 0xC0000417: what = " (a bad argument to a C runtime function)"; break;
    case 0xE06D7363: what = " (a C++ exception nobody caught)"; break;
    }
    switch (trip)
    {
    case TripException: _snprintf_s(out, n, _TRUNCATE, "exception 0x%08lX%s", code, what); break;
    case TripCorrupt:
        _snprintf_s(out, n, _TRUNCATE, "exception 0x%08lX%s, with its stack too damaged to unwind (a buffer overrun?)", code, what);
        break;
    case TripAbort:
        if (code) _snprintf_s(out, n, _TRUNCATE, "the C runtime gave up on it: 0x%08lX%s", code, what);
        else _snprintf_s(out, n, _TRUNCATE, "abort() or std::terminate (e.g. an exception thrown out of a noexcept function or a destructor)");
        break;
    case TripExit: _snprintf_s(out, n, _TRUNCATE, "it tried to end the game (exit / ExitProcess / TerminateProcess / ExitThread), which was refused"); break;
    case TripHang: _snprintf_s(out, n, _TRUNCATE, "it ran for over 3 seconds without finishing (an endless loop?)"); break;
    default: _snprintf_s(out, n, _TRUNCATE, "unknown failure %ld", trip); break;
    }
    return out;
}

// ---- vectored handler: the exception whose stack can't be unwound back to the guard

// Walks the stack from `c` frame by frame; true if it reaches `rsp` (the guard's frame) intact.
inline bool WalksTo(CONTEXT* c, ULONG64 rsp)
{
    ULONG_PTR lo = 0, hi = 0;
    GetCurrentThreadStackLimits(&lo, &hi);
    __try
    {
        for (int i = 0; i < 1024; i++)
        {
            if (c->Rsp >= rsp) return true;
            if (c->Rsp < lo || c->Rsp >= hi || (c->Rsp & 7)) return false;
            const ULONG64 sp = c->Rsp;
            DWORD64 base = 0;
            PRUNTIME_FUNCTION f = RtlLookupFunctionEntry(c->Rip, &base, nullptr);
            if (f)
            {
                PVOID data = nullptr;
                DWORD64 frame = 0;
                RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, c->Rip, f, c, &data, &frame, nullptr);
            }
            else
            {
                c->Rip = *(const ULONG64*)c->Rsp; // a leaf (or garbage): [rsp] is its return address
                c->Rsp += 8;
            }
            if (c->Rsp <= sp || !c->Rip) return false;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}
    return false;
}

inline LONG VehBody(EXCEPTION_POINTERS* ep);
inline LONG CALLBACK Veh(EXCEPTION_POINTERS* ep) { return VehBody(ep); }

inline LONG VehBody(EXCEPTION_POINTERS* ep)
{
    ThreadRec* r = t_rec;
    if (!r || r->inVeh) return EXCEPTION_CONTINUE_SEARCH;
    Guard* g = r->top;
    if (!g) return EXCEPTION_CONTINUE_SEARCH;
    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    // Only errors (not breakpoints, debug output, ...). A stack overflow unwinds fine, and walking
    // here could use up the little stack it leaves.
    if ((code & 0xC0000000) != 0xC0000000 || code == EXCEPTION_STACK_OVERFLOW) return EXCEPTION_CONTINUE_SEARCH;
    r->inVeh = 1;
    memcpy(&r->walk, ep->ContextRecord, sizeof(CONTEXT));
    const bool sound = WalksTo(&r->walk, g->resume.Rsp);
    r->inVeh = 0;
    if (sound) return EXCEPTION_CONTINUE_SEARCH; // the guard's __except gets it the normal way
    g->code = code;
    g->tripped = TripCorrupt;
    r->noBreak = 0;
    memcpy(ep->ContextRecord, &g->resume, sizeof(CONTEXT));
    return EXCEPTION_CONTINUE_EXECUTION;
}

// ---- the ways a process gets ended, rerouted while your code runs

enum { RCreateThread, RExitProcess, RTerminateProcess, RExitThread, RIsProcessorFeaturePresent,
       RUnhandledExceptionFilter, RSetUnhandledExceptionFilter, RFreeLibrary, RRaiseFailFastException,
       RGetStdHandle, RGetFileType, RWriteFile, RFreeLibraryAndExitThread, RGetModuleHandleExW,
       RSleep, RSleepEx, RWaitForSingleObject, RWaitForSingleObjectEx, RWaitForMultipleObjects, RWaitForMultipleObjectsEx,
       RSleepConditionVariableSRW, RSleepConditionVariableCS, RWaitOnAddress, RWakeByAddressAll,
       RAcquireSRWLockExclusive, RTryAcquireSRWLockExclusive, RReleaseSRWLockExclusive, RAcquireSRWLockShared,
       RTryAcquireSRWLockShared, RReleaseSRWLockShared, REnterCriticalSection, RTryEnterCriticalSection, RLeaveCriticalSection,
       RGetMessageW, RGetMessageA, RWaitMessage, RMsgWaitForMultipleObjects, RMsgWaitForMultipleObjectsEx, RPostThreadMessageW,
       RCrtExit, RCrtUExit, RCrtUUExit, RCrtQuickExit, RCrtAbort, RCrtTerminate, RBeginThreadEx, REndThreadEx,
       RVfprintf, RPuts, RFputs, RFputc, RPutchar, RFwrite, RCount };
inline void* g_real[RCount];

// ---- stdout / stderr into the output window
// This DLL has its own C runtime (/MT), so std::cout, printf, puts and std::cerr would go to the
// game's console, or nowhere. Its standard handles are stand-ins instead: the runtime sees a pipe,
// and what it writes there lands in the output window. The game's own console is untouched.
inline const HANDLE kStdOut = (HANDLE)(intptr_t)-0x5810;
inline const HANDLE kStdErr = (HANDLE)(intptr_t)-0x5814;

inline HANDLE WINAPI HookGetStdHandle(DWORD which)
{
    if (which == STD_OUTPUT_HANDLE) return kStdOut;
    if (which == STD_ERROR_HANDLE) return kStdErr;
    return ((decltype(&GetStdHandle))g_real[RGetStdHandle])(which);
}

inline DWORD WINAPI HookGetFileType(HANDLE h)
{
    if (h == kStdOut || h == kStdErr) return FILE_TYPE_PIPE;
    return ((decltype(&GetFileType))g_real[RGetFileType])(h);
}

inline BOOL WINAPI HookWriteFile(HANDLE h, LPCVOID buf, DWORD n, LPDWORD written, LPOVERLAPPED ov)
{
    if (h == kStdOut || h == kStdErr)
    {
        PrintRaw((const char*)buf, n);
        if (written) *written = n;
        return TRUE;
    }
    return ((decltype(&WriteFile))g_real[RWriteFile])(h, buf, n, written, ov);
}

// ---- this DLL's threads: the worker, the watchdog and every thread your code starts

struct StartArgs { LPTHREAD_START_ROUTINE fn; LPVOID arg; long own; long crt; };
struct ThreadCall { LPTHREAD_START_ROUTINE fn; LPVOID arg; DWORD ret; };
inline void CallThread(void* p) { ThreadCall* t = (ThreadCall*)p; t->ret = t->fn(t->arg); }

// Where each of them begins, through a gate.
inline DWORD WINAPI ThreadStart(LPVOID p)
{
    const StartArgs s = *(StartArgs*)p;
    HeapFree(GetProcessHeap(), 0, p);
    if (ThreadRec* r = Rec()) { r->crt = s.crt; r->own = s.own; }
    DWORD ret = 1;
    if (s.own == 1) ret = s.fn(s.arg);
    else if (!g_userStopping)
    {
        Guard g;
        ThreadCall call{ s.fn, s.arg, 0 };
        const long trip = RunGuarded(&g, CallThread, &call, 0);
        ret = trip == TripThreadExit ? g.code : trip ? 1 : call.ret;
        if (trip && trip != TripThreadExit && trip != TripStop)
        {
            char why[200];
            Print("[A thread your code started was stopped: %s. The game keeps running.]\n", Describe(trip, g.code, why, sizeof(why)));
        }
    }
    ReleaseRec();
    return ret;
}

inline HANDLE StartThread(LPSECURITY_ATTRIBUTES sa, SIZE_T stack, LPTHREAD_START_ROUTINE fn, LPVOID arg, DWORD flags,
                          LPDWORD tid, long own, long crt)
{
    StartArgs* s = (StartArgs*)HeapAlloc(GetProcessHeap(), 0, sizeof(StartArgs));
    if (!s) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    *s = { fn, arg, own, crt };
    HANDLE h = ((decltype(&CreateThread))g_real[RCreateThread])(sa, stack, (LPTHREAD_START_ROUTINE)g_threadGate, s, flags, tid);
    if (!h) HeapFree(GetProcessHeap(), 0, s);
    return h;
}

inline thread_local bool t_crtThread = false; // the C runtime is about to start a thread (std::thread, _beginthreadex)

inline HANDLE WINAPI HookCreateThread(LPSECURITY_ATTRIBUTES sa, SIZE_T stack, LPTHREAD_START_ROUTINE fn, LPVOID arg,
                                      DWORD flags, LPDWORD tid)
{
    const bool crt = t_crtThread;
    t_crtThread = false;
    StopHere();
    if (g_userStopping) { SetLastError(ERROR_SHUTDOWN_IN_PROGRESS); return nullptr; }
    return StartThread(sa, stack, fn, arg, flags, tid, 2, crt);
}

// The C runtime keeps this DLL loaded for as long as a thread it started runs, so FreeLibrary would do
// nothing until your threads end by themselves. Shutdown ends them, so they don't hold on to it.
inline BOOL WINAPI HookGetModuleHandleExW(DWORD flags, LPCWSTR name, HMODULE* out)
{
    constexpr DWORD from = GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, same = GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;
    if ((flags & from) && !(flags & (same | GET_MODULE_HANDLE_EX_FLAG_PIN)) && InThisDll((uint64_t)name))
    {
        flags |= same;
        t_crtThread = true;
    }
    return ((decltype(&GetModuleHandleExW))g_real[RGetModuleHandleExW])(flags, name, out);
}

// ---- waits
// Code of yours that waits (Sleep, an event, a mutex, a condition variable, window messages) stops waiting
// when the DLL unloads, and ends there. In OnDisable and your globals' destructors a wait goes on as
// usual, but not for good: past the guard's deadline it counts as hung.

inline void RealSleep(DWORD ms) { ((decltype(&Sleep))g_real[RSleep])(ms); }

// Has the thread behind `h`, one of this DLL's, left its code since the unload began?
inline bool ThreadLeft(HANDLE h)
{
    const DWORD tid = GetThreadId(h);
    if (tid) for (const volatile LONG& t : g_left) if ((DWORD)t == tid) return true;
    return false;
}

// A wait on the thread that does the unloading; `h` may be null (a plain sleep).
inline DWORD UnloadWait(const Guard* g, HANDLE h, DWORD ms, BOOL alertable)
{
    const auto real = (decltype(&WaitForSingleObjectEx))g_real[RWaitForSingleObjectEx];
    const ULONGLONG began = GetTickCount64();
    for (;;)
    {
        // In DllMain a thread can't finish exiting, so waiting for it (join) would never end: having left
        // this DLL is what counts.
        if (h && g_loaderLock && ThreadLeft(h)) return WAIT_OBJECT_0;
        const ULONGLONG now = GetTickCount64(), spent = now - began;
        if (g->deadline && now >= g->deadline) Escape(TripHang);
        if (ms != INFINITE && spent >= ms) return WAIT_TIMEOUT;
        const DWORD slice = ms != INFINITE && ms - spent < 10 ? (DWORD)(ms - spent) : 10;
        if (!h) { RealSleep(slice); continue; }
        const DWORD w = real(h, slice, alertable);
        if (w != WAIT_TIMEOUT) return w;
    }
}

inline HANDLE StopEventOf(const ThreadRec* r) { return r->own ? g_userStopEvent : g_stopEvent; }

inline DWORD WINAPI HookWaitForSingleObjectEx(HANDLE h, DWORD ms, BOOL alertable)
{
    const auto real = (decltype(&WaitForSingleObjectEx))g_real[RWaitForSingleObjectEx];
    ThreadRec* r = t_rec;
    if (!ms || !r || !r->top) return real(h, ms, alertable);
    if (r->noStop) return r->top->deadline ? UnloadWait(r->top, h, ms, alertable) : real(h, ms, alertable);
    StopHere();
    DWORD w;
    if ((LONG_PTR)h <= 0) w = real(h, ms, alertable); // GetCurrentThread() and the like can't be waited on in a group
    else
    {
        const HANDLE two[2] = { h, StopEventOf(r) };
        w = ((decltype(&WaitForMultipleObjectsEx))g_real[RWaitForMultipleObjectsEx])(2, two, FALSE, ms, alertable);
        if (w == WAIT_OBJECT_0 + 1) { StopHere(); w = real(h, ms, alertable); }
    }
    StopHere();
    return w;
}
inline DWORD WINAPI HookWaitForSingleObject(HANDLE h, DWORD ms) { return HookWaitForSingleObjectEx(h, ms, FALSE); }

inline DWORD WINAPI HookSleepEx(DWORD ms, BOOL alertable)
{
    ThreadRec* r = t_rec;
    if (!ms || !r || !r->top) return ((decltype(&SleepEx))g_real[RSleepEx])(ms, alertable);
    if (r->noStop)
    {
        if (!r->top->deadline) return ((decltype(&SleepEx))g_real[RSleepEx])(ms, alertable);
        UnloadWait(r->top, nullptr, ms, FALSE);
        return 0;
    }
    StopHere();
    const DWORD w = ((decltype(&WaitForSingleObjectEx))g_real[RWaitForSingleObjectEx])(StopEventOf(r), ms, alertable);
    StopHere();
    return w == WAIT_IO_COMPLETION ? w : 0;
}
inline void WINAPI HookSleep(DWORD ms)
{
    ThreadRec* r = t_rec;
    if (!ms || !r || !r->top) RealSleep(ms);
    else HookSleepEx(ms, FALSE);
}

inline DWORD WINAPI HookWaitForMultipleObjectsEx(DWORD n, const HANDLE* h, BOOL all, DWORD ms, BOOL alertable)
{
    const auto real = (decltype(&WaitForMultipleObjectsEx))g_real[RWaitForMultipleObjectsEx];
    ThreadRec* r = t_rec;
    if (!ms || !r || !r->top || !n || n > MAXIMUM_WAIT_OBJECTS || (r->noStop && !r->top->deadline)) return real(n, h, all, ms, alertable);
    if (!r->noStop && !all && n < MAXIMUM_WAIT_OBJECTS)
    {
        StopHere();
        HANDLE more[MAXIMUM_WAIT_OBJECTS];
        memcpy(more, h, n * sizeof(HANDLE));
        more[n] = StopEventOf(r);
        DWORD w = real(n + 1, more, FALSE, ms, alertable);
        if (w == WAIT_OBJECT_0 + n) { StopHere(); w = real(n, h, FALSE, ms, alertable); }
        StopHere();
        return w;
    }
    // All of them at once (or no room for one more): in short waits, looking up in between.
    const ULONGLONG began = GetTickCount64();
    for (;;)
    {
        StopHere();
        const ULONGLONG now = GetTickCount64(), spent = now - began;
        if (r->noStop && now >= r->top->deadline) Escape(TripHang);
        const DWORD left = ms == INFINITE ? INFINITE : spent >= ms ? 0 : (DWORD)(ms - spent);
        const DWORD w = real(n, h, all, left < 20 ? left : 20, alertable);
        if (w != WAIT_TIMEOUT || !left) return w;
    }
}
inline DWORD WINAPI HookWaitForMultipleObjects(DWORD n, const HANDLE* h, BOOL all, DWORD ms)
{
    return HookWaitForMultipleObjectsEx(n, h, all, ms, FALSE);
}

// How long a wait may take on the unloading thread (its guard's deadline).
inline DWORD CapWait(const ThreadRec* r, DWORD ms)
{
    if (!r || !r->top || !r->noStop || !r->top->deadline) return ms;
    const ULONGLONG now = GetTickCount64(), end = r->top->deadline;
    if (now >= end) return 0;
    return end - now < ms ? (DWORD)(end - now) : ms;
}

template <class Wait>
inline BOOL CvWait(void* cv, DWORD ms, Wait wait)
{
    ThreadRec* r = t_rec;
    const bool mine = r && r->top && !r->noStop;
    if (mine) InterlockedExchangePointer(&r->waitCv, cv); // seen by Shutdown, or it is already stopping and we see that
    if (mine && MustStop(r)) { r->waitCv = nullptr; StopHere(); }
    const DWORD cap = CapWait(r, ms);
    const BOOL ok = wait(cap);
    const DWORD err = GetLastError();
    if (mine) r->waitCv = nullptr;
    StopHere();
    if (!ok && cap != ms && err == ERROR_TIMEOUT) Escape(TripHang);
    SetLastError(err);
    return ok;
}
inline BOOL WINAPI HookSleepConditionVariableSRW(PCONDITION_VARIABLE cv, PSRWLOCK lock, DWORD ms, ULONG flags)
{
    return CvWait(cv, ms, [&](DWORD t) {
        return ((decltype(&SleepConditionVariableSRW))g_real[RSleepConditionVariableSRW])(cv, lock, t, flags);
    });
}
inline BOOL WINAPI HookSleepConditionVariableCS(PCONDITION_VARIABLE cv, PCRITICAL_SECTION lock, DWORD ms)
{
    return CvWait(cv, ms, [&](DWORD t) {
        return ((decltype(&SleepConditionVariableCS))g_real[RSleepConditionVariableCS])(cv, lock, t);
    });
}

inline BOOL WINAPI HookWaitOnAddress(volatile VOID* at, PVOID compare, SIZE_T size, DWORD ms)
{
    using Fn = BOOL(WINAPI*)(volatile VOID*, PVOID, SIZE_T, DWORD);
    ThreadRec* r = t_rec;
    const bool mine = r && r->top && !r->noStop;
    if (mine) InterlockedExchangePointer(&r->waitAddr, (void*)at);
    if (mine && MustStop(r)) { r->waitAddr = nullptr; StopHere(); }
    const DWORD cap = CapWait(r, ms);
    const BOOL ok = ((Fn)g_real[RWaitOnAddress])(at, compare, size, cap);
    const DWORD err = GetLastError();
    if (mine) r->waitAddr = nullptr;
    StopHere();
    if (!ok && cap != ms && err == ERROR_TIMEOUT) Escape(TripHang);
    SetLastError(err);
    return ok;
}

// ---- locks
// Code that is stopped doesn't get to unlock what it locked, and everyone else who wants that lock - a HOOK
// on a game thread, say - would wait forever. So the locks your code holds (std::mutex, critical sections)
// are noted, and given back when it is stopped.
enum LockKind { LockSrw, LockSrwShared, LockCs };

inline void RawUnlock(void* lock, long kind)
{
    if (kind == LockSrw) ((decltype(&ReleaseSRWLockExclusive))g_real[RReleaseSRWLockExclusive])((PSRWLOCK)lock);
    else if (kind == LockSrwShared) ((decltype(&ReleaseSRWLockShared))g_real[RReleaseSRWLockShared])((PSRWLOCK)lock);
    else ((decltype(&LeaveCriticalSection))g_real[RLeaveCriticalSection])((LPCRITICAL_SECTION)lock);
}

// `g` is over: gives back what is still locked under it if it was stopped (`unlock`), else forgets about it.
__declspec(noinline) inline void DropLocks(ThreadRec* r, const Guard* g, bool unlock)
{
    while (r->heldCount > 0 && r->held[r->heldCount - 1].guard == g)
    {
        const HeldLock h = r->held[--r->heldCount];
        if (!unlock) continue;
        __try { RawUnlock(h.lock, h.kind); }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
}

template <class Lock, class Try> inline void TakeLock(void* lock, long kind, Lock take, Try tryTake)
{
    ThreadRec* r = t_rec;
    if (!r || !r->top) { take(); return; }
    if (r->noStop && r->top->deadline) // the unloading thread doesn't wait for good
        while (!tryTake())
        {
            if (GetTickCount64() >= r->top->deadline) Escape(TripHang);
            RealSleep(1);
        }
    else
    {
        InterlockedIncrement(&r->noBreak);
        if (!tryTake())
        {
            InterlockedDecrement(&r->noBreak); // while it waits, it may be ended
            take();
            InterlockedIncrement(&r->noBreak);
        }
        if (r->heldCount < 16) { r->held[r->heldCount] = { lock, r->top, kind }; r->heldCount++; }
        InterlockedDecrement(&r->noBreak);
    }
}
inline void GiveLock(void* lock, long kind)
{
    ThreadRec* r = t_rec;
    if (!r || !r->top) { RawUnlock(lock, kind); return; }
    InterlockedIncrement(&r->noBreak);
    for (long i = r->heldCount - 1; i >= 0; i--)
        if (r->held[i].lock == lock && r->held[i].kind == kind)
        {
            for (long k = i + 1; k < r->heldCount; k++) r->held[k - 1] = r->held[k];
            r->heldCount--;
            break;
        }
    RawUnlock(lock, kind);
    InterlockedDecrement(&r->noBreak);
}
template <class Try> inline bool TryLock(void* lock, long kind, Try tryTake)
{
    ThreadRec* r = t_rec;
    if (!r || !r->top || r->noStop) return tryTake();
    InterlockedIncrement(&r->noBreak);
    const bool ok = tryTake();
    if (ok && r->heldCount < 16) { r->held[r->heldCount] = { lock, r->top, kind }; r->heldCount++; }
    InterlockedDecrement(&r->noBreak);
    return ok;
}

inline BOOLEAN WINAPI HookTryAcquireSRWLockExclusive(PSRWLOCK l)
{
    return TryLock(l, LockSrw, [l] { return ((decltype(&TryAcquireSRWLockExclusive))g_real[RTryAcquireSRWLockExclusive])(l) != 0; });
}
inline BOOLEAN WINAPI HookTryAcquireSRWLockShared(PSRWLOCK l)
{
    return TryLock(l, LockSrwShared, [l] { return ((decltype(&TryAcquireSRWLockShared))g_real[RTryAcquireSRWLockShared])(l) != 0; });
}
inline BOOL WINAPI HookTryEnterCriticalSection(LPCRITICAL_SECTION l)
{
    return TryLock(l, LockCs, [l] { return ((decltype(&TryEnterCriticalSection))g_real[RTryEnterCriticalSection])(l) != 0; });
}
inline void WINAPI HookAcquireSRWLockExclusive(PSRWLOCK l)
{
    TakeLock(l, LockSrw, [l] { ((decltype(&AcquireSRWLockExclusive))g_real[RAcquireSRWLockExclusive])(l); },
             [l] { return ((decltype(&TryAcquireSRWLockExclusive))g_real[RTryAcquireSRWLockExclusive])(l) != 0; });
}
inline void WINAPI HookAcquireSRWLockShared(PSRWLOCK l)
{
    TakeLock(l, LockSrwShared, [l] { ((decltype(&AcquireSRWLockShared))g_real[RAcquireSRWLockShared])(l); },
             [l] { return ((decltype(&TryAcquireSRWLockShared))g_real[RTryAcquireSRWLockShared])(l) != 0; });
}
inline void WINAPI HookEnterCriticalSection(LPCRITICAL_SECTION l)
{
    TakeLock(l, LockCs, [l] { ((decltype(&EnterCriticalSection))g_real[REnterCriticalSection])(l); },
             [l] { return ((decltype(&TryEnterCriticalSection))g_real[RTryEnterCriticalSection])(l) != 0; });
}
inline void WINAPI HookReleaseSRWLockExclusive(PSRWLOCK l) { GiveLock(l, LockSrw); }
inline void WINAPI HookReleaseSRWLockShared(PSRWLOCK l) { GiveLock(l, LockSrwShared); }
inline void WINAPI HookLeaveCriticalSection(LPCRITICAL_SECTION l) { GiveLock(l, LockCs); }

template <class Wait> inline auto MessageWait(Wait wait)
{
    ThreadRec* r = t_rec;
    const bool mine = r && r->top && !r->noStop;
    if (mine) { InterlockedExchange(&r->waitMsg, 1); if (MustStop(r)) { r->waitMsg = 0; StopHere(); } }
    const auto ret = wait();
    if (mine) r->waitMsg = 0;
    StopHere();
    return ret;
}
inline BOOL WINAPI HookGetMessageW(LPMSG m, HWND w, UINT lo, UINT hi)
{
    return MessageWait([&] { return ((decltype(&GetMessageW))g_real[RGetMessageW])(m, w, lo, hi); });
}
inline BOOL WINAPI HookGetMessageA(LPMSG m, HWND w, UINT lo, UINT hi)
{
    return MessageWait([&] { return ((decltype(&GetMessageA))g_real[RGetMessageA])(m, w, lo, hi); });
}
inline BOOL WINAPI HookWaitMessage()
{
    return MessageWait([&] { return ((decltype(&WaitMessage))g_real[RWaitMessage])(); });
}
inline DWORD WINAPI HookMsgWaitForMultipleObjects(DWORD n, const HANDLE* h, BOOL all, DWORD ms, DWORD mask)
{
    return MessageWait([&] { return ((decltype(&MsgWaitForMultipleObjects))g_real[RMsgWaitForMultipleObjects])(n, h, all, ms, mask); });
}
inline DWORD WINAPI HookMsgWaitForMultipleObjectsEx(DWORD n, const HANDLE* h, DWORD ms, DWORD mask, DWORD flags)
{
    return MessageWait([&] { return ((decltype(&MsgWaitForMultipleObjectsEx))g_real[RMsgWaitForMultipleObjectsEx])(n, h, ms, mask, flags); });
}

template<class F>
inline HANDLE CreateRemoteThread(F&& function)
{
    using Task = typename std::decay<F>::type;
    auto* task = new (std::nothrow) Task(static_cast<F&&>(function));
    if (!task) return nullptr;
    HANDLE thread = CreateThread(nullptr, 0, [](LPVOID p) -> DWORD {
        std::unique_ptr<Task> task(static_cast<Task*>(p));
        (*task)();
        return 0;
    }, task, 0, nullptr);
    if (!thread) delete task;
    return thread;
}

#ifdef _DLL
// ---- small DLL (/MD): the C runtime is shared with the game
// Its exit / abort / printf live in the runtime's DLL, so the Windows imports above never see them.
// This DLL's own imports of them are rerouted instead; the game's calls are untouched. std::cout
// writes from inside the C++ runtime's DLL, so it isn't caught: use Print or printf.
inline bool IsStdStream(FILE* f) { return f == __acrt_iob_func(1) || f == __acrt_iob_func(2); }

inline void __cdecl HookCrtExit(int code) { Escape(TripExit, 0); ((void(__cdecl*)(int))g_real[RCrtExit])(code); }
inline void __cdecl HookCrtUExit(int code) { Escape(TripExit, 0); ((void(__cdecl*)(int))g_real[RCrtUExit])(code); }
inline void __cdecl HookCrtUUExit(int code) { Escape(TripExit, 0); ((void(__cdecl*)(int))g_real[RCrtUUExit])(code); }
inline void __cdecl HookCrtQuickExit(int code) { Escape(TripExit, 0); ((void(__cdecl*)(int))g_real[RCrtQuickExit])(code); }
inline void __cdecl HookCrtAbort() { Escape(TripAbort, 0); ((void(__cdecl*)())g_real[RCrtAbort])(); }
inline void __cdecl HookCrtTerminate() { Escape(TripAbort, 0); ((void(__cdecl*)())g_real[RCrtTerminate])(); }

inline uintptr_t __cdecl HookBeginThreadEx(void* sec, unsigned stack, unsigned(__stdcall* fn)(void*), void* arg,
                                           unsigned flags, unsigned* tid)
{
    // Not through the runtime: it would keep this DLL loaded until the thread ends.
    return (uintptr_t)HookCreateThread((LPSECURITY_ATTRIBUTES)sec, stack, (LPTHREAD_START_ROUTINE)fn, arg, flags, (LPDWORD)tid);
}
inline void WINAPI HookExitThread(DWORD code);
inline void __cdecl HookEndThreadEx(unsigned code) { HookExitThread(code); }

// printf / fprintf(stdout|stderr, ...) all end here.
inline int __cdecl HookVfprintf(unsigned __int64 opt, FILE* f, const char* fmt, _locale_t loc, va_list ap)
{
    using Real = int(__cdecl*)(unsigned __int64, FILE*, const char*, _locale_t, va_list);
    if (!IsStdStream(f)) return ((Real)g_real[RVfprintf])(opt, f, fmt, loc, ap);
    va_list c;
    va_copy(c, ap);
    const int n = _vscprintf(fmt, c);
    va_end(c);
    if (n <= 0) return n;
    char local[1024];
    char* buf = n < (int)sizeof(local) ? local : (char*)HeapAlloc(GetProcessHeap(), 0, (size_t)n + 1);
    if (!buf) return -1;
    _vsnprintf_s(buf, (size_t)n + 1, _TRUNCATE, fmt, ap);
    PrintRaw(buf, (size_t)n);
    if (buf != local) HeapFree(GetProcessHeap(), 0, buf);
    return n;
}
inline int __cdecl HookPuts(const char* t)
{
    PrintRaw(t, strlen(t));
    PrintRaw("\n", 1);
    return 0;
}
inline int __cdecl HookFputs(const char* t, FILE* f)
{
    if (!IsStdStream(f)) return ((int(__cdecl*)(const char*, FILE*))g_real[RFputs])(t, f);
    PrintRaw(t, strlen(t));
    return 0;
}
inline int __cdecl HookFputc(int ch, FILE* f)
{
    if (!IsStdStream(f)) return ((int(__cdecl*)(int, FILE*))g_real[RFputc])(ch, f);
    const char c = (char)ch;
    PrintRaw(&c, 1);
    return ch & 0xFF;
}
inline int __cdecl HookPutchar(int ch)
{
    const char c = (char)ch;
    PrintRaw(&c, 1);
    return ch & 0xFF;
}
inline size_t __cdecl HookFwrite(const void* p, size_t size, size_t count, FILE* f)
{
    if (!IsStdStream(f)) return ((size_t(__cdecl*)(const void*, size_t, size_t, FILE*))g_real[RFwrite])(p, size, count, f);
    PrintRaw((const char*)p, size * count);
    return count;
}
#endif

inline void WINAPI HookExitProcess(UINT code)
{
    Escape(TripExit, 0);
    ((decltype(&ExitProcess))g_real[RExitProcess])(code);
}

inline BOOL WINAPI HookTerminateProcess(HANDLE h, UINT code)
{
    if (h == GetCurrentProcess() || GetProcessId(h) == GetCurrentProcessId())
        Escape(code >= 0xC0000000 ? TripAbort : TripExit, code >= 0xC0000000 ? code : 0); // the C runtime ends with an NTSTATUS
    return ((decltype(&TerminateProcess))g_real[RTerminateProcess])(h, code);
}

inline void WINAPI HookExitThread(DWORD code)
{
    ThreadRec* r = t_rec;
    if (r && r->top) // a game thread (or the OnRun one) must not end; one your code started ends by returning
        Escape(r->own == 2 && !r->top->prev ? TripThreadExit : TripExit, r->own == 2 && !r->top->prev ? code : 0);
    ((decltype(&ExitThread))g_real[RExitThread])(code);
}

inline bool Shutdown(bool loaderLock);

// The usual way for a DLL to unload itself, from a thread of its own: works in main / OnRun / OnEnable and in
// threads your code started. (The C runtime also ends its threads with it.)
inline void WINAPI HookFreeLibraryAndExitThread(HMODULE m, DWORD code)
{
    ThreadRec* r = t_rec;
    if (m == (HMODULE)&__ImageBase && r && r->top)
    {
        if (r->top->hook || !r->own) Escape(TripExit, 0); // on a game thread
        if (r->crt && !r->top->prev) Escape(TripThreadExit, code);
        if (!Shutdown(false)) { Print("[Not unloaded: a HOOK is still running.]\n"); Escape(TripExit, 0); }
    }
    ((decltype(&FreeLibraryAndExitThread))g_real[RFreeLibraryAndExitThread])(m, code);
}

// With "no fast-fail", the C runtime reports a stack overrun or a bad argument through
// UnhandledExceptionFilter and TerminateProcess - which land in the guard - instead of __fastfail,
// which nothing can catch.
inline BOOL WINAPI HookIsProcessorFeaturePresent(DWORD feature)
{
    if (feature == PF_FASTFAIL_AVAILABLE) return FALSE;
    return ((decltype(&IsProcessorFeaturePresent))g_real[RIsProcessorFeaturePresent])(feature);
}

inline LONG WINAPI HookUnhandledExceptionFilter(EXCEPTION_POINTERS* ep)
{
    Escape(TripAbort, ep && ep->ExceptionRecord ? ep->ExceptionRecord->ExceptionCode : 0);
    return ((decltype(&UnhandledExceptionFilter))g_real[RUnhandledExceptionFilter])(ep);
}

inline LPTOP_LEVEL_EXCEPTION_FILTER WINAPI HookSetUnhandledExceptionFilter(LPTOP_LEVEL_EXCEPTION_FILTER f)
{
    // The C runtime clears the game's crash handler just before it gives up: not while your code runs.
    ThreadRec* r = t_rec;
    if (!f && r && r->top) return nullptr;
    return ((decltype(&SetUnhandledExceptionFilter))g_real[RSetUnhandledExceptionFilter])(f);
}

inline BOOL WINAPI HookFreeLibrary(HMODULE m)
{
    if (m == (HMODULE)&__ImageBase) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; } // unloading itself mid-run
    return ((decltype(&FreeLibrary))g_real[RFreeLibrary])(m);
}

inline void WINAPI HookRaiseFailFastException(PEXCEPTION_RECORD er, PCONTEXT c, DWORD flags)
{
    Escape(TripAbort, er ? er->ExceptionCode : 0);
    ((decltype(&RaiseFailFastException))g_real[RRaiseFailFastException])(er, c, flags);
}

// A failed /GS check (a stack buffer overrun) ends in __report_gsfailure, which in this C runtime is
// just __fastfail - nothing can catch that. RedirectGsFailure points this DLL's copy here instead.
inline void __cdecl GsFailure(ULONG_PTR)
{
    Escape(TripAbort, STATUS_STACK_BUFFER_OVERRUN);
    __fastfail(FAST_FAIL_STACK_COOKIE_CHECK_FAILURE); // not in guarded code: what the runtime would have done
}

// Writes `mov rax, GsFailure; jmp rax` over the start of this DLL's __report_gsfailure, if there is
// room for it (its unwind data says how long it is; the short fast-fail version is followed by padding).
__declspec(safebuffers) inline void RedirectGsFailure()
{
    uint8_t* f = (uint8_t*)&__report_gsfailure;
    if (!InThisDll((uint64_t)f)) return;
    constexpr size_t kLen = 12;
    size_t room = 0;
    DWORD64 base = 0;
    if (PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry((DWORD64)f, &base, nullptr))
    {
        if (base + rf->BeginAddress == (DWORD64)f) room = rf->EndAddress - rf->BeginAddress;
    }
    else
    {
        // No unwind data: a leaf. Count it up to its int 29h (__fastfail) and the int3 padding after.
        size_t i = 0;
        while (i < 32 && !(f[i] == 0xCD && f[i + 1] == 0x29)) i++;
        if (i < 32)
        {
            i += 2;
            while (i < 64 && f[i] == 0xCC) i++;
            room = i;
        }
    }
    if (room < kLen) return;
    DWORD old;
    if (!VirtualProtect(f, kLen, PAGE_EXECUTE_READWRITE, &old)) return;
    const uint64_t to = (uint64_t)&GsFailure;
    f[0] = 0x48; f[1] = 0xB8; // mov rax, imm64
    for (int i = 0; i < 8; i++) f[2 + i] = (uint8_t)(to >> (8 * i));
    f[10] = 0xFF; f[11] = 0xE0; // jmp rax
    VirtualProtect(f, kLen, old, &old);
    FlushInstructionCache(GetCurrentProcess(), f, kLen);
}

// Reroutes this DLL's own imports (never the game's). Runs before the C runtime starts: no CRT here.
__declspec(safebuffers) inline void PatchImports()
{
    RedirectGsFailure();
    uint8_t* base = (uint8_t*)&__ImageBase;
    auto* nt = (IMAGE_NT_HEADERS64*)(base + __ImageBase.e_lfanew);
    const IMAGE_DATA_DIRECTORY& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress) return;
    auto same = [](const char* a, const char* b) {
        while (*a && *a == *b) { a++; b++; }
        return *a == *b;
    };
    struct Reroute { const char* name; void* hook; int slot; };
    const Reroute list[] = {
#define X90_REROUTE(name) { #name, (void*)&Hook##name, R##name }
        X90_REROUTE(CreateThread), X90_REROUTE(ExitProcess), X90_REROUTE(TerminateProcess), X90_REROUTE(ExitThread),
        X90_REROUTE(IsProcessorFeaturePresent), X90_REROUTE(UnhandledExceptionFilter), X90_REROUTE(SetUnhandledExceptionFilter),
        X90_REROUTE(FreeLibrary), X90_REROUTE(RaiseFailFastException), X90_REROUTE(GetStdHandle), X90_REROUTE(GetFileType),
        X90_REROUTE(WriteFile), X90_REROUTE(FreeLibraryAndExitThread), X90_REROUTE(GetModuleHandleExW),
        X90_REROUTE(Sleep), X90_REROUTE(SleepEx), X90_REROUTE(WaitForSingleObject), X90_REROUTE(WaitForSingleObjectEx),
        X90_REROUTE(WaitForMultipleObjects), X90_REROUTE(WaitForMultipleObjectsEx), X90_REROUTE(SleepConditionVariableSRW),
        X90_REROUTE(SleepConditionVariableCS), X90_REROUTE(WaitOnAddress), X90_REROUTE(AcquireSRWLockExclusive),
        X90_REROUTE(TryAcquireSRWLockExclusive), X90_REROUTE(ReleaseSRWLockExclusive), X90_REROUTE(AcquireSRWLockShared),
        X90_REROUTE(TryAcquireSRWLockShared), X90_REROUTE(ReleaseSRWLockShared), X90_REROUTE(EnterCriticalSection),
        X90_REROUTE(TryEnterCriticalSection), X90_REROUTE(LeaveCriticalSection), X90_REROUTE(GetMessageW), X90_REROUTE(GetMessageA), X90_REROUTE(WaitMessage),
        X90_REROUTE(MsgWaitForMultipleObjects), X90_REROUTE(MsgWaitForMultipleObjectsEx),
#undef X90_REROUTE
        { "WakeByAddressAll", nullptr, RWakeByAddressAll }, // only looked up
        { "PostThreadMessageW", nullptr, RPostThreadMessageW },
#ifdef _DLL
        { "exit", (void*)&HookCrtExit, RCrtExit }, { "_exit", (void*)&HookCrtUExit, RCrtUExit },
        { "_Exit", (void*)&HookCrtUUExit, RCrtUUExit }, { "quick_exit", (void*)&HookCrtQuickExit, RCrtQuickExit },
        { "abort", (void*)&HookCrtAbort, RCrtAbort }, { "terminate", (void*)&HookCrtTerminate, RCrtTerminate },
        { "_beginthreadex", (void*)&HookBeginThreadEx, RBeginThreadEx }, { "_endthreadex", (void*)&HookEndThreadEx, REndThreadEx },
        { "__stdio_common_vfprintf", (void*)&HookVfprintf, RVfprintf }, { "puts", (void*)&HookPuts, RPuts },
        { "fputs", (void*)&HookFputs, RFputs }, { "fputc", (void*)&HookFputc, RFputc },
        { "putchar", (void*)&HookPutchar, RPutchar }, { "fwrite", (void*)&HookFwrite, RFwrite },
#endif
    };
    // What the library itself needs has to be there whether or not this DLL imports it.
    const HMODULE from[] = { GetModuleHandleW(L"kernel32.dll"), GetModuleHandleW(L"kernelbase.dll"), GetModuleHandleW(L"user32.dll") };
    for (const Reroute& x : list)
        for (HMODULE m : from)
            if (m && !g_real[x.slot]) g_real[x.slot] = (void*)GetProcAddress(m, x.name);
    for (auto* d = (IMAGE_IMPORT_DESCRIPTOR*)(base + dir.VirtualAddress); d->Name; d++)
    {
        auto* names = (IMAGE_THUNK_DATA64*)(base + (d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk));
        auto* iat = (IMAGE_THUNK_DATA64*)(base + d->FirstThunk);
        for (; names->u1.AddressOfData; names++, iat++)
        {
            if (IMAGE_SNAP_BY_ORDINAL64(names->u1.Ordinal)) continue;
            const char* fn = (const char*)((IMAGE_IMPORT_BY_NAME*)(base + names->u1.AddressOfData))->Name;
            const Reroute* x = nullptr;
            for (const Reroute& e : list) if (e.hook && same(fn, e.name)) { x = &e; break; }
            if (!x) continue;
            g_real[x->slot] = (void*)iat->u1.Function;
            DWORD old;
            if (VirtualProtect(&iat->u1.Function, sizeof(ULONGLONG), PAGE_READWRITE, &old))
            {
                iat->u1.Function = (ULONGLONG)x->hook;
                VirtualProtect(&iat->u1.Function, sizeof(ULONGLONG), old, &old);
            }
        }
    }
}

// One gate's code: count in, call `fn` unless the gate is closed (then return 0), count out.
__declspec(safebuffers) inline void* WriteGate(uint8_t* at, void* fn, GateKind kind)
{
    uint8_t* p = at;
    auto bytes = [&](std::initializer_list<uint8_t> xs) { for (uint8_t x : xs) *p++ = x; };
    auto imm = [&](const volatile void* v) { for (int i = 0; i < 8; i++) *p++ = (uint8_t)((uint64_t)v >> (8 * i)); };
    bytes({ 0x48, 0xB8 }); imm(&g_gates[kind].inside); // mov rax, &inside
    bytes({ 0xF0, 0xFF, 0x00 });                       // lock inc dword [rax]
    bytes({ 0x83, 0x78, 0xFC, 0x00 });                 // cmp dword [rax-4], 0  (closed)
    bytes({ 0x75, 0x16 });                             // jne out
    bytes({ 0x48, 0x83, 0xEC, 0x28 });                 // sub rsp, 28h
    bytes({ 0x48, 0xB8 }); imm(fn);                    // mov rax, fn
    bytes({ 0xFF, 0xD0 });                             // call rax
    bytes({ 0x48, 0x83, 0xC4, 0x28 });                 // add rsp, 28h
    bytes({ 0xEB, 0x02 });                             // jmp done
    bytes({ 0x31, 0xC0 });                             // out: xor eax, eax
    bytes({ 0x48, 0xB9 }); imm(&g_gates[kind].inside); // done: mov rcx, &inside
    bytes({ 0xF0, 0xFF, 0x09, 0xC3 });                 // lock dec dword [rcx]; ret
    return at;
}

// The memory that stays when this DLL goes, and the events that end its waits. Before the C runtime starts.
__declspec(safebuffers) inline bool MakeGates()
{
    uint8_t* mem = (uint8_t*)VirtualAlloc(nullptr, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_userStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!mem || !g_stopEvent || !g_userStopEvent) return false;
    g_gates = (Gate*)mem;
    g_threadGate = WriteGate(mem + 0x1000, (void*)&ThreadStart, GateThread);
    g_vehGate = WriteGate(mem + 0x1080, (void*)&Veh, GateVeh);
    DWORD old;
    if (!VirtualProtect(mem + 0x1000, 0x1000, PAGE_EXECUTE_READ, &old)) return false;
    FlushInstructionCache(GetCurrentProcess(), mem + 0x1000, 0x1000);
    return true;
}

inline void OnTerminate()
{
    Escape(TripAbort, 0);
    abort();
}

inline void __cdecl OnAbortSignal(int)
{
    signal(SIGABRT, OnAbortSignal); // the runtime resets it to the default before calling us
    Escape(TripAbort, 0);
}

inline void __cdecl OnInvalidParameter(const wchar_t*, const wchar_t*, const wchar_t*, unsigned, uintptr_t)
{
    Escape(TripAbort, 0xC0000417); // outside your code: the function just fails with EINVAL
}

inline void __cdecl OnPurecall()
{
    Escape(TripAbort, 0);
}

// Once, when the DLL has started (the C runtime is up).
inline void InstallProcessHandlers()
{
    g_crtReady = 1;
    g_veh = AddVectoredExceptionHandler(0, (PVECTORED_EXCEPTION_HANDLER)g_vehGate);
#ifndef _DLL // a small DLL's C runtime is the game's: these are process-wide, so they'd change the game's handling too
    signal(SIGABRT, OnAbortSignal);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    _set_invalid_parameter_handler(OnInvalidParameter);
    _set_purecall_handler(OnPurecall);
#endif
    InstallThreadHandlers();
}

// ---- the watchdog: a HOOK that never finishes freezes the game's thread

constexpr ULONGLONG kHangMs = 3000;

// Puts a thread that is running your code back to its innermost guard, with `why`. Only while it is in this
// DLL's code (not inside the game or Windows, where it may hold a lock) and not inside one of our own locks.
// `want`: only if that is still the guard it runs under.
inline bool BreakOut(ThreadRec& r, HANDLE th, long why, const Guard* want)
{
    bool done = false;
    if (SuspendThread(th) == (DWORD)-1) return false;
    CONTEXT cx;
    cx.ContextFlags = CONTEXT_CONTROL;
    if (GetThreadContext(th, &cx) && InThisDll(cx.Rip) && !r.noBreak && !r.inVeh)
        if (Guard* g = r.top; g && (!want || g == want))
        {
            CONTEXT to;
            memcpy(&to, &g->resume, sizeof(CONTEXT));
            to.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT;
            g->code = 0;
            g->tripped = why;
            done = SetThreadContext(th, &to) != 0;
            if (!done) g->tripped = TripNone;
        }
    ResumeThread(th);
    return done;
}

inline bool TryBreak(ThreadRec& r, Guard* g)
{
    HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, (DWORD)r.tid);
    if (!th) return false;
    const bool done = BreakOut(r, th, TripHang, g);
    CloseHandle(th);
    return done;
}

inline bool ThreadGone(DWORD tid)
{
    HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
    if (!h) return GetLastError() == ERROR_INVALID_PARAMETER;
    DWORD code = 0;
    const bool gone = GetExitCodeThread(h, &code) && code != STILL_ACTIVE;
    CloseHandle(h);
    return gone;
}

// Frees the record of a thread that ended without coming back out of this DLL (TerminateThread), and
// counts it out of the gates it was in.
inline void ForgetThread(ThreadRec& r, LONG tid)
{
    const long own = r.own, hooks = r.hooks;
    if (InterlockedCompareExchange(&r.tid, 0, tid) != tid) return;
    if (own) InterlockedDecrement(&g_gates[GateThread].inside);
    if (hooks) InterlockedExchangeAdd(&g_gates[GateHook].inside, -hooks);
}

// One pass: stops what has hung; true if any guard is running.
inline bool WatchOnce(bool sweep)
{
    bool busy = false;
    __try
    {
        const ULONGLONG now = GetTickCount64();
        for (int i = 0; i < kThreads; i++)
        {
            ThreadRec& r = g_threads[i];
            const LONG tid = r.tid;
            if (!tid) continue;
            if (sweep && ThreadGone((DWORD)tid)) { ForgetThread(r, tid); continue; }
            Guard* g = r.top;
            if (!g) continue;
            busy = true;
            const ULONGLONG end = g->deadline;
            if (end && now >= end && !r.noBreak && !r.inVeh) TryBreak(r, g);
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}
    return busy;
}

// Waits `ms` on one of the library's own threads; false when this DLL is unloading.
inline bool Nap(DWORD ms)
{
    return ((decltype(&WaitForSingleObject))g_real[RWaitForSingleObject])(g_stopEvent, ms) == WAIT_TIMEOUT && !g_stopping;
}

// Ends the threads your code started and the main it is in (see EndThreads).
inline bool Retire();

inline DWORD WINAPI Watchdog(LPVOID)
{
    ULONGLONG lastSweep = GetTickCount64(), retiredAt = 0;
    bool ended = false;
    while (Nap(100))
    {
        const ULONGLONG now = GetTickCount64();
        const bool sweep = now - lastSweep >= 5000;
        if (sweep) lastSweep = now;
        const bool busy = WatchOnce(sweep);
        // A newer build took over, or x90 stopped the script. The worker sees that too, unless it is in a
        // main that doesn't return. Once nothing of this build has run for a while, stop watching.
        cpphookipc::Block* b = g_block;
        if (b && (b->loadGen != g_loadGen || b->stop || ended))
        {
            if (!ended) ended = Retire();
            if (!retiredAt) retiredAt = now;
            if (!busy && now - retiredAt >= 10000) return 0;
        }
    }
    return 0;
}

// ---- ending threads

// Does this thread hold Windows' loader lock (it is loading or unloading a DLL)?
inline bool HoldsLoaderLock(DWORD tid)
{
    const auto* lock = *(const CRITICAL_SECTION* const*)((const uint8_t*)__readgsqword(0x60) + 0x110); // PEB::LoaderLock
    return lock && lock->OwningThread == (HANDLE)(ULONG_PTR)tid;
}

// Helps one thread of this DLL (or a game thread in a HOOK) out of your code. Waits end by themselves
// (see above) or are woken here; `force` also breaks into loops; `kill` ends it, for one that is stuck in
// someone else's code - never a game thread.
inline void HelpOut(ThreadRec& r, LONG tid, bool force, bool kill)
{
    HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_TERMINATE | SYNCHRONIZE |
                               THREAD_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)tid);
    if (!th)
    {
        if (GetLastError() == ERROR_INVALID_PARAMETER) ForgetThread(r, tid);
        return;
    }
    const auto wait = (decltype(&WaitForSingleObject))g_real[RWaitForSingleObject];
    if (wait(th, 0) == WAIT_OBJECT_0) ForgetThread(r, tid);
    else
    {
        if (void* at = r.waitAddr; at && g_real[RWakeByAddressAll]) ((void(WINAPI*)(PVOID))g_real[RWakeByAddressAll])(at);
        if (void* cv = r.waitCv)
        {
            __try { WakeAllConditionVariable((PCONDITION_VARIABLE)cv); }
            __except (EXCEPTION_EXECUTE_HANDLER) {}
        }
        if (r.waitMsg && g_real[RPostThreadMessageW])
            ((decltype(&PostThreadMessageW))g_real[RPostThreadMessageW])((DWORD)tid, WM_NULL, 0, 0);
        if (force && r.own) CancelSynchronousIo(th); // stuck reading a pipe, say
        // A loop that spends its time in calls is only now and then in this DLL's code: a few tries.
        for (int i = 0; force && i < 20 && r.tid == tid && r.top && !BreakOut(r, th, TripStop, nullptr); i++) SwitchToThread();
        if (kill && r.own && r.tid == tid && !r.noBreak && !HoldsLoaderLock((DWORD)tid) && TerminateThread(th, 1))
        {
            wait(th, 1000);
            ForgetThread(r, tid);
            Print("[A thread of this DLL didn't stop in time and was ended.]\n");
        }
    }
    CloseHandle(th);
}

constexpr ULONGLONG kStopLoopsMs = 300; // how long a loop gets to reach a wait before it's broken into

// Ends your code: the threads it started and what the worker runs of it (main). `all`: the library's own
// threads too, and one that is stuck in a call that doesn't return is ended by force. False if something
// is still running.
inline bool EndThreads(bool all)
{
    const DWORD self = GetCurrentThreadId();
    const ULONGLONG began = GetTickCount64(), killAfter = g_loaderLock ? 1000 : 3000;
    for (;;)
    {
        const ULONGLONG spent = GetTickCount64() - began;
        long mine = 0;
        bool any = false;
        for (ThreadRec& r : g_threads)
        {
            const LONG tid = r.tid;
            if (!tid || !r.own) continue;
            if ((DWORD)tid == self) { mine = 1; continue; }
            if (!all && r.own != 2 && !r.top) continue;
            any = true;
            HelpOut(r, tid, spent >= kStopLoopsMs, all && spent >= killAfter);
        }
        if (all ? g_gates[GateThread].inside <= mine : !any) return true;
        if (spent >= killAfter + 2000) return false;
        RealSleep(1);
    }
}

inline bool Retire()
{
    InterlockedExchange(&g_userStopping, 1);
    SetEvent(g_userStopEvent);
    return EndThreads(false);
}

// ---- before the C runtime: reporting a failure while the DLL loads or unloads

inline void RawAppend(cpphookipc::Block* b, const char* s)
{
    uint32_t n = 0;
    while (s[n]) n++;
    while (InterlockedCompareExchange(&b->logLock, 1, 0) != 0) YieldProcessor();
    const uint32_t off = b->logLen;
    if (off + n <= cpphookipc::kLogMax)
    {
        for (uint32_t i = 0; i < n; i++) b->log[off + i] = s[i];
        b->logLen = off + n;
    }
    InterlockedExchange(&b->logLock, 0);
}

__declspec(safebuffers) inline void StartupFailed(DWORD reason, long trip, DWORD code)
{
    __try
    {
        wchar_t name[64];
        cpphookipc::MappingName(GetCurrentProcessId(), MEMHOOK_CHANNEL, name, 64);
        HANDLE map = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name);
        if (!map) return;
        auto* b = (cpphookipc::Block*)MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(cpphookipc::Block));
        CloseHandle(map);
        if (!b) return;
        char hex[11] = "0x00000000";
        for (int i = 0; i < 8; i++) hex[9 - i] = "0123456789ABCDEF"[(code >> (4 * i)) & 0xF];
        RawAppend(b, reason == DLL_PROCESS_ATTACH ? "[Your code failed while the DLL was loading, in a global variable's "
                                                    "constructor (before any HOOK or OnRun): "
                                                  : "[Your code failed while the DLL was unloading, in a global variable's destructor: ");
        if (trip == TripExit) RawAppend(b, "it tried to end the game, which was refused");
        else if (trip == TripHang) RawAppend(b, "it didn't finish within 3 seconds");
        else if (trip == TripAbort && !code) RawAppend(b, "abort() or std::terminate");
        else { RawAppend(b, "exception "); RawAppend(b, hex); }
        RawAppend(b, reason == DLL_PROCESS_ATTACH ? ". This build was not loaded; the game keeps running.]\n" : ". The game keeps running.]\n");
        UnmapViewOfFile(b);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}
}
} // namespace shield
using shield::CreateRemoteThread;

// ------------------------------------------------------------------------------------- HOOK dispatch

inline HookFn g_siteFn[cpphookipc::kMaxSites];
inline int g_siteKind[cpphookipc::kMaxSites];   // 1 a function's first instruction, 2 inside a function, 0 unknown
inline uint32_t g_siteFlags[cpphookipc::kMaxSites]; // cpphookipc::kSite*
inline volatile long g_reported[cpphookipc::kMaxSites][8]; // [site][kind]: that message was printed this build
inline volatile long g_badReturn[cpphookipc::kMaxSites];
inline volatile long g_failStreak[cpphookipc::kMaxSites]; // failures since the last hit that finished
constexpr long kFailLimit = 50;                 // this many in a row switches the HOOK off
enum { kReportLowStack = 6, kReportSkip = 7 };  // g_reported kinds past the shield::Trip values

inline const char* SiteExpr(int site)
{
    return site >= 0 && (uint32_t)site < cpphookipc::kMaxSites ? g_siteExpr[site] : "?";
}

inline bool FirstReport(int site, int kind) { return InterlockedExchange(&g_reported[site][kind], 1) == 0; }

inline void HookFailed(int site, long trip, DWORD code)
{
    char why[200];
    shield::Describe(trip, code, why, sizeof(why));
    if (trip == shield::TripHang)
    {
        g_siteFn[site] = nullptr; // it would only hang again
        Print("[HOOK(\"%s\") stopped: %s. The game carries on; the HOOK is switched off until you rebuild (F5).]\n",
              SiteExpr(site), why);
        return;
    }
    if (FirstReport(site, (int)trip))
        Print("[HOOK(\"%s\") stopped: %s. That hit's register changes were undone and the game ran its own "
              "code. Reported once per build.]\n", SiteExpr(site), why);
    if (InterlockedIncrement(&g_failStreak[site]) == kFailLimit)
    {
        g_siteFn[site] = nullptr;
        Print("[HOOK(\"%s\") failed %ld times in a row, so it is switched off until you rebuild (F5).]\n",
              SiteExpr(site), kFailLimit);
    }
}

// Does `r` look like somewhere a call returns to (executable, just after a call instruction)?
inline bool LooksLikeReturnAddress(uint64_t r)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (r < 8 || !VirtualQuery((void*)(uintptr_t)r, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT) return false;
    if (!(mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) return false;
    uint8_t b[8]; // b[7] = the byte just before r
    if (!detail::Copy(b, (const void*)(uintptr_t)(r - 8), 8)) return false;
    if (b[3] == 0xE8) return true; // call rel32
    for (int len = 2; len <= 7; len++)
        if (b[8 - len] == 0xFF && ((b[9 - len] >> 3) & 7) == 2) return true; // call r/m64
    return false;
}

// Return() pops [rsp] as the return address, which is only one on a function's first instruction.
inline bool ReturnIsSafe(int site, const Context& c)
{
    if (g_siteKind[site] == 1) return true;
    if (g_siteKind[site] == 0 && LooksLikeReturnAddress(Read<uint64_t>(c.rsp))) return true;
    if (InterlockedExchange(&g_badReturn[site], 1) == 0)
        Print("[HOOK(\"%s\"): ctx.Return() only works on a function's first instruction, and this is inside "
              "a function, so the game's own code ran instead. Use ctx.Skip() to skip just this "
              "instruction.]\n", SiteExpr(site));
    return false;
}

struct HookCall { HookFn fn; Context* c; };
inline void CallHook(void* p) { HookCall* h = (HookCall*)p; h->fn(*h->c); }

// What every thunk calls: counts the hit and runs the site's HOOK under the shield.
inline void DispatchHook(int site, Context* c);
extern "C" inline void memhook_Dispatch(int site, Context* c)
{
    shield::ThreadRec* r = shield::Rec();
    if (r) r->hooks++;
    DispatchHook(site, c);
    if (r) r->hooks--;
}

inline void DispatchHook(int site, Context* c)
{
    if (g_block) InterlockedIncrement64(&g_block->hits[site]);
    const HookFn fn = g_siteFn[site];
    if (!fn) return;
    if (!shield::StackLeft(16 * 1024))
    {
        if (FirstReport(site, kReportLowStack))
            Print("[HOOK(\"%s\") skipped a hit: the game's thread had under 16 KB of stack left, too little to "
                  "run it safely. Reported once per build.]\n", SiteExpr(site));
        return;
    }
    const Context before = *c; // a failure undoes the register edits made before it
    shield::Guard g;
    HookCall call{ fn, c };
    const long trip = shield::RunGuarded(&g, CallHook, &call, 1, shield::kHangMs);
    if (trip)
    {
        *c = before;
        if (trip != shield::TripStop) HookFailed(site, trip, g.code);
        return;
    }
    if (g_failStreak[site]) g_failStreak[site] = 0;
    c->rsp = before.rsp; // read-only: the thunk restores it from its frame
    if (c->action > 2) c->action = 0;
    if (c->action == 1 && (g_siteFlags[site] & cpphookipc::kSiteSkipMovesStack))
    {
        c->action = 0;
        if (FirstReport(site, kReportSkip))
            Print("[HOOK(\"%s\"): ctx.Skip() was ignored: the hooked instruction moves the stack pointer (push, pop, "
                  "sub/add rsp, ret, ...), and skipping it would crash the game. Hook a different instruction, or "
                  "change registers instead. Reported once per build.]\n", SiteExpr(site));
    }
    if (c->action == 2 && !ReturnIsSafe(site, *c)) *c = before; // its return value is in rax: undo it all
}

// Builds the executable thunk a hook site's detour jumps to (MSVC x64 has no naked functions, so it
// is machine code). It keeps a frame in rbp and aligns rsp to 16 (sites can be mid-function); saves
// every GP register, the flags and all of xmm0-15 into a Context; calls Dispatch(site, &ctx) unless the
// DLL is unloading (the thunk is a gate: see the shield, and it is never freed); loads the (possibly
// edited) registers back; then, by ctx.action, jumps to `trampoline` (the hooked
// instruction and the rest of the stolen code, then back), jumps to `skipTo` (the stolen code after
// the hooked instruction, then back), or returns to the caller. Flags are restored last.
inline void* BuildThunk(int site, uint64_t trampoline, uint64_t skipTo)
{
    if (!trampoline) return nullptr;
    if (!skipTo) skipTo = trampoline;

    std::vector<uint8_t> b;
    auto emit = [&](std::initializer_list<uint8_t> xs) { for (uint8_t x : xs) b.push_back(x); };
    auto imm32 = [&](uint32_t v) { for (int i = 0; i < 4; i++) b.push_back((uint8_t)(v >> (8 * i))); };
    auto imm64 = [&](uint64_t v) { for (int i = 0; i < 8; i++) b.push_back((uint8_t)(v >> (8 * i))); };
    // [rsp+disp32] operand with `reg` in the modrm reg field
    auto rspMem = [&](int reg, int disp) { b.push_back((uint8_t)(0x84 | ((reg & 7) << 3))); b.push_back(0x24); imm32((uint32_t)disp); };
    auto store = [&](int reg, int disp) { b.push_back((uint8_t)(0x48 | (reg >= 8 ? 4 : 0))); b.push_back(0x89); rspMem(reg, disp); };
    auto load = [&](int reg, int disp) { b.push_back((uint8_t)(0x48 | (reg >= 8 ? 4 : 0))); b.push_back(0x8B); rspMem(reg, disp); };
    auto xmmSave = [&](int x, int disp) { if (x >= 8) b.push_back(0x44); emit({ 0x0F, 0x11 }); rspMem(x, disp); }; // movups [rsp+d], xmmX
    auto xmmLoad = [&](int x, int disp) { if (x >= 8) b.push_back(0x44); emit({ 0x0F, 0x10 }); rspMem(x, disp); }; // movups xmmX, [rsp+d]
    auto jcc = [&](uint8_t cc) { emit({ 0x0F, cc }); size_t at = b.size(); imm32(0); return at; };
    auto land = [&](size_t at) { uint32_t rel = (uint32_t)(b.size() - (at + 4)); memcpy(&b[at], &rel, 4); };

    enum { rax = 0, rsp = 4, rbp = 5 };
    // Frame: [0,0x20) the callee's shadow space | Context at C. 16-aligned, so xmm slots are too.
    const int C = 0x20;
    const int frame = (C + (int)sizeof(Context) + 15) & ~15;
    auto reg = [&](int i) { return C + i * 8; }; // Context's GP slots are in register-number order
    const int O_flags = C + (int)offsetof(Context, rflags);
    const int O_action = C + (int)offsetof(Context, action);
    const int O_xmm = C + (int)offsetof(Context, xmm);

    emit({ 0x55 });                                    // push rbp
    emit({ 0x48, 0x89, 0xE5 });                        // mov rbp, rsp
    emit({ 0x9C });                                    // pushfq -> [rbp-8], before and/sub change the flags
    emit({ 0x48, 0x83, 0xE4, 0xF0 });                  // and rsp, -16
    emit({ 0x48, 0x81, 0xEC }); imm32(frame);          // sub rsp, frame
    for (int i = 0; i < 16; i++) if (i != rsp && i != rbp) store(i, reg(i));
    emit({ 0x48, 0x8B, 0x45, 0x00 }); store(rax, reg(rbp)); // ctx.rbp = the caller's rbp ([rbp])
    emit({ 0x48, 0x8D, 0x45, 0x08 }); store(rax, reg(rsp)); // ctx.rsp = rbp + 8 (rsp at the site)
    emit({ 0x48, 0x8B, 0x45, 0xF8 }); store(rax, O_flags); // ctx.rflags = the flags at the site ([rbp-8])
    emit({ 0x48, 0xC7 }); rspMem(0, O_action); imm32(0); // ctx.action = 0
    for (int x = 0; x < 16; x++) xmmSave(x, O_xmm + x * 16);

    const uint64_t inside = (uint64_t)&shield::g_gates[shield::GateHook].inside;
    emit({ 0x48, 0xB8 }); imm64(inside);               // mov rax, &inside
    emit({ 0xF0, 0xFF, 0x00 });                        // lock inc dword [rax]
    emit({ 0x83, 0x78, 0xFC, 0x00 });                  // cmp dword [rax-4], 0  (closed)
    const size_t jClosed = jcc(0x85);                  // jne -> closed
    emit({ 0xB9 }); imm32((uint32_t)site);             // mov ecx, site
    emit({ 0x48, 0x8D, 0x54, 0x24, (uint8_t)C });      // lea rdx, [rsp+C]
    emit({ 0x48, 0xB8 }); imm64((uint64_t)&memhook_Dispatch);
    emit({ 0xFF, 0xD0 });                              // call rax
    land(jClosed);
    emit({ 0x48, 0xB8 }); imm64(inside);               // mov rax, &inside
    emit({ 0xF0, 0xFF, 0x08 });                        // lock dec dword [rax]

    for (int x = 0; x < 16; x++) xmmLoad(x, O_xmm + x * 16);
    load(rax, reg(rbp)); emit({ 0x48, 0x89, 0x45, 0x00 }); // [rbp] = ctx.rbp (popped back below)
    for (int i = 1; i < 16; i++) if (i != rsp && i != rbp) load(i, reg(i));

    // Decide before touching flags: cmp changes them, mov/push/pop/jmp/ret do not.
    emit({ 0x48, 0x83, 0xBC, 0x24 }); imm32(O_action); emit({ 0x01 }); // cmp qword [rsp+action], 1
    const size_t jSkip = jcc(0x84);                    // je  -> skip
    const size_t jRet = jcc(0x87);                     // ja  -> return
    auto tail = [&]() {
        load(rax, O_flags); emit({ 0x50, 0x9D });      // mov rax, [flags]; push rax; popfq
        load(rax, reg(rax));                           // mov rax, ctx.rax
        emit({ 0x48, 0x89, 0xEC, 0x5D });              // mov rsp, rbp; pop rbp
    };
    tail();
    emit({ 0xFF, 0x25 }); imm32(0); imm64(trampoline); // jmp [rip+0] -> the hooked instruction and on
    land(jSkip);
    tail();
    emit({ 0xFF, 0x25 }); imm32(0); imm64(skipTo);     // jmp [rip+0] -> the code after it
    land(jRet);
    tail();
    emit({ 0xC3 });                                    // ret

    void* mem = VirtualAlloc(nullptr, b.size(), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) return nullptr;
    memcpy(mem, b.data(), b.size());
    DWORD old;
    VirtualProtect(mem, b.size(), PAGE_EXECUTE_READ, &old);
    FlushInstructionCache(GetCurrentProcess(), mem, b.size());
    return mem;
}

// 1 if `address` is the first instruction of a function, 2 if it is inside one, 0 if unknown (no unwind info).
inline int SiteKind(uint64_t address)
{
    DWORD64 base = 0;
    PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(address, &base, nullptr);
    if (!rf) return 0;
    return base + rf->BeginAddress == address ? 1 : 2;
}

inline bool HasMain() { return (void*)&memhook_UserMain != (void*)&memhook_NoMain; }
inline bool HasOnRun() { return (void*)&OnRun != (void*)&memhook_DefaultOnRun; }

// The params box as a command line: argv[0] is "script", then the words, "quoted words" kept together
// (\" is a quote inside one). Points into `buf`, which it rewrites.
inline int SplitArgs(char* buf, char** argv, int max)
{
    int argc = 0;
    static char self[] = "script";
    argv[argc++] = self;
    char* in = buf;
    char* out = buf;
    while (*in && argc < max - 1)
    {
        while (*in == ' ' || *in == '\t') in++;
        if (!*in) break;
        argv[argc++] = out;
        bool quoted = false;
        while (*in && (quoted || (*in != ' ' && *in != '\t')))
        {
            if (*in == '\\' && in[1] == '"') { *out++ = '"'; in += 2; }
            else if (*in == '"') { quoted = !quoted; in++; }
            else *out++ = *in++;
        }
        const bool more = *in != 0;
        *out++ = 0;
        if (more) in++;
    }
    argv[argc] = nullptr;
    return argc;
}

inline void CallSetUpMenu(void*) { SetUpMenu(); }

inline void CallRun(void* p)
{
    const char* args = (const char*)p;
    if (!strcmp(args, "@x90:enable")) OnEnable();
    else if (!strcmp(args, "@x90:disable")) OnDisable();
    else if (HasMain())
    {
        static char buf[cpphookipc::kArgsMax];
        static char* argv[128];
        strncpy_s(buf, args, _TRUNCATE);
        const int argc = SplitArgs(buf, argv, (int)(sizeof(argv) / sizeof(argv[0])));
        const int code = memhook_UserMain(argc, argv);
        if (code) Print("[main returned %d]\n", code);
    }
    else OnRun(args);
}

// ------------------------------------------------------------------------------------- without x90
// x90 hooks each HOOK's address itself and hands the DLL the details through the shared block. When the
// DLL is loaded by something else (another injector), there's no block: it then installs the HOOKs on its
// own, from memhook_sites.h (written by x90 with each build: module, offset, the original bytes and how
// to relocate them), and runs OnEnable() and main / OnRun once.
namespace alone
{
struct Fix { uint32_t field, next; int64_t target; };
struct Recipe
{
    const char* expr; const char* module; uint64_t rva;
    uint32_t len, firstLen, fallsThrough, flags;
    const unsigned char* original; const Fix* fixes; uint32_t fixCount;
};
} // namespace alone
} // namespace memhook
#if __has_include("memhook_sites.h")
#include "memhook_sites.h"
#endif
namespace memhook
{
namespace alone
{
#ifndef MEMHOOK_ALONE_SITES
inline const Recipe* const kRecipes = nullptr;
inline const unsigned kRecipeCount = 0;
#endif

struct Patched { uint8_t* at; uint32_t len; const unsigned char* original; uint8_t* cave; bool armed; };
inline Patched g_patched[cpphookipc::kMaxSites];

// Holds every other thread of the game still while its code is changed, so none runs half-written
// instructions. No locks and no memory from the heap in here: a held thread may own any of them.
struct HoldThreads
{
    static constexpr int kMax = 2048;
    static HANDLE* List() { static HANDLE list[kMax]; return list; } // one user at a time (the worker, then the unload)
    int n = 0;
    HoldThreads()
    {
        using Next = LONG(NTAPI*)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);
        static const Next next = (Next)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtGetNextThread");
        if (!next) return;
        const DWORD self = GetCurrentThreadId();
        HANDLE at = nullptr, h = nullptr;
        while (n < kMax && next(GetCurrentProcess(), at, THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &h) >= 0)
        {
            const bool drop = at && (n == 0 || List()[n - 1] != at);
            if (drop) CloseHandle(at); // not one we hold: only needed to find the next
            at = h;
            if (GetThreadId(h) != self && SuspendThread(h) != (DWORD)-1) List()[n++] = h;
        }
        if (at && (n == 0 || List()[n - 1] != at)) CloseHandle(at);
    }
    // Is one of them in the middle of [at, at + len) (past its first byte)?
    bool AnyInside(const uint8_t* at, size_t len) const
    {
        for (int i = 0; i < n; i++)
        {
            CONTEXT cx;
            cx.ContextFlags = CONTEXT_CONTROL;
            if (GetThreadContext(List()[i], &cx) && cx.Rip > (DWORD64)at && cx.Rip < (DWORD64)at + len) return true;
        }
        return false;
    }
    ~HoldThreads()
    {
        for (int i = 0; i < n; i++) { ResumeThread(List()[i]); CloseHandle(List()[i]); }
    }
    HoldThreads(const HoldThreads&) = delete;
    HoldThreads& operator=(const HoldThreads&) = delete;
};

// Writes `len` bytes over the game's code once no thread is in the middle of them.
inline bool PatchCode(uint8_t* at, const void* bytes, uint32_t len)
{
    DWORD old;
    if (!VirtualProtect(at, len, PAGE_EXECUTE_READWRITE, &old)) return false;
    for (int attempt = 0;; attempt++)
    {
        {
            HoldThreads hold;
            if (attempt >= 50 || !hold.AnyInside(at, len))
            {
                memcpy(at, bytes, len);
                break;
            }
        }
        shield::RealSleep(1);
    }
    VirtualProtect(at, len, old, &old);
    FlushInstructionCache(GetCurrentProcess(), at, len);
    return true;
}

// Executable memory within reach of a rel32 from `anchor`, or null.
inline uint8_t* AllocNear(uint64_t anchor, size_t size)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    const uint64_t gran = si.dwAllocationGranularity, reach = 0x7FF00000ull;
    const uint64_t minA = (uint64_t)si.lpMinimumApplicationAddress, maxA = (uint64_t)si.lpMaximumApplicationAddress;
    const uint64_t lo = anchor > minA + reach ? anchor - reach : minA;
    const uint64_t hi = anchor + reach < maxA ? anchor + reach : maxA;
    auto tryAt = [&](uint64_t a) -> uint8_t* {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery((void*)a, &mbi, sizeof(mbi)) || mbi.State != MEM_FREE) return nullptr;
        return (uint8_t*)VirtualAlloc((void*)a, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    };
    const uint64_t start = anchor & ~(gran - 1);
    for (uint64_t d = 0; start + d < hi || start - d > lo; d += gran)
    {
        if (start + d + gran < hi) if (uint8_t* p = tryAt(start + d + gran)) return p;
        if (start > d && start - d > lo) if (uint8_t* p = tryAt(start - d)) return p;
        if (d > reach) break;
    }
    return nullptr;
}

inline HMODULE FindModule(const char* name)
{
    wchar_t w[MAX_PATH];
    HMODULE m = MultiByteToWideChar(CP_UTF8, 0, name, -1, w, MAX_PATH) ? GetModuleHandleW(w) : nullptr;
    const size_t n = strlen(name);
    if (!m && n > 4 && !_stricmp(name + n - 4, ".exe")) m = GetModuleHandleW(nullptr); // the game, renamed
    return m;
}

inline bool SameBytes(const void* at, const void* want, size_t n)
{
    __try { return memcmp(at, want, n) == 0; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

// Builds each HOOK's code cave (not yet jumped to) and publishes the sites into `b` like x90 would.
inline void Prepare(cpphookipc::Block* b)
{
    using namespace cpphookipc;
    const uint32_t count = kRecipeCount < kMaxSites ? kRecipeCount : kMaxSites;
    for (uint32_t i = 0; i < count; i++)
    {
        const Recipe& r = kRecipes[i];
        Site& s = b->sites[i];
        memset(&s, 0, sizeof(s));
        strncpy_s(s.expr, r.expr, _TRUNCATE);
        HMODULE m = FindModule(r.module);
        if (!m) { Print("[HOOK(\"%s\") is off: %s isn't loaded in this process.]\n", r.expr, r.module); continue; }
        uint8_t* at = (uint8_t*)m + r.rva;
        if (!SameBytes(at, r.original, r.len))
        {
            Print("[HOOK(\"%s\") is off: the code at %s+%llX isn't what it was when this DLL was built (another version "
                  "of the game, or something else hooked it - x90 too, if this script is applied there). Rebuild it in x90 "
                  "for this version, or unhook it in x90 first.]\n",
                  r.expr, r.module, (unsigned long long)r.rva);
            continue;
        }
        const size_t size = 16 + r.len + 14;
        uint8_t* cave = AllocNear((uint64_t)at, size);
        const int64_t entryRel = cave ? (int64_t)(uint64_t)cave - (int64_t)((uint64_t)at + 5) : 0;
        if (!cave || r.len < 5 || (r.len < 14 && (entryRel < INT32_MIN || entryRel > INT32_MAX)))
        {
            if (cave) VirtualFree(cave, 0, MEM_RELEASE);
            Print("[HOOK(\"%s\") is off: no free memory near it for the hook's code.]\n", r.expr);
            continue;
        }
        // [jmp [rip+2]; int3 int3; slot][the stolen instructions, relocated][jmp back]
        memset(cave, 0xCC, size);
        static const uint8_t dispatch[8] = { 0xFF, 0x25, 0x02, 0x00, 0x00, 0x00, 0xCC, 0xCC };
        memcpy(cave, dispatch, sizeof(dispatch));
        const uint64_t tramp = (uint64_t)cave + 16;
        memcpy(cave + 8, &tramp, 8);
        memcpy(cave + 16, r.original, r.len);
        bool ok = true;
        for (uint32_t f = 0; f < r.fixCount; f++)
        {
            const Fix& x = r.fixes[f];
            const int64_t rel = (int64_t)((uint64_t)at + (uint64_t)x.target) - (int64_t)(tramp + x.next);
            if (rel < INT32_MIN || rel > INT32_MAX) { ok = false; break; }
            const int32_t r32 = (int32_t)rel;
            memcpy(cave + 16 + x.field, &r32, 4);
        }
        if (!ok)
        {
            VirtualFree(cave, 0, MEM_RELEASE);
            Print("[HOOK(\"%s\") is off: its code refers too far away to move into the hook.]\n", r.expr);
            continue;
        }
        if (r.fallsThrough)
        {
            uint8_t* j = cave + 16 + r.len;
            const uint64_t back = (uint64_t)at + r.len;
            j[0] = 0xFF; j[1] = 0x25; memset(j + 2, 0, 4); memcpy(j + 6, &back, 8);
        }
        s.address = (uint64_t)at;
        s.trampoline = tramp;
        s.skipTo = r.firstLen < r.len ? tramp + r.firstLen : (uint64_t)at + r.len;
        s.flags = r.flags;
        s.cave = (uint64_t)cave;
        if (r.len <= sizeof(s.original)) { s.originalLen = (uint8_t)r.len; memcpy(s.original, r.original, r.len); }
        g_patched[i] = { at, r.len, r.original, cave, false };
    }
    b->siteCount = count;
}

// Points each cave at its thunk and writes the jump into the game's code.
inline void Arm(cpphookipc::Block* b)
{
    for (uint32_t i = 0; i < cpphookipc::kMaxSites; i++)
    {
        Patched& p = g_patched[i];
        if (!p.cave) continue;
        const uint64_t thunk = b->thunks[i];
        if (!thunk) { VirtualFree(p.cave, 0, MEM_RELEASE); p.cave = nullptr; continue; }
        memcpy(p.cave + 8, &thunk, 8);
        DWORD old;
        VirtualProtect(p.cave, 16 + p.len + 14, PAGE_EXECUTE_READ, &old);
        uint8_t jmp[256];
        memset(jmp, 0x90, p.len);
        const int64_t rel = (int64_t)(uint64_t)p.cave - (int64_t)((uint64_t)p.at + 5);
        if (rel >= INT32_MIN && rel <= INT32_MAX) { const int32_t r32 = (int32_t)rel; jmp[0] = 0xE9; memcpy(jmp + 1, &r32, 4); }
        else { const uint64_t to = (uint64_t)p.cave; jmp[0] = 0xFF; jmp[1] = 0x25; memset(jmp + 2, 0, 4); memcpy(jmp + 6, &to, 8); }
        p.armed = PatchCode(p.at, jmp, p.len);
    }
}

// Unloading: put the game's code back (the caves stay, in case a thread is still in one).
inline void Disarm()
{
    for (Patched& p : g_patched)
    {
        if (p.armed && PatchCode(p.at, p.original, p.len)) p.armed = false;
    }
}

// A block of our own, the log file, and the HOOKs' caves.
inline cpphookipc::Block* Begin()
{
    // A channel of its own (never one of x90's), from where it's loaded.
    g_aloneChannel = 0x40000000u | ((uint32_t)((uintptr_t)&__ImageBase >> 16) & 0x3FFFFFFFu);
    wchar_t mapName[64];
    cpphookipc::MappingName(GetCurrentProcessId(), g_aloneChannel, mapName, 64);
    g_aloneMap = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, sizeof(cpphookipc::Block), mapName);
    auto* b = g_aloneMap ? (cpphookipc::Block*)MapViewOfFile(g_aloneMap, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(cpphookipc::Block))
                         : nullptr;
    if (!b) b = (cpphookipc::Block*)VirtualAlloc(nullptr, sizeof(cpphookipc::Block), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!b) return nullptr;
    b->magic = cpphookipc::kMagic;
    b->version = cpphookipc::kVersion;
    wchar_t path[MAX_PATH + 8];
    DWORD n = GetModuleFileNameW((HMODULE)&__ImageBase, path, MAX_PATH);
    if (n && n < MAX_PATH) // 0 when a manual mapper loaded us: debugger output only
    {
        wchar_t* dot = wcsrchr(path, L'.');
        if (dot && !wcschr(dot, L'\\')) wcscpy_s(dot, path + MAX_PATH + 8 - dot, L".log");
        else wcscat_s(path, L".log");
        g_aloneLog = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                 CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    g_alone = true;
    g_block = b;
    Print("[x90 script loaded without x90 (pid %lu): %u HOOK(s) built in]\n", GetCurrentProcessId(), kRecipeCount);
    Prepare(b);
    return b;
}
// The in-game menu for Checkbox / Slider / ... when no x90 is there to show them: x90 put its menu agent
// (overlay_agent.dll, LZMS-packed) in this DLL as resource 900 when the code uses them. It's unpacked
// to %TEMP% and loaded, with a block that lists this DLL's controls and the key from g_menuCfg.
inline HANDLE g_menuMap = nullptr;
#ifdef MEMHOOK_HAS_MENU
inline overlayipc::Block* g_menu = nullptr;
inline wchar_t g_menuFile[64] = {}; // the agent's file name

// The agent unhooks and frees itself when told to stop. True once it's out of the game.
inline bool WaitMenuGone(const wchar_t* file, DWORD ms)
{
    const ULONGLONG began = GetTickCount64();
    while (GetModuleHandleW(file))
    {
        if (GetTickCount64() - began >= ms) return false;
        shield::RealSleep(10);
    }
    return true;
}
#endif
inline void StartMenu()
{
#ifdef MEMHOOK_HAS_MENU
    HMODULE self = (HMODULE)&__ImageBase;
    HRSRC r = FindResourceW(self, MAKEINTRESOURCEW(900), MAKEINTRESOURCEW(10));
    HGLOBAL hr = r ? LoadResource(self, r) : nullptr;
    const uint8_t* data = hr ? (const uint8_t*)LockResource(hr) : nullptr;
    const DWORD size = r ? SizeofResource(self, r) : 0;
    if (!data || size < 12 || memcmp(data, "X90Z", 4) != 0) return; // no controls in the code: no menu
    uint64_t raw = 0;
    memcpy(&raw, data + 4, 8);

    wchar_t name[64];
    overlayipc::MappingName(GetCurrentProcessId(), name, 64);
    HANDLE map = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, sizeof(overlayipc::Block), name);
    const bool existed = map && GetLastError() == ERROR_ALREADY_EXISTS;
    auto* b = map ? (overlayipc::Block*)MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(overlayipc::Block)) : nullptr;
    if (!b) { if (map) CloseHandle(map); return; }
    // The menu of the build before this one may still be closing.
    if (existed && b->magic == overlayipc::kMagic && b->stop)
        for (int i = 0; i < 300 && !b->gone && !shield::g_stopping; i++) shield::RealSleep(10);
    if (existed && b->magic == overlayipc::kMagic && b->version == overlayipc::kVersion && b->ready && !b->gone && !b->stop)
    {
        Print("[The in-game menu is off: x90's overlay is already in this game. Use x90's Script GUI instead.]\n");
        UnmapViewOfFile(b);
        CloseHandle(map);
        return;
    }
    memset((void*)b, 0, sizeof(overlayipc::Block));
    b->magic = overlayipc::kMagic;
    b->version = overlayipc::kVersion;
    b->show = overlayipc::kShowDefault;
    b->scale = 1.0f;
    b->opacity = 170;
    b->onlyFocused = 1;
    b->gpu = -1;
    const uint32_t vk = g_menuCfg[2] && g_menuCfg[2] < 255 ? g_menuCfg[2] : 0x2D;
    b->menuKey = vk;
    b->menu = 1;
    b->sources[0].channel = g_aloneChannel;
    {
        wchar_t path[MAX_PATH];
        char stem[64] = "script";
        if (DWORD n = GetModuleFileNameW(self, path, MAX_PATH); n && n < MAX_PATH)
        {
            const wchar_t* base = wcsrchr(path, L'\\');
            base = base ? base + 1 : path;
            WideCharToMultiByte(CP_UTF8, 0, base, -1, stem, sizeof(stem), nullptr, nullptr);
            if (char* dot = strrchr(stem, '.')) *dot = 0;
        }
        strncpy_s(b->sources[0].name, stem, _TRUNCATE);
    }
    b->sourceCount = 1;

    // Unpack (cabinet.dll, loaded only now) and write it once per size to %TEMP%.
    using CreateFn = BOOL(WINAPI*)(DWORD, void*, void**);
    using DecompFn = BOOL(WINAPI*)(void*, const void*, SIZE_T, void*, SIZE_T, SIZE_T*);
    using CloseFn = BOOL(WINAPI*)(void*);
    HMODULE cab = LoadLibraryW(L"cabinet.dll");
    auto create = cab ? (CreateFn)GetProcAddress(cab, "CreateDecompressor") : nullptr;
    auto decomp = cab ? (DecompFn)GetProcAddress(cab, "Decompress") : nullptr;
    auto close = cab ? (CloseFn)GetProcAddress(cab, "CloseDecompressor") : nullptr;
    uint8_t* out = raw && raw < (64ull << 20) ? (uint8_t*)VirtualAlloc(nullptr, (SIZE_T)raw, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) : nullptr;
    void* dec = nullptr;
    SIZE_T got = 0;
    const bool unpacked = out && create && decomp && close && create(5 /*COMPRESS_ALGORITHM_LZMS*/, nullptr, &dec) &&
                          decomp(dec, data + 12, size - 12, out, (SIZE_T)raw, &got) && got == raw;
    if (dec) close(dec);
    wchar_t file[MAX_PATH + 64] = {};
    bool written = false;
    if (unpacked && GetTempPathW(MAX_PATH, file))
    {
        const size_t len = wcslen(file);
        for (int attempt = 0; attempt < 10 && !written; attempt++)
        {
            if (!attempt) swprintf(file + len, 64, L"x90_menu_%llu.dll", (unsigned long long)raw);
            else swprintf(file + len, 64, L"x90_menu_%llu_%lu_%d.dll", (unsigned long long)raw, GetCurrentProcessId(), attempt);
            // One that couldn't unload (something hooked the game on top of it) stays: loading the same
            // file again wouldn't start it, so this one gets a name of its own.
            if (!WaitMenuGone(file + len, attempt ? 0 : 1500)) continue;
            wcscpy_s(g_menuFile, file + len);
            WIN32_FILE_ATTRIBUTE_DATA fa;
            if (GetFileAttributesExW(file, GetFileExInfoStandard, &fa) && fa.nFileSizeLow == (DWORD)raw && !fa.nFileSizeHigh)
            { written = true; break; } // already there from an earlier load
            HANDLE f = CreateFileW(file, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (f == INVALID_HANDLE_VALUE) continue; // in use by another game: a name of our own
            DWORD w = 0;
            written = ::WriteFile(f, out, (DWORD)raw, &w, nullptr) && w == (DWORD)raw;
            CloseHandle(f);
        }
    }
    if (out) VirtualFree(out, 0, MEM_RELEASE);
    if (!written || !LoadLibraryW(file))
    {
        Print("[The in-game menu couldn't start (%s).]\n", !unpacked ? "unpacking it failed" : !written ? "couldn't write it to %TEMP%" : "loading it failed");
        UnmapViewOfFile(b);
        CloseHandle(map);
        return;
    }
    g_menu = b;
    g_menuMap = map;
    char key[64] = "?";
    UINT sc = MapVirtualKeyW(vk, MAPVK_VK_TO_VSC);
    const bool ext = (vk >= 0x21 && vk <= 0x2E) || vk == 0x90 || vk == 0x91; // nav keys, Num/Scroll Lock
    if (!sc || !GetKeyNameTextA((LONG)((sc << 16) | (ext ? 1u << 24 : 0)), key, sizeof(key))) snprintf(key, sizeof(key), "key 0x%X", vk);
    Print("[In-game menu: press %s in the game to show or hide it]\n", key);
#endif
}

// Unloading: the menu agent unhooks and unloads itself. `wait`: until it has, so the next load can start it again.
inline void StopMenu(bool wait)
{
#ifdef MEMHOOK_HAS_MENU
    if (g_menu)
    {
        g_menu->menu = 0;
        g_menu->stop = 1;
        UnmapViewOfFile(g_menu);
        g_menu = nullptr;
        if (wait) WaitMenuGone(g_menuFile, 2000);
    }
    if (g_menuMap) { CloseHandle(g_menuMap); g_menuMap = nullptr; }
#else
    (void)wait;
#endif
}
} // namespace alone

inline DWORD WorkerBody()
{
    using namespace cpphookipc;
    wchar_t name[64];
    MappingName(GetCurrentProcessId(), MEMHOOK_CHANNEL, name, 64);
    // x90 creates the mapping before injecting us, so it's there at once; the short retry only covers
    // a slow start. Without it another tool loaded us, and the HOOKs go in by themselves right after.
    HANDLE map = nullptr;
    for (int i = 0; i < 20 && !map; i++) { map = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name); if (!map && !shield::Nap(10)) return 0; }
    Block* blk = nullptr;
    if (map)
    {
        blk = (Block*)MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(Block));
        if (!blk) { CloseHandle(map); return 0; }
        // x90 is attached, but only a DLL it injected itself was invited: one loaded by another tool
        // (test.dll from the builds folder, say) would wait for x90 to wire up HOOKs it never will.
        if (InterlockedCompareExchange((volatile LONG*)&blk->invite, 0, 1) != 1)
        {
            UnmapViewOfFile(blk);
            CloseHandle(map);
            blk = nullptr;
            map = nullptr;
        }
    }
    if (!blk && !(blk = alone::Begin())) return 0; // another tool loaded this DLL: it hooks by itself
    if (shield::g_stopping) return 0; // unloaded while it was starting
    {
        uint32_t n = blk->siteCount;
        if (n > kMaxSites) n = kMaxSites;
        for (uint32_t i = 0; i < n; i++)
        {
            memcpy(g_siteExpr[i], blk->sites[i].expr, kExprMax);
            g_siteExpr[i][kExprMax - 1] = 0;
            g_siteTramp[i] = blk->sites[i].trampoline;
            g_siteCave[i] = blk->sites[i].cave;
        }
        g_siteCount = n;
    }
    g_block = blk;

    // Each published site runs the HOOK written with the same address text.
    bool used[kMaxHooks] = {};
    uint32_t sites = blk->siteCount;
    if (sites > kMaxSites) sites = kMaxSites;
    for (uint32_t i = 0; i < kMaxSites; i++)
    {
        blk->hits[i] = 0;
        g_siteFn[i] = nullptr;
        uint64_t thunk = 0;
        if (i < sites)
        {
            const Site& s = blk->sites[i];
            for (int h = 0; h < g_hookCount; h++)
                if (!used[h] && !strncmp(g_hooks[h].expr, s.expr, kExprMax)) { g_siteFn[i] = g_hooks[h].fn; used[h] = true; break; }
            if (g_siteFn[i])
            {
                g_siteKind[i] = SiteKind(s.address);
                g_siteFlags[i] = s.flags;
                thunk = (uint64_t)BuildThunk((int)i, s.trampoline, s.skipTo);
            }
        }
        blk->thunks[i] = thunk;
        g_siteThunk[i] = thunk;
    }
    // Claim this load. A newer build bumps loadGen again, which retires us so only one worker runs.
    uint32_t myGen = (uint32_t)InterlockedIncrement((volatile LONG*)&blk->loadGen);
    g_loadGen = myGen;
    blk->watchCount = 0; // a fresh build starts with an empty Watch table (the old one stops writing it)
    for (int h = 0; h < g_hookCount; h++)
        if (!used[h])
            Print(g_alone ? "[HOOK(\"%s\") on line %d is off: it only runs with x90 attached (see x90's build output).]\n"
                          : "[HOOK(\"%s\") on line %d is not hooked: write its address as a plain string literal.]\n",
                  g_hooks[h].expr, g_hooks[h].line);
    if (HasMain() && HasOnRun()) Print("[The code has both main and OnRun: Run (F6) calls main, so OnRun never runs.]\n");
    if (shield::g_stopping) return 0;
    if (g_alone) alone::Arm(blk);
    blk->ready = 1;
    if (HANDLE dog = shield::StartThread(nullptr, 0, shield::Watchdog, nullptr, 0, nullptr, 1, 0)) CloseHandle(dog);

    // Runs blk->args: the two reserved switch commands, else main / OnRun.
    auto runArgs = [&]() {
        // Cheat-table scripts are switched with two reserved commands; anything else is OnRun.
        const bool enable = !strcmp(blk->args, "@x90:enable"), disable = !strcmp(blk->args, "@x90:disable");
        const char* which = enable ? "OnEnable" : disable ? "OnDisable" : HasMain() ? "main" : "OnRun";
        // g_enabled tells an unload whether there is an OnDisable to run.
        if (enable && InterlockedExchange(&shield::g_enabled, 1) == 3) { shield::g_enabled = 3; return; }
        if (disable && InterlockedCompareExchange(&shield::g_enabled, 0, 2) == 3) return;
        shield::Guard guard;
        const long trip = shield::RunGuarded(&guard, CallRun, (void*)blk->args, 0);
        if (enable) InterlockedCompareExchange(&shield::g_enabled, 2, 1);
        if (trip == shield::TripStop) return;
        if (trip == shield::TripExit && !strcmp(which, "main"))
            Print("[main called exit(): that would end the game, so it just stops main here. Use return instead.]\n");
        else if (trip)
        {
            char why[200];
            Print("[%s stopped: %s. The game keeps running.]\n", which, shield::Describe(trip, guard.code, why, sizeof(why)));
        }
    };
    // The menu's controls (SetUpMenu), before anything runs, so variables tied to them have their values.
    {
        shield::Guard guard;
        const long trip = shield::RunGuarded(&guard, CallSetUpMenu, nullptr, 0);
        if (trip && trip != shield::TripStop)
        {
            char why[200];
            Print("[SetUpMenu stopped: %s. The game keeps running.]\n", shield::Describe(trip, guard.code, why, sizeof(why)));
        }
    }
    if (g_alone)
    {
        // Nobody to press Run or switch the script on: do both once, now. (OnDisable runs on unload.)
        if (shield::g_stopping) return 0;
        alone::StartMenu();
        strcpy_s(blk->args, "@x90:enable");
        runArgs();
        if ((HasMain() || HasOnRun()) && !shield::g_stopping) { blk->args[0] = 0; runArgs(); }
        // Then keep the menu and the variables tied to it in step.
        do SyncBindings(); while (shield::Nap(5));
        return 0;
    }

    uint32_t seen = blk->runGen;
    blk->runAck = seen; // what an earlier build was still running ends with it
    while (!blk->stop && blk->loadGen == myGen)
    {
        uint32_t g = blk->runGen;
        if (g != seen)
        {
            seen = g;
            runArgs();
            if (blk->loadGen == myGen) blk->runAck = g;
        }
        SyncBindings();
        if (!shield::Nap(5)) return 0;
    }
    // Retired: a newer build took over, or x90 stopped the script. This DLL stays loaded, but the threads
    // your code started don't run on beside the new build's.
    shield::Retire();
    return 0;
}

inline DWORD WINAPI Worker(LPVOID) { return WorkerBody(); }

inline void CallOnDisable(void*) { OnDisable(); }

// Gets this DLL ready to be freed while the game keeps running: nothing runs in it or leads into it any
// more. False if a game thread is still in one of your HOOKs, in a call that doesn't return (a message
// box, say): the HOOKs are off by then, and calling it again carries on. In DllMain (`loaderLock`), where
// the DLL goes away whatever it returns, it waits for that instead.
inline bool shield::Shutdown(bool loaderLock)
{
    static volatile long busy = 0;
    while (InterlockedCompareExchange(&busy, 1, 0) != 0) RealSleep(1);
    ThreadRec* self = Rec();
    if (self) self->noStop = 1;
    auto done = [&](bool ok) {
        if (self && !ok) self->noStop = 0;
        InterlockedExchange(&busy, 0);
        return ok;
    };
    g_loaderLock = loaderLock;
    if (g_down == 2) return done(true);
    g_down = 1;

    // OnDisable first, if OnEnable ran, with everything still in place: it may tell your threads to stop and
    // wait for them. An OnEnable that is still running gets a second.
    for (const ULONGLONG began = GetTickCount64();;)
    {
        const long was = InterlockedCompareExchange(&g_enabled, 3, 0) == 0 ? 0 : InterlockedCompareExchange(&g_enabled, 3, 2);
        if (was == 0 || was == 3) break;
        if (was == 1 && GetTickCount64() - began < 1000 && !(self && self->own)) { RealSleep(1); continue; }
        InterlockedExchange(&g_enabled, 3);
        Guard g;
        const long trip = RunGuarded(&g, CallOnDisable, nullptr, 0, kHangMs);
        char why[200];
        if (trip) Print("[OnDisable stopped: %s. The game keeps running.]\n", Describe(trip, g.code, why, sizeof(why)));
        break;
    }

    // From here on HOOKs aren't run any more (the game's own code is), and this DLL's threads end.
    InterlockedExchange(&g_gates[GateHook].closed, 1);
    InterlockedExchange(&g_gates[GateThread].closed, 1);
    g_userStopping = 1;
    InterlockedExchange(&g_stopping, 1);
    SetEvent(g_userStopEvent);
    SetEvent(g_stopEvent);
    bool ok = EndThreads(true); // the worker too, so nothing puts a HOOK in after this

    // Each HOOK's cave jumps straight to the game's own code again, unless a newer build took the slot.
    for (uint32_t i = 0; i < g_siteCount; i++)
    {
        if (!g_siteCave[i] || !g_siteThunk[i] || !g_siteTramp[i]) continue;
        auto* slot = (volatile LONG64*)(g_siteCave[i] + 8);
        DWORD old;
        if (!VirtualProtect((void*)slot, 8, PAGE_EXECUTE_READWRITE, &old)) continue;
        __try { InterlockedCompareExchange64(slot, (LONG64)g_siteTramp[i], (LONG64)g_siteThunk[i]); }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
        VirtualProtect((void*)slot, 8, old, &old);
    }
    if (g_alone) alone::Disarm(); // and the game's code is back as it was
    if (g_alone) alone::StopMenu(!loaderLock);

    // The game's threads still in a HOOK: one that waits is woken, one that loops is broken out of.
    const ULONGLONG began = GetTickCount64();
    while (g_gates[GateHook].inside > 0)
    {
        const ULONGLONG spent = GetTickCount64() - began;
        for (ThreadRec& r : g_threads)
            if (const LONG tid = r.tid; tid && r.hooks) HelpOut(r, tid, spent >= kStopLoopsMs, false);
        if (spent >= 3000 && !loaderLock) { ok = false; break; }
        RealSleep(1);
    }
    if (!ok)
    {
        Print("[Can't unload yet: %s, in a call that hasn't returned. The HOOKs are off; try again once it has.]\n",
              g_gates[GateHook].inside > 0 ? "one of the game's threads is still in a HOOK" : "a thread of this DLL is still busy");
        return done(false);
    }
    if (g_veh)
    {
        RemoveVectoredExceptionHandler(g_veh);
        g_veh = nullptr;
        InterlockedExchange(&g_gates[GateVeh].closed, 1);
        while (g_gates[GateVeh].inside > 0) RealSleep(1); // it never waits
    }
    if (g_alone) Print("[x90 script unloaded: the game's code is back as it was]\n");
    g_down = 2;
    return done(true);
}

// The very last thing, after your globals' destructors.
inline void ReleaseAll()
{
    if (g_alone)
    {
        UnmapViewOfFile(g_block);
        if (g_aloneMap) CloseHandle(g_aloneMap);
        if (g_aloneLog != INVALID_HANDLE_VALUE) CloseHandle(g_aloneLog);
    }
    g_block = nullptr;
    g_aloneLog = INVALID_HANDLE_VALUE;
    CloseHandle(shield::g_stopEvent);
    CloseHandle(shield::g_userStopEvent);
}
} // namespace memhook

#ifndef MEMHOOK_NO_IMPL
// The DLL's entry point (x90 links with /ENTRY:memhook_Entry): reroutes this DLL's imports, then
// starts the C runtime - which runs your global variables' constructors and your own DllMain, if the
// code has one - under the shield, so a failure there unloads this build instead of taking the game
// down. The library starts right after the runtime, and stops just before it on unload.
extern "C" BOOL WINAPI _DllMainCRTStartup(HINSTANCE, DWORD, LPVOID);
namespace memhook::shield
{
inline void LibraryMain(HINSTANCE, DWORD reason, LPVOID reserved)
{
    // FreeLibrary while the game runs on (not the game exiting): unhook and stop everything of ours. Then
    // your globals' destructors run, which get 3 seconds.
    if (reason == DLL_PROCESS_DETACH && !reserved)
    {
        Shutdown(true);
        if (t_rec && t_rec->top) t_rec->top->deadline = GetTickCount64() + kHangMs;
    }
    if (reason == DLL_PROCESS_ATTACH)
    {
#ifndef _DLL // a small DLL shares stdout with the game: leave its buffering alone
        // Unbuffered: printf / std::cout text shows up at once, not when 4 KB have piled up.
        setvbuf(stdout, nullptr, _IONBF, 0);
        setvbuf(stderr, nullptr, _IONBF, 0);
#endif
        InstallProcessHandlers();
        if (HANDLE worker = StartThread(nullptr, 0, memhook::Worker, nullptr, 0, nullptr, 1, 0)) CloseHandle(worker);
    }
}
struct StartCall { HINSTANCE h; DWORD reason; LPVOID reserved; BOOL ok; };
inline void CallStartup(void* p)
{
    StartCall* s = (StartCall*)p;
    if (s->reason == DLL_PROCESS_DETACH) LibraryMain(s->h, s->reason, s->reserved);
    s->ok = _DllMainCRTStartup(s->h, s->reason, s->reserved);
    if (s->reason == DLL_PROCESS_ATTACH && s->ok) LibraryMain(s->h, s->reason, s->reserved);
}
} // namespace memhook::shield
extern "C" BOOL WINAPI memhook_Entry(HINSTANCE h, DWORD reason, LPVOID reserved)
{
    using namespace memhook::shield;
    if (reason == DLL_PROCESS_ATTACH)
    {
        PatchImports();
        if (!MakeGates()) return FALSE; // out of memory
    }
    StartCall call{ h, reason, reserved, FALSE };
    Guard g;
    const long trip = RunGuarded(&g, CallStartup, &call, 0);
    if (trip) StartupFailed(reason, trip, g.code);
    if (reason == DLL_PROCESS_DETACH && !reserved) memhook::ReleaseAll();
    if (trip) return reason == DLL_PROCESS_ATTACH ? FALSE : TRUE;
    return call.ok;
}

// x90 calls this (on a thread of its own, outside DllMain) before it frees the DLL. 1 = go ahead, 0 = not
// now. Any DLL can export it: x90 does the same with yours. Return 2 if it frees itself.
extern "C" __declspec(dllexport) DWORD WINAPI x90_unload(LPVOID)
{
    const bool ok = memhook::shield::Shutdown(false);
    memhook::shield::ReleaseRec();
    return ok ? 1 : 0;
}
#endif // MEMHOOK_NO_IMPL
