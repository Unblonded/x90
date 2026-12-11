#pragma once
// Shared memory layout for the C++ hook runner. The host (x90) compiles the user's C++ into a
// DLL, injects it, and both sides talk through one named file mapping (keyed by the target pid).
//
// Before injecting, the host installs a detour for every HOOK("expr") in the source and publishes,
// per site, the expression text and where its stolen code lives. The injected DLL, from a worker
// thread it starts in DllMain:
//   - matches each site's `expr` to the HOOK with the same text, builds a thunk for it into `thunks`,
//     bumps `loadGen`, sets `ready`,
//   - polls `runGen`; when the host bumps it, runs main (or OnRun(args)) and echoes `runGen` into `runAck`.
// Print() (from a hook on any target thread, or OnRun) appends to `log` under `logLock`; the host
// drains it every frame, so output shows up live. Watch(name, value) keeps the latest value of each
// name in `watches`, which the host shows as a live table.
//
// Both sides include this header, so keep it a plain C-compatible POD with a fixed layout.
#include <cstdint>
#include <cwchar>

namespace cpphookipc
{
constexpr uint32_t kMagic = 0x4b48504a;   // 'JPHK'
constexpr uint32_t kVersion = 11;
constexpr uint32_t kArgsMax = 4096;
constexpr uint32_t kLogMax = 1u << 16;
constexpr uint32_t kMaxSites = 16;         // HOOK()s per script
constexpr uint32_t kExprMax = 512;         // longest HOOK("...") expression (an "aob:..." pattern can be long)
constexpr uint32_t kMaxWatches = 32;

// ---- Script GUI widgets ------------------------------------------------------------------
// Scripts call Checkbox(), SliderInt(), etc. in memhook.h, which claim a slot here. The host
// renders each one as an ImGui control and writes user changes back to the same slot.

enum GuiType : uint8_t
{
    kGuiNone = 0,
    kGuiCheckbox,       // ival: 0/1
    kGuiSliderInt,      // ival, imin, imax
    kGuiSliderFloat,    // fval, fmin, fmax
    kGuiButton,         // clicks: host increments on press; DLL reads
    kGuiText,           // text[]: display-only line; label is "##text@line:col" (where Text() is in the code)
    kGuiSeparator,      // no data
    kGuiInputInt,       // ival
    kGuiInputFloat,     // fval
    kGuiCombo,          // ival (selected index), text[] (items, null-separated, double-null end)
    kGuiColorEdit,      // fval, fval2, fval3 (RGB 0-1)
    kGuiHeader,         // text[]: collapsing header label
};

struct GuiWidget
{
    char label[48];
    GuiType type;
    uint8_t flags;      // kGuiFlag* below
    uint8_t _pad[2];
    int32_t ival;        // checkbox, slider int, input int, combo index
    int32_t imin, imax;  // int slider/input range
    float fval;          // slider float, input float, color R
    float fval2, fval3;  // color G, B: right after R, so ColorEdit can hand out &fval as float[3]
    float fmin, fmax;    // float slider range
    volatile uint32_t clicks;    // button: host increments
    volatile uint32_t dllSeen;   // button: DLL's last-seen click count
    char text[128];      // text/header display, combo items
};

constexpr uint32_t kMaxGui = 192; // a full trainer (one hook, every feature as a control) needs well over 100

// GuiWidget::flags
constexpr uint8_t kGuiFlagInit = 1; // the script's initial value is in; from then on the value is the user's (even 0)

// ---- Watch ------------------------------------------------------------------
// One Watch() name and its latest value.
struct Watch
{
    char name[32];                 // set once when the slot is claimed (under logLock)
    volatile uint32_t type;        // 1 int, 2 unsigned, 3 floating, 4 bool, 5 pointer
    uint32_t _pad;
    volatile uint64_t bits;        // the value (a double's bits for type 3)
    volatile uint64_t updates;     // times it was set
};

// One hooked address, as published by the host.
struct Site
{
    char expr[kExprMax];           // the HOOK("...") text, exactly as written in the source
    uint64_t address;              // the hooked instruction
    uint64_t trampoline;           // runs the hooked instruction (and the rest of the stolen code), then continues
    uint64_t skipTo;               // runs the stolen code AFTER the hooked instruction, then continues
    uint32_t flags;                // kSite* below
    uint32_t _pad;
    // So a later x90 (after this one closed and left the script running) can take the hook over:
    uint64_t cave;                 // host: the detour's code cave (its slot is at cave + 8)
    uint8_t originalLen;           // host: how many bytes at `address` the detour's jump replaced
    uint8_t original[31];          // host: those bytes, to put back when the hook is removed
};

// Site::flags
constexpr uint32_t kSiteSkipMovesStack = 1; // the hooked instruction moves rsp (push, pop, sub rsp, ret, ...):
                                            // skipping it would leave the game's stack unbalanced

struct Block
{
    uint32_t magic;
    uint32_t version;
    volatile uint32_t loadGen;     // DLL bumps this each time a fresh build publishes itself
    volatile uint32_t ready;       // DLL sets 1 once its worker is live
    volatile uint32_t siteCount;   // host: entries of `sites` in use
    volatile uint32_t stop;        // host sets 1 to make the worker exit
    volatile uint32_t invite;      // host sets 1 just before it injects a build; that DLL takes it (back to 0).
                                   // A DLL that finds 0 was loaded by another tool and hooks by itself.
    Site sites[kMaxSites];         // host -> DLL
    volatile uint64_t thunks[kMaxSites];      // DLL: where site i's detour should jump (0 = no matching HOOK)
    volatile int64_t hits[kMaxSites];         // DLL: times each site fired since the last build
    volatile uint32_t runGen;      // host bumps to request a Run (main / OnRun)
    volatile uint32_t runAck;      // DLL copies runGen here when that run has finished
    volatile long logLock;         // spinlock over logLen/log (0 free, 1 held)
    volatile uint32_t logLen;      // bytes of `log` not yet drained by the host
    volatile uint32_t logDropped;  // bytes dropped because the host had not drained in time
    volatile uint32_t watchCount;  // DLL: slots of `watches` in use (claimed under logLock)
    Watch watches[kMaxWatches];
    char args[kArgsMax];           // host -> DLL: the params typed in the window
    char log[kLogMax];             // DLL -> host: Print() output

    // Script GUI: the DLL declares widgets (checkboxes, sliders, buttons, ...); the host renders them
    // as Dear ImGui controls in the Script GUI window. User interactions write values back here.
    volatile uint32_t guiCount;    // DLL: slots of `gui` in use (claimed under logLock)
    uint32_t guiPad_;
    GuiWidget gui[kMaxGui];
};

// "Local\\x90_cpphook10_<pid>" for the C++ Hooks window (channel 0), "..._<pid>_<channel>" for each
// cheat-table script, so every script has its own block and DLL. Both sides derive the same name.
// The layout version is in the name, so a target still holding an older block never gets mixed up.
// No CRT calls: the injected DLL also uses this before its C runtime is up.
inline void MappingName(uint32_t pid, uint32_t channel, wchar_t* out, size_t count)
{
    if (!count) return;
    size_t n = 0;
    auto put = [&](wchar_t c) { if (n + 1 < count) out[n++] = c; };
    auto num = [&](uint32_t v) {
        wchar_t d[10];
        int k = 0;
        do { d[k++] = (wchar_t)(L'0' + v % 10); v /= 10; } while (v && k < 10);
        while (k) put(d[--k]);
    };
    for (const wchar_t* p = L"Local\\x90_cpphook11_"; *p; p++) put(*p);
    num(pid);
    if (channel) { put(L'_'); num(channel); }
    out[n] = 0;
}
} // namespace cpphookipc
