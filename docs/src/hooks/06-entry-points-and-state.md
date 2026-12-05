---
category: Entry points and state
blurb: The functions x90 calls besides HOOKs, cheat-table scripts, and keeping values across rebuilds.
---

## OnRun(args)
keywords: run f6 button params command arguments worker thread
summary: Runs once each time you press Run (F6), with the params box as args.
see: OnEnable() / OnDisable(), Fn<Signature>(address), Script GUI overview

### Syntax
```cpp
void OnRun(const char* args);
```

### Details
Optional: leave it out and an empty default is linked in. Use it for one-off actions: give gold, teleport, dump a structure, scan for something.

It runs on x90's **worker thread inside the game**, not on a game thread, so it can loop, `Sleep` and wait without freezing the game (unlike a HOOK). The status shows *OnRun running* until it returns, and F6 is refused (*OnRun is still running from last time.*) until then. It needs a loaded build: before the first F5 you get *No build is loaded yet: Compile & Apply first (F5).*

`args` is the text in the params box (up to 4095 characters). Parse it with the C runtime:

```cpp
int n = atoi(args);                              // "500"
float f = strtof(args, nullptr);                 // "1.5"
uint64_t a = strtoull(args, nullptr, 16);        // "7FF6A1230000"
int x, y; sscanf_s(args, "%d %d", &x, &y);       // "10 20"
```

### Example
```cpp
void OnRun(const char* args) {
    int x = 0, y = 0;
    if (sscanf_s(args, "%d %d", &x, &y) == 2) Print("x=%d y=%d\n", x, y);
    else Print("type two numbers in the params box\n");
}
```

### Notes
A crash in OnRun is caught and reported as `[OnRun stopped: ...]`; the game keeps running. A long-running OnRun keeps going until it returns: give it a way to stop (a `Keep<bool>` flag or a GUI Checkbox it checks in its loop).

## OnEnable() / OnDisable()
keywords: cheat table enable disable toggle script on off
summary: Cheat-table C++ scripts: run when the script is switched on / off.
see: Cheat-table C++ scripts, Keep<T>("name")

### Syntax
```cpp
void OnEnable();
void OnDisable();
```

### Details
Optional, and only called for C++ entries in the Cheat Table. Switching the entry **on** hooks every HOOK in its code, builds and loads the DLL, then calls `OnEnable`. Switching it **off** calls `OnDisable`, then unhooks.

They run on the worker thread, guarded like OnRun (`[OnEnable stopped: ...]`). Use them to set and restore values a HOOK doesn't cover, or to do a one-time AOB search.

Internally these are OnRun calls with the reserved arguments `@x90:enable` and `@x90:disable`, which is why a script's OnRun never sees those two strings.

### Example
```cpp
int g_saved;
void OnEnable() {
    g_saved = Mem<int>(Module("game.exe") + 0x5F10);
    Mem<int>(Module("game.exe") + 0x5F10) = 999;
}
void OnDisable() {
    Mem<int>(Module("game.exe") + 0x5F10) = g_saved;
}
```

### Notes
A global like `g_saved` is lost if the entry is rebuilt while on; use `Keep<int>("saved")` when that matters.

## Cheat-table C++ scripts
keywords: cheat table entry cpp script toggle hotkey channel
summary: The same code as the Scripts window, switched on and off from a table entry.
see: OnEnable() / OnDisable(), Script lifetime and headless mode

### Details
Add one by right-clicking in the Cheat Table > *Add* > *C++ script*. Each entry is its own script, with its own DLL, HOOKs, Watch table, Script GUI controls and Keep store, separate from the Scripts window and from every other entry. Two scripts can't hook the same instruction (the second gets *... already has a ... detour. Remove it first*).

While an entry is off, none of its HOOKs exist. Switching it on rebuilds whenever it has HOOKs, so edits always take effect. Hotkeys toggle it like any other entry, and it is saved in the table file with the rest.

Everything in this guide applies inside a table script; the code is compiled with `/DMEMHOOK_CHANNEL=n` so its shared memory doesn't collide with other scripts.

### Example
```cpp
#include "memhook.h"
using namespace memhook;

void OnEnable()  { Print("infinite ammo on\n"); }
void OnDisable() { Print("infinite ammo off\n"); }
HOOK("aob:game.exe:FF 4B 24 8B 43 24") { ctx.Skip(); }   // dec [rbx+24]
```

### Tip
Write table scripts with `aob:` HOOKs: a table is usually kept across game updates, and fixed offsets break on the first patch.

## Globals and hot swap
keywords: global static variable state reset reload build constructor
summary: Global variables live as long as one build.
see: Keep<T>("name"), The build pipeline (F5)

### Details
Globals and statics are shared by all your HOOKs, OnRun and your threads in the same build: capture something in a HOOK, use it in OnRun.

Every F5 loads a **fresh DLL**, so globals start over at their initial values. The previous build's code is retired: the hooks switch to the new one at once, the old one stops writing to the Watch table and its worker thread exits. (Its DLL stays loaded, idle, until the game exits, because a game thread may still be finishing a hit inside it.)

Global constructors run when the DLL loads, under the same guard as everything else: a constructor that crashes makes that build fail to load, with a message, and the previous build keeps running.

### Example
```cpp
uint64_t g_player;   // set by the hook, used by OnRun
HOOK("game.exe+4A2C0") { g_player = ctx.rcx; }
void OnRun(const char*) { Print("player at %p\n", (void*)g_player); }
```

### Notes
Threads you started in an old build keep running after a rebuild. Give them a stop condition that checks something the new build changes (a `Keep<int>` generation counter, say), or start them only once.

## Keep<T>("name")
keywords: keep persist survive rebuild hot reload state static counter save
summary: A variable that keeps its value when you rebuild (F5 again).
see: Globals and hot swap, Script GUI overview

### Syntax
```cpp
template <class T> T& Keep(const char* name, const T& initial = T{});
```

### Details
The first call creates `name` with `initial`; every later call, in this build or **any later build**, returns a reference to the same memory, until the game exits. Hold the reference in a `static` so the lookup runs once per build:

```cpp
static int& kills = Keep<int>("kills");
static float& best = Keep<float>("best", 100.0f);
```

How it works: a small shared-memory store (`Local\x90_keep_<pid>_<channel>`) that the first build opens and never closes, so it outlives each DLL. Entries are matched by **name and size**.

```text
T                 plain data only: numbers, structs of numbers, uint64_t addresses, fixed arrays
                  (no std::string, vector, or pointers into your own DLL: those die with the build)
names             up to 47 characters, per tab / table script
entries           256 per script
space             256 KB per script in total; one T at most 64 KB
changed struct    a different sizeof starts fresh (the old entry is left unused)
full              each new name still gets its own variable, but it resets when you rebuild;
                  prints [Keep("name"): the store is full, so it resets when you rebuild] once per name
```

### Example
```cpp
HOOK("game.exe+4A2C0") {
    static int& hits = Keep<int>("hits");
    static uint64_t& player = Keep<uint64_t>("player");
    hits++;
    player = ctx.rcx;   // still there after the next F5
    Watch("hits", hits);
}
```

### Notes
Keep is shared by every thread: use `InterlockedIncrement((volatile LONG*)&hits)` for counters several game threads bump at once.
