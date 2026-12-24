---
category: Entry points and state
blurb: The functions x90 calls besides HOOKs, cheat-table scripts, and keeping values across rebuilds.
---

## main(argc, argv)
keywords: main run f6 button params command arguments argc argv onrun worker thread
summary: Runs once each time you press Run (F6), like a program's main; argv holds the words in the params box.
see: OnEnable() / OnDisable(), Fn<Signature>(address), Script GUI overview

### Syntax
```cpp
int main(int argc, char** argv);
int main();                          // when you don't need the params
void OnRun(const char* args);        // the older way, still supported
```

### Details
Optional: leave it out and Run does nothing. Use it for one-off actions: give gold, teleport, dump a structure, scan for something.

It works like `main` in a normal program, except that **Run (F6) starts it, not loading the build** (F5 only loads the code and arms the HOOKs). The params box next to Run is the command line: split into words at spaces, `"quoted words"` kept together (`\"` for a quote inside them). `argv[0]` is `"script"`, `argv[1]` the first word, and `argv[argc]` is null:

```text
params box            argc   argv[1]  argv[2]   argv[3]
(empty)               1
gold 500              3      gold     500
give "Big Sword" 2    4      give     Big Sword  2
```

Parse numbers with the C runtime: `atoi(argv[1])`, `strtof(argv[1], nullptr)`, `strtoull(argv[1], nullptr, 16)` for a hex address.

It runs on x90's **worker thread inside the game**, not on a game thread, so it can loop, `Sleep` and wait without freezing the game (unlike a HOOK). The status shows *Running...* until it returns, and F6 is refused until then. It needs a loaded build: before the first F5 you get *No build is loaded yet: Compile & Apply first (F5).*

What it returns shows in the output when it isn't 0: `[main returned 2]`. `std::cout`, `printf` and `puts` print to the output pane, as everywhere in your code.

`OnRun(const char* args)` is the older form: the whole params box as one string. Code that has it still works. With both in the code, Run calls `main` (and the output says so when the build loads).

### Example
```cpp
int main(int argc, char** argv) {
    if (argc < 3) {
        Print("usage: x y   (type two numbers in the params box)\n");
        return 1;
    }
    int x = atoi(argv[1]), y = atoi(argv[2]);
    Print("x=%d y=%d\n", x, y);
    return 0;
}
```

### Notes
A crash in main is caught and reported as `[main stopped: ...]`; the game keeps running. `exit()` can't end the game: it just stops main there (`return` is the way out). A main that loops forever is fine: it is stopped when you rebuild (F5), detach or unload the DLL. To stop it yourself, have the loop check something (a GUI Checkbox, say).

## OnEnable() / OnDisable()
keywords: cheat table enable disable toggle script on off
summary: Run when a cheat-table script is switched on / off, and when a script DLL is loaded / unloaded.
see: Cheat-table C++ scripts, Unloading a DLL, Keep<T>("name")

### Syntax
```cpp
void OnEnable();
void OnDisable();
```

### Details
Optional. For a C++ entry in the Cheat Table, switching it **on** hooks every HOOK in its code, builds and loads the DLL, then calls `OnEnable`. Switching it **off** calls `OnDisable`, then unhooks.

A script DLL loaded on its own (from x90 master, x90's DLL Injection window or any other injector) calls `OnEnable` once its HOOKs are in, and `OnDisable` first thing when it is unloaded, while everything still works. The Scripts window's F5 calls neither.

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

Every F5 loads a **fresh DLL**, so globals start over at their initial values. The previous build's code is retired: the hooks switch to the new one at once, the old one stops writing to the Watch table, and its `main` and the threads it started are ended. (Its DLL stays loaded, idle, until the game exits, because a game thread may still be finishing a hit inside it.)

Global constructors run when the DLL loads, under the same guard as everything else: a constructor that crashes makes that build fail to load, with a message, and the previous build keeps running.

### Example
```cpp
uint64_t g_player;   // set by the hook, used by OnRun
HOOK("game.exe+4A2C0") { g_player = ctx.rcx; }
void OnRun(const char*) { Print("player at %p\n", (void*)g_player); }
```

### Notes
Threads of an old build end at their next `Sleep`, wait or `Print`, or are broken out of their loop after 0.3 seconds. Only one that is stuck in a call into the game or Windows goes on until that call returns.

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
