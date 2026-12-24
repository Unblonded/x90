---
category: Safety and lifetime
blurb: How x90 keeps your code from crashing the game, and what happens when you rebuild, detach or close x90.
---

## The shield (crash protection)
keywords: shield guard crash protection seh veh exception handler watchdog abort exit
summary: Every way your code can fail is caught and turned into a message, with the game left running.
see: Exceptions in your code, Threads and speed

### Details
Your code always runs inside a *guard*. A failure anywhere inside it lands back at the guard, which reports it and lets the game carry on. The pieces:

```text
__try / __except                ordinary exceptions (bad pointers, divide by zero, C++ throws),
                                unwound the normal way so destructors run
a vectored exception handler    the rare exception whose stack is too wrecked to unwind
                                (a buffer overrun over the return addresses): jumps straight
                                back to the guard's saved registers
rerouted imports                this DLL's calls to ExitProcess, TerminateProcess, ExitThread,
                                FreeLibrary, SetUnhandledExceptionFilter, RaiseFailFastException
                                ... are redirected (only for your DLL, not the game's)
C runtime handlers              abort, std::terminate, invalid-parameter and pure-virtual-call
                                handlers, and the /GS stack-cookie failure, all land in the guard
a watchdog thread               stops a HOOK that has run for 3 s (an endless loop on a game
                                thread) and switches it off
a stack check                   a hit with under 16 KB of stack left is skipped
```

What a failed **HOOK hit** does: every register change you made in that hit is undone (the context is restored from a copy taken before your code ran), the hooked instruction runs as if there were no hook, and the output gets one message per HOOK and kind of failure per build. After **50 failures in a row** the HOOK is switched off until you rebuild; one successful hit resets the count.

The same guard wraps `OnRun`, `OnEnable`, `OnDisable`, threads you start (`CreateThread`, `_beginthreadex`, `std::thread`: a failing thread just ends), and the DLL's start-up (your globals' constructors) and shut-down.

### Notes
The guard protects the game from *your code failing*. It can't protect it from your code *succeeding* at something wrong: see [[The game still crashes]].

## Script lifetime and headless mode
keywords: headless close x90 keep running detach reconnect adopt reattach lifetime unload
summary: Scripts keep running in the game when x90 closes; attaching again picks them back up.
see: Unloading a DLL, Cheat-table C++ scripts, Globals and hot swap

### Details
A loaded script lives **in the game**, not in x90:

```text
F5 again             the new build takes over; the old one's main and threads end, and its DLL
                     stays loaded, idle
delete a HOOK + F5   that detour is removed and the original bytes are restored
switch a table       OnDisable runs, then its HOOKs are removed
  script off
File > Detach        every table script is switched off and every script stops: x90 leaves
                     the game as it found it (apart from memory your code wrote)
close x90            scripts KEEP RUNNING: HOOKs, threads, Watch values, the in-game menu
attach again         x90 reconnects: "Reconnected to N C++ script(s) still running in the
                     game". Their detours become x90's again (only those whose jump is still
                     in place), so F5 reuses them and Detach removes them
game exits           everything goes with it
```

Running headless is the point of the in-game menu: set your cheats up, close x90, and keep toggling them with the menu key.

### Notes
A script that kept running across an x90 restart still has its Keep store and GUI values. Its *source* comes back from `%APPDATA%\x90\hooks.cpp` (or the table file); press F5 to rebuild it with your current code.

## Unloading a DLL
keywords: unload eject freelibrary x90_unload crash unloaded dll injection threads self unload
summary: What happens when a DLL leaves the game, and how to make your own unload safely.
see: Script lifetime and headless mode, OnEnable() / OnDisable()

### Details
Windows only removes a DLL's code. A thread still running in it, or a jump that still leads there, crashes the game on the next instruction (Event Viewer then shows `name.dll_unloaded`). So everything has to be out of the DLL first.

**Script DLLs** (`<name>.dll` from the builds folder, x90 master projects) take care of it, whoever unloads them:

```text
OnDisable            runs first, if OnEnable did
HOOKs                stop running; the game's original bytes go back
main and threads     end at their next Sleep, wait or Print; a loop without one is broken into
game threads         still in a HOOK are waited for, or got out of it if they loop or sleep
in-game menu         closes
```

If a HOOK is in a call that doesn't return (a message box, say), x90 says so and the DLL stays loaded: try again once it has.

**Other DLLs** are checked from outside. Hooks they left in the game's code are put back from the game's files, and threads passing through are waited for. A DLL with threads of its own that are still running can't go, and x90 tells you instead of crashing the game. *Unload anyway* ends those threads and frees it, at your own risk.

A DLL that unloads itself (on a key, say) shows as unloaded in the list within a second.

### Making your own DLL unload
Export `x90_unload`. x90 calls it on a thread of its own before it frees the DLL:

```cpp
// return 1: cleaned up, free me     2: I free myself     0: not now
extern "C" __declspec(dllexport) DWORD WINAPI x90_unload(LPVOID) {
    g_running = false;                            // tell your thread to stop...
    WaitForSingleObject(g_thread, 5000);          // ...and wait until it has
    RemoveHooks();
    return 1;
}
```

If the DLL already unloads itself, with a loop that ends in `FreeLibraryAndExitThread`, one line is enough:

```cpp
extern "C" __declspec(dllexport) DWORD WINAPI x90_unload(LPVOID) { g_unload = true; return 2; }
```

### Notes
Don't wait for a thread in `DllMain`: threads can't finish while it runs. Manual-mapped DLLs can't be unloaded, because Windows doesn't know about them.

## What x90 changes in the game
keywords: footprint changes memory caves dll injected modules detectable
summary: Exactly what a C++ hook leaves in the game's process.
see: Detours and trampolines, The build pipeline (F5)

### Details
```text
5 or 14 bytes per HOOK      the hooked instruction(s), overwritten with a jmp (NOP-padded)
one code cave per HOOK      allocated near the code: dispatch + displaced instructions + jump back
one thunk per HOOK          executable memory your DLL allocates
user_N.dll per build        loaded with LoadLibrary from x90's build folder (visible in the
                            module list); old builds stay loaded until the game exits
one shared-memory block     per script: sites, output, Watch, GUI (Local\ named mapping)
one Keep store              per script, created on first Keep()
your threads                the DLL's worker thread (one per live build), the watchdog, yours
overlay_agent.dll           only if you show the menu in the game
```

Nothing is written to the game's files.

### Notes
Anti-cheat software may detect any of this. Only use C++ hooks on games where that is acceptable (single-player, offline, your own builds).
