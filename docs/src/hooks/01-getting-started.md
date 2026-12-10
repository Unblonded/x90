---
category: Getting started
blurb: What C++ hooks are, how a build gets into the game, and your first working hook.
---

## How C++ hooks work
keywords: overview intro dll inject compile cl.exe hot swap pipeline
summary: Your C++ runs inside the game, at the instructions you choose.
see: The build pipeline (F5), Your first hook, What happens at a hooked instruction

### Details
A C++ hook is ordinary C++ that runs **inside the game's process**, at the exact instructions you pick. You write:

```cpp
#include "memhook.h"
using namespace memhook;

HOOK("game.exe+1A2B30") {          // this instruction...
    Mem<int>(ctx.rbx + 0x18) = 100; // ...runs this first, every time
}
```

When you press **Compile & Apply (F5)**, x90:

1. reads every `HOOK("...")` out of the source text and works out its address;
2. puts a *detour* on each one: the first bytes of the instruction become a jump to a small code cave;
3. compiles your file with the Visual C++ compiler (`cl.exe`) into a DLL;
4. injects that DLL into the game, which builds one register-saving *thunk* per HOOK and points each cave at it.

From then on, every time **any** game thread reaches a hooked instruction it runs your block first, with the CPU registers in `ctx`. When the block returns the registers (changed or not) are loaded back and the game carries on: it runs the instruction, skips it (`ctx.Skip()`), or returns from the function (`ctx.Return()`).

Because the DLL lives in the game, game memory is your memory. `Mem<int>(address)` is a plain memory access, not a cross-process read, and `Fn<...>(address)` calls the game's own functions directly.

### Hot swap
Pressing F5 again builds a *new* DLL and switches every hook to it while the game runs: the detours stay where they are and only the target in each cave changes, in one atomic 8-byte write. Nothing is unhooked in between, so no hit is missed. A HOOK you delete from the code is unhooked and its original bytes are put back (x90 waits until no thread is inside those bytes).

Each build has its own globals. Use [[Keep<T>("name")]] for values that must survive a rebuild.

### What you need
- A C++ compiler. Either one works:
  - **Visual C++**, from Visual Studio or the free **Build Tools** with the *Desktop development with C++* workload. x90 finds `cl.exe` with `vswhere`, and you don't need to restart x90 after installing. When it's installed, x90 always uses it.
  - **x90's built-in compiler** (clang-cl and lld-link). Press *Accept and set up* once: it downloads the compiler from x90's GitHub and Microsoft's C++ runtime and Windows SDK from Microsoft (about 315 MB, kept in `%APPDATA%\x90\toolchain`). It doesn't install anything or need admin rights.
- A **64-bit** game. C++ hooks are not available for 32-bit (WOW64) processes.

### Where the DLL goes
Every build goes to `%APPDATA%\x90\builds\<name>`, named after the script's tab (or its cheat-table entry). The last good build is kept there as `<name>.dll`, so you can use it outside x90 too, for example to inject it with another tool. Loaded that way, the DLL installs its HOOKs by itself (x90 builds in each one's module, offset and original bytes), then runs `OnEnable()` and `main` / `OnRun` once. `Print` output goes to the debugger (DebugView) and to `<name>.log` beside the DLL. The HOOKs only go in if the game's code there is the same as when you built it: rebuild after a game update. Script GUI controls keep their starting values, since there's no x90 to show them. The output shows its full path after each build, and the *DLL* button opens the folder with it selected. The numbered `user_N.dll` files beside it are the builds x90 hot-swaps between; they're cleaned up once no game has them loaded.

### Example
```cpp
#include "memhook.h"
using namespace memhook;

// sub dword ptr [rbx+0x18], eax   - the game subtracting damage from hp
HOOK("game.exe+1A2B30") {
    Watch("hp", Mem<int>(ctx.rbx + 0x18));
    Watch("damage", (int)ctx.rax);
}
```

### Notes
The code is saved automatically to `%APPDATA%\x90\hooks.cpp` (extra tabs as `hooks-N.cpp`) and comes back the next time you open x90.

## Your first hook
keywords: start tutorial steps find instruction right click beginner walkthrough
summary: From a value in memory to code that changes it, step by step.
see: How C++ hooks work, ctx.Skip(), Watch(name, value), Stop a value from changing

### Details
1. **Find the value.** Use the Scanner to find something you can change in the game (health, gold, ammo) and add it to the address list.

2. **Find the code that changes it.** Right-click it > *Find out what writes to this address*, then make it change in the game. The trace lists every instruction that wrote it, for example `sub dword ptr [rbx+0x18], eax`.

3. **Hook that instruction.** Right-click it > *Detour this function* > *Hook with C++ here*. The Scripts window opens with a `HOOK(...)` for it, already watching the registers and the memory the instruction uses.

4. **Apply.** Press **F5**. The HOOK's row turns green and its hit counter climbs each time the game runs the instruction. The Watch table shows the values live.

5. **Change it.** Add `ctx.Skip();` to stop the instruction (the value no longer goes down), or change the memory or registers it uses, and press F5 again. The new build replaces the old one without unhooking.

### Example
```cpp
// sub dword ptr [rbx+0x18], eax   (eax = the damage)
HOOK("game.exe+1A2B30") {
    Watch("damage", (int)ctx.rax);
    ctx.Skip();   // the subtraction never happens: no damage
}
```

### Tip
Start with a HOOK that only **watches**. Once the Watch table shows the values you expect (the right object, the right amount), change one thing at a time.

## Function entry vs inside a function
keywords: first instruction mid function entry point where to hook prologue
summary: Where you hook decides what ctx means.
see: ctx.Arg<T>(i), ctx.Return(), ctx.Skip(), Calling convention (Windows x64)

### Details
**At a function's first instruction** the call has just happened:

- the arguments are still where the caller put them: `rcx`, `rdx`, `r8`, `r9` (or `xmm0`-`xmm3` for float/double), the rest on the stack;
- `[rsp]` is the return address;
- `ctx.Arg<T>(i)` reads argument *i* and `ctx.Return(v)` makes the function return *v* without running it.

Right-clicking a function's start and choosing *Hook with C++ here* writes a template with the arguments and the fields they point at already filled in.

**Inside a function** the registers hold whatever the code was working on at that moment, so read the instruction you hooked:

```text
add dword ptr [rcx], 0x19      the value is Mem<int>(ctx.rcx), the amount is 0x19
mov [rbx+0x18], eax            the new value is (int)ctx.rax, it goes to ctx.rbx + 0x18
movss xmm0, [rax+0x20]         the float is Mem<float>(ctx.rax + 0x20)
```

`ctx.Skip()` works anywhere. `ctx.Return()` only works at the first instruction: in the middle of a function `[rsp]` is not a return address, so x90 refuses the Return, runs the game's own code instead and says so once in the output.

How x90 tells the two apart: it looks the address up in the game's unwind table (`RtlLookupFunctionEntry`). If the address is the start of a function it is an entry; if it is inside one it is not. Code without unwind data (hand-written asm, some packers) falls back to checking whether `[rsp]` looks like a return address (it is executable and comes right after a `call`).

### Example
```cpp
// At the entry of  int AddGold(Player* p, int amount)
HOOK("game.exe+55A0") {
    uint64_t p = ctx.Arg<uint64_t>(0);
    int amount = ctx.Arg<int>(1);
    ctx.rdx = (uint32_t)(amount * 10);   // ten times the gold
}
```

### Notes
The template's argument types are a guess from how the function uses its registers (a register used with `movss` is a float, one used as `[rcx+...]` a pointer). Check them in the Watch table before relying on them.

## Address expressions
keywords: address expression module offset pointer path brackets hex decimal threadstack syntax
summary: Every way to write the address in HOOK("..."), Original() and the address boxes.
see: HOOK("address"), AOB hooks (aob:module:pattern), Ptr(base, offsets...)

### Details
A HOOK address is an x90 *address expression*, the same syntax as every address box in x90:

```text
game.exe+1A2B30              a module's base plus a hex offset (survives restarts and ASLR)
"my game.exe"+1A2B30         module names with spaces or dashes go in quotes
[game.exe+5F00]              the 8-byte pointer stored at game.exe+5F00
[[game.exe+5F00]+10]+8       a pointer path: read, add, read, add
7FF6A1230000                 a raw hex address (only valid for this run of the game)
game.exe+#1024               # makes a number decimal (game.exe+0x400)
game.exe+10*4                * multiplies (before + and -)
(game.exe+100)-8             parentheses group
THREADSTACK0-128             the top of thread 0's stack (pointer-scan bases)
```

Numbers are **hex** unless they start with `#`; a `0x` prefix is accepted too. Module names are matched case-insensitively against the game's loaded modules. Whitespace is ignored.

For a HOOK the expression is evaluated **once, when you press F5**. A pointer path is followed at that moment; if the pointer changes later the HOOK stays on the old address. That is what you want for code (code doesn't move), so most HOOKs are `module+offset` or an [[AOB hooks (aob:module:pattern)|AOB pattern]].

### Example
```cpp
HOOK("game.exe+1A2B30") { }              // the usual form
HOOK("\"unity player.dll\"+4410") { }   // quotes inside a C++ string are escaped
HOOK("aob:game.exe:29 43 18 | 8B 43 18") { }
```

### Notes
The text is also the HOOK's name: [[Original("address")]] takes exactly the same text, and the error messages quote it. Two HOOKs can't share the same text or resolve to the same address.

## Keys and buttons
keywords: shortcuts f5 f6 f1 ctrl+s insert new highlight tabs window
summary: What everything in the Scripts window does.
see: The build pipeline (F5), main(argc, argv)

### Details
```text
F5 or Ctrl+S   Compile & Apply: hook every HOOK, build, inject, hot-swap
F6             Run: call main once, with the params box as argv
F1             this guide
Insert HOOK    add a HOOK for the address typed next to it (Enter works too)
New            replace the code with the starter example
Guide          this guide
```

Syntax colouring can be turned off in Settings > Scripts (Colour script source).

Under the toolbar there is one row per HOOK in the code:

```text
green    hooked and live; the number is its hit count
orange   edited, or not applied yet: press F5
red      its address can't be resolved (hover for why)
```

The **Watch** table appears as soon as your code calls `Watch()`. Right-click a row to copy the value or, for a pointer, open it in the address tools.

The **output** pane shows the compiler's messages, everything you `Print()`, and x90's own bracketed notes such as `[HOOK("...") stopped: ...]`.

**Tabs**: each tab is its own script with its own DLL, HOOKs, Watch table and Keep store. Two tabs can't hook the same instruction.

### Notes
The source is saved as you type, to `%APPDATA%\x90\hooks.cpp` (and `hooks-N.cpp` for more tabs).

## The build pipeline (F5)
keywords: build compile apply inject steps cl.exe link dll pipeline what happens f5
summary: Exactly what Compile & Apply does, in order, and where it can stop.
see: How C++ hooks work, Build errors, What the compiler allows, Detours and trampolines

### Details
1. **Parse.** x90 scans the source text (skipping comments and other strings) for `HOOK("...")`. Each must be a plain string literal followed by `)`. At most 16 per script, no duplicates, each under 512 characters.
2. **Resolve.** Each address expression is evaluated; `aob:` patterns are searched for (and must match exactly once).
3. **Hook.** Each address that isn't hooked yet gets a detour: a code cave near it holding a 16-byte dispatch jump, the instructions the detour displaced (relocated), and a jump back. Until the new DLL is ready the dispatch points straight at those displaced instructions, so the game runs normally.
4. **Compile.** The source is written next to fresh copies of `memhook.h` and `cpphook_ipc.h` and built with
   `cl /nologo /LD /std:c++20 /EHsc /O1 /MT /W3 /I. /DMEMHOOK_CHANNEL=n user_N.cpp /link /INCREMENTAL:NO ... /ENTRY:memhook_Entry`.
5. **Inject.** The DLL is loaded into the game. Its entry point starts the C runtime under the crash guard, then a worker thread opens the shared block, matches each published site to the HOOK with the same text, and builds one thunk per HOOK.
6. **Switch.** x90 writes each thunk's address into its cave's dispatch slot. From the next hit on, the new build runs. The previous build sees that a newer one has claimed the block and retires.

If a step fails, nothing from this build is applied: HOOKs that were hooked by this F5 only are unhooked again, and the previous build (if any) keeps running.

### Notes
A build with no HOOKs is fine: it still runs `main`, and its `Watch`/GUI work.
