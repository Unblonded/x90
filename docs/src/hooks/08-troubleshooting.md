---
category: Troubleshooting
blurb: Every message x90 and memhook.h can print, what it means, and what to do.
---

## Build errors
keywords: compile error line c2065 c2143 c2672 c2440 lnk2019 c1083 syntax undeclared linker
summary: The output shows the compiler's message with your line number.
see: What the compiler allows, The build pipeline (F5)

### Details
Click into the editor: the line with the first error is marked. The usual ones:

```text
C2065 undeclared identifier    a typo, or a helper used without `using namespace memhook;`
C2143 missing ';'              look at the line ABOVE the one reported
C2672 no matching function     Mem / Read / Write without <type>: Mem<int>(...)
C2440 cannot convert           a pointer passed where uint64_t is expected: cast it, (uint64_t)p
C2664 cannot convert argument  a wrong argument type for Fn<...> or a Script GUI call
C2338 static assertion         Keep<T> / Read<T> with a type that isn't plain data (std::string...)
C4244 conversion, possible loss   a warning only: (int) / (float) casts silence it
LNK2019 / LNK2001 unresolved external   a library is missing (see below)
C1083 cannot open include file          a header isn't on the include path (see below)
```

x90 adds a hint to the last two:

- **Unresolved external**: add the library in *Settings > Scripts*, or write `#pragma comment(lib, "name.lib")` in the code; put your own `.lib` files in `%APPDATA%\x90\lib`.
- **Header not found**: put it in `%APPDATA%\x90\include`, or add its folder in *Settings > Scripts*.

Other messages before compiling:

```text
No C++ compiler yet                    press "Accept and set up" (built-in compiler), or install VS Build Tools
Looking for the Visual C++ compiler... the first build after starting x90 finds it (a second)
A build is already running.            wait for the current F5 to finish
The compiler produced no DLL.          cl.exe failed without a message (antivirus? disk full?)
Scripts need a 64-bit target.          the attached game is 32-bit
```

### Notes
Code written for the old `OnCall(int site, Regs* r)` API gets a hint: move each site's code into a `HOOK("address") { ... }` block and use `ctx` instead of `r`.

## HOOK line errors
keywords: hook line error address quotes literal already on line too many longer than
summary: Messages about the HOOK lines themselves, found before compiling.
see: HOOK("address"), Address expressions

### Details
```text
line N: write the address in quotes: HOOK("game.exe+1A2B30") { ... }
        the HOOK's argument isn't one plain string literal followed by )
line N: HOOK("") needs an address
line N: the HOOK address is longer than 511 characters
line N: HOOK("x") is already on line M          the same text twice
line N: at most 16 HOOKs per script             split them over tabs or table scripts
line N: can't find "x": <why>                   the address expression didn't evaluate
line N: "x" is the same address as "y"          two texts, one address
```

*Can't find* reasons come from the expression evaluator (`Unknown module 'x'`, `Cannot read pointer at ...`, `Missing ']'`, `Unknown symbol 'x'`) or from an AOB search (see [[AOB hooks (aob:module:pattern)]]).

## "HOOK on line N is not hooked"
keywords: not hooked string literal macro define variable
summary: The compiler built a HOOK that x90 couldn't see in the source text.
see: HOOK("address")

### Details
x90 reads HOOK addresses from the code before compiling it. A HOOK whose text x90 never saw (built by a macro from pieces, a string concatenation like `"game.exe+" "10"`) compiles but has no detour to run from. At load the DLL prints:

```text
[HOOK("...") on line N is not hooked: write its address as a plain string literal.]
```

Write the address directly as one string literal.

## Detour errors
keywords: already detoured overlap conflict cave relocate short branch too far function shorter loop
summary: Why x90 couldn't put a detour on an instruction, and how to pick another.
see: Detours and trampolines, HOOK("address")

### Details
A detour overwrites **5 bytes** (a `jmp rel32` to a cave within 2 GB) or, when no memory that close is free, **14 bytes** (`jmp [rip+0]` plus an 8-byte address), rounded up to whole instructions. Everything in those bytes is copied to the cave and must still work there.

```text
... already has a <kind> detour. Remove it first (Detours tab).
    another HOOK, trampoline cave or table script owns this address
"x" is inside the bytes patched by the detour at Y. Hook a different instruction.
Those bytes overlap the detour at Y (...). Remove it first, or pick an instruction outside it.
    the 5-14 bytes this detour needs run into another detour's bytes
The code at A jumps to B, inside the N bytes a detour at C would overwrite (a loop starts there).
    a loop's backward jump lands inside the bytes; the jump would land mid-detour and crash
The function at A is shorter than the N-byte jump a detour needs
    the function ends (ret/jmp) inside the bytes and real code follows
A stolen short branch can't be relocated into the cave.
    a 2-byte jcc/jmp is among the overwritten bytes; it can't reach its target from the cave
A stolen branch / RIP-relative instruction lands too far from the cave to relocate.
    the cave ended up more than 2 GB from the target of a copied instruction
Could not decode enough instructions at the entry to place an N-byte jump.
    not code (data, or the middle of an instruction): check the address
VirtualAllocEx failed (code cave could not be allocated).
```

The fix is nearly always: **hook an instruction a little earlier or later**, one whose next 5 bytes are plain instructions.

## Skip refused
keywords: skip ignored stack pointer push pop rsp moves stack
summary: "ctx.Skip() was ignored: the hooked instruction moves the stack pointer".
see: ctx.Skip()

### Details
Skipping `push`, `pop`, `sub rsp, n`, `add rsp, n`, `ret`, `leave` or anything else that writes `rsp` would leave the function's stack off by some bytes, and the next `ret` would jump to garbage. x90 checks the hooked instruction when it hooks it; at the hit it runs the instruction anyway and prints once per build:

```text
[HOOK("...") : ctx.Skip() was ignored: the hooked instruction moves the stack pointer (push, pop,
 sub/add rsp, ret, ...), and skipping it would crash the game. Hook a different instruction, or
 change registers instead. Reported once per build.]
```

Your register changes for that hit still apply.

## Return() refused
keywords: return only works first instruction mid function
summary: "ctx.Return() only works on a function's first instruction".
see: ctx.Return(), Function entry vs inside a function

### Details
Mid-function the top of the stack is not a return address, so returning would jump to garbage and crash. x90 detects this (unwind data, or a return-address check where there is none), **undoes every register change of that hit** (the value you meant to return is in rax), runs the game's code instead and prints once:

```text
[HOOK("..."): ctx.Return() only works on a function's first instruction, and this is inside a
 function, so the game's own code ran instead. Use ctx.Skip() to skip just this instruction.]
```

Hook the function's entry (right-click > *Decompile function here* shows where it starts), or use `ctx.Skip()`.

## Exceptions in your code
keywords: crash exception access violation caught null pointer abort terminate exit stack overflow overrun hang loop freeze protection
summary: Your code can't take the game down: what is caught and what you see.
see: The shield (crash protection), The game still crashes

### Details
Whatever goes wrong inside a HOOK is stopped there. The registers you changed on that hit are put back, the game's own instruction runs, and the output says what happened, once per build and kind:

```text
[HOOK("...") stopped: exception 0xC0000005 (access violation: a bad pointer). That hit's register
 changes were undone and the game ran its own code. Reported once per build.]
```

What the codes mean:

```text
0xC0000005  access violation: a bad pointer
0xC0000094  integer divide by zero
0xC0000095  integer overflow
0xC00000FD  stack overflow: endless recursion or a huge local array
0xC000001D  illegal instruction
0xC0000096  privileged instruction
0x80000002  misaligned data
0xC0000409  stack buffer overrun: writing past the end of a local array
0xC0000417  a bad argument to a C runtime function
0xE06D7363  a C++ exception nobody caught
abort() or std::terminate   (e.g. an exception thrown out of a noexcept function or a destructor)
it tried to end the game (exit / ExitProcess / TerminateProcess / ExitThread), which was refused
... with its stack too damaged to unwind (a buffer overrun?)
```

Two cut-offs switch a HOOK off until you rebuild:

```text
[HOOK("...") failed 50 times in a row, so it is switched off until you rebuild (F5).]
[HOOK("...") stopped: it ran for over 3 seconds without finishing (an endless loop?). The game
 carries on; the HOOK is switched off until you rebuild (F5).]
```

A switched-off HOOK's detour stays in place and just runs the original code.

The same guard covers `OnRun` / `OnEnable` / `OnDisable` (`[OnRun stopped: ...]`), threads you start (a failing one just ends), and your globals' constructors (`[Your code failed while the DLL was loading, in a global variable's constructor ...]`: that build isn't loaded and the previous one keeps running).

### Notes
Memory you already wrote before the failure stays written. Fix the code and F5.

## Other runtime messages
keywords: low stack skipped dropped output keep no room aob not a pattern
summary: The remaining bracketed notes and what they mean.
see: Threads and speed, Keep<T>("name"), Aob("pattern")

### Details
```text
[HOOK("...") skipped a hit: the game's thread had under 16 KB of stack left, too little to run
 it safely. Reported once per build.]
    a deep recursion in the game reached the hook; that hit ran the original code only
[N bytes of output dropped: printing faster than the window reads]
    more than 64 KB of Print() between two frames of x90: print less often
[Keep("name"): no room left, it resets on rebuild]
    256 entries or 256 KB used up in this script's Keep store
[Aob("..."): that isn't a pattern - write bytes like "48 8B 05 ?? ?? ?? ??".]
    the pattern text isn't hex bytes and wildcards
OnRun is still running from last time.
No build is loaded yet: Compile & Apply first (F5).
The injected DLL did not start inside the target.
    the DLL loaded but its worker never started: a global constructor failed, or the game
    blocks DLL loading (anti-cheat)
```

## The game still crashes
keywords: crash freeze hang game closes wrong value
summary: What x90 can't undo: wrong values handed to the game.
see: Exceptions in your code, Fn<Signature>(address)

### Details
x90 stops your code when *it* fails, but it can't tell a wrong value from a right one:

```text
writing a wrong value to a pointer field    the game crashes later, elsewhere
Fn<> with the wrong signature               the game's function gets garbage arguments
Return() with the wrong type                the caller reads garbage
setting a register to nonsense              the game's next instructions use it
a HOOK that waits (Sleep, a lock)           the game thread waits too (loops over 3 s are stopped)
writing code bytes with Write<>             the game runs whatever you wrote
```

Start with a HOOK that only Watches, confirm the registers hold what you expect, then change things one at a time.
