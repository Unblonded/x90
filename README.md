# x90

[![Build](https://github.com/Unblonded/x90/actions/workflows/build.yml/badge.svg)](https://github.com/Unblonded/x90/actions/workflows/build.yml)

A process memory browser / scanner / editor for Windows, built with C++20, Dear ImGui (docking branch) and DirectX 11.

![x90 attached to the practice target: a value scan and the memory view's disassembly](docs/overview.png)

![A C++ hook made from right-click > Hook with C++ here: the function's arguments, its tidied decompile, and code completion](docs/cpp-hooks.png)

**Download:** the latest build of `main` is always on the [Nightly release](https://github.com/Unblonded/x90/releases/tag/nightly); tagged versions are under [Releases](https://github.com/Unblonded/x90/releases).

**Requirements:** Windows 10/11 x64. x90 is a single exe with nothing to install: no DLLs beside it and no Visual C++ Redistributable.

Only for C++ hooks and C++ cheat-table entries: [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) with the "Desktop development with C++" workload. x90 shows this link itself when it can't find the compiler.

## Build

Open `x90.sln` in Visual Studio 2026 (toolset v145, Windows 10/11 SDK) and build **Release | x64**.
The exe lands in `bin\Release\x90.exe`. Run it as administrator to attach to elevated processes.

Command line alternative (Developer PowerShell):

```
msbuild x90.sln /p:Configuration=Release /p:Platform=x64 /m
```

Dear ImGui v1.91.9-docking is vendored in `third_party/imgui`, and Zydis v4.1.1 (with Zycore) in `third_party/zydis`.
Network code uses [netc++](https://github.com/Unblonded/netcpp) v1.0.0, vendored in `third_party/netcpp` and compiled into x90.
Its libcurl 8.11.1 (Schannel TLS) is linked statically, so x90 stays a single .exe. The prebuilt `libcurl.lib` files are
committed; `third_party/netcpp/build_libcurl.ps1` rebuilds them.

## Features

- **Process picker** – sortable/filterable list with architecture, hides inaccessible processes; suspend/resume.
- **Value scanner** (multi-threaded) – Int8..UInt64, Float, Double, ASCII/UTF-16 strings, byte arrays with `??` wildcards.
  First scans: exact, not equal, bigger, smaller, between, unknown initial value (memory snapshot).
  Next scans: changed, unchanged, increased, decreased, increased by, decreased by, plus all the above. Undo last scan.
  Filters: writable / executable, image / private / mapped memory, address range, fast-scan alignment.
- **Scan results** – virtualised list for millions of hits, live values (red when changed), static addresses shown as
  `module+offset`, multi-select, bulk value change.
- **Memory view** – hex + ASCII editor with live refresh, red flash on changed bytes, selection, in-place editing,
  pointer following, back/forward history, fill/NOP, copy as hex or C array, and a data inspector (all integer widths,
  float, double, pointer, strings, binary) whose fields are editable.
- **Address list** – descriptions, address expressions with pointer chains, any value type, freeze, hex display,
  save/load (`.mtbl`).
- **Find out what writes / accesses an address** – right-click an address list entry (or bytes in the memory view).
  Attaches as a debugger and sets a hardware breakpoint (DR0–DR3, so up to 4 at once) on every thread. Each instruction
  that touches the address is listed with a hit count, Zydis disassembly, and the registers at that moment. You can NOP
  an instruction out and restore it later. Closing the last window detaches without stopping the target.
- **Pointer scan** – finds static `module+offset -> ... -> address` paths to a value: every path within the max
  depth / max offset (negative offsets optional), shortest first, from module images and optionally thread stacks
  (`THREADSTACK0-1A8`), multithreaded and cancellable, each one re-checked against the live game. *Ends with* (like
  Cheat Engine's "pointers must end with specific offsets") takes the offsets a path must end with, e.g. `8, ?, 18`
  (the last one from "find what writes"); each given offset prunes a whole level of the search, and rescans apply it
  too. After the game restarts, *Keep still-valid* keeps only the paths that
  still reach it, by its new address or just by the value it holds now (no need to find the address again).
  *Pointer maps* (like Cheat Engine's pointermaps): *Save map* stores every pointer in the game plus the value's
  address in a `.x90pm` file; save one per run of the game, add them, and a scan keeps only the paths that also
  lead to the value in every map (checked link by link while collecting, so junk branches are cut early).
  Results sort by any column, Value included. Paths save to / load from `.x90p` files, so they survive closing x90 too. `tests\build_pointerscan_test.ps1` checks it
  against TestTarget (and an independent brute-force search).
- **Cheat tables** – x90 remembers the table you used with each game and opens it again when you attach (a setting).
  When a game update breaks an `aobscan` signature, the signature check finds the closest code now and offers to
  write a fresh signature into the script, one at a time or all the clear-cut ones at once.
- **Memory regions** & **Modules** – full VirtualQueryEx map with protection highlighting, filters, jump, dump to file,
  "scan only this region/module".
- **Decompile & patch** – *Decompile function here* (memory view, address list, or a trace window button) opens the
  Decompile window on the whole function (bounds from the x64 exception table).
  - **Pseudo-C** – registers become locals, flags come from the last compare, and control flow is recovered into
    `if` / `else` / `while` / `do-while` where the shape allows, falling back to `goto` only when it can't be
    proven structurable. Dead arguments, casts and a trailing `return` are trimmed. It is still a lifter, not a
    full decompiler: no type recovery, calls aren't analysed, and `/* asm */` marks anything not modelled.
  - **Disassembly** – pick an instruction and change its immediate (decimal `28` or hex `0x1C`), NOP it out, or
    overwrite it with raw bytes. Edits are re-encoded with Zydis and verified before they are written, and never
    grow the instruction.
  - **Patches** – every change is tracked here with the original bytes kept, so each can be toggled off/on or
    removed, individually or all at once. Patches live only in the target's memory.
- **C++ hooks** – write C++ that runs inside the target at any instruction, recompiled live (Tools → Scripts,
  or right-click an instruction → *Detour this function* → *Hook with C++ here*). At a function's first
  instruction the new HOOK comes pre-filled from the function: its arguments, the fields they point at, its
  return type, and the function itself decompiled and tidied as comments to copy from (Settings → Scripts picks
  this, the older arguments-and-watches version, a basic example or an empty HOOK). Each hooked function gets its
  own tab, so hooks build and run independently. The editor has line numbers, completion (C++ words, `ctx.`
  members, module names, names in your code), bracket matching, and hovering a `HOOK("...")` line shows the
  instructions there. `Keep<T>("name")` gives a variable that keeps its value across rebuilds.
  x90 compiles your code with the Visual C++ toolchain,
  hooks every address it names, injects it, and hot-swaps it on each rebuild:

  ```cpp
  HOOK("game.exe+1A2B30") {        // the game runs `add dword ptr [rax], 0x19` here
      Mem<int>(ctx.rax) -= 20;     // subtract 20 instead...
      ctx.Skip();                  // ...and don't run the original add
  }
  ```

  `ctx` holds the registers (`ctx.rax`…`ctx.r15`, `ctx.xmm[0].f`); `ctx.Skip()` leaves out just the hooked
  instruction, `ctx.Return(v)` returns from a function at its first instruction. `Mem<T>(addr)` reads and writes
  game memory like a variable, `Ptr(base, 0x10, 0x8)` follows pointer chains, `Print` / `Watch` show output and
  live values, and `OnRun(args)` runs on demand from the window. The window's *Guide* (F1) documents every
  call with examples you can insert, recipes, and what each error means. 64-bit targets.

## Practice target

The solution also builds `bin\Release\TestTarget.exe`, a console "game" to practise on. Start it, then attach to it
from x90 (Ctrl+O). Press **A** in TestTarget to reveal the answers.

1. **Exact value** – scan Int32 `100` (Health), press **D** in the target, Next Scan `93`. One green
   `TestTarget.exe+...` result remains. Double-click it, then tick *Freeze* and press **D** again: health no longer drops.
2. **Unknown initial value** – First Scan *Unknown initial value*, press **P** (poison), Next Scan *Decreased value*
   a few times.
3. **Float / Double** – Speed is a Float (`1.5`, change with **+/-**); Pos X/Y are Doubles that change constantly
   (try *Changed value*).
4. **Strings** – scan String `Hero` or UTF-16 `Knight`; edit them in the memory view.
5. **Byte pattern** – Array of Bytes `DE AD BE EF ?? 37 C0 DE` finds the player object.
6. **Pointer chain** – Ammo lives in a heap object. Find it, then press **M**: the object moves and the old address
   goes stale. Add `[TestTarget.exe+<pointer offset>]+24` to the address list (the offset is shown with **A**);
   it keeps working after every **M**.
7. **What writes to this address** – right-click Health in the address list → *Find out what writes to this
   address*, then press **D** and **H** in the target. Select the `sub` instruction and click *Replace with NOPs*:
   **D** no longer does damage.

## Address expressions

```
7FF6A0001000            hex number
game.exe+1F0            module base + offset
"My Game.exe"+10        quoted module name
[[game.exe+1F0]+18]+4   pointer chain ([ ] dereferences)
base+#100               decimal literal
```
