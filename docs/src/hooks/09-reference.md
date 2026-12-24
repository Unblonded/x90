---
category: Reference
blurb: Types, the calling convention, every limit, and what the compiler gives you.
---

## Types
keywords: types int float double uint8_t int64_t bool size dword qword byte word signed unsigned
summary: Which C++ type matches what the instruction works on.
see: Mem<T>(address), movzx, movsx

### Details
```text
byte ptr    1 byte   uint8_t, int8_t, bool, char
word ptr    2 bytes  int16_t, uint16_t, wchar_t
dword ptr   4 bytes  int, uint32_t, float
qword ptr   8 bytes  int64_t, uint64_t, double, pointers
xmmword     16 bytes four floats / two doubles (a Vec4, a quaternion)
```

The instruction tells you int or float:

```text
mov / add / sub / cmp / inc on a dword      int
movss / addss / mulss / comiss              float
movsd / addsd / mulsd / comisd              double
cvtsi2ss / cvtsi2sd                         int converted to float / double
cvttss2si                                   float truncated to int
```

And signed or unsigned:

```text
jl jg jle jge, imul, idiv, sar, movsx, cdq    signed (int)
jb ja jbe jae, mul, div, shr, movzx           unsigned
```

## Calling convention (Windows x64)
keywords: abi arguments registers volatile nonvolatile shadow space home rcx rdx r8 r9 callee saved
summary: Where arguments and results are, and which registers survive a call.
see: ctx.Arg<T>(i), Fn<Signature>(address), Calling conventions (x64 Windows)

### Details
```text
argument 0   rcx  or xmm0 (float/double)
argument 1   rdx  or xmm1
argument 2   r8   or xmm2
argument 3   r9   or xmm3
argument 4+  on the stack: [rsp+0x28], [rsp+0x30] ... at the function's entry
result       rax  or xmm0
```

The caller reserves 32 bytes of *home* (shadow) space just above the return address, `[rsp+8]` to `[rsp+0x20]` at the entry, where the callee may spill rcx/rdx/r8/r9.

```text
volatile (a call may destroy)      rax rcx rdx r8 r9 r10 r11, xmm0-xmm5
nonvolatile (a call preserves)     rbx rbp rsi rdi rsp r12-r15, xmm6-xmm15
```

That's why compilers copy an argument into rbx, rsi or rdi early on: `[rbx+0x18]` later in a function is often a field of argument 0.

`rsp` is 16-byte aligned **before** a `call`, so at a function's first instruction `rsp` ends in 8.

### Notes
Variadic functions (`printf`-style) pass floats in both the xmm and the integer register. Structs of 1, 2, 4 or 8 bytes travel in a register; anything else as a pointer to a copy.

## Limits
keywords: limits maximum count length size
summary: Every fixed size to know about.
see: Keep<T>("name"), Script GUI overview, HOOK("address")

### Details
```text
HOOKs per script                   16
HOOK address text                  511 characters
Watch() names                      32 per build, 31 characters each
One Print()                        2047 characters
Output between two x90 frames      64 KB (more is dropped, with a note)
OnRun params                       4095 characters
Script GUI controls                192 per script
GUI label                          47 characters
Combo items text                   127 characters in total
Keep<T> entries                    256 per script, 256 KB in total
Keep<T> name                       47 characters
Keep<T> one value                  64 KB
Aob / AobAll pattern               512 bytes
AobAll default limit               1000 matches
A HOOK's run time                  3 seconds, then it is stopped and switched off
Failures in a row                  50, then the HOOK is switched off
Stack needed at a hit              16 KB, else that hit is skipped
Targets                            64-bit processes only
```

## What the compiler allows
keywords: c++20 std library include headers windows.h compiler flags pragma lib
summary: Normal C++20 with the standard library and windows.h.
see: Build errors, The build pipeline (F5)

### Details
Your file is compiled as:

```text
cl /nologo /LD /std:c++20 /EHsc /O1 /MT /W3 /I. /I"%APPDATA%\x90\include" [your include dirs]
   /DMEMHOOK_CHANNEL=n user_N.cpp /Fe:user_N.dll
   /link /INCREMENTAL:NO /LIBPATH:"%APPDATA%\x90\lib" [your lib dirs]
   user32 gdi32 advapi32 shell32 ole32 oleaut32 uuid winmm ws2_32 psapi shlwapi version .lib
   [your libs] /ENTRY:memhook_Entry
```

- `/MT` links the C and C++ runtime statically, so the DLL loads in any game without the VC++ redistributable.
- `/W3` can be switched to `/W0` (no warnings) in *Settings > Scripts*.
- memhook.h already includes `windows.h`, `<cstdint>`, `<cstdio>`, `<cstring>`, `<cstdlib>`, `<vector>`, `<algorithm>`, `<exception>`, `<type_traits>`, `<source_location>` and `<intrin.h>`. `#include` anything else you need: `<atomic>`, `<cmath>`, `<array>`, `<string>`, `<map>`, `<unordered_map>`, `<mutex>`, `<thread>`, `<chrono>`.
- `#pragma comment(lib, "name.lib")` links a library.
- Everything in memhook.h is in `namespace memhook`: keep the `using namespace memhook;` line.

### Example
```cpp
#include <cmath>
HOOK("game.exe+3C10") {
    float y = Mem<float>(ctx.rcx + 0x84);
    Watch("height", std::floor(y));
}
```

### Notes
`/EHsc` means C++ exceptions work (`try`/`catch`); an exception that escapes your HOOK is caught by x90's guard and reported.

## memhook.h at a glance
keywords: api summary cheat sheet all functions list header reference
summary: Every name memhook.h gives you, on one page.
see: HOOK("address"), Mem<T>(address), Script GUI overview

### Details
```text
HOOK("addr") { ... }               run code before an instruction; ctx = the registers
ctx.rax..r15, rsp(ro), rflags      general registers and flags
ctx.xmm[n].f / .d / .fs / .ds      SSE registers
ctx.Skip()                         don't run the hooked instruction
ctx.Return() / Return(v)           return from the function (first instruction only)
ctx.Arg<T>(i)                      argument i (first instruction only)

Mem<T>(a)                          memory as a variable: = += -= ++ ...
Read<T>(a) / Write<T>(a, v)        safe read / write (0 / false when bad)
Ptr(base, o1, o2, ...)             follow a pointer chain
Module("name")                     a module's base (0 if not loaded)
Aob(pat, mod) / AobAll(...)        byte-pattern search
Rel32(a)                           a + 4 + [int32 at a]
Fn<Sig>(a)(args...)                call a game function
Original("hook text")              the hooked function's trampoline

Print(fmt, ...)                    text in the output pane
Watch(name, v)                     a live value in the Watch table
Keep<T>(name, init)                a variable that survives rebuilds

Checkbox / SliderInt / SliderFloat / InputInt / InputFloat / Combo / ColorEdit
Button / Text / Header / Separator Script GUI controls

int main(int argc, char** argv)    F6 (or the older void OnRun(const char* args))
void OnEnable() / OnDisable()      cheat-table scripts switched on / off, script DLLs loaded / unloaded
```
