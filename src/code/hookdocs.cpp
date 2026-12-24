#include "code/hookdocs.h"

namespace
{
std::vector<std::string> g_categories = {
    "Getting started", "HOOK and ctx", "Memory", "Output", "Calling game code", "Entry points and state",
    "Recipes", "Troubleshooting", "Reference",
};

void Add(std::vector<HookDoc>& v, const char* cat, const char* title, const char* keywords, const char* syntax,
         const char* summary, const char* details, const char* example, const char* notes)
{
    v.push_back({ title, cat, keywords, syntax, summary, details, example, notes });
}

std::vector<HookDoc> Build()
{
    std::vector<HookDoc> v;
    v.reserve(64);

    // ---------------------------------------------------------------- Getting started
    const char* G = "Getting started";
    Add(v, G, "How C++ hooks work", "overview intro dll inject compile cl.exe hot swap", "",
        "Your C++ runs inside the game, at the instructions you choose.",
        "When you press Compile & Apply (F5), x90 finds every HOOK(\"address\") in your code, puts a detour "
        "(a jump) on each of those instructions, compiles the code with the Visual C++ compiler into a DLL and "
        "injects it into the game. From then on, every time any game thread reaches a hooked instruction it "
        "jumps into your HOOK first, with the CPU registers in `ctx`. When your code returns, the registers "
        "(possibly changed) are loaded back and the game carries on.\n\n"
        "Because the DLL lives in the game's process, game memory is your memory: Mem<int>(address) reads and "
        "writes it directly, and Fn<...>(address) calls the game's own functions.\n\n"
        "Pressing F5 again builds a new DLL and switches every hook over to it without unhooking anything "
        "in between (hot swap). A HOOK you delete from the code is unhooked and its original bytes restored.",
        "HOOK(\"game.exe+1A2B30\") {\n"
        "    Watch(\"hp\", Mem<int>(ctx.rbx + 0x18));\n"
        "}\n",
        "The compiler is Visual C++ when Visual Studio or its Build Tools are installed; without them x90 uses its "
        "own (clang, built in) after a one-time download of Microsoft's C++ runtime and Windows SDK. "
        "Hooks work in 64-bit games only.");
    Add(v, G, "Your first hook", "start tutorial steps find instruction right click", "",
        "From a value in memory to code that changes it, step by step.",
        "1. Find the value with the Scanner (health, gold, ammo) and add it to the address list.\n\n"
        "2. Right-click it > Find out what writes to this address, then make it change in the game. The trace "
        "lists the instructions that wrote it, such as  sub dword ptr [rbx+0x18], eax.\n\n"
        "3. Right-click that instruction > Detour this function > Hook with C++ here. The Scripts window "
        "opens with a HOOK for it, already watching the value it changes.\n\n"
        "4. Press F5. The hook's dot turns green and its hit count rises as the game runs the instruction. The "
        "Watch table shows the value live.\n\n"
        "5. Change it: add ctx.Skip(); to stop the instruction (the value no longer goes down), or edit the "
        "memory or registers it uses, then F5 again.",
        "// sub dword ptr [rbx+0x18], eax   (the game taking damage)\n"
        "HOOK(\"game.exe+1A2B30\") {\n"
        "    Watch(\"damage\", (int)ctx.rax);\n"
        "    ctx.Skip();   // no damage\n"
        "}\n",
        "");
    Add(v, G, "Function entry vs inside a function", "first instruction mid function entry point where to hook", "",
        "Where you hook decides what ctx means.",
        "At a function's FIRST instruction the arguments are still in their registers (rcx, rdx, r8, r9, "
        "xmm0-3) and [rsp] is the return address. There ctx.Arg<T>(i) reads argument i and ctx.Return(v) makes "
        "the function return v without running it. Right-clicking a function start and choosing Hook with C++ "
        "here writes a template with the arguments and the fields they point at already filled in.\n\n"
        "INSIDE a function the registers hold whatever the code was working with at that point. Hook the exact "
        "instruction that touches your value and read its operands: for  add dword ptr [rcx], 0x19  the value is "
        "Mem<int>(ctx.rcx). ctx.Skip() works anywhere. ctx.Return() does not (there is no return address on top "
        "of the stack mid-function, so x90 refuses it and runs the game's code instead).",
        "// At the entry of  int AddGold(Player* p, int amount)\n"
        "HOOK(\"game.exe+55A0\") {\n"
        "    uint64_t p = ctx.Arg<uint64_t>(0);\n"
        "    int amount = ctx.Arg<int>(1);\n"
        "    ctx.rdx = amount * 10;   // ten times the gold\n"
        "}\n",
        "The template's argument types are a guess from how the function uses its registers. Check them "
        "against what you see in the Watch table.");
    Add(v, G, "Keys and buttons", "shortcuts f5 f6 f1 ctrl+s insert new highlight", "",
        "What everything in the Scripts window does.",
        "  F5 or Ctrl+S   Compile & Apply: hook every HOOK, build, hot-swap\n"
        "  F6             Run: call main once with the params box as argv\n"
        "  F1             this guide\n"
        "  Insert HOOK    add a HOOK for the address typed next to it (Enter works too)\n"
        "  New            replace the code with the starter example\n"
        "  Guide          this guide\n\n"
        "Syntax colouring can be turned off in Settings > Scripts (Colour script source).\n\n"
        "Under the toolbar, one row per HOOK in the code: green = hooked and live, orange = edited or not "
        "applied yet (press F5), red = its address can't be found. Each live row shows its hit count.\n\n"
        "The Watch table appears once your code calls Watch(). Right-click a row to copy the value or, for a "
        "pointer, open it in the address tools.\n\n"
        "The code is saved automatically (in %APPDATA%\\x90\\hooks.cpp) and comes back next time.",
        "", "");

    // ---------------------------------------------------------------- HOOK and ctx
    const char* H = "HOOK and ctx";
    Add(v, H, "HOOK(\"address\")", "hook macro address expression site detour",
        "HOOK(\"game.exe+1A2B30\") { ... }\nHOOK(\"[[game.exe+5F00]+10]+8\") { ... }\n"
        "HOOK(\"aob:game.exe:48 8B 05 ?? ?? ?? ?? | 89 41 10\") { ... }",
        "Runs the block every time the game reaches that instruction, just before it runs.",
        "The address is any x90 address expression: module+offset (survives restarts and ASLR), a pointer "
        "path in brackets, or a raw hex address (only valid for this run). It is resolved when you press F5, "
        "so a pointer path is followed once, at that moment.\n\n"
        "Or find it by its bytes: \"aob:module:pattern\" (the module is optional) searches that module's code for "
        "the pattern, with ?? for any byte and | before the instruction to hook. This keeps working after a game "
        "update moves the code. The pattern has to match exactly one place; the search runs on F5 and the result "
        "is reused until you edit the pattern or the game restarts. The Signature maker's Hook with C++ button and "
        "the Memory View's right-click Hook with C++ here, found by AOB write one for you.\n\n"
        "Inside the block, `ctx` (a memhook::Context&) holds the registers. Anything you change in it is what the "
        "game sees when it continues.\n\n"
        "The block runs on the game's own thread, so the game waits while it runs: keep it short. Several "
        "threads can be inside the same HOOK at once.\n\n"
        "Rules: write the address as a plain string literal (x90 reads it from the source text, not by running "
        "your code), use each address once, and at most 16 HOOKs per script.",
        "HOOK(\"game.exe+1A2B30\") {\n"
        "    Mem<int>(ctx.rax) -= 20;\n"
        "    ctx.Skip();\n"
        "}\n",
        "A HOOK in a #define, built with a variable, or inside a comment is not seen. The output then says the "
        "HOOK on line N is not hooked.");
    Add(v, H, "ctx registers", "rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15 context regs",
        "uint64_t rax, rcx, rdx, rbx, rbp, rsi, rdi, r8 ... r15;\nuint64_t rsp;      // read-only\nuint64_t rflags;",
        "The general-purpose registers at the hook, readable and writable.",
        "All registers are 64-bit. Smaller parts are just casts or masks:\n\n"
        "  (int)ctx.rax             eax as a signed int\n"
        "  (uint32_t)ctx.rax        eax unsigned\n"
        "  (uint8_t)ctx.rax         al\n"
        "  (uint8_t)(ctx.rax >> 8)  ah\n"
        "  ctx.rax = (uint32_t)v    set eax (the CPU clears the top half too)\n"
        "  ctx.rax = (ctx.rax & ~0xFFull) | v   set only al\n\n"
        "A register that holds an address (the [rcx+0x24] in an instruction) is used with Mem: "
        "Mem<int>(ctx.rcx + 0x24).\n\n"
        "rsp is read-only: changes to it are ignored, because the hook's own return path depends on it. Use "
        "Read<T>(ctx.rsp + n) to look at the stack.",
        "// mov dword ptr [rbx+0x18], eax  (eax = the new hp)\n"
        "HOOK(\"game.exe+1A2B30\") {\n"
        "    int newHp = (int)ctx.rax;\n"
        "    if (newHp < 50) ctx.rax = 50;   // never below 50\n"
        "}\n",
        "Setting a 64-bit register to a negative int sign-extends it (ctx.rax = -1 is 0xFFFFFFFFFFFFFFFF). "
        "For a 32-bit value use ctx.rax = (uint32_t)-1.");
    Add(v, H, "ctx.xmm[]", "xmm float double sse vector registers xmm0 xmm1",
        "Xmm xmm[16];\n  .f  float     .d  double    .u  raw 64 bits\n  .fs[4]  floats   .ds[2]  doubles   .bytes[16]",
        "The SSE registers xmm0-15, where floats and doubles live.",
        "Games keep floating-point values in xmm registers. An instruction like  movss xmm0, dword ptr [rax+0x20] "
        "loads a float into xmm0; addss xmm1, xmm0 adds floats; cvtss2sd converts float to double.\n\n"
        "ctx.xmm[n].f is the low float of xmm n, ctx.xmm[n].d the low double. ss / ps instructions work on "
        "floats, sd / pd on doubles. .fs[] and .ds[] reach the other lanes of a packed register.\n\n"
        "Changes are loaded back like the other registers.",
        "// mulss xmm0, dword ptr [rcx+0x40]   (speed * multiplier)\n"
        "HOOK(\"game.exe+3C10\") {\n"
        "    Watch(\"speed in\", ctx.xmm[0].f);\n"
        "    ctx.xmm[0].f *= 2.0f;\n"
        "}\n",
        "Float arguments of a function come in xmm0-3 at its first instruction (ctx.Arg<float>(i) reads them), "
        "and a float return value goes in xmm0.");
    Add(v, H, "ctx.Skip()", "skip nop do not run instruction cancel",
        "void Skip();",
        "Don't run the hooked instruction. Everything after it runs as usual.",
        "The cleanest way to stop one thing from happening: hook the instruction that subtracts health, "
        "writes a timer, or decrements ammo, and Skip it. Only that single instruction is left out, so it is "
        "safe anywhere in a function (unlike Return).\n\n"
        "Combine it with your own version of the instruction to change what it does: for  "
        "add dword ptr [rax], 0x19  (+25) write Mem<int>(ctx.rax) -= 20; ctx.Skip(); to make it -20 instead.\n\n"
        "Skip on a conditional jump means \"never jump\"; Skip on a call means the function is never called "
        "(and rax keeps whatever it held, so if the code uses the result, set ctx.rax too).",
        "// dec dword ptr [rbx+0x24]   (ammo - 1)\n"
        "HOOK(\"game.exe+20F14\") {\n"
        "    ctx.Skip();   // infinite ammo\n"
        "}\n",
        "Skipping a push, pop or a stack-adjusting add/sub rsp breaks the function's stack. Skip instructions "
        "that work on data, not on rsp.");
    Add(v, H, "ctx.Return()", "return value early exit replace function result",
        "void Return();\ntemplate <class T> void Return(T value);",
        "Return from the function straight away, without running it. Only at a function's first instruction.",
        "Return(v) puts v where the caller looks for the result: rax for integers, pointers and bool, xmm0 for "
        "float (.f) and double (.d). Return() with no value leaves rax as it is (for void functions).\n\n"
        "This only works on a function's FIRST instruction, where [rsp] is the return address. Anywhere else "
        "x90 refuses it, runs the game's own code instead and says so once in the output. Use ctx.Skip() "
        "mid-function.\n\n"
        "To change a result rather than replace the whole function, call the original yourself (see "
        "Original()) and return something based on it.",
        "// bool IsCheatDetected()\n"
        "HOOK(\"game.exe+8810\") {\n"
        "    ctx.Return(false);\n"
        "}\n",
        "Return(1) makes an int 1, Return(1.0f) a float, Return(1.0) a double. Match the function's real return "
        "type, or the caller reads the wrong register.");
    Add(v, H, "ctx.Arg<T>(i)", "argument parameter args function arguments rcx rdx r8 r9 stack",
        "template <class T> T Arg(int i) const;",
        "Argument i (from 0) of the function, at its first instruction.",
        "Follows the Windows x64 calling convention: arguments 0-3 in rcx, rdx, r8, r9 (or xmm0-3 when the "
        "type is float/double), arguments 4 and up on the stack. Arg<float>(1) reads xmm1, Arg<int>(1) reads "
        "edx, Arg<uint64_t>(5) reads the 6th argument from the stack.\n\n"
        "For a member function, argument 0 is `this` (the object): its fields are Mem<T>(this + offset).\n\n"
        "To change an argument, write the register: ctx.rdx = 500 changes argument 1, ctx.xmm[2].f = 1.5f "
        "changes a float argument 2.",
        "// void Player::TakeDamage(float amount)  - this in rcx, amount in xmm1\n"
        "HOOK(\"game.exe+4A2C0\") {\n"
        "    uint64_t self = ctx.Arg<uint64_t>(0);\n"
        "    float amount = ctx.Arg<float>(1);\n"
        "    Print(\"%p takes %.1f\\n\", (void*)self, amount);\n"
        "    ctx.xmm[1].f = amount / 2;   // half damage\n"
        "}\n",
        "Only meaningful at the function's first instruction: a few instructions in, those registers already "
        "hold other things.");
    Add(v, H, "ctx.rflags", "flags zf cf sf of jump condition jne je jl jg branch",
        "uint64_t rflags;",
        "The CPU flags at the hook: change them to steer a conditional jump.",
        "Flag bits:\n\n"
        "  CF 0x001   carry (unsigned below)\n"
        "  PF 0x004   parity\n"
        "  ZF 0x040   zero (equal)\n"
        "  SF 0x080   sign (negative)\n"
        "  OF 0x800   overflow (signed)\n\n"
        "Hook a conditional jump itself and set the flags it tests: je/jz jumps when ZF is set, jne when it is "
        "clear, jb when CF is set, jl when SF != OF. The Opcodes window lists every condition.\n\n"
        "Simpler alternatives: ctx.Skip() on a jump means never jump.",
        "// jne game.exe+1C40   (skips the \"you win\" code unless equal)\n"
        "HOOK(\"game.exe+1B9E\") {\n"
        "    ctx.rflags |= 0x40;   // ZF = 1: jne falls through, always\n"
        "}\n",
        "Flags are only meaningful right after the compare that set them. Hook the jump, not something earlier.");
    Add(v, H, "Threads and speed", "thread safe atomic static concurrency performance hits per second",
        "", "A HOOK runs on whichever game thread got there, possibly several at once.",
        "The game thread waits while your HOOK runs, so a slow HOOK slows the game. Reading and writing memory, "
        "Watch() and a few calculations cost almost nothing. Print() on every hit of an instruction that runs "
        "thousands of times a second floods the output: print every Nth hit, or only when something changes.\n\n"
        "Two threads can run the same HOOK at the same time. static and global variables are shared by both, so "
        "counters should be std::atomic (or use InterlockedIncrement). For a value you only overwrite (\"the last "
        "player pointer seen\") a plain variable is fine.\n\n"
        "The hit count next to each HOOK in the window counts every time it ran.",
        "#include <atomic>\n"
        "std::atomic<int> g_hits;\n"
        "HOOK(\"game.exe+1A2B30\") {\n"
        "    if (++g_hits % 1000 == 0) Print(\"%d hits\\n\", g_hits.load());\n"
        "}\n",
        "Don't Sleep() or wait for something in a HOOK: the game thread is stuck until you return.");

    // ---------------------------------------------------------------- Memory
    const char* M = "Memory";
    Add(v, M, "Mem<T>(address)", "memory read write variable reference int float double",
        "template <class T> Ref<T> Mem(uint64_t address);\nMem<int>(a) = 5;   Mem<int>(a) += 5;   int v = Mem<int>(a);",
        "Game memory used like a variable.",
        "Reads when you use it as a value, writes when you assign. All the arithmetic assignments work: "
        "= += -= *= /= |= &= ^= ++ --.\n\n"
        "T is the type stored there. The instruction tells you: dword ptr = int, uint32_t or float; qword ptr = "
        "int64_t, uint64_t, double or a pointer; byte ptr = uint8_t or bool; word ptr = int16_t. An SSE "
        "instruction (movss, addss) means float; movsd / addsd means double.\n\n"
        "A bad address never crashes: a read gives 0 and a write does nothing. Writing to read-only memory "
        "(code, constants) unprotects it for the write.\n\n"
        "Pass a Mem straight to Print or Watch: it is turned into its value.",
        "HOOK(\"game.exe+1A2B30\") {\n"
        "    auto hp = Mem<int>(ctx.rbx + 0x18);\n"
        "    auto maxHp = Mem<int>(ctx.rbx + 0x1C);\n"
        "    if (hp < maxHp / 2) hp = maxHp;   // refill below half\n"
        "}\n",
        "auto x = Mem<int>(a) keeps a reference (re-reads every use). int x = Mem<int>(a) takes a copy of the "
        "value now.");
    Add(v, M, "Read<T> / Write<T>", "read write memory safe function",
        "template <class T> T Read(uint64_t address);\ntemplate <class T> bool Write(uint64_t address, T value);",
        "The same as Mem, as plain functions.",
        "Read returns T{} (0) if the address can't be read. Write returns false if it can't be written, after "
        "trying to unprotect the page.\n\n"
        "T can be any plain type: numbers, structs of numbers, std::array<char, 32> for a fixed string. Define "
        "a struct with the game's layout to read several fields at once.",
        "struct Vec3 { float x, y, z; };\n"
        "HOOK(\"game.exe+3C10\") {\n"
        "    Vec3 pos = Read<Vec3>(ctx.rcx + 0x80);\n"
        "    pos.z += 10;   // up\n"
        "    Write<Vec3>(ctx.rcx + 0x80, pos);\n"
        "}\n",
        "");
    Add(v, M, "Ptr(base, offsets...)", "pointer chain path multilevel follow dereference",
        "uint64_t Ptr(uint64_t base, int64_t offset, ...);",
        "Follows a pointer chain: Ptr(b, 0x10, 0x138) is [[b]+0x10]+0x138.",
        "Each step reads the pointer at the current address and adds the next offset. The result is the final "
        "address (not the value there): wrap it in Mem<T> to use it. If a link in the chain is null, Ptr returns "
        "0, and Mem<T>(0) safely reads 0.\n\n"
        "The same path as x90's [[game.exe+5F00]+10]+8 is Ptr(Module(\"game.exe\") + 0x5F00, 0x10, 0x8).",
        "void OnRun(const char*) {\n"
        "    uint64_t gold = Ptr(Module(\"game.exe\") + 0x5F00, 0x8, 0x20);\n"
        "    Mem<int>(gold) = 99999;\n"
        "}\n",
        "");
    Add(v, M, "Module(\"name\")", "module base address dll exe image",
        "uint64_t Module(const char* name = nullptr);",
        "A module's base address, so you can write module+offset in code.",
        "Module(\"game.exe\") is where game.exe is loaded this time. Module() with no name is the game's exe. "
        "Returns 0 if that module isn't loaded.\n\n"
        "game.exe+1A2B30 in x90 is Module(\"game.exe\") + 0x1A2B30 in code.",
        "void OnRun(const char*) {\n"
        "    Print(\"game.exe is at %p\\n\", (void*)Module(\"game.exe\"));\n"
        "}\n",
        "");
    Add(v, M, "Aob(\"pattern\")", "aob scan signature pattern bytes search find wildcard rel32 sig",
        "uint64_t Aob(const char* pattern, const char* module = nullptr);\n"
        "std::vector<uint64_t> AobAll(const char* pattern, const char* module = nullptr, size_t limit = 1000);\n"
        "uint64_t Rel32(uint64_t addr);",
        "Searches the game's memory for a byte pattern, from your code.",
        "Same patterns as the AOB Scan window: hex bytes, ?? (or ?) for any byte, 4? or ?8 for half a byte, and | "
        "to say where the result should point (otherwise it's the first byte).\n\n"
        "module is a module name (\"game.exe\", \"engine.dll\") to search its whole image, nullptr for the game's "
        "exe, or \"*\" for all of the game's readable memory (slow - seconds - so do it once, not in every hit). "
        "Aob returns the first match or 0; AobAll every match in address order.\n\n"
        "Rel32(addr) follows a 4-byte relative offset at addr: put the | in front of the offset of a call / jmp "
        "or of a RIP-relative operand, and Rel32 gives where the call goes or which variable the instruction uses.",
        "uint64_t g_health;   // the global that \"mov eax, [rip+X]\" reads\n"
        "void OnRun(const char*) {\n"
        "    g_health = Rel32(Aob(\"8B 05 | ?? ?? ?? ?? 85 C0 7E 1F\", \"game.exe\"));\n"
        "    Print(\"health at %p = %d\\n\", (void*)g_health, Read<int>(g_health));\n"
        "}\n",
        "To hook the place a pattern finds, write it in the HOOK itself: HOOK(\"aob:game.exe:...\"). x90 needs the "
        "address before your code runs, so a HOOK can't use Aob().");
    Add(v, M, "Pointers and strings", "string char text name raw pointer cast direct",
        "", "Your code is inside the game: its pointers are your pointers.",
        "Mem / Read / Write are the safe way in, but a plain C++ pointer works too: (const char*)address is a "
        "game string you can Print with %s, *(float*)address a float. These crash on a bad address, which "
        "inside a HOOK is caught and reported (see Exceptions in your code); in OnRun it is caught too.\n\n"
        "Wide (UTF-16) strings print with %ls.",
        "HOOK(\"game.exe+4A2C0\") {\n"
        "    const char* name = (const char*)(ctx.rcx + 0x10);   // char name[32] at +0x10\n"
        "    static int n;\n"
        "    if (n++ % 50 == 0) Print(\"%.32s\\n\", name);\n"
        "}\n",
        "Use a precision (%.32s) for fixed-size buffers that might not end in a 0.");

    // ---------------------------------------------------------------- Output
    const char* O = "Output";
    Add(v, O, "Print(format, ...)", "print printf log output text debug format",
        "void Print(const char* format, ...);",
        "printf-style text in the output pane, from any thread.",
        "Common formats:\n\n"
        "  %d   int            %u   unsigned        %lld %llu   64-bit\n"
        "  %X   hex            %llX 64-bit hex      %p   pointer\n"
        "  %f   float/double   %.2f two decimals    %s   string (%ls wide)\n\n"
        "Add \\n yourself at the end of a line. A Mem<T>(...) argument is passed as its value. One Print is cut "
        "at 2047 characters; if the game prints faster than x90 drains it (64 KB between frames) the extra is "
        "dropped.",
        "HOOK(\"game.exe+1A2B30\") {\n"
        "    Print(\"hp %d -> %d\\n\", Mem<int>(ctx.rbx + 0x18), (int)ctx.rax);\n"
        "}\n",
        "A 64-bit value printed with %d shows garbage: use %lld / %llX, or cast to int.");
    Add(v, O, "Watch(name, value)", "watch live value table monitor display",
        "template <class T> void Watch(const char* name, T value);",
        "Shows the latest value under `name` in the Watch table, live.",
        "Cheap enough to call on every hit. The table keeps one row per name with the newest value and how many "
        "times it was set. Ints show as numbers, floats with decimals, bools as true/false, and pointers "
        "(void* or any T*) as module+offset when they point into a module.\n\n"
        "Up to 32 names per build, each up to 31 characters. Each build starts with an empty table.",
        "HOOK(\"game.exe+4A2C0\") {\n"
        "    Watch(\"player\", (void*)ctx.rcx);\n"
        "    Watch(\"hp\", Mem<int>(ctx.rcx + 0x18));\n"
        "    Watch(\"speed\", Mem<float>(ctx.rcx + 0x20));\n"
        "}\n",
        "Right-click a pointer row in the table to add it to the address list or open it in the Memory View.");

    // ---------------------------------------------------------------- Calling game code
    const char* C = "Calling game code";
    Add(v, C, "Fn<Signature>(address)", "call function game invoke function pointer signature",
        "template <class Sig> Sig* Fn(uint64_t address);\nFn<int(uint64_t, int)>(addr)(player, 100);",
        "Calls a function in the game.",
        "Give the signature as a function type: return type, then argument types. The Windows x64 calling "
        "convention is the only one, so no __stdcall / __fastcall is needed. Pointers can be written as uint64_t.\n\n"
        "From a HOOK the call runs on the game thread, which is usually what game functions expect. From OnRun "
        "it runs on x90's worker thread inside the game: fine for simple functions, risky for ones that touch "
        "rendering or other per-thread state.",
        "// void Player::AddGold(int amount) at game.exe+55A0\n"
        "uint64_t g_player;\n"
        "HOOK(\"game.exe+4A2C0\") { g_player = ctx.rcx; }   // capture the player\n"
        "void OnRun(const char* args) {\n"
        "    if (g_player) Fn<void(uint64_t, int)>(Module(\"game.exe\") + 0x55A0)(g_player, atoi(args));\n"
        "}\n",
        "A wrong signature (too few arguments, float vs int) passes garbage and can crash the game. If the "
        "function is HOOKed, calling it runs your HOOK too: use Original() to avoid that.");
    Add(v, C, "Original(\"address\")", "original trampoline call original wrap function result",
        "uint64_t Original(const char* hookAddress);",
        "The HOOKed function without your hook, to call from your code.",
        "Pass exactly the text of the HOOK. You get the address of the trampoline: the instructions your hook "
        "replaced, followed by a jump back into the function. Calling it with Fn runs the real function and "
        "gives you its result, which you can then change and Return.\n\n"
        "Returns 0 if no HOOK with that text is applied.",
        "// int GetDamage(Weapon* w, int level)\n"
        "HOOK(\"game.exe+6100\") {\n"
        "    int real = Fn<int(uint64_t, int)>(Original(\"game.exe+6100\"))(ctx.rcx, (int)ctx.rdx);\n"
        "    ctx.Return(real * 3);\n"
        "}\n",
        "Only meaningful for a HOOK at a function's first instruction.");

    // ---------------------------------------------------------------- Entry points and state
    const char* E = "Entry points and state";
    Add(v, E, "main(argc, argv)", "main run f6 button params command arguments argc argv onrun",
        "int main(int argc, char** argv);\nint main();\nvoid OnRun(const char* args);   // the older way",
        "Runs once each time you press Run (F6), like a program's main; argv holds the words in the params box.",
        "Optional. Use it for one-off actions: give gold, teleport, dump a structure. Run (F6) starts it; "
        "loading the build (F5) doesn't. It runs on a worker thread inside the game, so it can loop or wait "
        "without freezing the game (unlike a HOOK). The status shows \"Running...\" until it returns.\n\n"
        "The params box is split into words at spaces (\"quoted words\" stay together): argv[0] is \"script\", "
        "argv[1] the first word. Parse numbers with atoi, strtof or strtoull(argv[1], nullptr, 16). A non-zero "
        "return value shows in the output.\n\n"
        "OnRun(const char* args) gets the whole box as one string and still works; with both, Run calls main.",
        "int main(int argc, char** argv) {\n"
        "    if (argc < 3) { Print(\"type two numbers in the params box\\n\"); return 1; }\n"
        "    Print(\"x=%d y=%d\\n\", atoi(argv[1]), atoi(argv[2]));\n"
        "    return 0;\n"
        "}\n",
        "A crash in main is caught and reported (\"main stopped: ...\"); the game keeps running. exit() can't end "
        "the game: it just stops main.");
    Add(v, E, "OnEnable() / OnDisable()", "cheat table enable disable toggle script",
        "void OnEnable();\nvoid OnDisable();",
        "Run when a cheat-table script is switched on / off, and when a script DLL is loaded / unloaded.",
        "Optional. For a C++ entry in the Cheat Table, switching it on hooks every HOOK in its code, builds it, "
        "then calls OnEnable. Switching it off calls OnDisable, then unhooks.\n\n"
        "A script DLL loaded on its own (x90 master, the DLL Injection window, any injector) calls OnEnable once "
        "its HOOKs are in, and OnDisable first thing when it is unloaded.\n\n"
        "Use them to set or restore values that a HOOK doesn't cover.",
        "int g_saved;\n"
        "void OnEnable() {\n"
        "    g_saved = Mem<int>(Module(\"game.exe\") + 0x5F10);\n"
        "    Mem<int>(Module(\"game.exe\") + 0x5F10) = 999;\n"
        "}\n"
        "void OnDisable() {\n"
        "    Mem<int>(Module(\"game.exe\") + 0x5F10) = g_saved;\n"
        "}\n",
        "");
    Add(v, E, "Cheat-table C++ scripts", "cheat table entry cpp script toggle hotkey",
        "", "The same code as the Scripts window, switched on and off from a table entry.",
        "Add one by right-clicking in the Cheat Table > Add > C++ script. Each entry has its own DLL and its own HOOKs, separate from "
        "the Scripts window and from other entries, so two scripts can't hook the same address.\n\n"
        "While an entry is off, none of its HOOKs exist. Switching it on rebuilds whenever it has HOOKs, so "
        "edits always take effect. Hotkeys can toggle it like any other entry.",
        "void OnEnable() { Print(\"on\\n\"); }\n"
        "void OnDisable() { Print(\"off\\n\"); }\n"
        "HOOK(\"game.exe+20F14\") { ctx.Skip(); }   // infinite ammo while ticked\n",
        "");
    Add(v, E, "Globals and hot swap", "global static variable state reset reload build",
        "", "Global variables live as long as one build.",
        "Globals and statics are shared by all your HOOKs and OnRun in the same build: capture something in a "
        "HOOK, use it in OnRun.\n\n"
        "Every F5 loads a fresh DLL, so globals start over. The previous build's code is retired: the hooks "
        "switch to the new one at once, the old one stops writing to the Watch table, and its main and threads "
        "are ended.\n\n"
        "To keep a value across builds, use Keep<T>(\"name\") instead of a plain global.",
        "uint64_t g_player;   // set by the hook, used by OnRun\n"
        "HOOK(\"game.exe+4A2C0\") { g_player = ctx.rcx; }\n"
        "void OnRun(const char*) { Print(\"player at %p\\n\", (void*)g_player); }\n",
        "");
    Add(v, E, "Keep<T>(\"name\")", "keep persist survive rebuild hot reload state static counter save",
        "template <class T> T& Keep(const char* name, const T& initial = T{});",
        "A variable that keeps its value when you rebuild (F5 again).",
        "The first call creates `name` with `initial`; every later call, in this build or any later one, gets "
        "the same memory back, until the game exits. Hold the reference in a static so the lookup runs once "
        "per build.\n\n"
        "T must be plain data: numbers, structs of numbers, game addresses as uint64_t. Pointers into your own "
        "code and std::string don't survive the old build being unloaded. A name is matched together with its "
        "size, so changing a struct's layout starts it fresh. Each tab and each cheat-table script has its own "
        "names.",
        "HOOK(\"game.exe+4A2C0\") {\n"
        "    static int& hits = Keep<int>(\"hits\");\n"
        "    static uint64_t& player = Keep<uint64_t>(\"player\");\n"
        "    hits++;\n"
        "    player = ctx.rcx;   // still there after the next F5\n"
        "    Watch(\"hits\", hits);\n"
        "}\n",
        "");

    // ---------------------------------------------------------------- Recipes
    const char* R = "Recipes";
    Add(v, R, "Stop a value from changing", "god mode freeze infinite health ammo skip write",
        "", "Skip the instruction that writes it.",
        "Find what writes the value (Find out what writes to this address), hook that instruction and Skip it. "
        "Unlike freezing in the address list, the value never changes at all, even for a frame.",
        "// sub dword ptr [rbx+0x18], eax\n"
        "HOOK(\"game.exe+1A2B30\") { ctx.Skip(); }\n",
        "The same instruction is often shared by the player and every enemy. See \"Only affect the player\".");
    Add(v, R, "Only affect the player", "player enemy filter compare pointer shared code entity",
        "", "Tell the player apart from enemies that run the same code.",
        "Shared code works on whichever object is in the register. Find something only the player has: a "
        "pointer you already know (the player pointer path), a team or type field, or capture the object at an "
        "instruction that only the player runs (input handling, the HUD update).",
        "uint64_t g_player;\n"
        "HOOK(\"game.exe+3000\") { g_player = ctx.rcx; }   // only runs for the player\n"
        "\n"
        "// sub dword ptr [rbx+0x18], eax  (everyone's damage)\n"
        "HOOK(\"game.exe+1A2B30\") {\n"
        "    if (ctx.rbx == g_player) ctx.Skip();   // the player takes none, enemies still do\n"
        "}\n",
        "");
    Add(v, R, "Multiply a value", "multiply damage gold xp gain scale change amount",
        "", "Change the amount the game adds or subtracts.",
        "When the amount is in a register (add [rcx+0x10], edx), change the register. When it is a constant in "
        "the instruction (add [rcx+0x10], 0x19), do the maths yourself and Skip.",
        "// add dword ptr [rcx+0x10], edx   (gold += edx)\n"
        "HOOK(\"game.exe+2210\") {\n"
        "    ctx.rdx = (uint32_t)((int)ctx.rdx * 10);\n"
        "}\n",
        "");
    Add(v, R, "Change a float", "float speed gravity jump scale movss mulss",
        "", "Scale speed, gravity or timers.",
        "Hook where the float is loaded or used. If it is in memory ([rcx+0x20]), change it with Mem<float>; if "
        "it has just been loaded into an xmm register, change ctx.xmm[n].f.",
        "// movss xmm0, dword ptr [rcx+0x20]   (load move speed)\n"
        "HOOK(\"game.exe+3C08\") {\n"
        "    Mem<float>(ctx.rcx + 0x20) = 12.0f;\n"
        "}\n",
        "");
    Add(v, R, "Log what a function is called with", "log arguments trace print calls spy",
        "", "Print a function's arguments, a few times a second.",
        "Hook the function's first instruction. Throttle the output so it stays readable.",
        "HOOK(\"game.exe+4A2C0\") {\n"
        "    static DWORD last;\n"
        "    if (GetTickCount() - last < 250) return;\n"
        "    last = GetTickCount();\n"
        "    Print(\"this=%p a1=%d a2=%.2f\\n\", (void*)ctx.rcx, (int)ctx.rdx, ctx.xmm[2].f);\n"
        "}\n",
        "A plain `return;` just ends your HOOK; the game carries on normally.");
    Add(v, R, "Make a function return something", "return true false bool always force result",
        "", "Replace a check: always true, always false, always 0.",
        "Hook the function's first instruction and Return. Good targets are small functions that answer a "
        "question: HasItem, CanAfford, IsCooldownActive, IsCheatDetected.",
        "// bool CanAfford(Player* p, int price)\n"
        "HOOK(\"game.exe+7010\") { ctx.Return(true); }\n",
        "");
    Add(v, R, "Never / always jump", "jump branch condition jne je force invert flags",
        "", "Control a conditional jump.",
        "Never jump: Skip the jump instruction. Always jump: set the flags its condition tests so it is true "
        "(see ctx.rflags).",
        "// je game.exe+1C40   (je jumps when ZF = 1)\n"
        "HOOK(\"game.exe+1B9E\") {\n"
        "    ctx.rflags |= 0x40;      // always jump\n"
        "    // ctx.Skip();          // never jump\n"
        "}\n",
        "");

    // ---------------------------------------------------------------- Troubleshooting
    const char* T = "Troubleshooting";
    Add(v, T, "Build errors", "compile error line c2065 c2143 syntax undeclared",
        "", "The output shows the compiler's message with your line number.",
        "Click into the editor: the line with the first error is marked. Common ones:\n\n"
        "  C2065 undeclared identifier    a typo, or a helper used without `using namespace memhook;`\n"
        "  C2143 missing ';'              the line above the one reported\n"
        "  C2672 no matching function     Mem / Read / Write without <type>: Mem<int>(...)\n"
        "  C2440 cannot convert           a pointer passed where uint64_t is expected: cast it\n\n"
        "\"No C++ compiler\" means neither Visual C++ nor x90's built-in compiler is set up: press \"Accept and "
        "set up\" under it (a one-time download), or install the Visual Studio Build Tools with \"Desktop "
        "development with C++\". The built-in compiler (clang) words its errors differently: \"use of "
        "undeclared identifier\" instead of C2065, and so on.",
        "", "Code written for the old OnCall(site, Regs* r) API has to move into HOOK blocks with ctx instead of r.");
    Add(v, T, "\"HOOK on line N is not hooked\"", "not hooked string literal macro",
        "", "x90 couldn't find this HOOK's address in the source text.",
        "x90 reads HOOK(\"...\") addresses from the code before compiling it. A HOOK built by a macro, with a "
        "variable, or with string concatenation compiles but is never hooked. Write the address directly as "
        "a string literal.",
        "", "");
    Add(v, T, "\"already has a detour\" / \"inside the bytes patched\"", "already detoured overlap conflict",
        "", "Two hooks can't share the same bytes.",
        "A detour replaces 5 to 14 bytes at its address. Another HOOK, trampoline cave or cheat-table script "
        "already owns that address or bytes overlapping it. Remove the other one (Decompile > Detours tab) or "
        "hook a different instruction a little earlier or later.",
        "", "");
    Add(v, T, "Return() refused", "return only works first instruction mid function",
        "", "\"ctx.Return() only works on a function's first instruction\".",
        "Mid-function the top of the stack is not a return address, so returning would jump to garbage and "
        "crash. x90 detects this, ignores your changes for that hit and runs the game's code instead. Hook the "
        "function's entry (right-click > Decompile function here shows where it starts), or use ctx.Skip().",
        "", "");
    Add(v, T, "Exceptions in your code", "crash exception access violation caught null pointer abort terminate exit "
        "stack overflow overrun hang loop freeze protection",
        "", "Your code can't take the game down.",
        "Whatever goes wrong inside a HOOK is stopped there: a bad pointer, a throw nobody catches, a divide by "
        "zero, endless recursion, writing past the end of a local array, abort(), std::terminate, exit() or "
        "ExitProcess, a pure virtual call, a bad argument to a C runtime function. The register changes you made "
        "on that hit are undone, the game's own instruction runs, and the output says what happened (once per "
        "build). A HOOK that fails 50 times in a row is switched off until you rebuild.\n\n"
        "A HOOK still running after 3 seconds (an endless loop) is stopped and switched off, so the game "
        "doesn't freeze.\n\n"
        "The same goes for OnRun / OnEnable / OnDisable, for threads you start (CreateThread, std::thread: a "
        "failing one just ends) and for your global variables' constructors (that build isn't loaded).\n\n"
        "Memory you already wrote before the failure stays written. Fix the code and F5.",
        "", "");
    Add(v, T, "The game still crashes", "crash freeze hang game closes",
        "", "What x90 can't undo: wrong values handed to the game.",
        "x90 stops your code when it fails, but it can't tell a wrong value from a right one:\n"
        "  Writing a wrong value to a pointer field    the game crashes later, elsewhere\n"
        "  Fn<> with the wrong signature               the game's function gets garbage arguments\n"
        "  Return() with the wrong type                the caller reads garbage\n"
        "  Setting a register to nonsense              the game's next instructions use it\n"
        "  A HOOK that waits (Sleep, a lock)           the game thread waits too (loops are stopped)\n\n"
        "ctx.Skip() on an instruction that moves the stack (push, pop, sub/add rsp, ret) is refused, since "
        "the function would break; the output says so.\n\n"
        "Start with a HOOK that only Watches, confirm the registers hold what you expect, then change things "
        "one at a time.",
        "", "");

    // ---------------------------------------------------------------- Reference
    const char* F = "Reference";
    Add(v, F, "Types", "types int float double uint8_t int64_t bool size dword qword byte word",
        "", "Which C++ type matches what the instruction works on.",
        "  byte ptr    1 byte   uint8_t, int8_t, bool\n"
        "  word ptr    2 bytes  int16_t, uint16_t\n"
        "  dword ptr   4 bytes  int, uint32_t, float\n"
        "  qword ptr   8 bytes  int64_t, uint64_t, double, pointers\n\n"
        "Integer instructions (mov, add, sub, cmp) on a dword mean int; movss / addss / comiss mean float; "
        "movsd / addsd / comisd mean double; cvtsi2ss converts an int to a float.\n\n"
        "Signed or unsigned? jl / jg / imul / sar after it mean signed (int); jb / ja / mul / shr mean "
        "unsigned.",
        "", "");
    Add(v, F, "Calling convention (Windows x64)", "abi arguments registers volatile shadow space rcx rdx r8 r9",
        "", "Where arguments and results are.",
        "  argument 0   rcx  or xmm0 (float/double)\n"
        "  argument 1   rdx  or xmm1\n"
        "  argument 2   r8   or xmm2\n"
        "  argument 3   r9   or xmm3\n"
        "  argument 4+  on the stack: [rsp+0x28], [rsp+0x30] ... at the entry\n"
        "  result       rax  or xmm0\n\n"
        "A member function gets `this` as argument 0. Functions may destroy rax rcx rdx r8-r11 and xmm0-5; "
        "rbx rbp rsi rdi r12-r15 and xmm6-15 survive calls, which is why compilers copy an argument into rbx or "
        "rsi early on: [rbx+0x18] later in a function is often a field of argument 0.",
        "", "");
    Add(v, F, "Limits", "limits maximum count length",
        "", "Fixed sizes to know about.",
        "  HOOKs per script             16\n"
        "  HOOK address text            127 characters\n"
        "  Watch() names                32 per build, 31 characters each\n"
        "  One Print()                  2047 characters\n"
        "  Output between two frames    64 KB (more is dropped)\n"
        "  OnRun params                 4095 characters\n"
        "  Targets                      64-bit processes only",
        "", "");
    Add(v, F, "What the compiler allows", "c++20 std library include headers windows.h compiler flags",
        "", "Normal C++20 with the standard library and windows.h.",
        "Your file is built with cl /std:c++20 /O1 /EHsc /MT, as a DLL with the C++ runtime linked in, so it "
        "loads in any game. windows.h, <cstdint>, <cstdio> and <cstring> are already included by memhook.h; "
        "#include anything else you need (<atomic>, <cmath>, <array>, <string>, <unordered_map>).\n\n"
        "Everything in memhook.h is in namespace memhook: keep the `using namespace memhook;` line at the top.",
        "#include <cmath>\n"
        "HOOK(\"game.exe+3C10\") {\n"
        "    float y = Mem<float>(ctx.rcx + 0x84);\n"
        "    Watch(\"height\", std::floor(y));\n"
        "}\n",
        "");
    return v;
}
} // namespace

const std::vector<HookDoc>* g_onlineHookDocs = nullptr;
const std::vector<std::string>* g_onlineHookCategories = nullptr;

const std::vector<HookDoc>& HookDocs()
{
    if (g_onlineHookDocs) return *g_onlineHookDocs;
    static const std::vector<HookDoc> docs = Build();
    return docs;
}

const std::vector<std::string>& HookDocCategories() { return g_onlineHookCategories ? *g_onlineHookCategories : g_categories; }
