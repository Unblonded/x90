#pragma once
#include "core/target.h"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

// Lifts the function that contains `address` into C-like pseudo code. On x64 the function
// bounds come from the exception directory (split-off chunks included); otherwise the code
// reachable from `address` is used. Registers become variables (a1..a4 for the arguments, v1..
// for the rest) with temporaries folded into the expressions that use them; stack slots become
// local_XX; register saves, the stack cookie and dead stores are dropped; calls get the arguments
// set up for them and names from debug symbols or exports; strings show as literals. Control flow
// is recovered into if / while / do-while where the shape allows, falling back to goto. Anything
// not modelled is kept as a /* assembly */ comment.
bool DecompileFunction(const Process& proc, uint64_t address, std::string& out, std::string& error);

// The same function written for reading inside a C++ hook: only the body; the arguments a0..a3 (the
// hook's own names); memory as Mem<T>(p) and calls through a pointer as Fn<T(...)>(p)(...); and the
// instructions it couldn't lift left out. `where` turns an address into code that survives a restart
// (Module("game.exe") + 0x1234), or "" to leave it. At most `maxLines` lines; `omitted` counts the
// instructions left out. Empty if it can't be decompiled.
std::vector<std::string> DecompileForHook(const Process& proc, uint64_t address, int maxLines, int& omitted,
                                          const std::function<std::string(uint64_t)>& where = {});

// A guess at the shape of the x64 function containing `address`, from how its body uses the
// argument registers (rcx rdx r8 r9 / xmm0-3) and what it leaves in rax / xmm0 before returning.
// A starting point for a hook, not real type recovery. False when the function has no unwind entry.
// `originals` are bytes our own patches replaced, so the analysis sees the game's code.
struct FunctionShape
{
    struct Field { int64_t offset; std::string type; };
    struct Arg
    {
        std::string type;          // "uint64_t", "int", "uint8_t", "float", "double", ...
        bool pointer = false;      // used as a base address: [arg+offset]
        std::vector<Field> fields; // the offsets used through it, in order
    };
    uint64_t begin = 0;
    bool isEntry = false;          // `address` is the function's first instruction
    std::vector<Arg> args;
    std::string ret;               // "void", "int", "bool", "uint64_t", "float", "double"
};
bool AnalyzeFunction(const Process& proc, uint64_t address, FunctionShape& out,
                     const std::vector<std::pair<uint64_t, std::vector<uint8_t>>>* originals = nullptr);

struct InstructionRow
{
    uint64_t address = 0;
    std::vector<uint8_t> bytes;
    std::string text;
    bool hasImmediate = false; // a plain immediate operand (not a branch target) that can be patched
    bool isBranch = false;     // call / jump / conditional branch (do not NOP blindly)
    uint64_t immediate = 0;
};

// Linear disassembly of the function that contains `address`.
bool DisassembleFunction(const Process& proc, uint64_t address, std::vector<InstructionRow>& out, std::string& error);

// Linear disassembly of a raw byte buffer, decoded as if it were loaded at `base`. Useful for
// bytes that no longer live at their original address (e.g. a detour's saved original code).
void DisassembleBytes(const std::vector<uint8_t>& bytes, uint64_t base, bool x64, std::vector<InstructionRow>& out);

// Re-encodes `insnBytes` with its immediate operand set to `value`. The result is at most as
// long as the input, padded with NOPs if shorter. Does not touch the target.
bool EncodeImmediate(const std::vector<uint8_t>& insnBytes, bool x64, uint64_t value,
                     std::vector<uint8_t>& encoded, std::string& error);

// Re-encodes the instruction in `row` with its immediate set to `value` and writes it into the
// target. `original` receives the bytes that were there before.
bool PatchImmediate(const Process& proc, const InstructionRow& row, uint64_t value,
                    std::vector<uint8_t>& original, std::string& error);

// Assembles a single Intel-syntax instruction (e.g. "mov dword ptr [0x7FF6BD4FB004], 100") into
// machine code. `atAddr` is where the bytes will live, so an absolute [address] is encoded
// RIP-relative to reach it. Immediates are decimal unless prefixed 0x. Relative branches
// (jmp/call to an address) are not supported. Returns false with a human-readable error.
bool AssembleInstruction(const std::string& text, bool x64, uint64_t atAddr,
                         std::vector<uint8_t>& out, std::string& error);

// Re-encodes `insnBytes` with its immediate set to `value`, ALLOWING the encoding to grow (so a
// value too big for the original immediate width still works), and fixes a RIP-relative memory
// operand so the instruction still targets the same absolute address when placed at `newAddr`
// (it originally lived at `origAddr`). Intended for writing a widened instruction into a cave.
bool EncodeImmediateReloc(const std::vector<uint8_t>& insnBytes, bool x64, uint64_t value,
                          uint64_t origAddr, uint64_t newAddr, std::vector<uint8_t>& encoded,
                          std::string& error);
