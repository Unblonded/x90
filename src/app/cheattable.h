#pragma once
// Cheat tables: a shareable file of named entries for one game - values to watch or freeze, and
// scripts written in assembly or C++ (instead of Lua) that are switched on and off with a checkbox
// or a hotkey. Saved as readable text (.x90t), so tables can be read, diffed and passed around.
//
// File format (UTF-8, one item per line; indentation is cosmetic):
//
//   x90 table 1
//   name = Infinite stuff
//   author = someone
//   game = game.exe
//   about = What it does.\nSecond line.
//
//   group Player
//     value Health
//       address = [[game.exe+3D5DF38]+10]+138
//       type = Int32
//       hotkey = Ctrl+F1
//     asm Infinite ammo
//       hotkey = F2
//       script
//       | aobscanmodule(INJECT, game.exe, 89 46 08 8B 45 ??)
//       | INJECT:
//       |   nop 3
//     cpp God mode
//       code
//       | HOOK("game.exe+1A2B30") { ctx.Skip(); }
//   end
//
// `group` / `end` nest; `value`, `asm` and `cpp` start an entry; `key = value` lines set the current
// entry's (or the table's) fields; `script` / `code` are followed by `|`-prefixed source lines.
#include "core/target.h"
#include "core/values.h"
#include "scan/aobscan.h"

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

class CppHook;

enum class CtKind : uint8_t { Group, Value, Asm, Cpp };

struct CtHotkey
{
    int vk = 0;
    bool ctrl = false, shift = false, alt = false;
    bool down = false; // runtime: held at the last poll
};
std::string HotkeyText(const CtHotkey& h);              // "Ctrl+Shift+F1", "" when unset
bool ParseHotkey(const std::string& text, CtHotkey& h);   // inverse; false if unrecognised
std::string KeyName(int vk);

// What an enabled asm script changed, so switching it off can undo it exactly.
struct AsmState
{
    struct Write { uint64_t address; std::vector<uint8_t> original; };
    std::vector<Write> writes;                 // in the order made
    std::map<std::string, uint64_t> symbols;   // aobscan / alloc / label / define results
    std::map<std::string, std::pair<uint64_t, uint32_t>> allocs; // name -> (address, size); kept and reused
};

// An asm script being switched on/off or checked on a worker thread (an aobscan over the whole
// game can take seconds). The UI polls `done`, then takes `state` / `err` / `listing` back.
struct CtJob
{
    enum Mode { Off, On, Check } mode = On;
    std::thread thread;
    std::atomic<bool> done{ false };
    bool ok = false;
    AsmState state;           // in: the entry's state; out: after the run
    std::string err, listing;
    ~CtJob() { if (thread.joinable()) thread.join(); }
};

using CtOption = NamedValue; // named values of a value entry

struct CtEntry
{
    int id = 0;               // unique within the loaded table (also the C++ channel)
    CtKind kind = CtKind::Value;
    std::string name;
    CtHotkey hotkey;
    std::vector<CtEntry> children; // groups

    // Value
    std::string address;      // address expression
    ValueType type = ValueType::Int32;
    int length = 32;          // strings / byte arrays
    bool hex = false;
    std::vector<CtOption> options; // named values (numeric types)
    std::vector<uint8_t> frozenBytes; // runtime

    // Asm / C++
    std::string script;       // asm source, or C++ source (its HOOK("...")s say where it hooks)

    // Runtime (not saved)
    bool active = false;      // value: frozen; script: enabled
    bool open = true;         // group expanded
    int busy = 0;             // C++: 1 enabling (building), 2 disabling, 3 OnRun, 5 compile check; asm: 4 worker job
    int errorLine = 0;        // C++: first error of the last compile (marked in the editor), 0 = none
    std::string status;       // last error / note shown next to the entry
    AsmState asmState;
    std::shared_ptr<CtJob> job; // asm: running enable / disable / check
    std::shared_ptr<CppHook> cpp;
    std::vector<uint64_t> hookEntries; // C++: installed detour entries, in HOOK order
    std::string log;          // C++ Print() output / build log
    std::string builtSource;  // C++: source of the build now loaded (re-enable skips the compile)
};

// The game build a table's signatures were last checked against, and how they fared. Saved with the
// table, so whoever opens it can see whether it was checked against their version of the game.
struct SigCheck
{
    std::string module;      // the game's main module ("game.exe"); empty = never checked
    uint32_t timestamp = 0;  // its PE TimeDateStamp: differs between builds
    uint32_t imageSize = 0;
    std::string date;        // "2026-11-30"
    int total = 0, ok = 0, ambiguous = 0, missing = 0;
    std::vector<std::string> details; // one line per signature, written to the file as comments
};

struct CheatTable
{
    std::string name = "New table", author, game, about;
    std::vector<CtEntry> entries;
    std::string path;         // file it was loaded from / saved to
    bool fromFile = false;    // opened from disk: scripts are someone else's code until reviewed
    bool dirty = false;
    int nextId = 1;
    SigCheck checked;
};

std::string SerializeTable(const CheatTable& t);
bool ParseTable(const std::string& text, CheatTable& out, std::string& error);
// The old address-list format (.mtbl); entries become value entries. False if it isn't one.
bool ParseAddressTableV1(const std::string& text, CheatTable& out);

// Walks every entry (depth first) with its depth.
template <class Fn> void ForEachEntry(std::vector<CtEntry>& v, Fn&& fn, int depth = 0)
{
    for (auto& e : v)
    {
        fn(e, depth);
        ForEachEntry(e.children, fn, depth + 1);
    }
}
CtEntry* FindEntry(std::vector<CtEntry>& v, int id);

// ---- Asm scripts ---------------------------------------------------------------------------------
//
//   [ENABLE] ... [DISABLE] ...           optional; without [DISABLE], switching off restores every
//                                        byte the script wrote (the usual case - no undo code needed)
//   aobscan(name, 48 8B ?? 05)           first match anywhere -> symbol `name`
//   aobscanmodule(name, game.exe, 48 8B) first match inside a module
//   alloc(name, size[, near])            memory in the target (near an address, for 5-byte jumps);
//                                        kept and reused across enable/disable
//   define(name, expression)             a named address
//   label(name)                          optional forward declaration (labels are also implicit)
//   <expression or symbol>:              assemble from here on at that address
//   name:                                a new label at the current address
//   any instruction, `nop n`, `db 90 90` assembled at the current address (one per line, ; splits)
//   // comment
//
// Symbols can be used anywhere an address goes: `jmp newmem`, `mov rax, INJECT+8`, `INJECT+3:`.
bool AsmEnable(const Process& proc, const std::string& script, AsmState& st, std::string& error);
bool AsmDisable(const Process& proc, const std::string& script, AsmState& st, std::string& error);
// Assembles without writing anything (Check button): fills `listing` with "address: bytes  source".
bool AsmCheck(const Process& proc, const std::string& script, std::string& listing, std::string& error);

// The aobscan / aobscanmodule lines of an asm script (both sections), for checking and re-finding
// signatures after a game update.
struct ScriptAob
{
    int line = 0;             // 1-based line in the script
    std::string name;         // the symbol it defines
    std::string module;       // aobscanmodule's module, "" for aobscan
    std::string pattern;      // as written
};
std::vector<ScriptAob> ScriptAobScans(const std::string& script);
// Resolves a signature the way the script does (code first, then all memory). Up to 2 matches;
// none = error says why.
std::vector<uint64_t> FindScriptAob(const Process& proc, const ScriptAob& sig, std::string& error);
// Puts `pattern` in place of the pattern on the line that defines `name`. False if there is none.
bool ReplaceScriptAob(std::string& script, const std::string& name, const std::string& pattern);

// One signature of a table, checked against the running game.
struct SigHealth
{
    int entryId = 0;
    std::string entry;        // the script's name
    ScriptAob sig;
    size_t matches = 0;       // 1 = healthy, 2 = more than one (the first is used), 0 = broken
    uint64_t address = 0;     // first match
    std::string error;
    // Broken ones (matches == 0): the closest places in the code now, best first, and the pattern's
    // '|' offset (the script's symbol is that far into a match).
    std::vector<AobNearMatch> closest;
    int resultOffset = 0;
    bool healed = false;      // given a new signature this session
    // The best candidate is clearly it: very similar, and well ahead of the next one.
    bool Confident() const
    {
        return matches == 0 && !closest.empty() && closest[0].similarity >= 85 &&
               (closest.size() == 1 || closest[1].similarity <= closest[0].similarity - 10) && (!closest[0].shifted || !resultOffset);
    }
};
struct ScriptRef { int id; std::string name, script; };
// Every aobscan of the given asm scripts. Slow (a memory scan each): run it on a worker thread.
std::vector<SigHealth> CheckSignatures(const Process& proc, const std::vector<ScriptRef>& scripts);
// The game's main module build (name, PE timestamp, image size). False without one.
bool GameBuild(const Process& proc, SigCheck& out);
// Summary + details of a check, stamped with the game build and today's date.
SigCheck SummarizeSignatures(const Process& proc, const std::vector<SigHealth>& health);
