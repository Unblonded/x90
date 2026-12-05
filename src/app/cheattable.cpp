#include "app/cheattable.h"
#include "core/strutil.h"
#include "code/asmline.h"
#include "code/detour.h"
#include "core/target.h"
#include "scan/aobscan.h"

#include <windows.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <functional>
#include <map>
#include <sstream>

// ---------------------------------------------------------------------------------------- helpers

namespace
{
// Single-line field values: newlines and backslashes escaped.
std::string Escape(const std::string& s)
{
    std::string o;
    for (char c : s)
    {
        if (c == '\\') o += "\\\\";
        else if (c == '\n') o += "\\n";
        else if (c != '\r') o += c;
    }
    return o;
}

std::string Unescape(const std::string& s)
{
    std::string o;
    for (size_t i = 0; i < s.size(); i++)
    {
        if (s[i] == '\\' && i + 1 < s.size())
        {
            char n = s[++i];
            o += n == 'n' ? '\n' : n;
        }
        else o += s[i];
    }
    return o;
}

bool IsIdentStart(char c) { return isalpha((unsigned char)c) || c == '_'; }
bool IsIdent(char c) { return isalnum((unsigned char)c) || c == '_'; }
} // namespace

// ---------------------------------------------------------------------------------------- hotkeys

namespace
{
struct NamedKey { int vk; const char* name; };
const NamedKey kNamedKeys[] = {
    { VK_INSERT, "Insert" }, { VK_DELETE, "Delete" }, { VK_HOME, "Home" }, { VK_END, "End" },
    { VK_PRIOR, "PageUp" }, { VK_NEXT, "PageDown" }, { VK_LEFT, "Left" }, { VK_RIGHT, "Right" },
    { VK_UP, "Up" }, { VK_DOWN, "Down" }, { VK_SPACE, "Space" }, { VK_RETURN, "Enter" },
    { VK_TAB, "Tab" }, { VK_BACK, "Backspace" }, { VK_PAUSE, "Pause" }, { VK_CAPITAL, "CapsLock" },
    { VK_MBUTTON, "Mouse3" }, { VK_XBUTTON1, "Mouse4" }, { VK_XBUTTON2, "Mouse5" },
    { VK_MULTIPLY, "Num*" }, { VK_ADD, "Num+" }, { VK_SUBTRACT, "Num-" }, { VK_DIVIDE, "Num/" },
    { VK_DECIMAL, "Num." }, { VK_OEM_3, "`" }, { VK_OEM_MINUS, "-" }, { VK_OEM_PLUS, "=" },
};
} // namespace

std::string KeyName(int vk)
{
    if (vk >= VK_F1 && vk <= VK_F24) return "F" + std::to_string(vk - VK_F1 + 1);
    if (vk >= VK_NUMPAD0 && vk <= VK_NUMPAD9) return "Num" + std::to_string(vk - VK_NUMPAD0);
    if ((vk >= 'A' && vk <= 'Z') || (vk >= '0' && vk <= '9')) return std::string(1, (char)vk);
    for (const auto& k : kNamedKeys)
        if (k.vk == vk) return k.name;
    char b[16];
    snprintf(b, sizeof(b), "Key%02X", vk);
    return b;
}

std::string HotkeyText(const CtHotkey& h)
{
    if (!h.vk) return "";
    std::string s;
    if (h.ctrl) s += "Ctrl+";
    if (h.shift) s += "Shift+";
    if (h.alt) s += "Alt+";
    return s + KeyName(h.vk);
}

bool ParseHotkey(const std::string& text, CtHotkey& h)
{
    h = CtHotkey{};
    std::string t = Trim(text);
    if (t.empty()) return true;
    // Modifiers are "Ctrl+", "Shift+", "Alt+"; the key is the rest (which may itself be "Num+").
    for (;;)
    {
        std::string l = Lower(t);
        if (l.rfind("ctrl+", 0) == 0) { h.ctrl = true; t = t.substr(5); }
        else if (l.rfind("shift+", 0) == 0) { h.shift = true; t = t.substr(6); }
        else if (l.rfind("alt+", 0) == 0) { h.alt = true; t = t.substr(4); }
        else break;
    }
    const std::string l = Lower(t);
    if (l.size() >= 2 && l[0] == 'f' && isdigit((unsigned char)l[1]))
    {
        int n = atoi(l.c_str() + 1);
        if (n >= 1 && n <= 24) { h.vk = VK_F1 + n - 1; return true; }
    }
    if (l.size() == 4 && l.rfind("num", 0) == 0 && isdigit((unsigned char)l[3])) { h.vk = VK_NUMPAD0 + (l[3] - '0'); return true; }
    if (t.size() == 1 && isalnum((unsigned char)t[0])) { h.vk = toupper((unsigned char)t[0]); return true; }
    for (const auto& k : kNamedKeys)
        if (l == Lower(k.name)) { h.vk = k.vk; return true; }
    if (l.size() == 5 && l.rfind("key", 0) == 0) { h.vk = (int)strtol(l.c_str() + 3, nullptr, 16); return h.vk != 0; }
    h = CtHotkey{};
    return false;
}

// ---------------------------------------------------------------------------------------- file

CtEntry* FindEntry(std::vector<CtEntry>& v, int id)
{
    for (auto& e : v)
    {
        if (e.id == id) return &e;
        if (CtEntry* c = FindEntry(e.children, id)) return c;
    }
    return nullptr;
}

namespace
{
void WriteEntries(std::ostringstream& o, const std::vector<CtEntry>& v, int depth)
{
    const std::string pad(depth * 2, ' ');
    const std::string in = pad + "  ";
    auto block = [&](const char* key, const std::string& src) {
        o << in << key << "\n";
        // Every line, including a final empty one, so the source round-trips exactly.
        size_t start = 0;
        for (;;)
        {
            size_t nl = src.find('\n', start);
            std::string line = src.substr(start, nl == std::string::npos ? std::string::npos : nl - start);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            o << in << (line.empty() ? "|" : "| " + line) << "\n";
            if (nl == std::string::npos) break;
            start = nl + 1;
        }
    };
    for (const auto& e : v)
    {
        const char* kw = e.kind == CtKind::Group ? "group" : e.kind == CtKind::Value ? "value" : e.kind == CtKind::Asm ? "asm" : "cpp";
        o << pad << kw << " " << Escape(e.name) << "\n";
        if (e.hotkey.vk) o << in << "hotkey = " << HotkeyText(e.hotkey) << "\n";
        switch (e.kind)
        {
        case CtKind::Group:
            WriteEntries(o, e.children, depth + 1);
            o << pad << "end\n";
            break;
        case CtKind::Value:
            o << in << "address = " << Escape(e.address) << "\n";
            o << in << "type = " << ValueTypeName(e.type) << "\n";
            if (e.type == ValueType::String || e.type == ValueType::WString || e.type == ValueType::ByteArray)
                o << in << "length = " << e.length << "\n";
            if (e.hex) o << in << "hex = 1\n";
            for (const auto& opt : e.options) o << in << "option = " << opt.value << " " << Escape(opt.name) << "\n";
            break;
        case CtKind::Asm:
            block("script", e.script);
            break;
        case CtKind::Cpp:
            block("code", e.script);
            break;
        }
    }
}
} // namespace

std::string SerializeTable(const CheatTable& t)
{
    std::ostringstream o;
    o << "x90 table 1\n";
    o << "name = " << Escape(t.name) << "\n";
    if (!t.author.empty()) o << "author = " << Escape(t.author) << "\n";
    if (!t.game.empty()) o << "game = " << Escape(t.game) << "\n";
    if (!t.about.empty()) o << "about = " << Escape(t.about) << "\n";
    // The custom types its values use, so the table reads the same on another machine.
    {
        bool used[kCustomTypeSlots] = {};
        std::function<void(const std::vector<CtEntry>&)> walk = [&](const std::vector<CtEntry>& v) {
            for (const auto& e : v)
            {
                if (e.kind == CtKind::Value && IsCustom(e.type)) used[(int)e.type - (int)ValueType::Custom1] = true;
                walk(e.children);
            }
        };
        walk(t.entries);
        for (int i = 0; i < kCustomTypeSlots; i++)
            if (used[i] && CustomTypeDef(CustomSlot(i)).used)
                o << "customtype = " << Escape(CustomTypeToLine(CustomTypeDef(CustomSlot(i)))) << "\n";
    }
    if (!t.checked.module.empty())
    {
        // timestamp imagesize date total ok ambiguous missing module (last: it may hold spaces), then the
        // details, as comments.
        char line[160];
        snprintf(line, sizeof(line), "signatures = %08X %X %s %d %d %d %d ", t.checked.timestamp, t.checked.imageSize,
                 t.checked.date.c_str(), t.checked.total, t.checked.ok, t.checked.ambiguous, t.checked.missing);
        o << line << t.checked.module << "\n";
        for (const auto& d : t.checked.details) o << "# " << d << "\n";
    }
    o << "\n";
    WriteEntries(o, t.entries, 0);
    return o.str();
}

// The old address-list format: "MTBL1", then type<TAB>length<TAB>hex<TAB>description<TAB>expression.
bool ParseAddressTableV1(const std::string& text, CheatTable& t)
{
    std::istringstream in(text);
    std::string line;
    if (!std::getline(in, line) || line.rfind("MTBL1", 0) != 0) return false;
    while (std::getline(in, line))
    {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::vector<std::string> parts;
        std::stringstream ss(line);
        for (std::string part; std::getline(ss, part, '\t');) parts.push_back(part);
        if (parts.size() < 5) continue;
        int type = atoi(parts[0].c_str());
        if (type < 0 || type >= (int)ValueType::Count) continue;
        CtEntry e;
        e.id = t.nextId++;
        e.kind = CtKind::Value;
        e.type = (ValueType)type;
        e.length = std::clamp(atoi(parts[1].c_str()), 1, 4096);
        e.hex = parts[2] == "1";
        e.name = parts[3];
        e.address = parts[4];
        t.entries.push_back(std::move(e));
    }
    return true;
}

bool ParseTable(const std::string& text, CheatTable& out, std::string& error)
{
    CheatTable t;
    std::istringstream in(text);
    std::string line;
    int lineNo = 0;
    auto fail = [&](const std::string& m) {
        error = "line " + std::to_string(lineNo) + ": " + m;
        return false;
    };
    if (!std::getline(in, line) || Trim(line).rfind("x90 table", 0) != 0)
    {
        error = "Not an x90 cheat table (the first line should be 'x90 table 1').";
        return false;
    }
    lineNo = 1;
    // Open containers: the table's top level, then one per open group.
    std::vector<std::vector<CtEntry>*> stack{ &t.entries };
    CtEntry* cur = nullptr;        // entry receiving key = value lines
    std::string* blockTo = nullptr; // script / code being collected
    bool blockStarted = false;
    std::map<int, std::string> oldHooks; // entry id -> the retired "hooks =" field, noted in its code below

    while (std::getline(in, line))
    {
        lineNo++;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const std::string tl = Trim(line);
        // Source lines: "| text" (the single space after | is the separator, not content).
        if (!tl.empty() && tl[0] == '|')
        {
            if (!blockTo) return fail("a '|' source line outside a script or code block");
            size_t bar = line.find('|');
            std::string src = line.substr(bar + 1);
            if (!src.empty() && src[0] == ' ') src.erase(0, 1);
            if (blockStarted) *blockTo += "\n";
            *blockTo += src;
            blockStarted = true;
            continue;
        }
        blockTo = nullptr;
        if (tl.empty() || tl[0] == '#') continue;

        size_t sp = tl.find_first_of(" \t=");
        std::string word = Lower(sp == std::string::npos ? tl : tl.substr(0, sp));
        if (word == "end")
        {
            if (stack.size() <= 1) return fail("'end' without a group");
            stack.pop_back();
            cur = nullptr;
            continue;
        }
        if (word == "group" || word == "value" || word == "asm" || word == "cpp")
        {
            CtEntry e;
            e.id = t.nextId++;
            e.kind = word == "group" ? CtKind::Group : word == "value" ? CtKind::Value : word == "asm" ? CtKind::Asm : CtKind::Cpp;
            e.name = Unescape(sp == std::string::npos ? "" : Trim(tl.substr(sp)));
            stack.back()->push_back(std::move(e));
            cur = &stack.back()->back();
            if (cur->kind == CtKind::Group) stack.push_back(&cur->children); // cur (the group) still takes its hotkey line
            continue;
        }
        if (word == "script" || word == "code")
        {
            if (!cur || (cur->kind != CtKind::Asm && cur->kind != CtKind::Cpp)) return fail("'" + word + "' outside an asm or cpp entry");
            blockTo = &cur->script;
            cur->script.clear();
            blockStarted = false;
            continue;
        }
        size_t eq = tl.find('=');
        if (eq == std::string::npos) return fail("expected 'key = value', an entry or 'end'");
        const std::string key = Lower(Trim(tl.substr(0, eq)));
        const std::string val = Unescape(Trim(tl.substr(eq + 1)));
        if (!cur)
        {
            if (key == "name") t.name = val;
            else if (key == "author") t.author = val;
            else if (key == "game") t.game = val;
            else if (key == "about") t.about = val;
            else if (key == "customtype")
            {
                // Adopted when there's no custom type of that name yet (yours wins when there is).
                CustomType ct;
                if (CustomTypeFromLine(val, ct) && CustomTypeByName(ct.name) == ValueType::Count)
                    for (int i = 0; i < kCustomTypeSlots; i++)
                        if (!CustomTypeDef(CustomSlot(i)).used)
                        {
                            CustomTypeDef(CustomSlot(i)) = ct;
                            break;
                        }
            }
            else if (key == "signatures")
            {
                std::istringstream ss(val);
                SigCheck k;
                ss >> std::hex >> k.timestamp >> k.imageSize >> std::dec >> k.date >> k.total >> k.ok >> k.ambiguous >> k.missing;
                std::getline(ss >> std::ws, k.module);
                if (!ss.fail() && !k.module.empty()) t.checked = k;
            }
            continue; // unknown table fields are ignored (newer versions)
        }
        if (key == "hotkey")
        {
            if (!ParseHotkey(val, cur->hotkey)) return fail("unknown hotkey '" + val + "'");
        }
        else if (key == "address") cur->address = val;
        else if (key == "type")
        {
            bool found = false;
            for (int i = 0; i < (int)ValueType::Count && !found; i++)
                if (IsTypeListed((ValueType)i) && Lower(ValueTypeName((ValueType)i)) == Lower(val))
                {
                    cur->type = (ValueType)i;
                    found = true;
                }
            if (!found) return fail("unknown value type '" + val + "'");
        }
        else if (key == "length") cur->length = std::clamp(atoi(val.c_str()), 1, 4096);
        else if (key == "hex") cur->hex = val == "1" || Lower(val) == "true";
        else if (key == "option")
        {
            // "option = 1 On": the value, then its name (which may hold spaces).
            const size_t s = val.find_first_of(" \t");
            CtOption opt;
            opt.value = val.substr(0, s);
            opt.name = s == std::string::npos ? "" : Trim(val.substr(s));
            if (!opt.value.empty()) cur->options.push_back(std::move(opt));
        }
        else if (key == "hooks" && !Trim(val).empty()) oldHooks[cur->id] = val;
        // unknown entry fields are ignored too
    }
    if (stack.size() > 1) { lineNo++; return fail("a group is missing its 'end'"); }

    // Tables from before HOOK(): keep the addresses, as a note on how to move them into the code.
    ForEachEntry(t.entries, [&](CtEntry& e, int) {
        // Module names in quotes ("my-game.exe"+1A2B), as older builds wrote them: not needed any more.
        e.address = UnquoteModuleNames(e.address);
        e.script = UnquoteHookModules(e.script);
        auto it = oldHooks.find(e.id);
        if (it == oldHooks.end()) return;
        std::string note = "// This script was written for the old \"hooks =\" field and OnCall(site, r). Hooks now\n"
                           "// go in the code - rewrite OnCall as one HOOK per address, using `ctx` for `r`:\n";
        std::istringstream ss(it->second);
        std::string item;
        for (int site = 0; std::getline(ss, item, ','); site++)
            if (!Trim(item).empty())
                note += "//   HOOK(\"" + Trim(item) + "\") { ... }   (was site " + std::to_string(site) + ")\n";
        e.script = note + "\n" + e.script;
    });
    out = std::move(t);
    return true;
}

// ---------------------------------------------------------------------------------------- asm

namespace
{
struct Stmt
{
    enum Kind { Org, Label, Code } kind;
    std::string text; // Org: expression; Label: name; Code: instruction(s)
    int line;
};

// The [ENABLE] (or whole script) and [DISABLE] parts, comments removed, one statement per line.
void SplitSections(const std::string& script, std::vector<std::pair<int, std::string>>& en,
                   std::vector<std::pair<int, std::string>>& dis, bool& hasDisable)
{
    hasDisable = false;
    std::istringstream in(script);
    std::string line;
    int n = 0, section = 0; // 0 enable (default), 1 disable
    while (std::getline(in, line))
    {
        n++;
        size_t c = line.find("//");
        if (c != std::string::npos) line = line.substr(0, c);
        std::string t = Trim(line);
        if (t.empty()) continue;
        std::string l = Lower(t);
        if (l == "[enable]") { section = 0; continue; }
        if (l == "[disable]") { section = 1; hasDisable = true; continue; }
        (section ? dis : en).push_back({ n, t });
    }
}

// Replaces whole-word symbol names with their hex values ("jmp newmem" -> "jmp 0x1F0000").
// Words right after '.' or before '.' are module names / extensions and stay.
std::string Substitute(const std::string& s, const std::map<std::string, uint64_t>& syms)
{
    std::string o;
    size_t i = 0;
    while (i < s.size())
    {
        if (IsIdentStart(s[i]) && (i == 0 || (!IsIdent(s[i - 1]) && s[i - 1] != '.')))
        {
            size_t j = i;
            while (j < s.size() && IsIdent(s[j])) j++;
            const std::string w = s.substr(i, j - i);
            auto it = syms.find(Lower(w));
            if (it != syms.end() && (j >= s.size() || s[j] != '.'))
            {
                o += Hex(it->second);
                i = j;
                continue;
            }
            o += w;
            i = j;
            continue;
        }
        o += s[i++];
    }
    return o;
}

std::vector<std::string> SplitArgs(const std::string& s)
{
    std::vector<std::string> out;
    std::string cur;
    for (char c : s)
    {
        if (c == ',') { out.push_back(Trim(cur)); cur.clear(); }
        else cur += c;
    }
    out.push_back(Trim(cur));
    return out;
}

bool IsIdentifier(const std::string& s)
{
    if (s.empty() || !IsIdentStart(s[0])) return false;
    for (char c : s)
        if (!IsIdent(c)) return false;
    return true;
}

// aobscan(name, pattern) / aobscanmodule(name, module, pattern), comment already removed.
bool ParseAobLine(const std::string& t, int line, ScriptAob& out, std::string& error)
{
    const size_t paren = t.find('('), close = t.rfind(')');
    if (paren == std::string::npos) return false;
    const std::string head = Lower(Trim(t.substr(0, paren)));
    if (head != "aobscan" && head != "aobscanmodule") return false;
    const bool mod = head == "aobscanmodule";
    auto a = SplitArgs(t.substr(paren + 1, close == std::string::npos || close < paren ? std::string::npos : close - paren - 1));
    if (a.size() != (mod ? 3u : 2u) || !IsIdentifier(a[0]))
    {
        error = mod ? "aobscanmodule(name, module.dll, pattern)" : "aobscan(name, pattern)";
        return false;
    }
    out.line = line;
    out.name = a[0];
    out.module = mod ? a[1] : "";
    out.pattern = a.back();
    return true;
}

struct Chunk { uint64_t address; std::vector<uint8_t> bytes; std::string listing; };

// Runs one section: directives, then lays out and assembles the code. `doAlloc` false = Check mode
// (placeholders instead of real allocations). Fills `chunks` with what would be written.
bool Assemble(const Process& proc, const std::vector<std::pair<int, std::string>>& lines, AsmState& st, bool doAlloc,
              std::vector<Chunk>& chunks, std::string& error)
{
    auto fail = [&](int line, const std::string& m) {
        error = "line " + std::to_string(line) + ": " + m;
        return false;
    };
    std::vector<Stmt> stmts;
    std::map<std::string, bool> labels; // declared or implicit labels (lowercase)
    uint64_t placeholder = 0x10000000;

    // Directives first (in order), collecting the rest.
    for (const auto& [ln, t] : lines)
    {
        const std::string l = Lower(t);
        size_t paren = t.find('(');
        const std::string head = paren == std::string::npos ? "" : Lower(Trim(t.substr(0, paren)));
        auto args = [&]() {
            size_t close = t.rfind(')');
            return SplitArgs(t.substr(paren + 1, close == std::string::npos || close < paren ? std::string::npos : close - paren - 1));
        };
        if (head == "aobscan" || head == "aobscanmodule")
        {
            ScriptAob sig;
            std::string serr;
            if (!ParseAobLine(t, ln, sig, serr)) return fail(ln, serr);
            auto hits = FindScriptAob(proc, sig, serr);
            if (hits.empty()) return fail(ln, serr);
            st.symbols[Lower(sig.name)] = hits[0];
            continue;
        }
        if (head == "alloc")
        {
            auto a = args();
            if (a.size() < 2 || a.size() > 3 || !IsIdentifier(a[0])) return fail(ln, "alloc(name, size[, near address])");
            uint64_t size = 0;
            if (!EvaluateAddress(proc, Substitute(a[1], st.symbols), size) || !size || size > (64u << 20))
                return fail(ln, "bad alloc size " + a[1]);
            uint64_t nearTo = 0;
            if (a.size() == 3 && !EvaluateAddress(proc, Substitute(a[2], st.symbols), nearTo))
                return fail(ln, "can't resolve " + a[2]);
            const std::string key = Lower(a[0]);
            auto it = st.allocs.find(key);
            uint64_t addr = 0;
            if (it != st.allocs.end() && it->second.second >= size) addr = it->second.first; // reuse
            else if (!doAlloc) addr = nearTo ? nearTo + 0x1000000 : (placeholder += 0x100000);
            else
            {
                void* p = nearTo ? AllocateNear(proc.Handle(), nearTo, (size_t)size) : nullptr;
                if (!p) p = VirtualAllocEx(proc.Handle(), nullptr, (size_t)size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                if (!p) return fail(ln, "could not allocate " + std::to_string(size) + " bytes in the game");
                addr = (uint64_t)p;
                st.allocs[key] = { addr, (uint32_t)size };
            }
            st.symbols[key] = addr;
            continue;
        }
        if (head == "define")
        {
            auto a = args();
            uint64_t v = 0;
            if (a.size() != 2 || !IsIdentifier(a[0])) return fail(ln, "define(name, expression)");
            if (!EvaluateAddress(proc, Substitute(a[1], st.symbols), v)) return fail(ln, "can't resolve " + a[1]);
            st.symbols[Lower(a[0])] = v;
            continue;
        }
        if (head == "label")
        {
            for (auto& n : args())
            {
                if (!IsIdentifier(n)) return fail(ln, "label(name)");
                labels[Lower(n)] = true;
            }
            continue;
        }
        if (head == "dealloc" || head == "unregistersymbol" || head == "registersymbol") continue; // CE habits: harmless
        if (t.back() == ':')
        {
            const std::string what = Trim(t.substr(0, t.size() - 1));
            // A plain name that isn't a known symbol (or that was declared with label()) is a new label.
            if (IsIdentifier(what) && (labels.count(Lower(what)) || !st.symbols.count(Lower(what))))
            {
                uint64_t dummy;
                if (labels.count(Lower(what)) || !EvaluateAddress(proc, what, dummy))
                {
                    labels[Lower(what)] = true;
                    stmts.push_back({ Stmt::Label, Lower(what), ln });
                    continue;
                }
            }
            stmts.push_back({ Stmt::Org, what, ln });
            continue;
        }
        stmts.push_back({ Stmt::Code, t, ln });
    }

    // Layout: assemble until every label settles (jump sizes depend on distances).
    std::map<std::string, uint64_t> labelAt;
    for (int pass = 0; pass < 12; pass++)
    {
        chunks.clear();
        std::map<std::string, uint64_t> found;
        uint64_t cur = 0;
        bool haveOrg = false;
        for (const auto& s : stmts)
        {
            // Known symbols, plus labels: last pass's address, or this instruction's own address
            // (a short-distance guess) on the first pass.
            std::map<std::string, uint64_t> syms = st.symbols;
            for (const auto& [name, _] : labels)
            {
                auto it = labelAt.find(name);
                syms[name] = it != labelAt.end() ? it->second : cur;
            }
            if (s.kind == Stmt::Label)
            {
                if (!haveOrg) return fail(s.line, "label before any address (start with 'address:')");
                found[s.text] = cur;
                continue;
            }
            if (s.kind == Stmt::Org)
            {
                uint64_t a = 0;
                std::string err;
                if (!EvaluateAddress(proc, Substitute(s.text, syms), a, &err)) return fail(s.line, "can't resolve '" + s.text + "': " + err);
                cur = a;
                haveOrg = true;
                chunks.push_back({ cur, {}, "" });
                continue;
            }
            if (!haveOrg) return fail(s.line, "code before any address (start with 'address:' or a symbol followed by ':')");
            std::vector<AsmPart> parts;
            std::string err;
            if (!AssembleLine(proc, Substitute(s.text, syms), cur, parts, err)) return fail(s.line, err + "  (" + s.text + ")");
            for (const auto& p : parts)
            {
                auto& c = chunks.back();
                c.bytes.insert(c.bytes.end(), p.bytes.begin(), p.bytes.end());
                char head[32];
                snprintf(head, sizeof(head), "%llX: ", (unsigned long long)p.address);
                std::string bytes;
                for (uint8_t b : p.bytes)
                {
                    char x[4];
                    snprintf(x, sizeof(x), "%02X ", b);
                    bytes += x;
                }
                if (bytes.size() < 24) bytes.resize(24, ' ');
                c.listing += head + bytes + " " + s.text + "\n";
                cur += p.bytes.size();
            }
        }
        if (found == labelAt && pass > 0) break;
        if (pass == 11) return fail(stmts.empty() ? 0 : stmts.back().line, "labels never settled (jumps keep changing size)");
        labelAt = found;
    }
    for (const auto& [name, addr] : labelAt) st.symbols[name] = addr;
    chunks.erase(std::remove_if(chunks.begin(), chunks.end(), [](const Chunk& c) { return c.bytes.empty(); }), chunks.end());
    return true;
}

bool WriteChunks(const Process& proc, const std::vector<Chunk>& chunks, AsmState& st, bool record, std::string& error)
{
    std::vector<AsmState::Write> done;
    for (const auto& c : chunks)
    {
        AsmState::Write w{ c.address, std::vector<uint8_t>(c.bytes.size()) };
        if (proc.Read(c.address, w.original.data(), w.original.size()) != w.original.size() ||
            !proc.Write(c.address, c.bytes.data(), c.bytes.size()))
        {
            for (auto it = done.rbegin(); it != done.rend(); ++it) proc.Write(it->address, it->original.data(), it->original.size());
            error = "could not write " + std::to_string(c.bytes.size()) + " bytes at " + Hex(c.address);
            return false;
        }
        done.push_back(std::move(w));
    }
    if (record) st.writes.insert(st.writes.end(), done.begin(), done.end());
    return true;
}
} // namespace

std::vector<uint64_t> FindScriptAob(const Process& proc, const ScriptAob& sig, std::string& error)
{
    AobPattern p;
    std::string perr;
    if (!p.Parse(sig.pattern, perr)) { error = "bad pattern: " + perr; return {}; }
    AobScanOptions o;
    if (!sig.module.empty())
    {
        ModuleInfo m;
        if (!proc.FindModule(sig.module, m)) { error = "no module named " + sig.module; return {}; }
        o.start = m.base;
        o.end = m.base + m.size;
    }
    // Code first: a copy of the same bytes in a heap or data buffer must not win over the real
    // instructions. Data patterns (no executable match) still fall back to all memory.
    o.executableOnly = true;
    auto hits = AobFind(proc, p, o, 2);
    if (hits.empty())
    {
        o.executableOnly = false;
        hits = AobFind(proc, p, o, 2);
    }
    if (hits.empty()) error = "pattern for " + sig.name + " not found (game updated?)";
    return hits;
}

std::vector<ScriptAob> ScriptAobScans(const std::string& script)
{
    std::vector<std::pair<int, std::string>> en, dis;
    bool hasDisable;
    SplitSections(script, en, dis, hasDisable);
    std::vector<ScriptAob> out;
    for (const auto* sec : { &en, &dis })
        for (const auto& [ln, t] : *sec)
        {
            ScriptAob sig;
            std::string err;
            if (ParseAobLine(t, ln, sig, err)) out.push_back(sig);
        }
    return out;
}

bool ReplaceScriptAob(std::string& script, const std::string& name, const std::string& pattern)
{
    for (const ScriptAob& sig : ScriptAobScans(script))
    {
        if (Lower(sig.name) != Lower(name)) continue;
        // Find that line in the original text and swap the pattern (the last argument) in place.
        size_t pos = 0;
        for (int n = 1; n < sig.line && pos != std::string::npos; n++)
        {
            pos = script.find('\n', pos);
            if (pos != std::string::npos) pos++;
        }
        if (pos == std::string::npos) return false;
        const size_t eol = std::min(script.find('\n', pos), script.size());
        std::string line = script.substr(pos, eol - pos);
        const size_t at = line.find(sig.pattern), close = line.rfind(')');
        if (at == std::string::npos || close == std::string::npos || at > close) return false;
        line.replace(at, sig.pattern.size(), pattern);
        script.replace(pos, eol - pos, line);
        return true;
    }
    return false;
}

std::vector<SigHealth> CheckSignatures(const Process& proc, const std::vector<ScriptRef>& scripts)
{
    std::vector<SigHealth> out;
    for (const ScriptRef& sc : scripts)
        for (const ScriptAob& sig : ScriptAobScans(sc.script))
        {
            SigHealth h;
            h.entryId = sc.id;
            h.entry = sc.name;
            h.sig = sig;
            auto hits = FindScriptAob(proc, sig, h.error);
            h.matches = hits.size();
            h.address = hits.empty() ? 0 : hits[0];
            AobPattern p;
            std::string perr;
            if (hits.empty() && p.Parse(sig.pattern, perr))
            {
                // Broken, most likely by a game update: where is the code that comes closest now?
                // In the script's module (or the game's own), code only - where the signature was made.
                h.resultOffset = p.resultOffset;
                AobScanOptions o;
                o.executableOnly = true;
                ModuleInfo m;
                if (proc.FindModule(sig.module.empty() ? proc.Name() : sig.module, m))
                {
                    o.start = m.base;
                    o.end = m.base + m.size;
                }
                h.closest = AobFindSimilar(proc, p, o, 3, 60);
            }
            out.push_back(std::move(h));
        }
    return out;
}

bool GameBuild(const Process& proc, SigCheck& out)
{
    ModuleInfo m;
    if (!proc.FindModule(proc.Name(), m)) return false;
    DWORD lfanew = 0;
    IMAGE_FILE_HEADER fh{};
    DWORD imageSize = 0;
    if (!proc.ReadExact(m.base + 0x3C, &lfanew, 4) || !proc.ReadExact(m.base + lfanew + 4, &fh, sizeof(fh)) ||
        !proc.ReadExact(m.base + lfanew + 4 + sizeof(fh) + offsetof(IMAGE_OPTIONAL_HEADER32, SizeOfImage), &imageSize, 4))
        return false;
    out.module = m.name;
    out.timestamp = fh.TimeDateStamp;
    out.imageSize = imageSize;
    return true;
}

SigCheck SummarizeSignatures(const Process& proc, const std::vector<SigHealth>& health)
{
    SigCheck k;
    if (!GameBuild(proc, k)) k.module = proc.Name();
    SYSTEMTIME st;
    GetLocalTime(&st);
    char date[16];
    snprintf(date, sizeof(date), "%04u-%02u-%02u", st.wYear, st.wMonth, st.wDay);
    k.date = date;
    for (const SigHealth& h : health)
    {
        k.total++;
        const char* state = h.matches == 1 ? "ok" : h.matches > 1 ? "AMBIGUOUS" : "MISSING";
        if (h.matches == 1) k.ok++;
        else if (h.matches > 1) k.ambiguous++;
        else k.missing++;
        k.details.push_back(std::string(state) + "  " + h.entry + " / " + h.sig.name + "  " + h.sig.pattern);
    }
    return k;
}

bool AsmEnable(const Process& proc, const std::string& script, AsmState& st, std::string& error)
{
    std::vector<std::pair<int, std::string>> en, dis;
    bool hasDisable;
    SplitSections(script, en, dis, hasDisable);
    st.writes.clear();
    st.symbols.clear();
    for (const auto& [name, a] : st.allocs) st.symbols[name] = a.first;
    std::vector<Chunk> chunks;
    if (!Assemble(proc, en, st, true, chunks, error)) return false;
    return WriteChunks(proc, chunks, st, true, error);
}

bool AsmDisable(const Process& proc, const std::string& script, AsmState& st, std::string& error)
{
    std::vector<std::pair<int, std::string>> en, dis;
    bool hasDisable;
    SplitSections(script, en, dis, hasDisable);
    if (hasDisable)
    {
        // The script's own undo code, with the symbols the enable part found.
        std::vector<Chunk> chunks;
        if (!Assemble(proc, dis, st, true, chunks, error)) return false;
        if (!WriteChunks(proc, chunks, st, false, error)) return false;
        st.writes.clear();
        return true;
    }
    // Restore every byte the enable part wrote, newest first. Allocations are kept for next time.
    bool ok = true;
    for (auto it = st.writes.rbegin(); it != st.writes.rend(); ++it)
        if (!proc.Write(it->address, it->original.data(), it->original.size()))
        {
            ok = false;
            error = "could not restore " + Hex(it->address);
        }
    st.writes.clear();
    return ok;
}

bool AsmCheck(const Process& proc, const std::string& script, std::string& listing, std::string& error)
{
    std::vector<std::pair<int, std::string>> en, dis;
    bool hasDisable;
    SplitSections(script, en, dis, hasDisable);
    AsmState st;
    std::vector<Chunk> chunks;
    if (!Assemble(proc, en, st, false, chunks, error)) return false;
    listing.clear();
    for (const auto& c : chunks) listing += c.listing;
    for (const auto& [name, v] : st.symbols) listing += name + " = " + Hex(v) + "\n";
    if (hasDisable)
    {
        if (!Assemble(proc, dis, st, false, chunks, error)) { error = "[DISABLE] " + error; return false; }
        listing += "[DISABLE]\n";
        for (const auto& c : chunks) listing += c.listing;
    }
    return true;
}
