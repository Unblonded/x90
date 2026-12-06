#include "ui/syntax.h"

#include <cctype>
#include <cstring>
#include <string>
#include <unordered_set>
#include <vector>
// Unrounded text width. ImGui::CalcTextSize rounds up to a whole pixel, so adding it up piece by
// piece drifts right of where a text box puts the same characters (at fractional DPI scales).
static float TextAdvance(const char* b, const char* e)
{
    return ImGui::GetFont()->CalcTextSizeA(ImGui::GetFontSize(), FLT_MAX, 0.f, b, e).x;
}


namespace Syntax
{
namespace
{
struct Run
{
    const char* begin;
    const char* end;
    ImVec4 col;
};

bool StartsWith(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }
bool EndsWith(const std::string& s, const char* p)
{
    size_t n = strlen(p);
    return s.size() >= n && s.compare(s.size() - n, n, p) == 0;
}
bool OneOf(const std::string& s, std::initializer_list<const char*> set)
{
    for (const char* x : set)
        if (s == x) return true;
    return false;
}
bool IsIdentStart(char c) { return isalpha((unsigned char)c) || c == '_'; }
bool IsIdent(char c) { return isalnum((unsigned char)c) || c == '_'; }

// Splits an Intel-syntax instruction into coloured runs.
std::vector<Run> TokenizeInstruction(const char* text)
{
    std::vector<Run> runs;
    const ImVec4 plain = ImGui::GetStyleColorVec4(ImGuiCol_Text);
    const char* p = text;
    auto word = [&](const char* s) {
        const char* e = s;
        while (IsIdent(*e)) e++;
        return e;
    };

    // Prefixes ("lock", "rep") then the mnemonic.
    static const char* kPrefixes[] = { "lock", "rep", "repe", "repz", "repne", "repnz", "bnd", "notrack", "xacquire", "xrelease" };
    while (*p)
    {
        while (*p == ' ') runs.push_back({ p, p + 1, plain }), p++;
        const char* e = word(p);
        if (e == p) break;
        std::string w(p, e);
        bool prefix = false;
        for (const char* x : kPrefixes)
            if (w == x) prefix = true;
        runs.push_back({ p, e, prefix ? kDim : MnemonicColor(w) });
        p = e;
        if (!prefix) break;
    }

    // Operands.
    while (*p)
    {
        const char c = *p;
        if (c == ' ')
        {
            runs.push_back({ p, p + 1, plain });
            p++;
        }
        else if (isdigit((unsigned char)c))
        {
            const char* e = p;
            while (isxdigit((unsigned char)*e) || *e == 'x' || *e == 'X') e++;
            runs.push_back({ p, e, kNumber });
            p = e;
        }
        else if (IsIdentStart(c))
        {
            const char* e = word(p);
            std::string w(p, e);
            static const char* kKeywords[] = { "byte", "word", "dword", "qword", "tword", "tbyte", "xmmword", "ymmword",
                                               "zmmword", "ptr", "far", "near", "short", "fword", "oword" };
            bool kw = false;
            for (const char* k : kKeywords)
                if (w == k) kw = true;
            runs.push_back({ p, e, kw ? kPunct : kRegister });
            p = e;
        }
        else
        {
            runs.push_back({ p, p + 1, kPunct });
            p++;
        }
    }
    return runs;
}

void DrawRuns(const std::vector<Run>& runs)
{
    // Consecutive same-colour runs are merged so a line is a handful of items.
    bool first = true;
    for (size_t i = 0; i < runs.size();)
    {
        size_t j = i + 1;
        while (j < runs.size() && runs[j].begin == runs[j - 1].end && memcmp(&runs[j].col, &runs[i].col, sizeof(ImVec4)) == 0) j++;
        if (!first) ImGui::SameLine(0, 0);
        first = false;
        ImGui::PushStyleColor(ImGuiCol_Text, runs[i].col);
        ImGui::TextUnformatted(runs[i].begin, runs[j - 1].end);
        ImGui::PopStyleColor();
        i = j;
    }
    if (first) ImGui::TextUnformatted("");
}
} // namespace

ImVec4 MnemonicColor(const std::string& m)
{
    if (m.empty()) return ImGui::GetStyleColorVec4(ImGuiCol_Text);
    if (m == "call") return kCall;
    if (StartsWith(m, "ret") || StartsWith(m, "iret")) return kRet;
    if (m[0] == 'j' || StartsWith(m, "loop")) return kJump;
    if (OneOf(m, { "nop", "int3", "ud2", "hlt", "pause", "fnop", "endbr64", "endbr32" }) || StartsWith(m, "nop")) return kDim;
    if (OneOf(m, { "syscall", "sysenter", "sysexit", "sysret", "int", "int1", "into", "cpuid", "rdtsc", "rdtscp", "rdmsr",
                   "wrmsr", "in", "out", "cli", "sti" }))
        return kSystem;
    if (StartsWith(m, "cmov") || StartsWith(m, "mov") || StartsWith(m, "push") || StartsWith(m, "pop") ||
        OneOf(m, { "lea", "xchg", "bswap", "cbw", "cwde", "cdqe", "cwd", "cdq", "cqo", "leave", "enter" }) ||
        StartsWith(m, "set") || StartsWith(m, "stos") || StartsWith(m, "lods") || StartsWith(m, "xlat"))
        return kMove;
    if (StartsWith(m, "cmp") || OneOf(m, { "test", "bt", "bts", "btr", "btc", "ptest", "vptest" }) || StartsWith(m, "scas") ||
        StartsWith(m, "comis") || StartsWith(m, "ucomis") || StartsWith(m, "vcomis") || StartsWith(m, "vucomis"))
        return kCompare;
    if (OneOf(m, { "add", "adc", "sub", "sbb", "inc", "dec", "neg", "not", "and", "or", "xor", "shl", "shr", "sal", "sar",
                   "rol", "ror", "rcl", "rcr", "imul", "mul", "div", "idiv", "shld", "shrd", "andn", "popcnt", "lzcnt",
                   "tzcnt", "bsf", "bsr", "xadd", "adcx", "adox", "blsr", "blsi", "blsmsk", "bzhi", "sarx", "shlx", "shrx",
                   "rorx", "mulx", "pdep", "pext" }))
        return kArith;
    if (m[0] == 'v' || m[0] == 'p' || m[0] == 'f' || StartsWith(m, "cvt") || EndsWith(m, "ps") || EndsWith(m, "pd") ||
        EndsWith(m, "ss") || EndsWith(m, "sd") || StartsWith(m, "sqrt") || StartsWith(m, "shuf") || StartsWith(m, "unpck"))
        return kSimd;
    return ImGui::GetStyleColorVec4(ImGuiCol_Text);
}

void Instruction(const char* text)
{
    DrawRuns(TokenizeInstruction(text ? text : ""));
}

float DrawInstruction(ImDrawList* dl, ImVec2 pos, const char* text, float alpha)
{
    for (const Run& r : TokenizeInstruction(text ? text : ""))
    {
        ImVec4 c = r.col;
        c.w *= alpha;
        dl->AddText(pos, ImGui::ColorConvertFloat4ToU32(c), r.begin, r.end);
        pos.x += TextAdvance(r.begin, r.end);
    }
    return pos.x;
}

void Expression(const char* text)
{
    // ["game.exe"+1F0]+18  /  [[game.exe+10]+8]  /  7FF6A0001000
    std::vector<Run> runs;
    const char* p = text ? text : "";
    while (*p)
    {
        const char c = *p;
        if (c == '"')
        {
            const char* e = strchr(p + 1, '"');
            e = e ? e + 1 : p + strlen(p);
            runs.push_back({ p, e, kModule });
            p = e;
        }
        else if (isxdigit((unsigned char)c) || c == '#')
        {
            // A run of word characters: a number unless it contains a '.' (game.exe).
            const char* e = p;
            bool name = false;
            while (IsIdent(*e) || *e == '.' || *e == '#')
            {
                if (*e == '.' || !isxdigit((unsigned char)*e)) name |= *e != '#' && !isxdigit((unsigned char)*e);
                e++;
            }
            runs.push_back({ p, e, name ? kModule : kNumber });
            p = e;
        }
        else if (IsIdentStart(c))
        {
            const char* e = p;
            while (IsIdent(*e) || *e == '.' || *e == '-') e++;
            runs.push_back({ p, e, kModule });
            p = e;
        }
        else
        {
            runs.push_back({ p, p + 1, kPunct });
            p++;
        }
    }
    DrawRuns(runs);
}

ImVec4 TypeColor(ValueType t)
{
    switch (t)
    {
    case ValueType::Float:
    case ValueType::Double: return kArith;
    case ValueType::String:
    case ValueType::WString: return kCall;
    case ValueType::ByteArray: return kSimd;
    default: return kMove;
    }
}

void LogLine(const std::string& line)
{
    // "[17:29:58] message"
    size_t msg = 0;
    if (!line.empty() && line[0] == '[')
    {
        size_t close = line.find(']');
        if (close != std::string::npos && close < 12)
        {
            msg = close + 1;
            ImGui::PushStyleColor(ImGuiCol_Text, kDim);
            ImGui::TextUnformatted(line.c_str(), line.c_str() + msg);
            ImGui::PopStyleColor();
            ImGui::SameLine(0, 0);
        }
    }
    std::string low = line.substr(msg);
    for (auto& ch : low) ch = (char)tolower((unsigned char)ch);
    auto has = [&](const char* s) { return low.find(s) != std::string::npos; };

    ImVec4 col = ImGui::GetStyleColorVec4(ImGuiCol_Text);
    if (has("fail") || has("error") || has("invalid") || has("could not") || has("cannot") || has("couldn't") ||
        has("denied"))
        col = kSystem;
    else if (has("attached") || has("saved") || has("loaded") || has("resumed") || has("installed") ||
             has("running as administrator") || has("restored"))
        col = kModule;
    else if (has("detached") || has("exited") || has("suspended") || has("not elevated") || has("cancel"))
        col = kJump;
    else if (has("watching") || has("trace") || has("breakpoint") || has("accesses") || has("writes to"))
        col = kCall;
    else if (has("nop") || has("redirect") || has("patch") || has("cave") || has("detour") || has("assembl"))
        col = kSimd;
    else if (has("scan") || has("results") || has("matches") || has("paths") || has("modules refreshed"))
        col = kMove;
    ImGui::PushStyleColor(ImGuiCol_Text, col);
    ImGui::TextUnformatted(line.c_str() + msg, line.c_str() + line.size());
    ImGui::PopStyleColor();
}

namespace
{
// C++ token colours. Muted like the rest of the palette, but each kind of word has its own hue so
// code reads at a glance: flow keywords stand out from declarations, calls from variables.
const ImVec4 kCppKeyword(0.76f, 0.64f, 0.90f, 1.f);  // violet   const, struct, auto, using ...
const ImVec4 kCppControl(0.88f, 0.60f, 0.76f, 1.f);  // pink     if, for, return, break ...
const ImVec4 kCppType(0.55f, 0.80f, 0.84f, 1.f);     // cyan     int, uint64_t, DWORD ...
const ImVec4 kCppFunction(0.58f, 0.74f, 0.96f, 1.f); // blue     anything called: Foo(...)
const ImVec4 kCppApi(0.93f, 0.80f, 0.52f, 1.f);      // gold     the memhook API: Mem, Print, HOOK, ctx ...
const ImVec4 kCppMacro(0.92f, 0.67f, 0.52f, 1.f);    // orange   ALL_CAPS names
const ImVec4 kCppString(0.74f, 0.85f, 0.60f, 1.f);   // green    "text", 'c', <header>
const ImVec4 kCppEscape(0.86f, 0.93f, 0.70f, 1.f);   // brighter green  \n \t inside strings
const ImVec4 kCppNumber(0.92f, 0.67f, 0.52f, 1.f);   // orange   12, 0x1F, 2.5f
const ImVec4 kCppComment(0.47f, 0.52f, 0.47f, 1.f);  // grey-green
const ImVec4 kCppPreproc(0.82f, 0.62f, 0.86f, 1.f);  // orchid   #include, #define
const ImVec4 kCppMember(0.82f, 0.85f, 0.92f, 1.f);   // light    after . or ->
const ImVec4 kCppPunct(0.60f, 0.63f, 0.70f, 1.f);    // operators
// Brackets by nesting depth, so matching pairs share a colour.
const ImVec4 kCppBracket[3] = { ImVec4(0.90f, 0.80f, 0.50f, 1.f), ImVec4(0.80f, 0.60f, 0.88f, 1.f),
                                ImVec4(0.55f, 0.75f, 0.95f, 1.f) };

const std::unordered_set<std::string>& ControlWords()
{
    static const std::unordered_set<std::string> k = { "if", "else", "for", "while", "do", "switch", "case",
                                                        "default", "break", "continue", "return", "goto", "try",
                                                        "catch", "throw", "__try", "__except", "co_return" };
    return k;
}
bool IsKeyword(const std::string& w)
{
    static const std::unordered_set<std::string> k = {
        "alignas","alignof","and","asm","auto","class","const","consteval","constexpr","constinit",
        "const_cast","decltype","delete","dynamic_cast","enum","explicit","export","extern","false","friend",
        "inline","mutable","namespace","new","noexcept","not","nullptr","operator","or","private","protected",
        "public","register","reinterpret_cast","sizeof","static","static_assert","static_cast","struct",
        "template","this","thread_local","true","typedef","typename","union","using","virtual","volatile",
        "__declspec","__forceinline"
    };
    return k.count(w) != 0;
}
bool IsType(const std::string& w)
{
    static const std::unordered_set<std::string> t = {
        "void","bool","char","short","int","long","float","double","signed","unsigned","wchar_t","size_t",
        "int8_t","int16_t","int32_t","int64_t","uint8_t","uint16_t","uint32_t","uint64_t","intptr_t","uintptr_t",
        "ptrdiff_t","DWORD","WORD","BYTE","QWORD","HANDLE","HMODULE","LPVOID","BOOL","UINT","ULONG","Context",
        "Xmm","std","string","vector"
    };
    return t.count(w) != 0;
}
bool IsApi(const std::string& w)
{
    static const std::unordered_set<std::string> a = { "HOOK", "ctx", "Mem", "Read", "Write", "Ptr", "Module",
                                                       "Fn", "Original", "Print", "Watch", "Copy", "OnRun", "main",
                                                       "OnEnable", "OnDisable", "memhook", "Keep",
                                                       "Aob", "AobAll", "Rel32" };
    return a.count(w) != 0;
}
bool IsMacroName(const std::string& w)
{
    if (w.size() < 2) return false;
    bool letter = false;
    for (char c : w)
    {
        if (islower((unsigned char)c)) return false;
        letter |= isupper((unsigned char)c) != 0;
    }
    return letter;
}
} // namespace

const std::vector<CodeWord>& CppWords()
{
    static const std::vector<CodeWord> words = [] {
        std::vector<CodeWord> v = {
            // memhook API (what code in a hook can call)
            { "HOOK", "HOOK(\"", "HOOK(\"game.exe+1A2B30\") { ... }  runs at that address", WordKind::Function },
            { "Mem", "Mem<", "Mem<T>(addr)  game memory as a variable", WordKind::Function },
            { "Read", "Read<", "Read<T>(addr)  read a value (a bad address never crashes)", WordKind::Function },
            { "Write", "Write<", "Write<T>(addr, v)  write a value", WordKind::Function },
            { "Ptr", "Ptr(", "Ptr(base, 0x10, 0x18)  follow a pointer chain", WordKind::Function },
            { "Module", "Module(\"", "Module(\"game.exe\")  a module's base address", WordKind::Function },
            { "Fn", "Fn<", "Fn<int(int, int)>(addr)(2, 3)  call a game function", WordKind::Function },
            { "Original", "Original(\"", "Original(\"game.exe+55A0\")  a HOOKed function, unhooked", WordKind::Function },
            { "Print", "Print(\"", "Print(\"hp=%d\\n\", hp)  text in the output", WordKind::Function },
            { "Watch", "Watch(\"", "Watch(\"hp\", hp)  live value in the Watch table", WordKind::Function },
            { "Keep", "Keep<", "Keep<T>(\"name\")  a variable that survives rebuilds", WordKind::Function },
            { "Aob", "Aob(\"", "Aob(\"48 8B 05 ?? ?? ?? ??\", \"game.exe\")  find a byte pattern", WordKind::Function },
            { "AobAll", "AobAll(\"", "AobAll(\"pattern\", module)  every match of a pattern", WordKind::Function },
            { "Rel32", "Rel32(", "Rel32(addr)  where a call / rip-relative offset at addr points", WordKind::Function },
            { "Copy", "Copy(", "Copy(dst, src, n)  copy memory safely", WordKind::Function },
            { "main", "main", "int main(int argc, char** argv)  runs on Run (F6); argv = the params", WordKind::Function },
            { "OnRun", "OnRun", "void OnRun(const char* args)  the older Run (F6): params as one string", WordKind::Function },
            { "OnEnable", "OnEnable", "void OnEnable()  cheat-table script switched on", WordKind::Function },
            { "OnDisable", "OnDisable", "void OnDisable()  cheat-table script switched off", WordKind::Function },
            { "ctx", "ctx", "the registers at a HOOK (ctx.rax, ctx.Skip() ...)", WordKind::Name },
        };
        for (const char* t : { "void","bool","char","short","int","long","float","double","unsigned","size_t",
                               "int8_t","int16_t","int32_t","int64_t","uint8_t","uint16_t","uint32_t","uint64_t",
                               "uintptr_t","intptr_t","DWORD","BYTE","WORD","HANDLE","HMODULE","BOOL" })
            v.push_back({ t, t, "type", WordKind::Type });
        for (const char* k : { "auto","const","constexpr","static","struct","class","enum","namespace","using",
                               "template","typename","nullptr","true","false","sizeof","static_cast",
                               "reinterpret_cast","inline","if","else","for","while","switch","case","default",
                               "break","continue","return" })
            v.push_back({ k, k, "keyword", WordKind::Keyword });
        return v;
    }();
    return words;
}

const std::vector<CodeWord>& CtxMembers()
{
    static const std::vector<CodeWord> words = [] {
        std::vector<CodeWord> v;
        for (const char* r : { "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12",
                               "r13","r14","r15","rflags" })
            v.push_back({ r, r, std::string(r) == "rsp" ? "register (read-only)" : "register", WordKind::Member });
        v.push_back({ "xmm", "xmm[", "xmm[i].f / .d  float registers xmm0-15", WordKind::Member });
        v.push_back({ "Skip", "Skip()", "don't run the hooked instruction", WordKind::Function });
        v.push_back({ "Return", "Return(", "return from the function now (first instruction only)", WordKind::Function });
        v.push_back({ "Arg", "Arg<", "Arg<T>(i)  argument i, on a function's first instruction", WordKind::Function });
        return v;
    }();
    return words;
}

ImVec4 WordColor(WordKind kind)
{
    switch (kind)
    {
    case WordKind::Keyword: return kCppKeyword;
    case WordKind::Type: return kCppType;
    case WordKind::Function: return kCppApi;
    case WordKind::Member: return kCppMember;
    default: return ImGui::GetStyleColorVec4(ImGuiCol_Text);
    }
}

ImVec2 DrawCppCode(ImDrawList* dl, ImVec2 origin, const char* s, float alpha)
{
    const float lineH = ImGui::GetTextLineHeight();
    const ImVec4 textCol = ImGui::GetStyleColorVec4(ImGuiCol_Text);
    ImVec2 pos = origin;
    float maxX = origin.x;

    auto draw = [&](const char* b, const char* e, const ImVec4& c) {
        if (e <= b) return;
        ImVec4 cc(c.x, c.y, c.z, c.w * alpha);
        dl->AddText(pos, ImGui::GetColorU32(cc), b, e);
        pos.x += TextAdvance(b, e);
        if (pos.x > maxX) maxX = pos.x;
    };
    // A string or char literal, with its escape sequences picked out.
    auto drawString = [&](const char* b, const char* e) {
        const char* run = b;
        for (const char* q = b; q < e;)
        {
            if (*q == '\\' && q + 1 < e)
            {
                draw(run, q, kCppString);
                draw(q, q + 2, kCppEscape);
                q += 2;
                run = q;
            }
            else if (*q == '%' && q + 1 < e && *b == '"' && q[1] != '%' && q[1] != '"')
            {
                // printf-style format spec (%d, %.2f, %llX): part of how Print() reads
                const char* f = q + 1;
                while (f < e && strchr("-+ #0123456789.lhzjt", *f)) f++;
                if (f < e && strchr("diouxXeEfFgGaAcspn", *f))
                {
                    draw(run, q, kCppString);
                    draw(q, f + 1, kCppEscape);
                    q = f + 1;
                    run = q;
                }
                else q++;
            }
            else q++;
        }
        draw(run, e, kCppString);
    };

    bool block = false;    // inside /* */
    bool lineStart = true; // only whitespace so far on this line (for #directives)
    bool include = false;  // after #include: <header> is a string
    int depth = 0;         // bracket nesting, for the bracket colours
    const char* p = s;
    while (*p)
    {
        if (*p == '\n') { pos.x = origin.x; pos.y += lineH; p++; lineStart = true; include = false; continue; }
        if (block)
        {
            const char* b = p;
            while (*p && *p != '\n') { if (p[0] == '*' && p[1] == '/') { p += 2; block = false; break; } p++; }
            draw(b, p, kCppComment);
            continue;
        }
        if (*p == ' ' || *p == '\t' || *p == '\r') { const char* b = p; while (*p == ' ' || *p == '\t' || *p == '\r') p++; draw(b, p, textCol); continue; }
        if (p[0] == '/' && p[1] == '/') { const char* b = p; while (*p && *p != '\n') p++; draw(b, p, kCppComment); continue; }
        if (p[0] == '/' && p[1] == '*')
        {
            const char* b = p; p += 2; block = true;
            while (*p && *p != '\n') { if (p[0] == '*' && p[1] == '/') { p += 2; block = false; break; } p++; }
            draw(b, p, kCppComment);
            continue;
        }
        const bool atLineStart = lineStart;
        lineStart = false;
        if (*p == '"' || *p == '\'')
        {
            char q = *p; const char* b = p; p++;
            while (*p && *p != '\n') { if (*p == '\\' && p[1]) { p += 2; continue; } if (*p == q) { p++; break; } p++; }
            drawString(b, p);
            continue;
        }
        if (include && *p == '<')
        {
            const char* b = p;
            while (*p && *p != '\n' && *p != '>') p++;
            if (*p == '>') p++;
            draw(b, p, kCppString);
            continue;
        }
        if (*p == '#' && atLineStart)
        {
            const char* b = p; p++;
            while (*p == ' ' || *p == '\t') p++;
            const char* w = p;
            while (isalpha((unsigned char)*p)) p++;
            include = std::string(w, p) == "include";
            draw(b, p, kCppPreproc);
            continue;
        }
        if (isdigit((unsigned char)*p) || (*p == '.' && isdigit((unsigned char)p[1])))
        {
            const char* b = p;
            if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) { p += 2; while (isxdigit((unsigned char)*p) || *p == '\'') p++; }
            else { while (isalnum((unsigned char)*p) || *p == '.' || *p == '\'') p++; }
            while (isalpha((unsigned char)*p)) p++; // suffixes: u, ll, f
            draw(b, p, kCppNumber);
            continue;
        }
        if (isalpha((unsigned char)*p) || *p == '_')
        {
            const char* b = p;
            while (isalnum((unsigned char)*p) || *p == '_') p++;
            const std::string id(b, p);
            // What comes before and after decides calls and members.
            const char* n = p;
            while (*n == ' ' || *n == '\t') n++;
            const bool call = *n == '(' || (*n == '<' && IsApi(id));
            const bool member = (b > s && b[-1] == '.') || (b > s + 1 && b[-1] == '>' && b[-2] == '-');
            ImVec4 c = textCol;
            if (ControlWords().count(id)) c = kCppControl;
            else if (IsKeyword(id)) c = kCppKeyword;
            else if (IsApi(id) && !member) c = kCppApi;
            else if (IsType(id)) c = kCppType;
            else if (call) c = kCppFunction;
            else if (member) c = kCppMember;
            else if (IsMacroName(id)) c = kCppMacro;
            draw(b, p, c);
            continue;
        }
        if (strchr("([{", *p))
        {
            draw(p, p + 1, kCppBracket[depth % 3]);
            depth++;
            p++;
            continue;
        }
        if (strchr(")]}", *p))
        {
            if (depth > 0) depth--;
            draw(p, p + 1, kCppBracket[depth % 3]);
            p++;
            continue;
        }
        const char* b = p; p++; draw(b, p, kCppPunct);
    }
    return ImVec2(maxX - origin.x, (pos.y + lineH) - origin.y);
}

ImVec2 DrawAsmCode(ImDrawList* dl, ImVec2 origin, const char* s, float alpha)
{
    const float lineH = ImGui::GetTextLineHeight();
    float y = origin.y, maxX = origin.x;
    const char* p = s;
    while (true)
    {
        const char* nl = p;
        while (*nl && *nl != '\n') nl++;
        std::string line(p, nl);
        while (!line.empty() && line.back() == '\r') line.pop_back();
        float endX = DrawInstruction(dl, ImVec2(origin.x, y), line.c_str(), alpha);
        if (endX > maxX) maxX = endX;
        y += lineH;
        if (!*nl) break;
        p = nl + 1;
    }
    return ImVec2(maxX - origin.x, y - origin.y);
}
} // namespace Syntax
