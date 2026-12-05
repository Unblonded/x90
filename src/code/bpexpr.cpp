#include "code/bpexpr.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace
{
struct Tok
{
    enum Kind { End, Num, Float, Name, Op } kind = End;
    std::string text;
    uint64_t num = 0;
    double fnum = 0;
};

bool IsNameStart(char c) { return std::isalpha((unsigned char)c) || c == '_' || c == '@' || c == '$' || c == '?'; }
bool IsNameChar(char c) { return std::isalnum((unsigned char)c) || c == '_' || c == '.' || c == '@' || c == '$' || c == '?'; }
bool AllHex(const std::string& s)
{
    if (s.empty() || s.size() > 16) return false;
    for (char c : s)
        if (!std::isxdigit((unsigned char)c)) return false;
    return true;
}

std::string Lower(std::string s)
{
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

// Register name -> index (0-15 gp, 16 ip, 17 flags) and width in bits.
bool RegisterByName(const std::string& n, int& idx, int& width)
{
    static const char* r64[] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi" };
    static const char* r32[] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
    static const char* r16[] = { "ax", "cx", "dx", "bx", "sp", "bp", "si", "di" };
    static const char* r8[] = { "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil" };
    const std::string s = Lower(n);
    for (int i = 0; i < 8; i++)
    {
        if (s == r64[i]) { idx = i; width = 64; return true; }
        if (s == r32[i]) { idx = i; width = 32; return true; }
        if (s == r16[i]) { idx = i; width = 16; return true; }
        if (s == r8[i]) { idx = i; width = 8; return true; }
    }
    if (s == "rip" || s == "eip") { idx = 16; width = s == "rip" ? 64 : 32; return true; }
    if (s == "flags" || s == "rflags" || s == "eflags") { idx = 17; width = 64; return true; }
    if (s.size() >= 2 && s[0] == 'r' && std::isdigit((unsigned char)s[1]))
    {
        char* end = nullptr;
        const long k = std::strtol(s.c_str() + 1, &end, 10);
        if (k < 8 || k > 15) return false;
        const std::string suffix = end;
        idx = (int)k;
        if (suffix.empty()) width = 64;
        else if (suffix == "d") width = 32;
        else if (suffix == "w") width = 16;
        else if (suffix == "b") width = 8;
        else return false;
        return true;
    }
    return false;
}

class Lexer
{
public:
    explicit Lexer(const std::string& s) : m_s(s) {}
    bool Next(Tok& t, std::string& err)
    {
        while (m_p < m_s.size() && std::isspace((unsigned char)m_s[m_p])) m_p++;
        t = Tok{};
        if (m_p >= m_s.size()) return true;
        const char c = m_s[m_p];
        if (c == '"')
        {
            const size_t close = m_s.find('"', m_p + 1);
            if (close == std::string::npos) { err = "A quote isn't closed"; return false; }
            t.kind = Tok::Name;
            t.text = m_s.substr(m_p + 1, close - m_p - 1);
            m_p = close + 1;
            return true;
        }
        if (c == '#')
        {
            size_t q = m_p + 1;
            while (q < m_s.size() && (std::isdigit((unsigned char)m_s[q]) || m_s[q] == '.')) q++;
            const std::string d = m_s.substr(m_p + 1, q - m_p - 1);
            if (d.empty()) { err = "# needs a decimal number after it"; return false; }
            m_p = q;
            if (d.find('.') != std::string::npos) { t.kind = Tok::Float; t.fnum = std::strtod(d.c_str(), nullptr); }
            else { t.kind = Tok::Num; t.num = std::strtoull(d.c_str(), nullptr, 10); }
            t.text = "#" + d;
            return true;
        }
        if (IsNameStart(c) || std::isdigit((unsigned char)c))
        {
            size_t q = m_p;
            while (q < m_s.size())
            {
                if (IsNameChar(m_s[q])) { q++; continue; }
                // module!Symbol: the ! belongs to the name (not "!=").
                if (m_s[q] == '!' && q + 1 < m_s.size() && IsNameStart(m_s[q + 1])) { q++; continue; }
                break;
            }
            t.text = m_s.substr(m_p, q - m_p);
            m_p = q;
            std::string w = t.text;
            if (w.size() > 2 && w[0] == '0' && (w[1] == 'x' || w[1] == 'X') && AllHex(w.substr(2)))
            {
                t.kind = Tok::Num;
                t.num = std::strtoull(w.c_str() + 2, nullptr, 16);
                return true;
            }
            if (std::isdigit((unsigned char)w[0]) && w.find('.') != std::string::npos)
            {
                char* end = nullptr;
                const double v = std::strtod(w.c_str(), &end);
                if (end && *end == 0)
                {
                    t.kind = Tok::Float;
                    t.fnum = v;
                    return true;
                }
            }
            t.kind = Tok::Name; // a register, a hex number or a module / symbol: the parser decides
            return true;
        }
        static const char* ops[] = { "||", "&&", "==", "!=", "<=", ">=", "<<", ">>", "|", "^", "&", "<", ">",
                                     "+", "-", "*", "/", "%", "!", "~", "(", ")", "[", "]" };
        for (const char* op : ops)
        {
            const size_t n = std::strlen(op);
            if (m_s.compare(m_p, n, op) == 0)
            {
                t.kind = Tok::Op;
                t.text = op;
                m_p += n;
                return true;
            }
        }
        err = std::string("Unexpected '") + c + "'";
        return false;
    }

private:
    const std::string& m_s;
    size_t m_p = 0;
};

class Parser
{
public:
    Parser(std::vector<BpExpr::Node>& nodes, const BpExpr::Resolver& resolve) : m_nodes(nodes), m_resolve(resolve) {}

    bool Run(const std::string& text, int& root, std::string& err)
    {
        Lexer lex(text);
        for (;;)
        {
            Tok t;
            if (!lex.Next(t, err)) return false;
            if (t.kind == Tok::End) break;
            m_toks.push_back(t);
        }
        m_err = &err;
        root = Binary(0);
        if (root < 0) return false;
        if (m_i < m_toks.size()) return Fail("Unexpected '" + m_toks[m_i].text + "'");
        return true;
    }

private:
    bool Fail(const std::string& e)
    {
        if (m_err->empty()) *m_err = e;
        return false;
    }
    bool IsOp(const char* op) const { return m_i < m_toks.size() && m_toks[m_i].kind == Tok::Op && m_toks[m_i].text == op; }
    int Add(BpExpr::Node n)
    {
        m_nodes.push_back(n);
        return (int)m_nodes.size() - 1;
    }

    // Precedence climbing: level 0 is ||, the last level * / %.
    int Binary(int level)
    {
        static const std::vector<std::vector<const char*>> levels = {
            { "||" }, { "&&" }, { "|" }, { "^" }, { "&" }, { "==", "!=" }, { "<=", ">=", "<", ">" }, { "<<", ">>" }, { "+", "-" }, { "*", "/", "%" },
        };
        if (level >= (int)levels.size()) return Unary();
        int left = Binary(level + 1);
        if (left < 0) return -1;
        for (;;)
        {
            const char* found = nullptr;
            for (const char* op : levels[level])
                if (IsOp(op)) found = op;
            if (!found) return left;
            m_i++;
            const int right = Binary(level + 1);
            if (right < 0) return -1;
            BpExpr::Node n;
            n.kind = BpExpr::Node::Binary;
            n.op = found;
            n.a = left;
            n.b = right;
            left = Add(n);
        }
    }

    int Unary()
    {
        if (IsOp("-") || IsOp("!") || IsOp("~"))
        {
            BpExpr::Node n;
            n.kind = BpExpr::Node::Unary;
            n.op = m_toks[m_i++].text;
            n.a = Unary();
            if (n.a < 0) return -1;
            return Add(n);
        }
        return Primary();
    }

    int Primary()
    {
        if (m_i >= m_toks.size()) return Fail("The expression ends too early"), -1;
        const Tok t = m_toks[m_i++];
        if (t.kind == Tok::Op && t.text == "(")
        {
            const int n = Binary(0);
            if (n < 0) return -1;
            if (!IsOp(")")) return Fail("A ( isn't closed"), -1;
            m_i++;
            return n;
        }
        if (t.kind == Tok::Op && t.text == "[") return ReadOf(0);
        if (t.kind == Tok::Num)
        {
            BpExpr::Node n;
            n.num = t.num;
            return Add(n);
        }
        if (t.kind == Tok::Float)
        {
            BpExpr::Node n;
            n.kind = BpExpr::Node::Float;
            n.fnum = t.fnum;
            return Add(n);
        }
        if (t.kind == Tok::Name)
        {
            const std::string low = Lower(t.text);
            // Typed reads: dword[...], float[...]
            static const struct { const char* name; int type; } types[] = {
                { "byte", 1 }, { "word", 2 }, { "dword", 4 }, { "qword", 8 }, { "float", -4 }, { "double", -8 },
            };
            if (IsOp("["))
                for (const auto& ty : types)
                    if (low == ty.name)
                    {
                        m_i++;
                        return ReadOf(ty.type);
                    }
            int idx = 0, width = 64;
            if (RegisterByName(t.text, idx, width))
            {
                BpExpr::Node n;
                n.kind = BpExpr::Node::Reg;
                n.reg = idx;
                n.width = width;
                return Add(n);
            }
            if (AllHex(t.text))
            {
                BpExpr::Node n;
                n.num = std::strtoull(t.text.c_str(), nullptr, 16);
                return Add(n);
            }
            uint64_t v = 0;
            if (m_resolve && m_resolve(t.text, v))
            {
                BpExpr::Node n;
                n.num = v;
                return Add(n);
            }
            return Fail("Don't know '" + t.text + "' (not a register, number, module or symbol)"), -1;
        }
        return Fail("Unexpected '" + t.text + "'"), -1;
    }

    int ReadOf(int type) // after the '['
    {
        const int inner = Binary(0);
        if (inner < 0) return -1;
        if (!IsOp("]")) return Fail("A [ isn't closed"), -1;
        m_i++;
        BpExpr::Node n;
        n.kind = BpExpr::Node::Read;
        n.readType = type;
        n.a = inner;
        return Add(n);
    }

    std::vector<BpExpr::Node>& m_nodes;
    const BpExpr::Resolver& m_resolve;
    std::vector<Tok> m_toks;
    size_t m_i = 0;
    std::string* m_err = nullptr;
};
} // namespace

std::string BpValue::Text() const
{
    char b[64];
    if (isFloat) snprintf(b, sizeof(b), "%.6g", f);
    else if ((int64_t)i < 0 && (int64_t)i > -1000000) snprintf(b, sizeof(b), "%llX (%lld)", (unsigned long long)i, (long long)i);
    else if (i < 10) snprintf(b, sizeof(b), "%llu", (unsigned long long)i);
    else snprintf(b, sizeof(b), "%llX (%llu)", (unsigned long long)i, (unsigned long long)i);
    return b;
}

bool BpExpr::Parse(const std::string& text, bool is64, const Resolver& resolve, std::string& error)
{
    m_nodes.clear();
    m_root = -1;
    m_is64 = is64;
    error.clear();
    bool blank = true;
    for (char c : text) blank &= std::isspace((unsigned char)c) != 0;
    if (blank) return true;
    Parser p(m_nodes, resolve);
    if (!p.Run(text, m_root, error))
    {
        m_nodes.clear();
        m_root = -1;
        if (error.empty()) error = "Can't read that expression";
        return false;
    }
    return true;
}

bool BpExpr::Eval(const TraceRegs& regs, const Reader& read, BpValue& out) const
{
    out = BpValue{};
    if (m_root < 0) return false;
    return EvalNode(m_root, regs, read, out);
}

bool BpExpr::EvalNode(int idx, const TraceRegs& regs, const Reader& read, BpValue& out) const
{
    const Node& n = m_nodes[idx];
    out = BpValue{};
    switch (n.kind)
    {
    case Node::Num:
        out.i = n.num;
        return true;
    case Node::Float:
        out.isFloat = true;
        out.f = n.fnum;
        return true;
    case Node::Reg:
    {
        uint64_t v = n.reg < 16 ? regs.gp[n.reg] : n.reg == 16 ? regs.ip : regs.flags;
        if (n.width < 64) v &= (1ull << n.width) - 1;
        out.i = v;
        return true;
    }
    case Node::Read:
    {
        BpValue a;
        if (!EvalNode(n.a, regs, read, a)) return false;
        const uint64_t addr = a.isFloat ? (uint64_t)a.f : a.i;
        int size = n.readType == 0 ? (m_is64 ? 8 : 4) : n.readType < 0 ? -n.readType : n.readType;
        uint8_t buf[8] = {};
        if (!read(addr, buf, (size_t)size)) return false;
        if (n.readType == -4)
        {
            float f;
            memcpy(&f, buf, 4);
            out.isFloat = true;
            out.f = f;
        }
        else if (n.readType == -8)
        {
            memcpy(&out.f, buf, 8);
            out.isFloat = true;
        }
        else memcpy(&out.i, buf, (size_t)size);
        return true;
    }
    case Node::Unary:
    {
        BpValue a;
        if (!EvalNode(n.a, regs, read, a)) return false;
        if (n.op == "!") { out.i = a.Truthy() ? 0 : 1; return true; }
        if (n.op == "~") { out.i = ~(a.isFloat ? (uint64_t)(int64_t)a.f : a.i); return true; }
        if (a.isFloat) { out.isFloat = true; out.f = -a.f; }
        else out.i = (uint64_t)(-(int64_t)a.i);
        return true;
    }
    case Node::Binary:
    {
        BpValue a, b;
        if (!EvalNode(n.a, regs, read, a)) return false;
        const std::string& op = n.op;
        if (op == "&&" || op == "||")
        {
            const bool left = a.Truthy();
            if (op == "&&" && !left) { out.i = 0; return true; }
            if (op == "||" && left) { out.i = 1; return true; }
            if (!EvalNode(n.b, regs, read, b)) return false;
            out.i = b.Truthy() ? 1 : 0;
            return true;
        }
        if (!EvalNode(n.b, regs, read, b)) return false;
        const bool fl = a.isFloat || b.isFloat;
        if (op == "==" || op == "!=" || op == "<" || op == ">" || op == "<=" || op == ">=")
        {
            int cmp;
            if (fl) cmp = a.AsDouble() < b.AsDouble() ? -1 : a.AsDouble() > b.AsDouble() ? 1 : 0;
            else cmp = (int64_t)a.i < (int64_t)b.i ? -1 : (int64_t)a.i > (int64_t)b.i ? 1 : 0;
            const bool r = op == "==" ? cmp == 0 : op == "!=" ? cmp != 0 : op == "<" ? cmp < 0 : op == ">" ? cmp > 0
                         : op == "<=" ? cmp <= 0 : cmp >= 0;
            out.i = r ? 1 : 0;
            return true;
        }
        if (fl && (op == "+" || op == "-" || op == "*" || op == "/"))
        {
            const double x = a.AsDouble(), y = b.AsDouble();
            out.isFloat = true;
            out.f = op == "+" ? x + y : op == "-" ? x - y : op == "*" ? x * y : (y != 0 ? x / y : 0);
            return true;
        }
        const uint64_t x = a.isFloat ? (uint64_t)(int64_t)a.f : a.i, y = b.isFloat ? (uint64_t)(int64_t)b.f : b.i;
        if (op == "+") out.i = x + y;
        else if (op == "-") out.i = x - y;
        else if (op == "*") out.i = x * y;
        else if (op == "/" || op == "%")
        {
            if (y == 0) return false;
            out.i = op == "/" ? x / y : x % y;
        }
        else if (op == "&") out.i = x & y;
        else if (op == "|") out.i = x | y;
        else if (op == "^") out.i = x ^ y;
        else if (op == "<<") out.i = y >= 64 ? 0 : x << y;
        else if (op == ">>") out.i = y >= 64 ? 0 : x >> y;
        else return false;
        return true;
    }
    }
    return false;
}
