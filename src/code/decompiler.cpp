#include "code/decompiler.h"
#include "code/disasm.h"
#include "core/strutil.h"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <cctype>
#include <climits>
#include <cstddef>
#include <functional>
#include <iterator>
#include <memory>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <sstream>
#include <unordered_map>
#include <set>
#include <string>
#include <vector>

namespace
{
constexpr size_t kMaxInstructions = 6000;
constexpr uint64_t kUnboundedRange = 0x10000;

struct RuntimeFunction
{
    DWORD begin;
    DWORD end;
    DWORD unwind;
};

// A module's x64 exception directory (.pdata): one entry per function or split-off chunk, by RVA.
struct Pdata
{
    uint64_t base = 0;
    std::vector<RuntimeFunction> table;

    bool Load(const Process& proc, uint64_t address)
    {
        ModuleInfo mod;
        if (!proc.Is64() || !proc.ModuleFromAddress(address, mod)) return false;
        if (base == mod.base && !table.empty()) return true;
        table.clear();
        base = mod.base;
        DWORD lfanew = 0;
        if (!proc.ReadExact(mod.base + 0x3C, &lfanew, sizeof(lfanew))) return false;
        IMAGE_NT_HEADERS64 nt{};
        if (!proc.ReadExact(mod.base + lfanew, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE) return false;
        const IMAGE_DATA_DIRECTORY dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (!dir.VirtualAddress || dir.Size < sizeof(RuntimeFunction)) return false;
        table.resize(dir.Size / sizeof(RuntimeFunction));
        if (!proc.ReadExact(mod.base + dir.VirtualAddress, table.data(), table.size() * sizeof(RuntimeFunction)))
        {
            table.clear();
            return false;
        }
        return true;
    }

    const RuntimeFunction* Find(uint64_t address) const
    {
        if (table.empty() || address < base) return nullptr;
        const DWORD rva = (DWORD)(address - base);
        auto it = std::upper_bound(table.begin(), table.end(), rva,
                                   [](DWORD v, const RuntimeFunction& f) { return v < f.begin; });
        if (it == table.begin()) return nullptr;
        --it;
        return rva >= it->begin && rva < it->end ? &*it : nullptr;
    }

    // The primary function a chained (split-off) chunk belongs to; `f` itself when it isn't one.
    RuntimeFunction Root(const Process& proc, RuntimeFunction f, bool* chained = nullptr) const
    {
        if (chained) *chained = false;
        for (int depth = 0; depth < 32 && !(f.unwind & 1); depth++)
        {
            uint8_t hdr[4] = {};
            if (!proc.ReadExact(base + f.unwind, hdr, 4) || !((hdr[0] >> 3) & UNW_FLAG_CHAININFO)) break;
            RuntimeFunction parent{};
            const uint64_t at = base + f.unwind + 4 + (uint64_t)((hdr[2] + 1) & ~1) * 2;
            if (!proc.ReadExact(at, &parent, sizeof(parent))) break;
            f = parent;
            if (chained) *chained = true;
        }
        return f;
    }
};

// Reads [begin, end) of the function containing `address` from the x64 exception directory.
// `chained` (optional) is set when that entry only continues another one (a split-off chunk).
bool FindFunctionBounds(const Process& proc, uint64_t address, uint64_t& begin, uint64_t& end, bool* chained = nullptr)
{
    Pdata p;
    if (!p.Load(proc, address)) return false;
    const RuntimeFunction* f = p.Find(address);
    if (!f) return false;
    begin = p.base + f->begin;
    end = p.base + f->end;
    if (chained)
    {
        uint8_t verFlags = 0;
        *chained = proc.ReadExact(p.base + f->unwind, &verFlags, 1) && ((verFlags >> 3) & UNW_FLAG_CHAININFO);
    }
    return true;
}

std::string UIntType(int bits)
{
    switch (bits)
    {
    case 8: return "uint8_t";
    case 16: return "uint16_t";
    case 32: return "uint32_t";
    case 128: return "__m128";
    default: return "uint64_t";
    }
}

std::string TypeName(int bits, bool sgn, bool fp)
{
    if (fp) return bits == 32 ? "float" : bits == 64 ? "double" : "__m128";
    if (bits == 128) return "__m128";
    if (bits != 8 && bits != 16 && bits != 32) bits = 64;
    return std::string(sgn ? "int" : "uint") + std::to_string(bits) + "_t";
}

std::string HexNum(uint64_t v)
{
    char b[24];
    snprintf(b, sizeof(b), "0x%llX", (unsigned long long)v);
    return b;
}

std::string HexBare(uint64_t v)
{
    char b[24];
    snprintf(b, sizeof(b), "%llX", (unsigned long long)v);
    return b;
}

bool IsIdent(char c) { return isalnum((unsigned char)c) || c == '_'; }

std::string Join(const std::vector<std::string>& v, const std::string& sep)
{
    std::string r;
    for (size_t i = 0; i < v.size(); i++) r += (i ? sep : "") + v[i];
    return r;
}

// "KERNELBASE.dll" -> "KERNELBASE": a prefix for names in other modules.
std::string ModuleStem(const std::string& name)
{
    std::string s = name;
    const size_t dot = s.rfind('.');
    if (dot != std::string::npos && dot > 0) s.erase(dot);
    for (char& c : s)
        if (!IsIdent(c)) c = '_';
    return s;
}

// --- names: debug symbols when loaded, else each module's exports ---------------

class Namer
{
public:
    explicit Namer(const Process& p) : m_proc(p) {}

    // "CreateFileW" when `a` is the start of a named function or variable, "" otherwise.
    std::string At(uint64_t a)
    {
        std::string n;
        uint64_t disp = 1;
        if (m_proc.Symbols().NameAt(a, n, &disp) && disp == 0 && !n.empty())
        {
            const size_t bang = n.find('!');
            return bang == std::string::npos ? n : n.substr(bang + 1);
        }
        ModuleInfo mod;
        if (!m_proc.ModuleFromAddress(a, mod)) return {};
        auto it = m_exports.find(mod.base);
        if (it == m_exports.end()) it = m_exports.emplace(mod.base, LoadExports(mod)).first;
        auto f = it->second.find((uint32_t)(a - mod.base));
        return f == it->second.end() ? std::string() : f->second;
    }

    // The module's Control Flow Guard pointers: calls through them are checks / calls of rax.
    void Guard(uint64_t address, uint64_t& check, uint64_t& dispatch)
    {
        check = dispatch = 0;
        ModuleInfo mod;
        if (!m_proc.Is64() || !m_proc.ModuleFromAddress(address, mod)) return;
        auto it = m_guard.find(mod.base);
        if (it == m_guard.end())
        {
            std::pair<uint64_t, uint64_t> g{ 0, 0 };
            DWORD lfanew = 0;
            IMAGE_NT_HEADERS64 nt{};
            if (m_proc.ReadExact(mod.base + 0x3C, &lfanew, 4) && m_proc.ReadExact(mod.base + lfanew, &nt, sizeof(nt)))
            {
                const IMAGE_DATA_DIRECTORY d = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
                IMAGE_LOAD_CONFIG_DIRECTORY64 lc{};
                const size_t n = std::min<size_t>(d.Size, sizeof(lc));
                if (d.VirtualAddress && n && m_proc.ReadExact(mod.base + d.VirtualAddress, &lc, n))
                {
                    if (n >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardCFCheckFunctionPointer) + 8)
                        g.first = lc.GuardCFCheckFunctionPointer;
                    if (n >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardCFDispatchFunctionPointer) + 8)
                        g.second = lc.GuardCFDispatchFunctionPointer;
                }
            }
            it = m_guard.emplace(mod.base, g).first;
        }
        check = it->second.first;
        dispatch = it->second.second;
    }

private:
    std::unordered_map<uint32_t, std::string> LoadExports(const ModuleInfo& mod)
    {
        std::unordered_map<uint32_t, std::string> out;
        DWORD lfanew = 0;
        if (!m_proc.ReadExact(mod.base + 0x3C, &lfanew, 4)) return out;
        uint8_t ntBuf[sizeof(IMAGE_NT_HEADERS64)] = {};
        if (!m_proc.ReadExact(mod.base + lfanew, ntBuf, sizeof(ntBuf))) return out;
        const auto* nt64 = (const IMAGE_NT_HEADERS64*)ntBuf;
        const auto* nt32 = (const IMAGE_NT_HEADERS32*)ntBuf;
        if (nt64->Signature != IMAGE_NT_SIGNATURE) return out;
        const IMAGE_DATA_DIRECTORY d = nt64->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC
                                           ? nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]
                                           : nt32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (!d.VirtualAddress || d.Size < sizeof(IMAGE_EXPORT_DIRECTORY) || d.Size > (64u << 20)) return out;
        std::vector<uint8_t> buf(d.Size);
        if (m_proc.Read(mod.base + d.VirtualAddress, buf.data(), buf.size()) < sizeof(IMAGE_EXPORT_DIRECTORY)) return out;
        const auto* ed = (const IMAGE_EXPORT_DIRECTORY*)buf.data();
        auto at = [&](DWORD rva, size_t len) -> const uint8_t* {
            if (rva < d.VirtualAddress || rva - d.VirtualAddress + len > buf.size()) return nullptr;
            return buf.data() + (rva - d.VirtualAddress);
        };
        std::vector<DWORD> funcs(ed->NumberOfFunctions);
        if (!funcs.empty() && m_proc.Read(mod.base + ed->AddressOfFunctions, funcs.data(), funcs.size() * 4) != funcs.size() * 4)
            return out;
        const auto* names = (const DWORD*)at(ed->AddressOfNames, (size_t)ed->NumberOfNames * 4);
        const auto* ords = (const WORD*)at(ed->AddressOfNameOrdinals, (size_t)ed->NumberOfNames * 2);
        if (!names || !ords) return out;
        for (DWORD i = 0; i < ed->NumberOfNames; i++)
        {
            if (ords[i] >= funcs.size()) continue;
            const DWORD rva = funcs[ords[i]];
            if (rva >= d.VirtualAddress && rva < d.VirtualAddress + d.Size) continue; // a forwarder string
            const uint8_t* s = at(names[i], 1);
            if (!s) continue;
            const size_t max = buf.size() - (size_t)(s - buf.data());
            const size_t len = strnlen((const char*)s, max);
            if (len == 0 || len == max) continue;
            out.emplace(rva, std::string((const char*)s, len)); // first name wins for aliases
        }
        return out;
    }

    const Process& m_proc;
    std::unordered_map<uint64_t, std::unordered_map<uint32_t, std::string>> m_exports;
    std::unordered_map<uint64_t, std::pair<uint64_t, uint64_t>> m_guard;
};

// --- the lifted form --------------------------------------------------------------
//
// Locations are the registers the lifter tracks as variables: 16 general-purpose registers, 16 xmm
// registers and the flags (the last compare).
constexpr int kRsp = 4, kRbp = 5, kXmm0 = 16, kFlags = 32, kLocs = 33;

struct Expr;
using EP = std::shared_ptr<Expr>;

enum class EK
{
    Var,    // a register (becomes a named variable)
    Const,  // a number
    Load,   // *(T*)(a[0])
    Stack,  // a stack slot at `off` from the stack pointer on entry
    Global, // a variable at `val` in a module
    Func,   // a function (or other code) at `val`: its name
    Str,    // a string literal (s)
    Bin,    // a[0] s a[1]
    Un,     // s a[0]   ("-", "~", "!", "&")
    Cast,   // (T)a[0]
    Call,   // s(args) or, when `indirect`, (a[0])(args)
    Cmp,    // what the flags hold after cmp / test / arithmetic: a[0] against a[1]
    Cond,   // condition code `s` applied to the flags in a[0]
    Raw     // text as is
};

struct Expr
{
    EK k = EK::Raw;
    int bits = 64;
    bool sgn = false;
    bool fp = false;
    int loc = -1;          // Var
    std::vector<int> defs; // Var: the definitions that reach it
    int web = -1;          // Var: the variable it belongs to
    uint64_t val = 0;      // Const, Global, Func
    int64_t off = 0;       // Stack
    std::string s;
    std::vector<EP> a;
    bool indirect = false; // Call: a[0] is the pointer called
    int argFrom = 0;       // Call: arguments start at a[argFrom]
    bool argsDone = false; // Call: arguments decided
    bool bt = false;       // Cmp from bt: the bit a[1] of a[0]
};

EP Mk(EK k, int bits = 64)
{
    auto e = std::make_shared<Expr>();
    e->k = k;
    e->bits = bits;
    return e;
}
EP MkConst(uint64_t v, int bits)
{
    EP e = Mk(EK::Const, bits);
    if (bits > 0 && bits < 64) v &= (1ull << bits) - 1;
    e->val = v;
    return e;
}
EP MkVar(int loc, int bits, bool fp = false)
{
    EP e = Mk(EK::Var, bits);
    e->loc = loc;
    e->fp = fp;
    return e;
}
EP MkBin(const std::string& op, EP x, EP y, int bits, bool sgn = false)
{
    EP e = Mk(EK::Bin, bits);
    e->s = op;
    e->sgn = sgn;
    e->a = { std::move(x), std::move(y) };
    return e;
}
EP MkUn(const std::string& op, EP x, int bits)
{
    EP e = Mk(EK::Un, bits);
    e->s = op;
    e->a = { std::move(x) };
    return e;
}
EP MkCast(int bits, bool sgn, bool fp, EP x)
{
    EP e = Mk(EK::Cast, bits);
    e->sgn = sgn;
    e->fp = fp;
    e->a = { std::move(x) };
    return e;
}
EP MkRaw(const std::string& s, int bits = 64)
{
    EP e = Mk(EK::Raw, bits);
    e->s = s;
    return e;
}

EP Clone(const EP& e)
{
    if (!e) return nullptr;
    EP c = std::make_shared<Expr>(*e);
    for (EP& x : c->a) x = Clone(x);
    return c;
}

template <class F> void ForEachNode(const EP& e, F&& f)
{
    if (!e) return;
    f(e.get());
    for (const EP& x : e->a) ForEachNode(x, f);
}

int NodeCount(const EP& e)
{
    int n = 0;
    ForEachNode(e, [&](Expr*) { n++; });
    return n;
}

bool HasKind(const EP& e, EK k)
{
    bool r = false;
    ForEachNode(e, [&](Expr* x) { r |= x->k == k; });
    return r;
}

// Reads memory (so it can't move past a store or a call).
bool ReadsMemory(const EP& e)
{
    bool r = false;
    ForEachNode(e, [&](Expr* x) { r |= x->k == EK::Load || x->k == EK::Stack || x->k == EK::Global; });
    return r;
}

bool Equal(const EP& x, const EP& y)
{
    if (!x || !y) return x == y;
    if (x->k != y->k || x->bits != y->bits || x->sgn != y->sgn || x->val != y->val || x->off != y->off ||
        x->s != y->s || x->a.size() != y->a.size() || x->indirect != y->indirect)
        return false;
    if (x->k == EK::Var && (x->web != y->web || x->loc != y->loc)) return false;
    if (x->k == EK::Call) return false; // two calls are never the same value
    for (size_t i = 0; i < x->a.size(); i++)
        if (!Equal(x->a[i], y->a[i])) return false;
    return true;
}

struct Stmt
{
    enum Kind
    {
        Nop,
        Def,   // register `loc` = val
        Store, // dst = val (dst: Load / Stack / Global)
        Eval,  // val;   (a call whose result isn't used)
        Asm    // an instruction left as a comment
    } kind = Nop;
    int loc = -1;
    int bits = 64;
    int id = -1;          // Def: definition number
    EP dst, val;
    EP guard;             // cmov / a conditional tail call: only when this holds
    bool clobber = false; // registers a call may change: never shown
    bool callResult = false;
    bool isReturn = false; // "return val;" (a conditional jump to another function)
    std::string text;
    uint64_t addr = 0;
};

struct Insn
{
    uint64_t address = 0;
    ZydisDecodedInstruction ins{};
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
    std::string text;
};

// A basic block: a run of statements and one way out.
struct Block
{
    enum Kind
    {
        Fall,   // execution falls into the next block
        Jump,   // unconditional branch to `taken`
        Branch, // conditional: `taken` when `cond`, else the next block
        Return, // function returns (`ret` value, or a tail call `tail`)
        End     // dead end (indirect jump, int3, ...)
    };

    uint64_t start = 0;
    std::vector<Stmt> st;
    Kind kind = Fall;
    uint64_t taken = 0;
    uint64_t fall = 0;
    EP cond, ret, tail;

    // Rendered, for the structuring pass.
    std::vector<std::string> stmts;
    std::string condT, condF, retText;
    bool needLabel = false;
};

struct DefInfo
{
    int loc = -1;
    int block = -1; // -1: the value on entry
    int bits = 64;
    bool clobber = false;
    bool callResult = false;
    bool guarded = false;
};

struct Web
{
    int defs = 0;      // definitions (an entry value counts as one)
    int uses = 0;
    bool entry = false; // holds the register's value on entry
    int loc = -1;
    int bits = 0;
    int signedVotes = 0, unsignedVotes = 0;
    bool boolean = false; // flags turned into a bool (see FlagsToBools)
    std::string name;
};

struct RenderStyle
{
    bool hook = false; // Mem<T>(...), Fn<...>, a0.., module-relative addresses
    std::function<std::string(uint64_t)> where;
};

class Lifter
{
public:
    Lifter(const Process& proc, bool x64) : m_proc(proc), m_x64(x64), m_names(proc)
    {
        m_mode = x64 ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LEGACY_32;
        m_dec = MakeDecoder(x64);
        m_fmt = MakeFormatter();
        m_ptr = x64 ? 64 : 32;
    }

    bool Run(uint64_t address, const RenderStyle& style, std::string& out, std::string& error);
    int Omitted() const { return m_omitted; }

private:
    // Decoding / collection
    bool Decode(uint64_t address, Insn& out);
    bool InFunction(uint64_t a) const
    {
        for (const auto& r : m_ranges)
            if (a >= r.first && a < r.second) return true;
        return false;
    }
    bool AddChunk(uint64_t target);
    bool BranchTarget(const Insn& in, uint64_t& target) const;
    bool Collect(uint64_t entry, std::string& error);

    // Lifting
    int GprLoc(ZydisRegister r) const;
    int XmmLoc(ZydisRegister r) const;
    int Bits(ZydisRegister r) const { return (int)ZydisRegisterGetWidth(m_mode, r); }
    EP AddrExpr(const ZydisDecodedOperand& op);
    EP MemExpr(const ZydisDecodedOperand& op, int bits, bool sgn, bool fp);
    EP ReadOp(const ZydisDecodedOperand& op, bool sgn = false);
    EP AddressValue(uint64_t a, int bits);
    void Def(int loc, int bits, EP val, EP guard = nullptr);
    bool Write(const ZydisDecodedOperand& dst, EP val, EP guard = nullptr);
    void Flags(EP lhs, EP rhs, int bits, bool fp = false, bool bt = false);
    void ClobberFlags() { Def(kFlags, 0, nullptr); m_block->st.back().clobber = true; }
    EP CondOf(const Insn& in, bool invert);
    void Emit(Stmt s)
    {
        s.addr = m_cur ? m_cur->address : 0;
        m_block->st.push_back(std::move(s));
    }
    void Asm(const Insn& in);
    void LiftCall(const Insn& in);
    EP CallTo(uint64_t target);
    bool LiftSse(const Insn& in);
    void Lift(const Insn& in);
    void SetTerminator(Block& b, const Insn& in);
    void BuildBlocks(uint64_t entry);

    // Analysis
    void NumberDefs();
    void Reaching(std::vector<std::vector<std::vector<int>>>& in);
    void ResolveUses(bool decideArgs);
    void RemoveSaves();
    void RemoveCookie();
    void StackArgs();
    void FlagsToBools();
    bool SharedCompares();
    bool LiftAtomic(const Insn& in);
    bool FoldAll();
    void DecideReturn();
    void BuildWebs();
    void CountWebs();
    bool SimplifyOnce();
    void Simplify();
    void NameWebs();

    // Rendering
    std::string R(const EP& e, int prec, bool hexCtx = false);
    std::string RLoad(const EP& addr, int bits, bool sgn, bool fp);
    std::string RCond(const Expr& c);
    std::string RNum(uint64_t v, int bits, bool hexCtx);
    std::string RStmt(const Stmt& s);
    std::string VarName(const Expr& v);
    std::string StackName(int64_t off);
    std::string GlobalName(uint64_t a);
    std::string FuncName(uint64_t a);
    bool ReadOnly(uint64_t a);

    // Structuring
    std::vector<int> Succs(int i) const;
    int Idx(uint64_t a) const
    {
        auto it = m_idx.find(a);
        return it == m_idx.end() ? -1 : it->second;
    }
    bool DetectLoop(int i, int end, int& latch, int& exitIdx) const;
    bool SimpleRegion(int lo, int hi, int brk, int cont) const;
    void EmitRange(int begin, int end, int indent, int brk, int cont, int natExit, std::string& out, int noLoopAt = -1);
    void EmitLoop(int i, int latch, int exitIdx, int indent, std::string& out);
    std::string Label(int i) const { return "L_" + HexBare(m_blocks[i].start); }
    static std::string Ind(int n) { return std::string((size_t)n * 4, ' '); }

    const Process& m_proc;
    bool m_x64;
    int m_ptr = 64;
    ZydisMachineMode m_mode;
    ZydisDecoder m_dec{};
    ZydisFormatter m_fmt{};
    Namer m_names;
    Pdata m_pdata;
    RenderStyle m_style;

    uint64_t m_entry = 0, m_root = 0;
    std::vector<std::pair<uint64_t, uint64_t>> m_ranges;
    bool m_bounded = false, m_truncated = false;

    std::map<uint64_t, Insn> m_insns;
    std::vector<Block> m_blocks;
    std::map<uint64_t, int> m_idx;
    std::vector<std::vector<int>> m_preds;

    // While lifting, in address order.
    const Insn* m_cur = nullptr;
    Block* m_block = nullptr;
    int64_t m_rsp = 0;    // stack pointer, relative to its value on entry
    bool m_rspKnown = true;
    std::map<uint64_t, std::pair<bool, int64_t>> m_rspAt; // block start -> stack pointer there
    std::map<int, int64_t> m_alias;                       // register -> stack address it holds
    std::map<int, uint64_t> m_const;                      // register -> constant it was last given

    // Analysis
    std::vector<DefInfo> m_defs;
    std::vector<std::pair<int, std::vector<int>>> m_implicit; // guarded def -> defs it may keep
    std::vector<int> m_uf;
    std::vector<Web> m_webs;
    std::vector<int> m_defWeb;
    bool m_usedEntry[kLocs] = {};
    bool m_param[kLocs] = {};
    bool m_returnsValue = false;
    int m_retBits = 64;
    int m_retLoc = 0;
    bool m_retFp = false;
    int m_maxParam = -1;
    int m_omitted = 0;
    std::set<int64_t> m_shownSlots;

    // Rendering
    std::map<int64_t, std::pair<int, bool>> m_slots; // stack offset -> widest access, float
    std::set<int> m_shownWebs;
};

// --- decoding ---------------------------------------------------------------

bool Lifter::Decode(uint64_t address, Insn& out)
{
    uint8_t buf[ZYDIS_MAX_INSTRUCTION_LENGTH];
    size_t got = m_proc.Read(address, buf, sizeof(buf));
    if (got == 0) return false;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&m_dec, buf, got, &out.ins, out.ops))) return false;
    out.address = address;
    out.text = FormatInsn(m_fmt, out.ins, out.ops, address);
    return true;
}

bool Lifter::BranchTarget(const Insn& in, uint64_t& target) const
{
    if (in.ops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
    return ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&in.ins, &in.ops[0], in.address, &target));
}

// A jump into a split-off chunk of this same function (cold code the compiler moved away): part of it.
bool Lifter::AddChunk(uint64_t target)
{
    if (!m_bounded) return false;
    const RuntimeFunction* f = m_pdata.Find(target);
    if (!f) return false;
    if (m_pdata.base + m_pdata.Root(m_proc, *f).begin != m_root) return false;
    m_ranges.push_back({ m_pdata.base + f->begin, m_pdata.base + f->end });
    return true;
}

bool Lifter::Collect(uint64_t entry, std::string& error)
{
    std::vector<uint64_t> work{ entry };
    while (!work.empty())
    {
        uint64_t a = work.back();
        work.pop_back();
        // Running off the end of a range can land in another chunk of the same function.
        if (m_insns.count(a) || (!InFunction(a) && !AddChunk(a))) continue;
        if (m_insns.size() >= kMaxInstructions)
        {
            m_truncated = true;
            break;
        }
        Insn in;
        if (!Decode(a, in))
        {
            if (a == entry)
            {
                error = "Could not read or decode code at " + Hex(a);
                return false;
            }
            continue;
        }
        m_insns[a] = in;

        uint64_t next = a + in.ins.length;
        uint64_t target = 0;
        switch (in.ins.meta.category)
        {
        case ZYDIS_CATEGORY_RET: break;
        case ZYDIS_CATEGORY_UNCOND_BR:
            if (BranchTarget(in, target) && (InFunction(target) || AddChunk(target))) work.push_back(target);
            break;
        case ZYDIS_CATEGORY_COND_BR:
            if (BranchTarget(in, target) && (InFunction(target) || AddChunk(target))) work.push_back(target);
            work.push_back(next);
            break;
        default:
            if (in.ins.mnemonic == ZYDIS_MNEMONIC_UD2 || in.ins.mnemonic == ZYDIS_MNEMONIC_HLT ||
                in.ins.mnemonic == ZYDIS_MNEMONIC_INT3)
                break;
            work.push_back(next);
            break;
        }
    }
    return !m_insns.empty();
}

// --- lifting ----------------------------------------------------------------

int Lifter::GprLoc(ZydisRegister r) const
{
    if (r == ZYDIS_REGISTER_AH || r == ZYDIS_REGISTER_BH || r == ZYDIS_REGISTER_CH || r == ZYDIS_REGISTER_DH) return -1;
    const ZydisRegister f = ZydisRegisterGetLargestEnclosing(m_mode, r);
    if (f >= ZYDIS_REGISTER_RAX && f <= ZYDIS_REGISTER_R15) return (int)(f - ZYDIS_REGISTER_RAX);
    if (f >= ZYDIS_REGISTER_EAX && f <= ZYDIS_REGISTER_EDI) return (int)(f - ZYDIS_REGISTER_EAX);
    return -1;
}

int Lifter::XmmLoc(ZydisRegister r) const
{
    if (r >= ZYDIS_REGISTER_XMM0 && r <= ZYDIS_REGISTER_XMM15) return kXmm0 + (int)(r - ZYDIS_REGISTER_XMM0);
    return -1;
}

// What `lea` of an address gives, or a constant that is an address: a string, a function, &global.
EP Lifter::AddressValue(uint64_t a, int bits)
{
    ModuleInfo mod;
    if (a < 0x10000 || !m_proc.ModuleFromAddress(a, mod)) return MkConst(a, bits);
    RegionInfo r;
    const bool exec = m_proc.QueryRegion(a, r) && IsExecutable(r.protect);
    if (exec)
    {
        EP f = Mk(EK::Func, bits);
        f->val = a;
        return f;
    }
    // A string literal: printable ASCII or UTF-16 up to a terminator.
    uint8_t buf[160] = {};
    const size_t got = m_proc.Read(a, buf, sizeof(buf));
    auto lit = [](const std::string& raw, bool wide) {
        std::string s = wide ? "L\"" : "\"";
        for (char c : raw)
        {
            if (c == '"' || c == '\\') s += '\\', s += c;
            else if (c == '\n') s += "\\n";
            else if (c == '\r') s += "\\r";
            else if (c == '\t') s += "\\t";
            else s += c;
        }
        return s + "\"";
    };
    auto printable = [](unsigned c) { return (c >= 0x20 && c < 0x7F) || c == '\n' || c == '\r' || c == '\t'; };
    {
        size_t n = 0;
        while (n < got && printable(buf[n])) n++;
        if (n >= 3 && n < got && buf[n] == 0)
        {
            EP s = Mk(EK::Str, bits);
            s->s = lit(std::string((const char*)buf, std::min<size_t>(n, 120)) + (n > 120 ? "..." : ""), false);
            return s;
        }
    }
    {
        size_t n = 0;
        std::string raw;
        while (n + 1 < got && buf[n + 1] == 0 && printable(buf[n])) raw += (char)buf[n], n += 2;
        if (raw.size() >= 2 && n + 1 < got && buf[n] == 0 && buf[n + 1] == 0)
        {
            EP s = Mk(EK::Str, bits);
            s->s = lit(raw, true);
            return s;
        }
    }
    EP g = Mk(EK::Global, 8);
    g->val = a;
    return MkUn("&", g, bits);
}

EP Lifter::AddrExpr(const ZydisDecodedOperand& op)
{
    const int pb = m_ptr;
    if (op.mem.base == ZYDIS_REGISTER_RIP || op.mem.base == ZYDIS_REGISTER_EIP)
    {
        uint64_t abs = 0;
        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&m_cur->ins, &op, m_cur->address, &abs))) return AddressValue(abs, pb);
    }
    const int base = op.mem.base == ZYDIS_REGISTER_NONE ? -1 : GprLoc(op.mem.base);
    const int64_t disp = op.mem.disp.has_displacement ? op.mem.disp.value : 0;
    if (op.mem.segment != ZYDIS_REGISTER_FS && op.mem.segment != ZYDIS_REGISTER_GS)
    {
        // The stack: [rsp + n] or through a register holding a stack address (a frame pointer).
        int64_t at = 0;
        bool stack = false;
        if (base == kRsp && m_rspKnown) at = m_rsp + disp, stack = true;
        else if (base >= 0 && m_alias.count(base)) at = m_alias[base] + disp, stack = true;
        if (stack)
        {
            EP slot = Mk(EK::Stack, 8);
            slot->off = at;
            EP addr = MkUn("&", slot, pb);
            if (op.mem.index == ZYDIS_REGISTER_NONE) return addr;
            const int il = GprLoc(op.mem.index);
            if (il < 0) return nullptr;
            EP idx = MkVar(il, Bits(op.mem.index));
            if (op.mem.scale > 1) idx = MkBin("*", idx, MkConst(op.mem.scale, pb), pb);
            return MkBin("+", MkUn("(uint8_t*)", addr, pb), idx, pb); // byte arithmetic from the slot
        }
        if (base < 0 && op.mem.index == ZYDIS_REGISTER_NONE) return AddressValue((uint64_t)disp & (pb == 64 ? ~0ull : 0xFFFFFFFFull), pb);
    }
    EP e;
    auto add = [&](EP t) { e = e ? MkBin("+", e, t, pb) : t; };
    if (base >= 0) add(MkVar(base, Bits(op.mem.base)));
    else if (op.mem.base != ZYDIS_REGISTER_NONE) return nullptr;
    if (op.mem.index != ZYDIS_REGISTER_NONE)
    {
        const int il = GprLoc(op.mem.index);
        if (il < 0) return nullptr;
        EP idx = MkVar(il, Bits(op.mem.index));
        add(op.mem.scale > 1 ? MkBin("*", idx, MkConst(op.mem.scale, pb), pb) : idx);
    }
    if (disp != 0 || !e)
    {
        if (!e) e = MkConst((uint64_t)disp, pb);
        else if (disp < 0) e = MkBin("-", e, MkConst((uint64_t)-disp, pb), pb);
        else e = MkBin("+", e, MkConst((uint64_t)disp, pb), pb);
    }
    if (op.mem.segment == ZYDIS_REGISTER_FS || op.mem.segment == ZYDIS_REGISTER_GS)
        e = MkBin("+", MkRaw(op.mem.segment == ZYDIS_REGISTER_GS ? "__gs_base" : "__fs_base", pb), e, pb);
    return e;
}

EP Lifter::MemExpr(const ZydisDecodedOperand& op, int bits, bool sgn, bool fp)
{
    // gs:[0x30] and friends: the TEB, read with the intrinsic MSVC has for it.
    if ((op.mem.segment == ZYDIS_REGISTER_GS || op.mem.segment == ZYDIS_REGISTER_FS) &&
        op.mem.base == ZYDIS_REGISTER_NONE && op.mem.index == ZYDIS_REGISTER_NONE)
    {
        const char* w = bits == 8 ? "byte" : bits == 16 ? "word" : bits == 32 ? "dword" : "qword";
        EP c = Mk(EK::Call, bits);
        c->s = std::string(op.mem.segment == ZYDIS_REGISTER_GS ? "__readgs" : "__readfs") + w;
        c->a = { MkConst((uint64_t)op.mem.disp.value, 32) };
        c->argsDone = true;
        return c;
    }
    EP addr = AddrExpr(op);
    if (!addr) return nullptr;
    // A whole stack slot or global, by name.
    if (addr->k == EK::Un && addr->s == "&" && (addr->a[0]->k == EK::Stack || addr->a[0]->k == EK::Global))
    {
        EP v = Clone(addr->a[0]);
        v->bits = bits;
        v->sgn = sgn;
        v->fp = fp;
        return v;
    }
    EP l = Mk(EK::Load, bits);
    l->sgn = sgn;
    l->fp = fp;
    l->a = { addr };
    return l;
}

EP Lifter::ReadOp(const ZydisDecodedOperand& op, bool sgn)
{
    switch (op.type)
    {
    case ZYDIS_OPERAND_TYPE_REGISTER:
    {
        const int l = GprLoc(op.reg.value);
        if (l < 0) return nullptr;
        if (l == kRsp && m_rspKnown) // the stack pointer as a value: the address of the slot it points at
        {
            EP slot = Mk(EK::Stack, 8);
            slot->off = m_rsp;
            return MkUn("&", slot, m_ptr);
        }
        if (m_alias.count(l) && Bits(op.reg.value) == m_ptr)
        {
            EP slot = Mk(EK::Stack, 8);
            slot->off = m_alias[l];
            return MkUn("&", slot, m_ptr);
        }
        EP v = MkVar(l, Bits(op.reg.value));
        return sgn ? MkCast(v->bits, true, false, v) : v;
    }
    case ZYDIS_OPERAND_TYPE_IMMEDIATE:
    {
        uint64_t v = op.imm.value.u;
        const int bits = op.size ? op.size : m_ptr;
        // A 32-bit program's (or mov r64, imm64's) absolute address.
        if ((!m_x64 || bits == 64) && v >= 0x10000)
        {
            ModuleInfo mod;
            if (m_proc.ModuleFromAddress(v, mod)) return AddressValue(v, bits);
        }
        return MkConst(v, bits);
    }
    case ZYDIS_OPERAND_TYPE_MEMORY: return MemExpr(op, op.size, sgn, false);
    default: return nullptr;
    }
}

void Lifter::Def(int loc, int bits, EP val, EP guard)
{
    Stmt s;
    s.kind = Stmt::Def;
    s.loc = loc;
    s.bits = bits;
    s.val = val;
    s.guard = guard;
    // Remember what the register holds, for stack arithmetic.
    if (!guard && val && val->k == EK::Un && val->s == "&" && val->a[0]->k == EK::Stack) m_alias[loc] = val->a[0]->off;
    else m_alias.erase(loc);
    if (!guard && val && val->k == EK::Const) m_const[loc] = val->val;
    else if (val) m_const.erase(loc);
    Emit(std::move(s));
}

bool Lifter::Write(const ZydisDecodedOperand& dst, EP val, EP guard)
{
    if (!val) return false;
    if (dst.type == ZYDIS_OPERAND_TYPE_REGISTER)
    {
        const int l = GprLoc(dst.reg.value);
        if (l < 0) return false;
        if (l == kRsp) // the stack pointer itself
        {
            if (val->k == EK::Un && val->s == "&" && val->a[0]->k == EK::Stack) m_rsp = val->a[0]->off, m_rspKnown = true;
            else m_rspKnown = false;
            return true;
        }
        Def(l, Bits(dst.reg.value), val, guard);
        return true;
    }
    if (dst.type == ZYDIS_OPERAND_TYPE_MEMORY)
    {
        EP d = MemExpr(dst, dst.size, false, val->fp);
        if (!d || d->k == EK::Call) return false;
        Stmt s;
        s.kind = Stmt::Store;
        s.dst = d;
        s.val = val;
        s.guard = guard;
        Emit(std::move(s));
        return true;
    }
    return false;
}

void Lifter::Flags(EP lhs, EP rhs, int bits, bool fp, bool bt)
{
    EP c = Mk(EK::Cmp, bits);
    c->fp = fp;
    c->bt = bt;
    c->a = { std::move(lhs), std::move(rhs) };
    Def(kFlags, bits, c);
}

// The condition a jcc / setcc / cmovcc tests, on the flags.
EP Lifter::CondOf(const Insn& in, bool invert)
{
    std::string cc = ZydisMnemonicGetString(in.ins.mnemonic);
    if (cc.rfind("set", 0) == 0) cc = cc.substr(3);
    else if (cc.rfind("cmov", 0) == 0) cc = cc.substr(4);
    else if (cc.rfind("j", 0) == 0) cc = cc.substr(1);
    static const std::map<std::string, std::string> canon = {
        { "e", "z" },  { "ne", "nz" }, { "nge", "l" }, { "nl", "ge" }, { "ng", "le" }, { "nle", "g" }, { "c", "b" },
        { "nae", "b" }, { "nb", "ae" }, { "nc", "ae" }, { "na", "be" }, { "nbe", "a" }, { "pe", "p" }, { "po", "np" },
    };
    auto it = canon.find(cc);
    if (it != canon.end()) cc = it->second;
    if (invert)
    {
        static const std::map<std::string, std::string> neg = {
            { "z", "nz" }, { "nz", "z" }, { "l", "ge" }, { "ge", "l" }, { "le", "g" }, { "g", "le" },
            { "b", "ae" }, { "ae", "b" }, { "be", "a" }, { "a", "be" }, { "s", "ns" }, { "ns", "s" },
            { "o", "no" }, { "no", "o" }, { "p", "np" }, { "np", "p" },
        };
        auto n = neg.find(cc);
        cc = n != neg.end() ? n->second : "!" + cc;
    }
    EP c = Mk(EK::Cond, 8);
    c->s = cc;
    c->a = { MkVar(kFlags, 0) };
    return c;
}

void Lifter::Asm(const Insn& in)
{
    Stmt s;
    s.kind = Stmt::Asm;
    s.text = in.text;
    Emit(std::move(s));
    // Whatever it writes no longer holds what it held: a register operand it writes, and the flags.
    for (int i = 0; i < in.ins.operand_count; i++)
    {
        const ZydisDecodedOperand& op = in.ops[i];
        if (op.type != ZYDIS_OPERAND_TYPE_REGISTER || !(op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
        int l = GprLoc(op.reg.value);
        if (l < 0) l = XmmLoc(op.reg.value);
        if (l == kRsp) { m_rspKnown = false; continue; }
        if (l >= 0)
        {
            Def(l, l >= kXmm0 ? 128 : Bits(op.reg.value), nullptr);
            m_block->st.back().clobber = true;
        }
    }
    if (in.ins.cpu_flags && in.ins.cpu_flags->modified) ClobberFlags();
}

// A direct call / jump target: its name, or what an import thunk (jmp [import]) leads to.
EP Lifter::CallTo(uint64_t target)
{
    EP c = Mk(EK::Call, m_ptr);
    std::string n = m_names.At(target);
    if (n.empty())
    {
        uint8_t b[7] = {};
        if (m_proc.Read(target, b, sizeof(b)) == sizeof(b))
        {
            const int at = b[0] == 0xFF && b[1] == 0x25 ? 2 : (b[0] == 0x48 && b[1] == 0xFF && b[2] == 0x25 ? 3 : -1);
            if (at > 0)
            {
                int32_t rel = 0;
                memcpy(&rel, b + at, 4);
                const uint64_t slot = m_x64 ? target + at + 4 + rel : (uint32_t)rel;
                uint64_t p = 0;
                if (m_proc.Read(slot, &p, m_ptr / 8) == (size_t)(m_ptr / 8)) n = m_names.At(p);
            }
        }
    }
    c->s = n.empty() ? FuncName(target) : n;
    return c;
}

void Lifter::LiftCall(const Insn& in)
{
    const ZydisDecodedOperand& op = in.ops[0];
    EP call;
    uint64_t target = 0;
    if (BranchTarget(in, target)) call = CallTo(target);
    else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && (op.mem.base == ZYDIS_REGISTER_RIP || (!m_x64 && op.mem.base == ZYDIS_REGISTER_NONE && op.mem.index == ZYDIS_REGISTER_NONE)))
    {
        uint64_t slot = 0;
        if (op.mem.base == ZYDIS_REGISTER_RIP) ZydisCalcAbsoluteAddress(&in.ins, &op, in.address, &slot);
        else slot = (uint64_t)op.mem.disp.value & 0xFFFFFFFFull;
        uint64_t check = 0, dispatch = 0;
        m_names.Guard(in.address, check, dispatch);
        if (slot && slot == check) return; // Control Flow Guard's check of the next call's target
        if (slot && slot == dispatch)      // ... or a guarded call of rax
        {
            call = Mk(EK::Call, m_ptr);
            call->indirect = true;
            call->argFrom = 1;
            call->a = { MkVar(0, m_ptr) };
        }
        else
        {
            uint64_t p = 0;
            std::string n;
            if (m_proc.Read(slot, &p, m_ptr / 8) == (size_t)(m_ptr / 8) && p) n = m_names.At(p);
            call = Mk(EK::Call, m_ptr);
            if (!n.empty()) call->s = n;
            else
            {
                call->indirect = true;
                call->argFrom = 1;
                call->a = { MemExpr(op, m_ptr, false, false) };
            }
        }
    }
    else
    {
        EP p = ReadOp(op);
        if (!p) return Asm(in);
        call = Mk(EK::Call, m_ptr);
        call->indirect = true;
        call->argFrom = 1;
        call->a = { p };
    }
    call->off = m_rspKnown ? m_rsp : INT64_MIN; // where its stack arguments are: [rsp+20h], ...
    Def(0, m_ptr, call);
    m_block->st.back().callResult = true;
    // What the callee may change: the volatile registers (x64: rcx rdx r8-r11 xmm0-5; x86: ecx edx).
    std::vector<int> scratch = m_x64 ? std::vector<int>{ 1, 2, 8, 9, 10, 11 } : std::vector<int>{ 1, 2 };
    if (m_x64)
        for (int x = 0; x < 6; x++) scratch.push_back(kXmm0 + x);
    for (int l : scratch)
    {
        Def(l, l >= kXmm0 ? 128 : m_ptr, nullptr);
        m_block->st.back().clobber = true;
    }
    ClobberFlags();
}

// Scalar SSE: movss / movsd, arithmetic, conversions, compares. False to leave it as assembly.
bool Lifter::LiftSse(const Insn& in)
{
    const ZydisDecodedOperand* ops = in.ops;
    const int n = in.ins.operand_count_visible;
    const ZydisMnemonic m = in.ins.mnemonic;
    auto xmm = [&](const ZydisDecodedOperand& o) { return o.type == ZYDIS_OPERAND_TYPE_REGISTER ? XmmLoc(o.reg.value) : -1; };
    // An operand as a value of `bits` (float 32, double 64, or 128-bit).
    auto rd = [&](const ZydisDecodedOperand& o, int bits, bool fp) -> EP {
        if (o.type == ZYDIS_OPERAND_TYPE_REGISTER)
        {
            const int x = XmmLoc(o.reg.value);
            if (x >= 0) return MkVar(x, bits, fp);
            const int g = GprLoc(o.reg.value);
            return g >= 0 ? MkVar(g, Bits(o.reg.value)) : nullptr;
        }
        if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) return MemExpr(o, bits, false, fp);
        return nullptr;
    };
    auto put = [&](const ZydisDecodedOperand& o, int bits, bool fp, EP v) -> bool {
        if (!v) return false;
        v->fp = fp;
        const int x = xmm(o);
        if (x >= 0)
        {
            Def(x, bits, v);
            return true;
        }
        if (o.type == ZYDIS_OPERAND_TYPE_MEMORY)
        {
            EP d = MemExpr(o, bits, false, fp);
            if (!d) return false;
            Stmt s;
            s.kind = Stmt::Store;
            s.dst = d;
            s.val = v;
            Emit(std::move(s));
            return true;
        }
        return false;
    };
    const bool vex = n == 3; // vaddss xmm0, xmm1, xmm2: the first source is its own operand
    switch (m)
    {
    case ZYDIS_MNEMONIC_MOVSS:
    case ZYDIS_MNEMONIC_VMOVSS:
        if (n != 2) return false;
        return put(ops[0], 32, true, rd(ops[1], 32, true));
    case ZYDIS_MNEMONIC_MOVSD:
    case ZYDIS_MNEMONIC_VMOVSD:
        if (n != 2 || (xmm(ops[0]) < 0 && xmm(ops[1]) < 0)) return false;
        return put(ops[0], 64, true, rd(ops[1], 64, true));
    case ZYDIS_MNEMONIC_MOVAPS: case ZYDIS_MNEMONIC_MOVUPS: case ZYDIS_MNEMONIC_MOVAPD: case ZYDIS_MNEMONIC_MOVUPD:
    case ZYDIS_MNEMONIC_MOVDQA: case ZYDIS_MNEMONIC_MOVDQU: case ZYDIS_MNEMONIC_VMOVAPS: case ZYDIS_MNEMONIC_VMOVUPS:
    case ZYDIS_MNEMONIC_VMOVDQA: case ZYDIS_MNEMONIC_VMOVDQU:
        if (n != 2 || ops[0].size != 128) return false;
        return put(ops[0], 128, false, rd(ops[1], 128, false));
    case ZYDIS_MNEMONIC_MOVD:
    case ZYDIS_MNEMONIC_MOVQ:
    case ZYDIS_MNEMONIC_VMOVD:
    case ZYDIS_MNEMONIC_VMOVQ:
    {
        if (n != 2) return false;
        const int bits = ops[0].size == 128 ? ops[1].size : ops[0].size;
        EP v = rd(ops[1], bits, false);
        if (!v) return false;
        if (xmm(ops[0]) >= 0) { Def(xmm(ops[0]), bits, v); return true; }
        return Write(ops[0], v);
    }
    case ZYDIS_MNEMONIC_XORPS: case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_PXOR:
    case ZYDIS_MNEMONIC_VXORPS: case ZYDIS_MNEMONIC_VPXOR:
        if (xmm(ops[0]) >= 0 && ops[n - 1].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[n - 1].reg.value == ops[n - 2].reg.value)
        {
            Def(xmm(ops[0]), 128, MkConst(0, 64));
            return true;
        }
        return false;
    case ZYDIS_MNEMONIC_ADDSS: case ZYDIS_MNEMONIC_SUBSS: case ZYDIS_MNEMONIC_MULSS: case ZYDIS_MNEMONIC_DIVSS:
    case ZYDIS_MNEMONIC_ADDSD: case ZYDIS_MNEMONIC_SUBSD: case ZYDIS_MNEMONIC_MULSD: case ZYDIS_MNEMONIC_DIVSD:
    case ZYDIS_MNEMONIC_VADDSS: case ZYDIS_MNEMONIC_VSUBSS: case ZYDIS_MNEMONIC_VMULSS: case ZYDIS_MNEMONIC_VDIVSS:
    case ZYDIS_MNEMONIC_VADDSD: case ZYDIS_MNEMONIC_VSUBSD: case ZYDIS_MNEMONIC_VMULSD: case ZYDIS_MNEMONIC_VDIVSD:
    case ZYDIS_MNEMONIC_MINSS: case ZYDIS_MNEMONIC_MAXSS: case ZYDIS_MNEMONIC_MINSD: case ZYDIS_MNEMONIC_MAXSD:
    {
        const std::string name = ZydisMnemonicGetString(m);
        const bool dbl = name.back() == 'd';
        const int bits = dbl ? 64 : 32;
        const std::string base = name.substr(name[0] == 'v' ? 1 : 0, 3);
        EP x = rd(ops[vex ? 1 : 0], bits, true), y = rd(ops[vex ? 2 : 1], bits, true);
        if (!x || !y) return false;
        EP v;
        if (base == "min" || base == "max")
        {
            v = Mk(EK::Call, bits);
            v->s = base == "min" ? (dbl ? "fmin" : "fminf") : (dbl ? "fmax" : "fmaxf");
            v->a = { x, y };
            v->argsDone = true;
        }
        else v = MkBin(base == "add" ? "+" : base == "sub" ? "-" : base == "mul" ? "*" : "/", x, y, bits);
        return put(ops[0], bits, true, v);
    }
    case ZYDIS_MNEMONIC_SQRTSS: case ZYDIS_MNEMONIC_SQRTSD:
    {
        const bool dbl = m == ZYDIS_MNEMONIC_SQRTSD;
        EP c = Mk(EK::Call, dbl ? 64 : 32);
        c->s = dbl ? "sqrt" : "sqrtf";
        EP x = rd(ops[1], dbl ? 64 : 32, true);
        if (!x) return false;
        c->a = { x };
        c->argsDone = true;
        return put(ops[0], dbl ? 64 : 32, true, c);
    }
    case ZYDIS_MNEMONIC_CVTSI2SS: case ZYDIS_MNEMONIC_CVTSI2SD: case ZYDIS_MNEMONIC_VCVTSI2SS: case ZYDIS_MNEMONIC_VCVTSI2SD:
    {
        const bool dbl = m == ZYDIS_MNEMONIC_CVTSI2SD || m == ZYDIS_MNEMONIC_VCVTSI2SD;
        EP x = ReadOp(ops[vex ? 2 : 1], true);
        if (!x) return false;
        return put(ops[0], dbl ? 64 : 32, true, MkCast(dbl ? 64 : 32, false, true, x));
    }
    case ZYDIS_MNEMONIC_CVTSS2SD: case ZYDIS_MNEMONIC_CVTSD2SS: case ZYDIS_MNEMONIC_VCVTSS2SD: case ZYDIS_MNEMONIC_VCVTSD2SS:
    {
        const bool toD = m == ZYDIS_MNEMONIC_CVTSS2SD || m == ZYDIS_MNEMONIC_VCVTSS2SD;
        EP x = rd(ops[vex ? 2 : 1], toD ? 32 : 64, true);
        if (!x) return false;
        return put(ops[0], toD ? 64 : 32, true, MkCast(toD ? 64 : 32, false, true, x));
    }
    case ZYDIS_MNEMONIC_CVTTSS2SI: case ZYDIS_MNEMONIC_CVTTSD2SI: case ZYDIS_MNEMONIC_CVTSS2SI: case ZYDIS_MNEMONIC_CVTSD2SI:
    case ZYDIS_MNEMONIC_VCVTTSS2SI: case ZYDIS_MNEMONIC_VCVTTSD2SI:
    {
        const std::string name = ZydisMnemonicGetString(m);
        const bool dbl = name.find("sd2si") != std::string::npos;
        EP x = rd(ops[1], dbl ? 64 : 32, true);
        if (!x) return false;
        return Write(ops[0], MkCast(ops[0].size, true, false, x));
    }
    case ZYDIS_MNEMONIC_COMISS: case ZYDIS_MNEMONIC_UCOMISS: case ZYDIS_MNEMONIC_COMISD: case ZYDIS_MNEMONIC_UCOMISD:
    case ZYDIS_MNEMONIC_VCOMISS: case ZYDIS_MNEMONIC_VUCOMISS: case ZYDIS_MNEMONIC_VCOMISD: case ZYDIS_MNEMONIC_VUCOMISD:
    {
        const std::string name = ZydisMnemonicGetString(m);
        const int bits = name.back() == 'd' ? 64 : 32;
        EP x = rd(ops[0], bits, true), y = rd(ops[1], bits, true);
        if (!x || !y) return false;
        Flags(x, y, bits, true);
        return true;
    }
    default: return false;
    }
}

// Atomic read-modify-write (lock add / inc / xadd / cmpxchg ..., and xchg with memory): the
// _Interlocked intrinsics. False to leave it to the rest of Lift.
bool Lifter::LiftAtomic(const Insn& in)
{
    const ZydisDecodedOperand* ops = in.ops;
    const ZydisMnemonic m = in.ins.mnemonic;
    const bool lock = (in.ins.attributes & ZYDIS_ATTRIB_HAS_LOCK) != 0;
    const bool xchg = m == ZYDIS_MNEMONIC_XCHG &&
                      (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY || ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY);
    if (!lock && !xchg) return false;
    const int mi = ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY ? 0 : 1;
    const ZydisDecodedOperand& mem = ops[mi];
    if (mem.type != ZYDIS_OPERAND_TYPE_MEMORY) return false;
    const int bits = mem.size;
    EP addr = AddrExpr(mem);
    if (!addr) return false;
    const std::string sfx = bits == 64 ? "64" : bits == 16 ? "16" : bits == 8 ? "8" : "";
    auto call = [&](const char* name, std::vector<EP> args) {
        EP c = Mk(EK::Call, bits);
        c->s = name + sfx;
        c->a = std::move(args);
        c->argsDone = true;
        return c;
    };
    switch (m)
    {
    case ZYDIS_MNEMONIC_XCHG:
    {
        EP r = ReadOp(ops[1 - mi]);
        return r && Write(ops[1 - mi], call("_InterlockedExchange", { addr, r }));
    }
    case ZYDIS_MNEMONIC_XADD:
    {
        EP r = ReadOp(ops[1]);
        if (!r || !Write(ops[1], call("_InterlockedExchangeAdd", { addr, r }))) return false;
        ClobberFlags();
        return true;
    }
    case ZYDIS_MNEMONIC_INC:
    case ZYDIS_MNEMONIC_DEC:
        // The flags hold the new value, which is what these return.
        Flags(call(m == ZYDIS_MNEMONIC_INC ? "_InterlockedIncrement" : "_InterlockedDecrement", { addr }), MkConst(0, bits), bits);
        return true;
    case ZYDIS_MNEMONIC_ADD:
    case ZYDIS_MNEMONIC_SUB:
    case ZYDIS_MNEMONIC_OR:
    case ZYDIS_MNEMONIC_AND:
    case ZYDIS_MNEMONIC_XOR:
    {
        EP r = ReadOp(ops[1]);
        if (!r) return false;
        const bool add = m == ZYDIS_MNEMONIC_ADD || m == ZYDIS_MNEMONIC_SUB;
        const char* name = add ? "_InterlockedExchangeAdd" : m == ZYDIS_MNEMONIC_OR ? "_InterlockedOr" : m == ZYDIS_MNEMONIC_AND ? "_InterlockedAnd" : "_InterlockedXor";
        const char* op = m == ZYDIS_MNEMONIC_ADD ? "+" : m == ZYDIS_MNEMONIC_SUB ? "-" : m == ZYDIS_MNEMONIC_OR ? "|" : m == ZYDIS_MNEMONIC_AND ? "&" : "^";
        EP arg = m == ZYDIS_MNEMONIC_SUB ? MkUn("-", r, bits) : r;
        // They return the old value; the flags hold the new one.
        Flags(MkBin(op, call(name, { addr, arg }), Clone(r), bits), MkConst(0, bits), bits);
        return true;
    }
    case ZYDIS_MNEMONIC_BTS:
    case ZYDIS_MNEMONIC_BTR:
    {
        // The carry flag: the bit's old value, which these return.
        EP r = ReadOp(ops[1]);
        if (!r || (bits != 32 && bits != 64)) return false;
        EP c = Mk(EK::Call, 8);
        c->s = std::string(m == ZYDIS_MNEMONIC_BTS ? "_interlockedbittestandset" : "_interlockedbittestandreset") + (bits == 64 ? "64" : "");
        c->a = { addr, r };
        c->argsDone = true;
        Flags(c, MkConst(0, 8), 8, false, true);
        return true;
    }
    case ZYDIS_MNEMONIC_CMPXCHG:
    {
        EP src = ReadOp(ops[1]);
        if (!src) return false;
        EP old = MkVar(0, bits);
        // ZF: whether the exchange happened, i.e. memory held the expected value.
        Flags(MemExpr(mem, bits, false, false), Clone(old), bits);
        Def(0, bits, call("_InterlockedCompareExchange", { addr, src, old }));
        return true;
    }
    default: return false;
    }
}

void Lifter::Lift(const Insn& in)
{
    const ZydisDecodedInstruction& ins = in.ins;
    const ZydisDecodedOperand* ops = in.ops;
    const int n = ins.operand_count_visible;
    const ZydisMnemonic m = ins.mnemonic;

    if (ins.meta.category == ZYDIS_CATEGORY_CALL) return LiftCall(in);

    bool sse = false;
    for (int i = 0; i < n; i++)
        if (ops[i].type == ZYDIS_OPERAND_TYPE_REGISTER && XmmLoc(ops[i].reg.value) >= 0) sse = true;
    if (sse)
    {
        if (!LiftSse(in)) Asm(in);
        return;
    }
    for (int i = 0; i < n; i++)
        if (ops[i].type == ZYDIS_OPERAND_TYPE_REGISTER && GprLoc(ops[i].reg.value) < 0 &&
            ZydisRegisterGetClass(ops[i].reg.value) != ZYDIS_REGCLASS_FLAGS)
            return Asm(in);

    if (LiftAtomic(in)) return;

    // rep stos / rep movs: memset / memcpy.
    if ((ins.attributes & ZYDIS_ATTRIB_HAS_REP) &&
        (m == ZYDIS_MNEMONIC_STOSB || m == ZYDIS_MNEMONIC_STOSW || m == ZYDIS_MNEMONIC_STOSD || m == ZYDIS_MNEMONIC_STOSQ ||
         m == ZYDIS_MNEMONIC_MOVSB || m == ZYDIS_MNEMONIC_MOVSW || m == ZYDIS_MNEMONIC_MOVSD || m == ZYDIS_MNEMONIC_MOVSQ))
    {
        const bool stos = m == ZYDIS_MNEMONIC_STOSB || m == ZYDIS_MNEMONIC_STOSW || m == ZYDIS_MNEMONIC_STOSD || m == ZYDIS_MNEMONIC_STOSQ;
        const int unit = (m == ZYDIS_MNEMONIC_STOSB || m == ZYDIS_MNEMONIC_MOVSB) ? 1
                         : (m == ZYDIS_MNEMONIC_STOSW || m == ZYDIS_MNEMONIC_MOVSW) ? 2
                         : (m == ZYDIS_MNEMONIC_STOSD || m == ZYDIS_MNEMONIC_MOVSD) ? 4 : 8;
        EP c = Mk(EK::Call, m_ptr);
        c->s = stos ? "memset" : "memcpy";
        EP count = MkVar(1, m_ptr);
        if (unit > 1) count = MkBin("*", count, MkConst(unit, m_ptr), m_ptr);
        c->a = { MkVar(7, m_ptr), stos ? (unit == 1 ? MkVar(0, 8) : MkVar(0, unit * 8)) : MkVar(6, m_ptr), count };
        c->argsDone = true;
        Stmt s;
        s.kind = Stmt::Eval;
        s.val = c;
        Emit(std::move(s));
        for (int l : { 1, 6, 7 })
        {
            Def(l, m_ptr, nullptr);
            m_block->st.back().clobber = true;
        }
        return;
    }

    switch (ins.meta.category)
    {
    case ZYDIS_CATEGORY_SETCC:
        if (!Write(ops[0], CondOf(in, false))) Asm(in);
        return;
    case ZYDIS_CATEGORY_CMOV:
    {
        EP v = ReadOp(ops[1]);
        if (!v || !Write(ops[0], v, CondOf(in, false))) Asm(in);
        return;
    }
    default: break;
    }

    switch (m)
    {
    case ZYDIS_MNEMONIC_NOP:
    case ZYDIS_MNEMONIC_ENDBR64:
    case ZYDIS_MNEMONIC_ENDBR32:
    case ZYDIS_MNEMONIC_PAUSE:
    case ZYDIS_MNEMONIC_PREFETCHT0:
    case ZYDIS_MNEMONIC_PREFETCHT1:
    case ZYDIS_MNEMONIC_PREFETCHT2:
    case ZYDIS_MNEMONIC_PREFETCHNTA:
    case ZYDIS_MNEMONIC_PREFETCHW:
        return;
    case ZYDIS_MNEMONIC_INT3:
    {
        Stmt s;
        s.kind = Stmt::Eval;
        s.val = MkRaw("__debugbreak()");
        Emit(std::move(s));
        return;
    }

    case ZYDIS_MNEMONIC_MOV:
    case ZYDIS_MNEMONIC_MOVZX:
    {
        EP v = ReadOp(ops[1]);
        if (!Write(ops[0], v)) Asm(in);
        return;
    }
    case ZYDIS_MNEMONIC_MOVSX:
    case ZYDIS_MNEMONIC_MOVSXD:
    {
        EP v = ReadOp(ops[1], true);
        if (!Write(ops[0], v)) Asm(in);
        return;
    }
    case ZYDIS_MNEMONIC_LEA:
    {
        EP v = AddrExpr(ops[1]);
        if (v && ops[0].size < m_ptr && v->k != EK::Const) v = MkCast(ops[0].size, false, false, v);
        if (!Write(ops[0], v)) Asm(in);
        return;
    }

    case ZYDIS_MNEMONIC_ADD:
    case ZYDIS_MNEMONIC_SUB:
    case ZYDIS_MNEMONIC_AND:
    case ZYDIS_MNEMONIC_OR:
    case ZYDIS_MNEMONIC_XOR:
    case ZYDIS_MNEMONIC_SHL:
    case ZYDIS_MNEMONIC_SHR:
    case ZYDIS_MNEMONIC_SAR:
    case ZYDIS_MNEMONIC_ROL:
    case ZYDIS_MNEMONIC_ROR:
    case ZYDIS_MNEMONIC_ADC:
    case ZYDIS_MNEMONIC_SBB:
    {
        if (n != 2) return Asm(in);
        const int bits = ops[0].size;
        const bool regDst = ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER;
        const int dl = regDst ? GprLoc(ops[0].reg.value) : -1;
        // The stack pointer moving: sub rsp, 0x28 / add rsp, 0x28 / and rsp, -16.
        if (dl == kRsp)
        {
            if (ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && (m == ZYDIS_MNEMONIC_SUB || m == ZYDIS_MNEMONIC_ADD))
                m_rsp += (m == ZYDIS_MNEMONIC_SUB ? -1 : 1) * (int64_t)ops[1].imm.value.s;
            else if (m == ZYDIS_MNEMONIC_SUB && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                     m_const.count(GprLoc(ops[1].reg.value)))
            {
                // mov eax, size / call __chkstk / sub rsp, rax: a big frame. The probe call isn't the game's.
                m_rsp -= (int64_t)m_const[GprLoc(ops[1].reg.value)];
                for (auto it = m_block->st.rbegin(); it != m_block->st.rend(); ++it)
                    if (it->callResult) { it->kind = Stmt::Nop; break; }
            }
            else m_rspKnown = false;
            return;
        }
        const bool self = regDst && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[0].reg.value == ops[1].reg.value;
        if (self && (m == ZYDIS_MNEMONIC_XOR || m == ZYDIS_MNEMONIC_SUB))
        {
            Write(ops[0], MkConst(0, bits));
            Flags(MkConst(0, bits), MkConst(0, bits), bits);
            return;
        }
        if (self && m == ZYDIS_MNEMONIC_SBB) // sbb eax, eax: -1 if the carry was set, else 0
        {
            EP c = CondOf(in, false);
            c->s = "b";
            Write(ops[0], MkUn("-", c, bits));
            ClobberFlags();
            return;
        }
        EP a = ReadOp(ops[0]), b = ReadOp(ops[1]);
        if (!a || !b) return Asm(in);
        if (ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && b->k == EK::Const && ops[1].size < bits)
            b = MkConst(ops[1].imm.is_signed ? (uint64_t)ops[1].imm.value.s : ops[1].imm.value.u, bits);
        if (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER && (m == ZYDIS_MNEMONIC_SHL || m == ZYDIS_MNEMONIC_SHR || m == ZYDIS_MNEMONIC_SAR ||
                                                          m == ZYDIS_MNEMONIC_ROL || m == ZYDIS_MNEMONIC_ROR))
            b->bits = 8;
        EP v;
        switch (m)
        {
        case ZYDIS_MNEMONIC_ADD: case ZYDIS_MNEMONIC_ADC: v = MkBin("+", a, b, bits); break;
        case ZYDIS_MNEMONIC_SUB: case ZYDIS_MNEMONIC_SBB: v = MkBin("-", a, b, bits); break;
        case ZYDIS_MNEMONIC_AND: v = MkBin("&", a, b, bits); break;
        case ZYDIS_MNEMONIC_OR: v = MkBin("|", a, b, bits); break;
        case ZYDIS_MNEMONIC_XOR: v = MkBin("^", a, b, bits); break;
        case ZYDIS_MNEMONIC_SHL: v = MkBin("<<", a, b, bits); break;
        case ZYDIS_MNEMONIC_SHR: v = MkBin(">>", a, b, bits); break;
        case ZYDIS_MNEMONIC_SAR: v = MkBin(">>", a, b, bits, true); break;
        default:
        {
            v = Mk(EK::Call, bits);
            v->s = std::string(m == ZYDIS_MNEMONIC_ROL ? "__rotl" : "__rotr") + (bits == 64 ? "64" : bits == 8 ? "8" : bits == 16 ? "16" : "");
            v->a = { a, b };
            v->argsDone = true;
        }
        }
        if (!Write(ops[0], v)) return Asm(in);
        EP res = ReadOp(ops[0]);
        if (m == ZYDIS_MNEMONIC_ROL || m == ZYDIS_MNEMONIC_ROR) ClobberFlags();
        else Flags(res, MkConst(0, bits), bits);
        return;
    }

    case ZYDIS_MNEMONIC_IMUL:
    case ZYDIS_MNEMONIC_MUL:
        if (n == 2 || n == 3)
        {
            EP x = ReadOp(ops[n == 2 ? 0 : 1]), y = ReadOp(ops[n == 2 ? 1 : 2]);
            if (!x || !y || !Write(ops[0], MkBin("*", x, y, ops[0].size))) return Asm(in);
            ClobberFlags();
            return;
        }
        if (n == 1 && ops[0].size >= 32) // rdx:rax = rax * op: the low half
        {
            EP y = ReadOp(ops[0]);
            if (!y) return Asm(in);
            const int bits = ops[0].size;
            EP hi = Mk(EK::Call, bits);
            hi->s = m == ZYDIS_MNEMONIC_MUL ? "__umulh" : "__mulh";
            hi->a = { MkVar(0, bits), Clone(y) };
            hi->argsDone = true;
            Def(2, bits, hi);
            Def(0, bits, MkBin("*", MkVar(0, bits), y, bits));
            ClobberFlags();
            return;
        }
        return Asm(in);

    case ZYDIS_MNEMONIC_DIV:
    case ZYDIS_MNEMONIC_IDIV:
    {
        if (n != 1 || ops[0].size < 32) return Asm(in);
        const int bits = ops[0].size;
        const bool sg = m == ZYDIS_MNEMONIC_IDIV;
        EP y = ReadOp(ops[0]);
        if (!y) return Asm(in);
        Def(2, bits, MkBin("%", MkVar(0, bits), Clone(y), bits, sg));
        Def(0, bits, MkBin("/", MkVar(0, bits), y, bits, sg));
        ClobberFlags();
        return;
    }

    case ZYDIS_MNEMONIC_INC:
    case ZYDIS_MNEMONIC_DEC:
    case ZYDIS_MNEMONIC_NEG:
    case ZYDIS_MNEMONIC_NOT:
    {
        EP a = ReadOp(ops[0]);
        if (!a) return Asm(in);
        const int bits = ops[0].size;
        EP v = m == ZYDIS_MNEMONIC_INC   ? MkBin("+", a, MkConst(1, bits), bits)
               : m == ZYDIS_MNEMONIC_DEC ? MkBin("-", a, MkConst(1, bits), bits)
               : MkUn(m == ZYDIS_MNEMONIC_NEG ? "-" : "~", a, bits);
        if (!Write(ops[0], v)) return Asm(in);
        if (m != ZYDIS_MNEMONIC_NOT) Flags(ReadOp(ops[0]), MkConst(0, bits), bits);
        return;
    }

    case ZYDIS_MNEMONIC_CMP:
    {
        EP a = ReadOp(ops[0]), b = ReadOp(ops[1]);
        if (!a || !b) return Asm(in);
        if (ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && b->k == EK::Const && ops[1].size < ops[0].size)
            b = MkConst(ops[1].imm.is_signed ? (uint64_t)ops[1].imm.value.s : ops[1].imm.value.u, ops[0].size);
        Flags(a, b, ops[0].size);
        return;
    }
    case ZYDIS_MNEMONIC_TEST:
    {
        const bool same = ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                          ops[0].reg.value == ops[1].reg.value;
        EP a = ReadOp(ops[0]);
        if (!a) return Asm(in);
        if (same) Flags(a, MkConst(0, ops[0].size), ops[0].size);
        else
        {
            EP b = ReadOp(ops[1]);
            if (!b) return Asm(in);
            Flags(MkBin("&", a, b, ops[0].size), MkConst(0, ops[0].size), ops[0].size);
        }
        return;
    }
    case ZYDIS_MNEMONIC_BT:
    {
        EP a = ReadOp(ops[0]), b = ReadOp(ops[1]);
        if (!a || !b) return Asm(in);
        Flags(a, b, ops[0].size, false, true);
        return;
    }

    case ZYDIS_MNEMONIC_PUSH:
    {
        EP v = ReadOp(ops[0]);
        if (!v || !m_rspKnown) return Asm(in);
        const int sz = ops[0].size ? ops[0].size : m_ptr;
        m_rsp -= sz / 8;
        EP slot = Mk(EK::Stack, sz);
        slot->off = m_rsp;
        Stmt s;
        s.kind = Stmt::Store;
        s.dst = slot;
        s.val = v;
        Emit(std::move(s));
        return;
    }
    case ZYDIS_MNEMONIC_POP:
    {
        if (!m_rspKnown || ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return Asm(in);
        const int sz = ops[0].size ? ops[0].size : m_ptr;
        EP slot = Mk(EK::Stack, sz);
        slot->off = m_rsp;
        m_rsp += sz / 8;
        if (!Write(ops[0], slot)) return Asm(in);
        return;
    }
    case ZYDIS_MNEMONIC_LEAVE:
    {
        const int fp = kRbp;
        if (!m_alias.count(fp)) { m_rspKnown = false; return; }
        m_rsp = m_alias[fp];
        m_rspKnown = true;
        EP slot = Mk(EK::Stack, m_ptr);
        slot->off = m_rsp;
        m_rsp += m_ptr / 8;
        Def(fp, m_ptr, slot);
        return;
    }

    case ZYDIS_MNEMONIC_CDQE:
        Def(0, 64, MkCast(64, true, false, MkCast(32, true, false, MkVar(0, 32))));
        return;
    case ZYDIS_MNEMONIC_CWDE:
        Def(0, 32, MkCast(32, true, false, MkCast(16, true, false, MkVar(0, 16))));
        return;
    case ZYDIS_MNEMONIC_CBW:
        Def(0, 16, MkCast(16, true, false, MkCast(8, true, false, MkVar(0, 8))));
        return;
    case ZYDIS_MNEMONIC_CDQ:
        Def(2, 32, MkBin(">>", MkVar(0, 32), MkConst(31, 8), 32, true));
        return;
    case ZYDIS_MNEMONIC_CQO:
        Def(2, 64, MkBin(">>", MkVar(0, 64), MkConst(63, 8), 64, true));
        return;

    case ZYDIS_MNEMONIC_BSWAP:
    {
        EP a = ReadOp(ops[0]);
        if (!a) return Asm(in);
        EP c = Mk(EK::Call, ops[0].size);
        c->s = ops[0].size == 64 ? "_byteswap_uint64" : "_byteswap_ulong";
        c->a = { a };
        c->argsDone = true;
        Write(ops[0], c);
        return;
    }
    case ZYDIS_MNEMONIC_SHLX:
    case ZYDIS_MNEMONIC_SHRX:
    case ZYDIS_MNEMONIC_SARX:
    {
        // BMI2 shifts: three operands, flags untouched.
        if (n != 3) return Asm(in);
        EP a = ReadOp(ops[1], m == ZYDIS_MNEMONIC_SARX), b = ReadOp(ops[2]);
        if (!a || !b) return Asm(in);
        if (!Write(ops[0], MkBin(m == ZYDIS_MNEMONIC_SHLX ? "<<" : ">>", a, b, ops[0].size, m == ZYDIS_MNEMONIC_SARX))) Asm(in);
        return;
    }

    case ZYDIS_MNEMONIC_BSR:
    case ZYDIS_MNEMONIC_BSF:
    {
        // The index of the highest / lowest set bit; ZF: the source was 0 (and the index undefined).
        EP a = ReadOp(ops[1]);
        if (!a) return Asm(in);
        EP c = Mk(EK::Call, ops[0].size);
        c->s = std::string(m == ZYDIS_MNEMONIC_BSR ? "__bsr" : "__bsf") + (ops[1].size == 64 ? "64" : "");
        c->a = { a };
        c->argsDone = true;
        if (!Write(ops[0], c)) return Asm(in);
        Flags(Clone(a), MkConst(0, ops[1].size), ops[1].size);
        return;
    }

    case ZYDIS_MNEMONIC_INT:
        if (n == 1 && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[0].imm.value.u == 0x29)
        {
            // int 29h: __fastfail(code in ecx), the process ends here.
            EP c = Mk(EK::Call, 32);
            c->s = "__fastfail";
            c->a = { MkVar(1, 32) };
            c->argsDone = true;
            Stmt s;
            s.kind = Stmt::Eval;
            s.val = c;
            Emit(std::move(s));
            return;
        }
        return Asm(in);

    case ZYDIS_MNEMONIC_POPCNT:
    case ZYDIS_MNEMONIC_LZCNT:
    case ZYDIS_MNEMONIC_TZCNT:
    {
        EP a = ReadOp(ops[1]);
        if (!a) return Asm(in);
        EP c = Mk(EK::Call, ops[0].size);
        const std::string w = ops[1].size == 64 ? "64" : ops[1].size == 16 ? "16" : "";
        c->s = m == ZYDIS_MNEMONIC_POPCNT ? "__popcnt" + w : m == ZYDIS_MNEMONIC_LZCNT ? "__lzcnt" + w : "_tzcnt_u" + (w.empty() ? std::string("32") : w);
        c->a = { a };
        c->argsDone = true;
        Write(ops[0], c);
        ClobberFlags();
        return;
    }

    default: return Asm(in);
    }
}

// --- block building ---------------------------------------------------------

void Lifter::SetTerminator(Block& b, const Insn& in)
{
    uint64_t next = in.address + in.ins.length;
    uint64_t t = 0;
    switch (in.ins.meta.category)
    {
    case ZYDIS_CATEGORY_RET:
        b.kind = Block::Return;
        return;
    case ZYDIS_CATEGORY_UNCOND_BR:
        if (BranchTarget(in, t))
        {
            if (InFunction(t)) { b.kind = Block::Jump; b.taken = t; }
            else { b.kind = Block::Return; b.tail = CallTo(t); }
        }
        else if (in.ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && in.ops[0].mem.base == ZYDIS_REGISTER_RIP)
        {
            // jmp [import]: a tail call to it.
            uint64_t slot = 0, p = 0;
            ZydisCalcAbsoluteAddress(&in.ins, &in.ops[0], in.address, &slot);
            std::string n;
            if (m_proc.Read(slot, &p, 8) == 8 && p) n = m_names.At(p);
            b.kind = Block::Return;
            b.tail = Mk(EK::Call, m_ptr);
            if (!n.empty()) b.tail->s = n;
            else
            {
                b.tail->indirect = true;
                b.tail->argFrom = 1;
                b.tail->a = { MemExpr(in.ops[0], m_ptr, false, false) };
            }
        }
        else
        {
            Stmt s;
            s.kind = Stmt::Asm;
            s.text = in.text + "  (a jump table or computed jump)";
            s.addr = in.address;
            b.st.push_back(std::move(s));
            b.kind = Block::End;
        }
        return;
    case ZYDIS_CATEGORY_COND_BR:
        if (BranchTarget(in, t) && InFunction(t))
        {
            b.kind = Block::Branch;
            b.taken = t;
            b.fall = next;
            b.cond = CondOf(in, false);
        }
        else if (BranchTarget(in, t))
        {
            Stmt s;
            s.kind = Stmt::Eval;
            s.val = CallTo(t);
            s.guard = CondOf(in, false);
            s.isReturn = true;
            s.addr = in.address;
            b.st.push_back(std::move(s));
            b.kind = Block::Fall;
        }
        else
        {
            Stmt s;
            s.kind = Stmt::Asm;
            s.text = in.text;
            s.addr = in.address;
            b.st.push_back(std::move(s));
            b.kind = Block::Fall;
        }
        return;
    default:
        return;
    }
}

void Lifter::BuildBlocks(uint64_t entry)
{
    std::vector<uint64_t> addrs;
    addrs.reserve(m_insns.size());
    for (auto& kv : m_insns) addrs.push_back(kv.first);
    std::sort(addrs.begin(), addrs.end());

    std::set<uint64_t> leaders;
    leaders.insert(entry);
    for (uint64_t a : addrs)
    {
        const Insn& in = m_insns[a];
        uint64_t next = a + in.ins.length;
        auto cat = in.ins.meta.category;
        uint64_t t = 0;
        if (cat == ZYDIS_CATEGORY_RET || cat == ZYDIS_CATEGORY_UNCOND_BR || cat == ZYDIS_CATEGORY_COND_BR ||
            in.ins.mnemonic == ZYDIS_MNEMONIC_INT3 || in.ins.mnemonic == ZYDIS_MNEMONIC_UD2)
            if (m_insns.count(next)) leaders.insert(next);
        if ((cat == ZYDIS_CATEGORY_UNCOND_BR || cat == ZYDIS_CATEGORY_COND_BR) && BranchTarget(in, t) && InFunction(t) &&
            m_insns.count(t))
            leaders.insert(t);
    }
    // The entry first, then the rest in address order (a function's entry needn't be its lowest address).
    std::stable_partition(addrs.begin(), addrs.end(), [&](uint64_t a) { return a >= entry && a < m_ranges[0].second; });

    Block* cur = nullptr;
    uint64_t prevEnd = 0;
    for (uint64_t a : addrs)
    {
        if (!cur || leaders.count(a) || a != prevEnd)
        {
            // A block that ran into this one falls into it.
            if (cur && cur->kind == Block::Fall && cur->fall == 0)
            {
                if (a == prevEnd) cur->fall = a;
                else if (m_insns.count(prevEnd)) cur->fall = prevEnd;
                else cur->kind = Block::End;
                if (cur->fall && !m_rspAt.count(cur->fall)) m_rspAt[cur->fall] = { m_rspKnown, m_rsp };
            }
            m_blocks.push_back(Block{});
            cur = &m_blocks.back();
            cur->start = a;
            m_idx[a] = (int)m_blocks.size() - 1;
            auto r = m_rspAt.find(a);
            if (a == entry) { m_rsp = 0; m_rspKnown = true; }
            else if (r != m_rspAt.end()) { m_rspKnown = r->second.first; m_rsp = r->second.second; }
        }
        m_block = cur;
        const Insn& in = m_insns[a];
        m_cur = &in;
        prevEnd = a + in.ins.length;
        auto cat = in.ins.meta.category;
        if (cat == ZYDIS_CATEGORY_RET || cat == ZYDIS_CATEGORY_UNCOND_BR || cat == ZYDIS_CATEGORY_COND_BR)
        {
            SetTerminator(*cur, in);
            uint64_t t = 0;
            if (BranchTarget(in, t) && !m_rspAt.count(t)) m_rspAt[t] = { m_rspKnown, m_rsp };
            if (cat == ZYDIS_CATEGORY_COND_BR && !m_rspAt.count(prevEnd)) m_rspAt[prevEnd] = { m_rspKnown, m_rsp };
            if (cat != ZYDIS_CATEGORY_COND_BR) cur = nullptr;
        }
        else
        {
            Lift(in);
            if (in.ins.mnemonic == ZYDIS_MNEMONIC_INT3 || in.ins.mnemonic == ZYDIS_MNEMONIC_UD2 ||
                in.ins.mnemonic == ZYDIS_MNEMONIC_HLT)
            {
                cur->kind = Block::End;
                cur = nullptr;
            }
        }
        if (cur && cur->kind == Block::Branch) cur = nullptr; // the next instruction starts a block
    }
    if (cur && cur->kind == Block::Fall && cur->fall == 0)
    {
        if (m_insns.count(prevEnd)) cur->fall = prevEnd;
        else cur->kind = Block::End;
    }
    m_cur = nullptr;
    m_block = nullptr;

    // Blocks that end with a conditional branch fall into the following instruction.
    for (Block& b : m_blocks)
        if (b.kind == Block::Fall && b.fall == 0) b.kind = Block::End;

    m_preds.assign(m_blocks.size(), {});
    for (int i = 0; i < (int)m_blocks.size(); i++)
        for (int s : Succs(i))
            if (s >= 0) m_preds[s].push_back(i);
}

std::vector<int> Lifter::Succs(int i) const
{
    const Block& b = m_blocks[i];
    switch (b.kind)
    {
    case Block::Jump: return { Idx(b.taken) };
    case Block::Branch: return { Idx(b.taken), Idx(b.fall) };
    case Block::Fall: return { Idx(b.fall) };
    default: return {};
    }
}

// --- data flow --------------------------------------------------------------

using DefSet = std::vector<int>; // sorted definition numbers

void SetUnion(DefSet& into, const DefSet& from)
{
    DefSet r;
    r.reserve(into.size() + from.size());
    std::set_union(into.begin(), into.end(), from.begin(), from.end(), std::back_inserter(r));
    into.swap(r);
}

void Lifter::NumberDefs()
{
    m_defs.clear();
    for (int l = 0; l < kLocs; l++)
    {
        DefInfo d;
        d.loc = l;
        d.bits = l >= kXmm0 && l < kFlags ? 128 : m_ptr;
        m_defs.push_back(d);
    }
    for (int b = 0; b < (int)m_blocks.size(); b++)
        for (Stmt& s : m_blocks[b].st)
            if (s.kind == Stmt::Def)
            {
                s.id = (int)m_defs.size();
                DefInfo d;
                d.loc = s.loc;
                d.block = b;
                d.bits = s.bits;
                d.clobber = s.clobber;
                d.callResult = s.callResult;
                d.guarded = s.guard != nullptr;
                m_defs.push_back(d);
            }
}

static void Transfer(const Stmt& s, std::vector<DefSet>& cur)
{
    if (s.kind != Stmt::Def) return;
    if (s.guard) SetUnion(cur[s.loc], DefSet{ s.id });
    else cur[s.loc] = DefSet{ s.id };
}

// Which definitions of each register reach the start of each block.
void Lifter::Reaching(std::vector<std::vector<DefSet>>& in)
{
    const int B = (int)m_blocks.size();
    in.assign(B, std::vector<DefSet>(kLocs));
    std::vector<std::vector<DefSet>> out(B, std::vector<DefSet>(kLocs));
    std::vector<char> queued(B, 1);
    std::vector<int> work;
    for (int i = B - 1; i >= 0; i--) work.push_back(i);
    while (!work.empty())
    {
        const int b = work.back();
        work.pop_back();
        queued[b] = 0;
        std::vector<DefSet> cur(kLocs);
        if (b == 0)
            for (int l = 0; l < kLocs; l++) cur[l] = DefSet{ l };
        for (int p : m_preds[b])
            for (int l = 0; l < kLocs; l++) SetUnion(cur[l], out[p][l]);
        in[b] = cur;
        for (const Stmt& s : m_blocks[b].st) Transfer(s, cur);
        if (cur != out[b])
        {
            out[b].swap(cur);
            for (int s : Succs(b))
                if (s >= 0 && !queued[s]) queued[s] = 1, work.push_back(s);
        }
    }
}

// Points each register read at the definitions that reach it; with `decideArgs`, also gives each
// call the arguments set up for it.
void Lifter::ResolveUses(bool decideArgs)
{
    std::vector<std::vector<DefSet>> in;
    Reaching(in);
    m_implicit.clear();
    auto qualifies = [&](const std::vector<DefSet>& cur, int loc) {
        for (int d : cur[loc])
        {
            const DefInfo& di = m_defs[d];
            if (di.clobber) continue;
            if (loc >= kXmm0 && di.block >= 0 && di.bits > 64) continue; // xorps xmm0, xmm0 to zero memory: not a float
            if (di.block < 0 && !m_usedEntry[loc] && !m_param[loc]) continue;
            return true;
        }
        return false;
    };
    auto decide = [&](Expr* c, const std::vector<DefSet>& cur) {
        if (c->argsDone) return;
        c->argsDone = true;
        if (!m_x64) return;
        static const int gpr[4] = { 1, 2, 8, 9 };
        int n = 0;
        for (int i = 0; i < 4; i++)
            if (qualifies(cur, gpr[i]) || qualifies(cur, kXmm0 + i)) n = i + 1;
        for (int i = 0; i < n; i++)
        {
            if (qualifies(cur, kXmm0 + i) && !qualifies(cur, gpr[i]))
            {
                int bits = 64;
                for (int d : cur[kXmm0 + i])
                    if (!m_defs[d].clobber && m_defs[d].bits <= 64) bits = m_defs[d].bits;
                c->a.push_back(MkVar(kXmm0 + i, bits, true));
            }
            else c->a.push_back(MkVar(gpr[i], 64));
        }
    };
    auto useAll = [&](const EP& e, const std::vector<DefSet>& cur) {
        if (!e) return;
        if (decideArgs)
            ForEachNode(e, [&](Expr* x) {
                if (x->k == EK::Call) decide(x, cur);
            });
        ForEachNode(e, [&](Expr* x) {
            if (x->k == EK::Var) x->defs = cur[x->loc];
        });
    };
    for (int b = 0; b < (int)m_blocks.size(); b++)
    {
        std::vector<DefSet> cur = in[b];
        for (Stmt& s : m_blocks[b].st)
        {
            if (s.kind == Stmt::Nop || s.kind == Stmt::Asm) continue;
            useAll(s.val, cur);
            useAll(s.guard, cur);
            if (s.dst && s.dst->k == EK::Load) useAll(s.dst->a[0], cur);
            if (s.kind == Stmt::Def && s.guard) m_implicit.push_back({ s.id, cur[s.loc] });
            Transfer(s, cur);
        }
        Block& bl = m_blocks[b];
        useAll(bl.cond, cur);
        useAll(bl.tail, cur);
        useAll(bl.ret, cur);
    }
}

// Every expression and statement of the function, for passes that look at all of them.
template <class F> void ForEachRoot(std::vector<Block>& blocks, F&& f)
{
    for (Block& b : blocks)
    {
        for (Stmt& s : b.st)
        {
            if (s.kind == Stmt::Nop || s.kind == Stmt::Asm) continue;
            if (s.val) f(s.val);
            if (s.guard) f(s.guard);
            if (s.dst) f(s.dst);
        }
        if (b.cond) f(b.cond);
        if (b.tail) f(b.tail);
        if (b.ret) f(b.ret);
    }
}

// Registers the function saves on entry and restores before returning (push rbx ... pop rbx,
// mov [rsp+8], rbx ... mov rbx, [rsp+8]): bookkeeping, not what the function does.
void Lifter::RemoveSaves()
{
    auto nonVolatile = [&](int l) {
        if (l == 3 || l == 5 || l == 6 || l == 7) return true;
        return m_x64 && ((l >= 12 && l <= 15) || (l >= kXmm0 + 6 && l < kXmm0 + 16));
    };
    struct Slot
    {
        int reg = -1;
        bool bad = false;
        std::vector<Stmt*> stmts;
    };
    std::map<int64_t, Slot> slots;
    // Uses of a slot other than a save or a restore rule it out.
    auto other = [&](const EP& e) {
        ForEachNode(e, [&](Expr* x) {
            if (x->k == EK::Stack) slots[x->off].bad = true;
        });
    };
    for (Block& b : m_blocks)
    {
        for (Stmt& s : b.st)
        {
            if (s.kind == Stmt::Nop || s.kind == Stmt::Asm) continue;
            if (s.kind == Stmt::Store && s.dst->k == EK::Stack && !s.guard)
            {
                Slot& sl = slots[s.dst->off];
                const bool save = s.val->k == EK::Var && nonVolatile(s.val->loc) && s.val->defs.size() == 1 &&
                                  s.val->defs[0] == s.val->loc && (sl.reg < 0 || sl.reg == s.val->loc);
                if (save) sl.reg = s.val->loc, sl.stmts.push_back(&s);
                else sl.bad = true, other(s.val);
                continue;
            }
            if (s.kind == Stmt::Def && s.val && s.val->k == EK::Stack && !s.guard)
            {
                Slot& sl = slots[s.val->off];
                if (nonVolatile(s.loc) && (sl.reg < 0 || sl.reg == s.loc)) sl.reg = s.loc, sl.stmts.push_back(&s);
                else sl.bad = true;
                continue;
            }
            if (s.val) other(s.val);
            if (s.guard) other(s.guard);
            if (s.dst) other(s.dst);
        }
        if (b.cond) other(b.cond);
        if (b.tail) other(b.tail);
    }
    for (auto& kv : slots)
    {
        Slot& sl = kv.second;
        if (sl.bad || sl.reg < 0) continue;
        bool hasStore = false;
        for (Stmt* s : sl.stmts) hasStore |= s->kind == Stmt::Store;
        if (!hasStore) continue;
        for (Stmt* s : sl.stmts) s->kind = Stmt::Nop;
    }
}

// Whether the function returns something: a value it puts in rax itself (not just what a call left
// there), or a float it leaves in xmm0 and doesn't otherwise use.
void Lifter::DecideReturn()
{
    std::vector<std::vector<DefSet>> in;
    Reaching(in);
    std::vector<int> rets;
    for (int b = 0; b < (int)m_blocks.size(); b++)
        if (m_blocks[b].kind == Block::Return && !m_blocks[b].tail) rets.push_back(b);
    auto atEnd = [&](int b) {
        std::vector<DefSet> cur = in[b];
        for (const Stmt& s : m_blocks[b].st) Transfer(s, cur);
        return cur;
    };
    int bits = 0;
    bool any = false;
    for (int b : rets)
    {
        const std::vector<DefSet> end = atEnd(b);
        for (int d : end[0])
        {
            const DefInfo& di = m_defs[d];
            if (di.block >= 0 && !di.clobber && !di.callResult) any = true, bits = std::max(bits, di.bits);
        }
    }
    m_retLoc = 0;
    m_retFp = false;
    if (!any && m_x64 && !rets.empty())
    {
        // A float getter: every return sees an xmm0 the function set and read nowhere else.
        std::map<int, int> uses;
        ForEachRoot(m_blocks, [&](const EP& e) {
            ForEachNode(e, [&](Expr* x) {
                if (x->k == EK::Var && x->loc == kXmm0)
                    for (int d : x->defs) uses[d]++;
            });
        });
        bool ok = true;
        int fb = 0;
        for (int b : rets)
        {
            const std::vector<DefSet> end = atEnd(b);
            for (int d : end[kXmm0])
            {
                const DefInfo& di = m_defs[d];
                if (di.block < 0 || di.clobber || di.callResult || uses[d] || (di.bits != 32 && di.bits != 64)) ok = false;
                else fb = di.bits;
            }
        }
        if (ok && fb)
        {
            any = true;
            bits = fb;
            m_retLoc = kXmm0;
            m_retFp = true;
        }
    }
    m_returnsValue = any;
    m_retBits = bits ? bits : m_ptr;
    if (!any) return;
    for (int b : rets) m_blocks[b].ret = MkVar(m_retLoc, m_retBits, m_retFp);
}

int Find(std::vector<int>& uf, int x)
{
    while (uf[x] != x) x = uf[x] = uf[uf[x]];
    return x;
}

// Variables: the definitions of a register that reach a common use are one variable.
void Lifter::BuildWebs()
{
    m_uf.resize(m_defs.size());
    for (size_t i = 0; i < m_uf.size(); i++) m_uf[i] = (int)i;
    auto unite = [&](int a, int b) { m_uf[Find(m_uf, a)] = Find(m_uf, b); };
    ForEachRoot(m_blocks, [&](const EP& e) {
        ForEachNode(e, [&](Expr* x) {
            if (x->k == EK::Var)
                for (size_t i = 1; i < x->defs.size(); i++) unite(x->defs[0], x->defs[i]);
        });
    });
    for (auto& im : m_implicit)
        for (int d : im.second) unite(im.first, d);
    std::map<int, int> rootWeb;
    m_defWeb.assign(m_defs.size(), -1);
    m_webs.clear();
    for (size_t d = 0; d < m_defs.size(); d++)
    {
        const int r = Find(m_uf, (int)d);
        auto it = rootWeb.find(r);
        if (it == rootWeb.end())
        {
            it = rootWeb.emplace(r, (int)m_webs.size()).first;
            Web w;
            w.loc = m_defs[d].loc;
            m_webs.push_back(w);
        }
        m_defWeb[d] = it->second;
        if (m_defs[d].block < 0) m_webs[it->second].entry = true;
    }
    ForEachRoot(m_blocks, [&](const EP& e) {
        ForEachNode(e, [&](Expr* x) {
            if (x->k == EK::Var) x->web = x->defs.empty() ? -1 : m_defWeb[x->defs[0]];
        });
    });
}

void Lifter::CountWebs()
{
    for (Web& w : m_webs) w.defs = w.entry ? 1 : 0, w.uses = 0, w.bits = 0;
    for (Block& b : m_blocks)
        for (Stmt& s : b.st)
            if (s.kind == Stmt::Def)
            {
                Web& w = m_webs[m_defWeb[s.id]];
                w.defs++;
                if (!s.clobber) w.bits = std::max(w.bits, s.bits);
            }
    ForEachRoot(m_blocks, [&](const EP& e) {
        ForEachNode(e, [&](Expr* x) {
            if (x->k == EK::Var && x->web >= 0)
            {
                Web& w = m_webs[x->web];
                w.uses++;
                w.bits = std::max(w.bits, x->bits);
            }
        });
    });
}

// x ^ rsp: the stack cookie (/GS), set up on entry and checked before returning.
static bool IsCookie(const EP& e)
{
    bool r = false;
    ForEachNode(e, [&](Expr* x) {
        if (x->k != EK::Bin || x->s != "^") return;
        for (const EP& o : x->a)
            if ((o->k == EK::Un && o->s == "&" && o->a[0]->k == EK::Stack) || (o->k == EK::Var && o->loc == kRsp)) r = true;
    });
    return r;
}

int64_t SignExtend(uint64_t v, int bits)
{
    if (bits <= 0 || bits >= 64) return (int64_t)v;
    const uint64_t m = 1ull << (bits - 1);
    v &= (m << 1) - 1;
    return (int64_t)((v ^ m) - m);
}

int g_folds = 0;

// Constants and address arithmetic worked out: 0 + 1 -> 1, x | 0 -> x, &local_5F - 1 -> &local_60,
// *(T*)&local_60 -> local_60.
EP Fold(const EP& e)
{
    if (!e) return e;
    for (EP& c : e->a) c = Fold(c);
    Expr& x = *e;
    auto isC = [](const EP& c) { return c && c->k == EK::Const && !c->fp; };
    auto done = [&](EP r) {
        g_folds++;
        return r;
    };
    if (x.k == EK::Load && x.a[0]->k == EK::Un && x.a[0]->s == "&" &&
        (x.a[0]->a[0]->k == EK::Stack || x.a[0]->a[0]->k == EK::Global))
    {
        EP v = Clone(x.a[0]->a[0]);
        v->bits = x.bits, v->sgn = x.sgn, v->fp = x.fp;
        return done(v);
    }
    if (x.k == EK::Cast && !x.fp && isC(x.a[0]))
    {
        const uint64_t v = x.sgn ? (uint64_t)SignExtend(x.a[0]->val, x.a[0]->bits) : x.a[0]->val;
        return done(MkConst(v, x.bits));
    }
    if (x.k != EK::Bin || x.fp) return e;
    const EP& L = x.a[0];
    const EP& Rr = x.a[1];
    const std::string& op = x.s;
    const uint64_t mask = x.bits <= 0 || x.bits >= 64 ? ~0ull : (1ull << x.bits) - 1;
    if (isC(L) && isC(Rr))
    {
        const uint64_t a = L->val, b = Rr->val;
        uint64_t r = 0;
        if (op == "+") r = a + b;
        else if (op == "-") r = a - b;
        else if (op == "*") r = a * b;
        else if (op == "&") r = a & b;
        else if (op == "|") r = a | b;
        else if (op == "^") r = a ^ b;
        else if (op == "<<" && b < 64) r = a << b;
        else if (op == ">>" && b < 64) r = x.sgn ? (uint64_t)(SignExtend(a, x.bits) >> b) : (a & mask) >> b;
        else return e;
        return done(MkConst(r, x.bits));
    }
    if (!isC(Rr)) return e;
    const uint64_t b = Rr->val & mask;
    auto keep = [&](const EP& v) { return done(v->bits > x.bits && !v->fp ? MkCast(x.bits, false, false, v) : v); };
    if (b == 0 && (op == "+" || op == "-" || op == "|" || op == "^" || op == "<<" || op == ">>")) return keep(L);
    if ((op == "&" && b == mask) || (op == "*" && b == 1)) return keep(L);
    if (op == "&" && b == 0 && !HasKind(L, EK::Call)) return done(MkConst(0, x.bits));
    if (op == "|" && b == mask && !HasKind(L, EK::Call)) return done(MkConst(mask, x.bits));
    if (op != "+" && op != "-") return e;
    int64_t c = SignExtend(b, x.bits);
    if (op == "-") c = -c;
    if (L->k == EK::Un && L->s == "&" && L->a[0]->k == EK::Stack)
    {
        EP n = Clone(L);
        n->a[0]->off += c;
        return done(n);
    }
    if (L->k == EK::Bin && (L->s == "+" || L->s == "-") && isC(L->a[1]) && L->bits == x.bits)
    {
        int64_t c1 = SignExtend(L->a[1]->val, L->bits);
        if (L->s == "-") c1 = -c1;
        return done(Fold(MkBin("+", L->a[0], MkConst((uint64_t)(c1 + c), x.bits), x.bits)));
    }
    return e;
}

// The stack cookie (/GS): __security_cookie ^ rsp kept in a slot on entry, and checked by a call
// before returning. Bookkeeping, not what the function does.
void Lifter::RemoveCookie()
{
    std::set<int> defs;
    std::set<int64_t> slots;
    auto tainted = [&](const EP& e) {
        bool r = false;
        ForEachNode(e, [&](Expr* x) {
            if (x->k == EK::Var)
                for (int d : x->defs) r |= defs.count(d) > 0;
            if (x->k == EK::Stack) r |= slots.count(x->off) > 0;
        });
        return r;
    };
    for (bool again = true; again;)
    {
        again = false;
        for (Block& b : m_blocks)
            for (Stmt& s : b.st)
            {
                if (s.kind == Stmt::Def && s.val && !s.clobber && !defs.count(s.id) && !HasKind(s.val, EK::Call) &&
                    (IsCookie(s.val) || tainted(s.val)))
                    defs.insert(s.id), again = true;
                else if (s.kind == Stmt::Store && s.dst->k == EK::Stack && !slots.count(s.dst->off) && tainted(s.val))
                    slots.insert(s.dst->off), again = true;
            }
    }
    if (defs.empty()) return;
    for (Block& b : m_blocks)
        for (size_t i = 0; i < b.st.size(); i++)
        {
            Stmt& s = b.st[i];
            if ((s.kind == Stmt::Def && defs.count(s.id)) || (s.kind == Stmt::Store && s.dst->k == EK::Stack && slots.count(s.dst->off)))
                s.kind = Stmt::Nop;
            else if ((s.kind == Stmt::Def || s.kind == Stmt::Eval) && s.val && s.val->k == EK::Call && tainted(s.val))
            {
                // __security_check_cookie keeps every register, so its clobbers go with it.
                s.kind = Stmt::Nop;
                for (size_t j = i + 1; j < b.st.size() && b.st[j].kind == Stmt::Def && b.st[j].clobber; j++) b.st[j].kind = Stmt::Nop;
            }
        }
}

bool Lifter::FoldAll()
{
    g_folds = 0;
    for (Block& b : m_blocks)
    {
        for (Stmt& s : b.st)
        {
            if (s.kind == Stmt::Nop || s.kind == Stmt::Asm) continue;
            s.val = Fold(s.val);
            s.guard = Fold(s.guard);
            if (s.dst) s.dst = Fold(s.dst);
            // x = x
            if ((s.kind == Stmt::Store && s.val && Equal(s.dst, s.val)) ||
                (s.kind == Stmt::Def && !s.guard && s.val && s.val->k == EK::Var && s.val->web == m_defWeb[s.id] && s.val->bits >= s.bits))
                s.kind = Stmt::Nop, g_folds++;
        }
        b.cond = Fold(b.cond);
        b.tail = Fold(b.tail);
        b.ret = Fold(b.ret);
    }
    return g_folds > 0;
}

// Arguments past the fourth: stored to [rsp+20h], [rsp+28h], ... just before the call, they go
// into the call.
void Lifter::StackArgs()
{
    if (!m_x64) return;
    std::set<int64_t> reads; // slots read somewhere (or whose address is taken): they have to stay
    auto note = [&](const EP& e) {
        ForEachNode(e, [&](Expr* x) {
            if (x->k == EK::Stack) reads.insert(x->off);
        });
    };
    for (Block& b : m_blocks)
    {
        for (Stmt& s : b.st)
        {
            if (s.kind == Stmt::Nop || s.kind == Stmt::Asm) continue;
            note(s.val);
            note(s.guard);
            if (s.dst && s.dst->k != EK::Stack) note(s.dst);
        }
        note(b.cond);
        note(b.tail);
        note(b.ret);
    }
    for (Block& b : m_blocks)
        for (size_t i = 0; i < b.st.size(); i++)
        {
            Stmt& c = b.st[i];
            if ((c.kind != Stmt::Def && c.kind != Stmt::Eval) || !c.val || c.val->k != EK::Call) continue;
            Expr& call = *c.val;
            if (call.off == INT64_MIN || (int)call.a.size() - call.argFrom != 4) continue;
            std::map<int64_t, size_t> store; // slot -> the last store to it before the call
            for (size_t j = i; j-- > 0;)
            {
                const Stmt& t = b.st[j];
                if (t.kind == Stmt::Nop) continue;
                if (t.kind == Stmt::Asm || (t.val && HasKind(t.val, EK::Call))) break;
                if (t.kind == Stmt::Store && !t.guard && t.dst->k == EK::Stack && !store.count(t.dst->off)) store[t.dst->off] = j;
            }
            for (int k = 0;; k++)
            {
                const int64_t off = call.off + 0x20 + 8 * k;
                auto it = store.find(off);
                if (it == store.end() || reads.count(off)) break;
                Stmt& t = b.st[it->second];
                std::set<int> locs; // webs it reads
                std::set<int64_t> slots;
                ForEachNode(t.val, [&](Expr* x) {
                    if (x->k == EK::Var) locs.insert(x->web);
                    if (x->k == EK::Stack) slots.insert(x->off);
                });
                const bool mem = ReadsMemory(t.val);
                bool ok = true;
                for (size_t j = it->second + 1; j < i && ok; j++)
                {
                    const Stmt& u = b.st[j];
                    if (u.kind == Stmt::Def && locs.count(m_defWeb[u.id])) ok = false;
                    if (mem && u.kind == Stmt::Store && (u.dst->k != EK::Stack || slots.count(u.dst->off))) ok = false;
                }
                if (!ok) break;
                call.a.push_back(t.val);
                t.kind = Stmt::Nop;
            }
        }
}

bool Lifter::SimplifyOnce()
{
    CountWebs();
    bool changed = false;

    // A use only one definition reaches, of a constant or an address: the value itself.
    {
        std::unordered_map<int, const Stmt*> constDef;
        for (Block& b : m_blocks)
            for (Stmt& s : b.st)
                if (s.kind == Stmt::Def && !s.guard && !s.clobber && s.val &&
                    (s.val->k == EK::Const || s.val->k == EK::Str || s.val->k == EK::Func ||
                     (s.val->k == EK::Un && s.val->s == "&" && (s.val->a[0]->k == EK::Stack || s.val->a[0]->k == EK::Global))))
                    constDef[s.id] = &s;
        int props = 0;
        ForEachRoot(m_blocks, [&](const EP& e) {
            ForEachNode(e, [&](Expr* x) {
                if (x->k != EK::Var || x->defs.size() != 1) return;
                auto it = constDef.find(x->defs[0]);
                if (it == constDef.end()) return;
                EP v = Clone(it->second->val);
                if (v->k == EK::Const && x->bits > 0 && x->bits < v->bits) v = MkConst(v->val, x->bits);
                *x = *v;
                props++;
            });
        });
        if (props) return true;
    }

    if (FoldAll()) return true;


    // Dead definitions: a call whose result is unused stays as a statement; anything else goes.
    for (Block& b : m_blocks)
        for (Stmt& s : b.st)
        {
            if (s.kind == Stmt::Def && m_webs[m_defWeb[s.id]].uses == 0)
            {
                s.kind = s.val && HasKind(s.val, EK::Call) ? Stmt::Eval : Stmt::Nop;
                // Only the call is worth keeping: cmp(_InterlockedIncrement(&x), 0) -> the call.
                while (s.kind == Stmt::Eval && s.val->k != EK::Call && !s.guard)
                {
                    EP only;
                    int with = 0;
                    for (const EP& c : s.val->a)
                        if (HasKind(c, EK::Call)) only = c, with++;
                    if (with != 1) break;
                    s.val = only;
                }
                changed = true;
            }
            else if ((s.kind == Stmt::Store || s.kind == Stmt::Eval || s.kind == Stmt::Def) && s.val && IsCookie(s.val))
            {
                s.kind = Stmt::Nop;
                changed = true;
            }
        }
    if (changed) return true;

    // Webs whose single definition can stand in for every use: constants, addresses, copies of a
    // variable that never changes, and compares (each branch reads the compare directly).
    std::map<int, Stmt*> single;
    for (Block& b : m_blocks)
        for (Stmt& s : b.st)
            if (s.kind == Stmt::Def && !s.guard && !s.clobber && s.val)
            {
                const Web& w = m_webs[m_defWeb[s.id]];
                if (w.defs == 1 && !w.entry) single[m_defWeb[s.id]] = &s;
            }
    // A compare that reads memory can stand in for its flags if nothing after it in its block
    // stores to memory it reads (a later block can't: the flags don't live through a call, and a
    // branch reads them at the end of the block that set them).
    std::function<bool(const EP&)> CmpStays;
    Stmt* current = nullptr;
    CmpStays = [&](const EP& v) {
        if (!current) return false;
        const DefInfo& di = m_defs[current->id];
        Block& b = m_blocks[di.block];
        bool load = false;
        std::set<uint64_t> globals;
        std::set<int64_t> stack;
        ForEachNode(v, [&](Expr* x) {
            load |= x->k == EK::Load;
            if (x->k == EK::Global) globals.insert(x->val);
            if (x->k == EK::Stack) stack.insert(x->off);
        });
        bool after = false;
        for (Stmt& t : b.st)
        {
            if (&t == current) { after = true; continue; }
            if (!after || t.kind == Stmt::Nop) continue;
            if (t.kind == Stmt::Asm || (t.val && HasKind(t.val, EK::Call))) return false;
            if (t.kind != Stmt::Store) continue;
            if (t.dst->k == EK::Load) return false; // through a pointer: could be anything
            if (t.dst->k == EK::Global && (load || globals.count(t.dst->val))) return false;
            if (t.dst->k == EK::Stack && (load || stack.count(t.dst->off))) return false;
        }
        return true;
    };
    auto substitutable = [&](const EP& v, int web) {
        const Expr* x = v.get();
        if (x->k == EK::Cast && x->a[0]->k == EK::Var) x = x->a[0].get();
        switch (x->k)
        {
        case EK::Const:
        case EK::Str:
        case EK::Func: return true;
        case EK::Un: return x->s == "&" && (x->a[0]->k == EK::Stack || x->a[0]->k == EK::Global);
        case EK::Var: return x->web >= 0 && x->web != web && x->loc != kFlags && m_webs[x->web].defs == 1;
        case EK::Cmp: return m_webs[web].loc == kFlags && !HasKind(v, EK::Call) && (!ReadsMemory(v) || CmpStays(v));
        default: return false;
        }
    };
    std::set<int> substituted;
    for (auto& kv : single)
    {
        current = kv.second;
        if (substitutable(kv.second->val, kv.first)) substituted.insert(kv.first);
    }
    current = nullptr;
    if (!substituted.empty())
    {
        ForEachRoot(m_blocks, [&](const EP& e) {
            ForEachNode(e, [&](Expr* x) {
                if (x->k != EK::Var || !substituted.count(x->web)) return;
                Stmt* d = single[x->web];
                EP v = Clone(d->val);
                if (x->bits && x->bits < d->bits && !v->fp && v->k != EK::Cmp) v = MkCast(x->bits, false, false, v);
                *x = *v;
            });
        });
        for (int w : substituted) single[w]->kind = Stmt::Nop;
        return true;
    }

    // A value used once, later in the same block, with nothing in between that could change it:
    // written straight into its use.
    struct Use
    {
        int block = -1, at = -1;
        Expr* node = nullptr;
        bool guarded = false;
    };
    std::vector<Use> useOf(m_webs.size());
    for (int bi = 0; bi < (int)m_blocks.size(); bi++)
    {
        Block& b = m_blocks[bi];
        auto note = [&](const EP& e, int at, bool guarded) {
            ForEachNode(e, [&](Expr* x) {
                if (x->k == EK::Var && x->web >= 0) useOf[x->web] = { bi, at, x, guarded };
            });
        };
        for (int i = 0; i < (int)b.st.size(); i++)
        {
            Stmt& s = b.st[i];
            if (s.kind == Stmt::Nop || s.kind == Stmt::Asm) continue;
            note(s.val, i, s.guard != nullptr);
            note(s.guard, i, false);
            if (s.dst) note(s.dst, i, false);
        }
        note(b.cond, (int)b.st.size(), false);
        note(b.tail, (int)b.st.size(), false);
        note(b.ret, (int)b.st.size(), false);
    }
    for (int bi = 0; bi < (int)m_blocks.size(); bi++)
    {
        Block& b = m_blocks[bi];
        for (int i = 0; i < (int)b.st.size(); i++)
        {
            Stmt& s = b.st[i];
            if (s.kind != Stmt::Def || s.guard || s.clobber || !s.val) continue;
            const int w = m_defWeb[s.id];
            const Web& web = m_webs[w];
            if (web.defs != 1 || web.entry || web.uses != 1) continue;
            const Use& u = useOf[w];
            if (u.block != bi || u.at <= i || !u.node) continue;
            if (NodeCount(s.val) > 40) continue;
            std::set<int> webs;
            ForEachNode(s.val, [&](Expr* x) {
                if (x->k == EK::Var) webs.insert(x->web);
            });
            const bool mem = ReadsMemory(s.val), call = HasKind(s.val, EK::Call);
            if (call && u.guarded) continue;
            bool ok = true;
            for (int k = i + 1; k < u.at && ok; k++)
            {
                const Stmt& t = b.st[k];
                if (t.kind == Stmt::Nop) continue;
                if (t.kind == Stmt::Asm) { ok = !(mem || call); continue; }
                if (t.kind == Stmt::Def && webs.count(m_defWeb[t.id])) ok = false;
                const bool tCall = t.val && HasKind(t.val, EK::Call);
                const bool tStore = t.kind == Stmt::Store;
                const bool tReads = (t.val && ReadsMemory(t.val)) || (t.dst && t.dst->k == EK::Load);
                if ((mem || call) && (tStore || tCall)) ok = false;
                if (call && tReads) ok = false;
            }
            if (!ok) continue;
            EP v = s.val;
            if (u.node->bits && u.node->bits < s.bits && !v->fp) v = MkCast(u.node->bits, false, false, v);
            Expr copy = *v;
            *u.node = copy;
            s.kind = Stmt::Nop;
            changed = true;
        }
    }
    return changed;
}

void Lifter::Simplify()
{
    for (int i = 0; i < 400 && SimplifyOnce(); i++)
    {
    }
    CountWebs();
}

// A branch that several identical compares reach (each path does its own test, then they share the
// jump): it reads the compare itself, as long as nothing the compare reads changes on the way.
bool Lifter::SharedCompares()
{
    std::unordered_map<int, std::pair<int, int>> where; // definition -> block, statement
    for (int b = 0; b < (int)m_blocks.size(); b++)
        for (int i = 0; i < (int)m_blocks[b].st.size(); i++)
            if (m_blocks[b].st[i].kind == Stmt::Def) where[m_blocks[b].st[i].id] = { b, i };
    auto redefined = [&](const std::set<int>& webs, int b, int from, int to) {
        for (int k = from; k < to && k < (int)m_blocks[b].st.size(); k++)
        {
            const Stmt& s = m_blocks[b].st[k];
            if (s.kind == Stmt::Def && webs.count(m_defWeb[s.id])) return true;
            if (s.kind == Stmt::Asm) return true;
        }
        return false;
    };
    bool changed = false;
    auto visit = [&](const EP& root, int ub, int ui) {
        ForEachNode(root, [&](Expr* x) {
            if (x->k != EK::Cond || x->a.empty() || !x->a[0] || x->a[0]->k != EK::Var || x->a[0]->loc != kFlags) return;
            const std::vector<int>& D = x->a[0]->defs;
            if (D.size() < 2) return;
            EP first;
            for (int d : D)
            {
                auto it = where.find(d);
                if (it == where.end()) return;
                const Stmt& s = m_blocks[it->second.first].st[it->second.second];
                if (s.kind != Stmt::Def || s.clobber || s.guard || !s.val || s.val->k != EK::Cmp) return;
                if (HasKind(s.val, EK::Call) || ReadsMemory(s.val)) return;
                if (!first) first = s.val;
                else if (!Equal(first, s.val)) return;
            }
            std::set<int> webs;
            ForEachNode(first, [&](Expr* v) {
                if (v->k == EK::Var) webs.insert(v->web);
            });
            for (int d : D)
            {
                const auto [db, di] = where[d];
                if (db == ub) { if (di > ui || redefined(webs, db, di + 1, ui)) return; }
                else if (redefined(webs, db, di + 1, INT_MAX) || redefined(webs, ub, 0, ui)) return;
            }
            x->a[0] = Clone(first);
            changed = true;
        });
    };
    for (int b = 0; b < (int)m_blocks.size(); b++)
    {
        Block& bl = m_blocks[b];
        for (int i = 0; i < (int)bl.st.size(); i++)
        {
            Stmt& s = bl.st[i];
            if (s.kind == Stmt::Nop || s.kind == Stmt::Asm) continue;
            visit(s.val, b, i);
            visit(s.guard, b, i);
        }
        visit(bl.cond, b, (int)bl.st.size());
    }
    return changed;
}

// Flags no branch could take straight from its compare (several compares reach it, or something
// in between stops it): a bool set where each compare is, which the branches read.
void Lifter::FlagsToBools()
{
    std::map<int, std::set<std::string>> codes; // web -> condition codes read from it
    std::map<int, int> condUses, allUses;
    ForEachRoot(m_blocks, [&](const EP& e) {
        ForEachNode(e, [&](Expr* x) {
            if (x->k == EK::Cond && !x->a.empty() && x->a[0] && x->a[0]->k == EK::Var && x->a[0]->web >= 0)
                codes[x->a[0]->web].insert(x->s), condUses[x->a[0]->web]++;
            if (x->k == EK::Var && x->loc == kFlags && x->web >= 0) allUses[x->web]++;
        });
    });
    std::set<int> convert;
    for (auto& [w, cs] : codes)
    {
        if (cs.size() != 1 || condUses[w] != allUses[w] || m_webs[w].entry || m_webs[w].loc != kFlags) continue;
        bool ok = true;
        for (Block& b : m_blocks)
            for (Stmt& s : b.st)
                if (s.kind == Stmt::Def && m_defWeb[s.id] == w && (!s.val || s.val->k != EK::Cmp || s.clobber || s.guard)) ok = false;
        if (ok) convert.insert(w);
    }
    if (convert.empty()) return;
    for (Block& b : m_blocks)
        for (Stmt& s : b.st)
            if (s.kind == Stmt::Def && convert.count(m_defWeb[s.id]))
            {
                EP c = Mk(EK::Cond, 8);
                c->s = *codes[m_defWeb[s.id]].begin();
                c->a = { s.val };
                s.val = c;
                s.bits = 8;
            }
    ForEachRoot(m_blocks, [&](const EP& e) {
        ForEachNode(e, [&](Expr* x) {
            if (x->k == EK::Cond && !x->a.empty() && x->a[0] && x->a[0]->k == EK::Var && convert.count(x->a[0]->web))
            {
                Expr v = *x->a[0];
                v.bits = 8;
                *x = v;
            }
        });
    });
    for (int w : convert) m_webs[w].boolean = true;
    CountWebs();
}

void Lifter::NameWebs()
{
    // Arguments: a1..a4 in the x64 order (a0.. in a hook, matching its own parameters).
    static const int gpr[4] = { 1, 2, 8, 9 };
    const int base = m_style.hook ? 0 : 1;
    int maxSlot = -1;
    for (int i = 0; i < 4; i++)
        if (m_param[gpr[i]] || m_param[kXmm0 + i]) maxSlot = i;
    m_maxParam = maxSlot;
    for (Web& w : m_webs)
    {
        if (!w.entry) continue;
        for (int i = 0; i <= maxSlot; i++)
        {
            if (w.loc == gpr[i]) w.name = "a" + std::to_string(i + base);
            else if (w.loc == kXmm0 + i)
                w.name = "a" + std::to_string(i + base) + (m_param[gpr[i]] ? "f" : "");
        }
    }
    int next = 1;
    auto name = [&](int web) {
        if (web < 0) return;
        Web& w = m_webs[web];
        if (!w.name.empty()) return;
        if (w.loc == kFlags && !w.boolean) w.name = "flags";
        else if (w.entry)
        {
            static const char* const r64[16] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                                 "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15" };
            w.name = w.loc >= kXmm0 ? "xmm" + std::to_string(w.loc - kXmm0) : r64[w.loc];
        }
        else w.name = "v" + std::to_string(next++);
    };
    for (Block& b : m_blocks)
        for (Stmt& s : b.st)
        {
            if (s.kind == Stmt::Def) name(m_defWeb[s.id]);
            for (const EP* e : { &s.val, &s.guard, &s.dst })
                ForEachNode(*e, [&](Expr* x) {
                    if (x->k == EK::Var) name(x->web);
                });
        }
    ForEachRoot(m_blocks, [&](const EP& e) {
        ForEachNode(e, [&](Expr* x) {
            if (x->k == EK::Var) name(x->web);
        });
    });
}

// --- rendering --------------------------------------------------------------

enum Prec
{
    P_NONE = 0,
    P_ASSIGN = 2,
    P_LOR = 4,
    P_LAND = 5,
    P_BOR = 6,
    P_BXOR = 7,
    P_BAND = 8,
    P_EQ = 9,
    P_REL = 10,
    P_SHIFT = 11,
    P_ADD = 12,
    P_MUL = 13,
    P_UNARY = 14,
    P_POST = 15,
    P_ATOM = 16
};

int BinPrec(const std::string& op)
{
    if (op == "*" || op == "/" || op == "%") return P_MUL;
    if (op == "+" || op == "-") return P_ADD;
    if (op == "<<" || op == ">>") return P_SHIFT;
    if (op == "<" || op == "<=" || op == ">" || op == ">=") return P_REL;
    if (op == "==" || op == "!=") return P_EQ;
    if (op == "&") return P_BAND;
    if (op == "^") return P_BXOR;
    if (op == "|") return P_BOR;
    if (op == "&&") return P_LAND;
    if (op == "||") return P_LOR;
    return P_ATOM;
}

std::string Lifter::RNum(uint64_t v, int bits, bool hexCtx)
{
    const uint64_t mask = bits <= 0 || bits >= 64 ? ~0ull : (1ull << bits) - 1;
    v &= mask;
    const bool neg = bits > 0 && bits <= 64 && ((v >> (bits - 1)) & 1);
    if (neg && !hexCtx)
    {
        const uint64_t mag = (~v + 1) & mask;
        if (mag <= 0xFFFF) return "-" + (mag < 0x100 || mag % 100 == 0 ? std::to_string(mag) : HexNum(mag));
    }
    if (v < 10) return std::to_string(v);
    if (hexCtx) return HexNum(v);
    if (v < 0x100 || (v % 100 == 0 && v <= 1000000000ull)) return std::to_string(v);
    return HexNum(v);
}

std::string Lifter::StackName(int64_t off)
{
    if (off < 0) return "local_" + HexBare((uint64_t)-off);
    if (off == 0) return "retaddr";
    return "arg_" + HexBare((uint64_t)off);
}

std::string Lifter::GlobalName(uint64_t a)
{
    std::string n = m_names.At(a);
    if (!n.empty()) return n;
    ModuleInfo mod, own;
    if (!m_proc.ModuleFromAddress(a, mod)) return "g_" + HexBare(a);
    if (m_proc.ModuleFromAddress(m_entry, own) && own.base == mod.base) return "g_" + HexBare(a - mod.base);
    return ModuleStem(mod.name) + "_g_" + HexBare(a - mod.base);
}

std::string Lifter::FuncName(uint64_t a)
{
    std::string n = m_names.At(a);
    if (!n.empty()) return n;
    ModuleInfo mod, own;
    if (!m_proc.ModuleFromAddress(a, mod)) return "sub_" + HexBare(a);
    if (m_proc.ModuleFromAddress(m_entry, own) && own.base == mod.base) return "sub_" + HexBare(a - mod.base);
    return ModuleStem(mod.name) + "_sub_" + HexBare(a - mod.base);
}

bool Lifter::ReadOnly(uint64_t a)
{
    RegionInfo r;
    return m_proc.QueryRegion(a, r) && IsReadable(r.protect) && !IsWritable(r.protect);
}

std::string Lifter::VarName(const Expr& v)
{
    if (v.web < 0)
    {
        static const char* const r64[16] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                             "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15" };
        return v.loc >= kXmm0 && v.loc < kFlags ? "xmm" + std::to_string(v.loc - kXmm0) : v.loc == kFlags ? "flags" : r64[v.loc & 15];
    }
    m_shownWebs.insert(v.web);
    return m_webs[v.web].name;
}

std::string Lifter::RLoad(const EP& addr, int bits, bool sgn, bool fp)
{
    const std::string t = TypeName(bits, sgn, fp);
    if (m_style.hook) return "Mem<" + t + ">(" + R(addr, P_NONE, true) + ")";
    return "*(" + t + "*)" + R(addr, P_UNARY, true);
}

std::string Lifter::RCond(const Expr& c)
{
    std::string cc = c.s;
    if (!cc.empty() && cc[0] == '!')
    {
        Expr pos = c;
        pos.s = cc.substr(1);
        return "!(" + RCond(pos) + ")";
    }
    const EP& f = c.a[0];
    if (!f || f->k != EK::Cmp) return "flags_" + cc;
    const EP& L = f->a[0];
    const EP& Rr = f->a[1];
    const int b = f->bits;
    auto rs = [&](const EP& x) { // the operand read as signed
        if (x->k == EK::Const) return RNum(x->val, b, false);
        if ((x->k == EK::Cast || x->k == EK::Load || x->k == EK::Stack) && x->sgn && x->bits == b) return R(x, P_REL + 1);
        // (int8_t)(uint8_t)v -> (int8_t)v: unsigned casts at least as wide add nothing.
        EP e = x;
        while (e->k == EK::Cast && !e->sgn && !e->fp && e->bits >= b && e->a[0]->bits >= b) e = e->a[0];
        if (e->k == EK::Var && !e->fp && e->bits >= b) return "(" + TypeName(b, true, false) + ")" + VarName(*e);
        if (e != x) return "(" + TypeName(b, true, false) + ")" + R(e, P_UNARY);
        return "(" + TypeName(b, true, false) + ")" + R(x, P_UNARY);
    };
    auto ru = [&](const EP& x) { return x->k == EK::Const ? RNum(x->val, b, false) : R(x, P_REL + 1); };
    if (f->fp)
    {
        static const std::map<std::string, std::string> ops = { { "z", "==" }, { "nz", "!=" }, { "b", "<" },
                                                                { "be", "<=" }, { "a", ">" }, { "ae", ">=" } };
        auto it = ops.find(cc);
        if (it == ops.end()) return cc == "p" ? "isnan(" + R(L, P_NONE) + ")" : cc == "np" ? "!isnan(" + R(L, P_NONE) + ")" : "flags_" + cc;
        return R(L, P_REL + 1) + " " + it->second + " " + R(Rr, P_REL + 1);
    }
    if (f->bt && L->k == EK::Call && Rr->k == EK::Const && Rr->val == 0) // a bit-test intrinsic: the old bit
    {
        if (cc == "b") return R(L, P_UNARY);
        if (cc == "ae") return "!" + R(L, P_UNARY);
    }
    if (f->bt)
    {
        const std::string bit = "(" + R(L, P_SHIFT) + " >> " + R(Rr, P_SHIFT + 1) + ") & 1";
        if (cc == "b") return "(" + bit + ")";
        if (cc == "ae") return "!(" + bit + ")";
        return "flags_" + cc;
    }
    const bool zero = Rr->k == EK::Const && Rr->val == 0;
    const bool boolish = L->k == EK::Var || L->k == EK::Call || L->k == EK::Load || L->k == EK::Stack || L->k == EK::Cast ||
                         L->k == EK::Global || L->k == EK::Cond;
    if (cc == "z" || cc == "nz")
    {
        if (zero && boolish && !L->fp) return (cc == "z" ? "!" : "") + R(L, cc == "z" ? P_UNARY : P_EQ);
        if (zero && L->k == EK::Bin && L->s == "&")
            return R(L, P_EQ + 1) + (cc == "z" ? " == 0" : " != 0");
        return R(L, P_EQ) + (cc == "z" ? " == " : " != ") + ru(Rr);
    }
    if (cc == "l") return rs(L) + " < " + rs(Rr);
    if (cc == "le") return rs(L) + " <= " + rs(Rr);
    if (cc == "g") return rs(L) + " > " + rs(Rr);
    if (cc == "ge") return rs(L) + " >= " + rs(Rr);
    if (cc == "b") return R(L, P_REL) + " < " + ru(Rr);
    if (cc == "be") return R(L, P_REL) + " <= " + ru(Rr);
    if (cc == "a") return zero ? R(L, P_EQ) + " != 0" : R(L, P_REL) + " > " + ru(Rr);
    if (cc == "ae") return R(L, P_REL) + " >= " + ru(Rr);
    if (cc == "s" || cc == "ns")
    {
        const std::string v = zero ? rs(L) : "(" + TypeName(b, true, false) + ")(" + R(L, P_ADD) + " - " + R(Rr, P_ADD + 1) + ")";
        return v + (cc == "s" ? " < 0" : " >= 0");
    }
    return "flags_" + cc;
}

std::string Lifter::R(const EP& e, int prec, bool hexCtx)
{
    if (!e) return "?";
    auto wrap = [&](const std::string& s, int p) { return p < prec ? "(" + s + ")" : s; };
    const Expr& x = *e;
    switch (x.k)
    {
    case EK::Var:
    {
        const std::string n = VarName(x);
        if (x.web >= 0 && x.bits > 0 && x.bits < m_webs[x.web].bits && !x.fp && x.loc < kXmm0)
            return wrap("(" + UIntType(x.bits) + ")" + n, P_UNARY);
        return n;
    }
    case EK::Const:
    {
        const std::string s = RNum(x.val, x.bits, hexCtx);
        return s[0] == '-' ? wrap(s, P_UNARY) : s;
    }
    case EK::Load:
    {
        const EP& a = x.a[0];
        if (a->k == EK::Un && a->s == "&" && (a->a[0]->k == EK::Stack || a->a[0]->k == EK::Global))
        {
            EP v = Clone(a->a[0]);
            v->bits = x.bits, v->sgn = x.sgn, v->fp = x.fp;
            return R(v, prec, hexCtx);
        }
        return wrap(RLoad(a, x.bits, x.sgn, x.fp), m_style.hook ? P_POST : P_UNARY);
    }
    case EK::Stack:
    {
        const std::string n = StackName(x.off);
        auto it = m_slots.find(x.off);
        const int w = it == m_slots.end() ? x.bits : it->second.first;
        const bool sfp = it != m_slots.end() && it->second.second;
        m_shownSlots.insert(x.off);
        if (x.bits == w && x.fp == sfp) return n;
        const std::string t = TypeName(x.bits, x.sgn, x.fp);
        if (m_style.hook) return "Mem<" + t + ">(&" + n + ")";
        return wrap("*(" + t + "*)&" + n, P_UNARY);
    }
    case EK::Global:
    {
        if (x.fp && (x.bits == 32 || x.bits == 64) && ReadOnly(x.val))
        {
            char buf[64];
            if (x.bits == 32)
            {
                float f = 0;
                if (m_proc.ReadExact(x.val, &f, 4))
                {
                    snprintf(buf, sizeof(buf), "%.9g", f);
                    std::string s = buf;
                    if (s.find_first_of(".en") == std::string::npos) s += ".0";
                    return wrap(s + "f", s[0] == '-' ? P_UNARY : P_ATOM);
                }
            }
            else
            {
                double d = 0;
                if (m_proc.ReadExact(x.val, &d, 8))
                {
                    snprintf(buf, sizeof(buf), "%.17g", d);
                    std::string s = buf;
                    if (s.find_first_of(".en") == std::string::npos) s += ".0";
                    return wrap(s, s[0] == '-' ? P_UNARY : P_ATOM);
                }
            }
        }
        if (m_style.hook)
        {
            const std::string w = m_style.where ? m_style.where(x.val) : std::string();
            return "Mem<" + TypeName(x.bits, x.sgn, x.fp) + ">(" + (w.empty() ? HexNum(x.val) : w) + ")";
        }
        return GlobalName(x.val);
    }
    case EK::Func: return FuncName(x.val);
    case EK::Str: return x.s;
    case EK::Un:
    {
        const EP& c = x.a[0];
        if (x.s == "&" && c->k == EK::Stack)
        {
            m_shownSlots.insert(c->off);
            return wrap("&" + StackName(c->off), P_UNARY);
        }
        if (x.s == "&" && c->k == EK::Global)
        {
            if (m_style.hook)
            {
                const std::string w = m_style.where ? m_style.where(c->val) : std::string();
                return w.empty() ? HexNum(c->val) : wrap(w, P_ADD);
            }
            return wrap("&" + GlobalName(c->val), P_UNARY);
        }
        if (x.s == "-" && c->k == EK::Cond) return wrap("-(" + R(c, P_NONE) + ")", P_UNARY);
        return wrap(x.s + R(c, P_UNARY), P_UNARY);
    }
    case EK::Bin:
    {
        std::string op = x.s;
        EP rhs = x.a[1];
        // x + -8 reads better as x - 8.
        if ((op == "+" || op == "-") && rhs->k == EK::Const && rhs->bits > 0 && rhs->bits <= 64)
        {
            const uint64_t mask = rhs->bits >= 64 ? ~0ull : (1ull << rhs->bits) - 1;
            const uint64_t v = rhs->val & mask;
            if ((v >> (rhs->bits - 1)) & 1)
            {
                const uint64_t mag = (~v + 1) & mask;
                if (mag <= 0xFFFFFFFFull)
                {
                    op = op == "+" ? "-" : "+";
                    rhs = MkConst(mag, 64);
                }
            }
        }
        const int p = BinPrec(op);
        const bool hex = op == "&" || op == "|" || op == "^" || (hexCtx && (op == "+" || op == "-"));
        std::string l;
        if (x.sgn && (op == ">>" || op == "/" || op == "%"))
        {
            const EP& a = x.a[0];
            l = (a->k == EK::Cast || a->k == EK::Load) && a->sgn ? R(a, p, hex) : "(" + TypeName(x.bits, true, false) + ")" + R(a, P_UNARY);
        }
        else l = R(x.a[0], p, hex);
        return wrap(l + " " + op + " " + R(rhs, p + 1, hex), p);
    }
    case EK::Cast:
    {
        const EP& c = x.a[0];
        if (c->k == EK::Const && !x.fp && !c->fp)
        {
            uint64_t v = c->val;
            if (x.sgn && c->bits < 64 && ((v >> (c->bits - 1)) & 1)) v |= ~((1ull << c->bits) - 1); // sign-extend
            return R(MkConst(v, x.bits), prec, hexCtx);
        }
        if (!x.fp && !c->fp)
        {
            // Widening an unsigned value: C does it without a cast.
            if (!x.sgn && c->bits <= x.bits && (c->k == EK::Var || c->k == EK::Load || c->k == EK::Stack || c->k == EK::Global) && !c->sgn)
                return R(c, prec, hexCtx);
            // (int32_t)*(uint32_t*)p -> *(int32_t*)p
            if ((c->k == EK::Load || c->k == EK::Stack) && c->bits == x.bits)
            {
                EP v = Clone(c);
                v->sgn = x.sgn;
                return R(v, prec, hexCtx);
            }
            // A variable: (int32_t)v rather than (int32_t)(uint32_t)v. Narrowing keeps the outer type;
            // a sign extension is written as the signed source type (C widens that by itself).
            if (c->k == EK::Var && c->bits > 0 && (c->bits >= x.bits || x.sgn))
                return wrap("(" + TypeName(c->bits >= x.bits ? x.bits : c->bits, x.sgn, false) + ")" + VarName(*c), P_UNARY);
            // (uint16_t)(uint32_t)x: only the outer, narrower cast matters.
            if (c->k == EK::Cast && !c->fp && c->bits >= x.bits) return R(MkCast(x.bits, x.sgn, false, c->a[0]), prec, hexCtx);
            // movsx: (int64_t)(int32_t)x is the sign extension C does by itself from a signed value.
            if (x.sgn && c->sgn && c->bits < x.bits && (c->k == EK::Cast || c->k == EK::Load || c->k == EK::Stack))
                return R(c, prec, hexCtx);
        }
        return wrap("(" + TypeName(x.bits, x.sgn, x.fp) + ")" + R(c, P_UNARY), P_UNARY);
    }
    case EK::Call:
    {
        std::string args;
        for (size_t i = (size_t)x.argFrom; i < x.a.size(); i++) args += (i > (size_t)x.argFrom ? ", " : "") + R(x.a[i], P_ASSIGN + 1);
        if (!x.indirect) return x.s + "(" + args + ")";
        if (m_style.hook)
        {
            std::string types;
            for (size_t i = (size_t)x.argFrom; i < x.a.size(); i++)
                types += (i > (size_t)x.argFrom ? ", " : "") + TypeName(x.a[i]->bits <= 0 ? 64 : x.a[i]->bits, false, x.a[i]->fp);
            return "Fn<uint64_t(" + types + ")>(" + R(x.a[0], P_NONE) + ")(" + args + ")";
        }
        return R(x.a[0], P_POST) + "(" + args + ")";
    }
    case EK::Cmp: return "cmp(" + R(x.a[0], P_ASSIGN + 1) + ", " + R(x.a[1], P_ASSIGN + 1) + ")";
    case EK::Cond:
    {
        const std::string s = RCond(x);
        return wrap(s, s[0] == '!' && s.find(' ') == std::string::npos ? P_UNARY : P_LOR);
    }
    case EK::Raw: return x.s;
    }
    return "?";
}

EP Negate(const EP& c)
{
    if (c->k != EK::Cond) return MkUn("!", c, 8);
    static const std::map<std::string, std::string> neg = {
        { "z", "nz" }, { "nz", "z" }, { "l", "ge" }, { "ge", "l" }, { "le", "g" }, { "g", "le" },
        { "b", "ae" }, { "ae", "b" }, { "be", "a" }, { "a", "be" }, { "s", "ns" }, { "ns", "s" },
        { "o", "no" }, { "no", "o" }, { "p", "np" }, { "np", "p" },
    };
    EP n = Clone(c);
    auto it = neg.find(c->s);
    if (it != neg.end()) n->s = it->second;
    else n->s = c->s[0] == '!' ? c->s.substr(1) : "!" + c->s;
    return n;
}

std::string Lifter::RStmt(const Stmt& s)
{
    std::string text;
    auto compound = [&](const std::string& lhs, const EP& lhsExpr, const EP& v) -> std::string {
        if (v->k == EK::Bin && !(v->sgn && v->s == ">>") && Equal(v->a[0], lhsExpr))
        {
            static const std::set<std::string> ops = { "+", "-", "*", "&", "|", "^", "<<", ">>" };
            if (ops.count(v->s))
            {
                EP rhs = v->a[1];
                std::string op = v->s;
                const std::string r = R(MkBin(op, MkRaw("x"), rhs, v->bits), P_NONE, v->s == "&" || v->s == "|" || v->s == "^");
                // r is "x op rhs" (op may have flipped for a negative constant)
                const size_t sp = r.find(' ', 2);
                op = r.substr(2, sp - 2);
                const std::string rr = r.substr(sp + 1);
                // x++ only on a plain name: *(T*)p++ would move p instead.
                const bool plain = !lhs.empty() && std::all_of(lhs.begin(), lhs.end(), [](char c) { return IsIdent(c); });
                if ((op == "+" || op == "-") && rr == "1" && plain) return lhs + (op == "+" ? "++" : "--");
                return lhs + " " + op + "= " + rr;
            }
        }
        return lhs + " = " + R(v, P_ASSIGN);
    };
    switch (s.kind)
    {
    case Stmt::Def:
    {
        EP lhs = MkVar(s.loc, 0);
        lhs->web = m_defWeb[s.id];
        const std::string ln = VarName(*lhs);
        lhs->bits = s.val ? s.val->bits : s.bits;
        text = compound(ln, lhs, s.val) + ";";
        break;
    }
    case Stmt::Store: text = compound(R(s.dst, P_ASSIGN), s.dst, s.val) + ";"; break;
    case Stmt::Eval:
        if (s.isReturn)
        {
            const std::string c = R(s.val, P_NONE);
            text = m_returnsValue ? "return " + c + ";" : "{ " + c + "; return; }";
        }
        else text = R(s.val, P_NONE) + ";";
        break;
    case Stmt::Asm: return "/* " + s.text + " */";
    default: return "";
    }
    if (s.guard) text = "if (" + R(s.guard, P_NONE) + ") " + text;
    return text;
}

// --- structuring ------------------------------------------------------------

bool Lifter::SimpleRegion(int lo, int hi, int brk, int cont) const
{
    if (lo >= hi) return false;
    for (int j = lo; j < hi; j++)
        for (int s : Succs(j))
        {
            if (s < 0) return false;
            if (s == brk || s == cont) continue;
            if (s >= lo && s <= hi) continue;
            return false;
        }
    for (int j = lo + 1; j < hi; j++)
        for (int p : m_preds[j])
            if (p < lo || p >= hi) return false;
    return true;
}

bool Lifter::DetectLoop(int i, int end, int& latch, int& exitIdx) const
{
    int L = -1;
    for (int k = end - 1; k >= i && L < 0; k--)
        for (int s : Succs(k))
            if (s == i) { L = k; break; }
    if (L < 0) return false;

    int exit = -2;
    for (int j = i; j <= L; j++)
        for (int s : Succs(j))
        {
            if (s < 0) return false;
            if (s >= i && s <= L) continue;
            if (exit == -2) exit = s;
            else if (exit != s) return false;
        }
    for (int j = i + 1; j <= L; j++)
        for (int p : m_preds[j])
            if (p < i || p > L) return false;

    latch = L;
    exitIdx = (exit == -2) ? -1 : exit;
    return true;
}

void Lifter::EmitLoop(int i, int L, int exitIdx, int indent, std::string& out)
{
    const int bodyEnd = L + 1;
    const int brk = exitIdx;
    const int cont = i;
    Block& head = m_blocks[i];
    Block& latch = m_blocks[L];

    bool whileSugar = head.kind == Block::Branch && Idx(head.taken) == exitIdx && head.stmts.empty();
    bool doWhile = !whileSugar && latch.kind == Block::Branch && Idx(latch.taken) == i;

    if (whileSugar)
    {
        if (head.needLabel) out += Ind(indent) + Label(i) + ":;\n";
        out += Ind(indent) + "while (" + head.condF + ")\n" + Ind(indent) + "{\n";
        EmitRange(i + 1, bodyEnd, indent + 1, brk, cont, cont, out); // off the end: round again
        out += Ind(indent) + "}\n";
    }
    else if (doWhile)
    {
        out += Ind(indent) + "do\n" + Ind(indent) + "{\n";
        EmitRange(i, L, indent + 1, brk, cont, L, out, i);
        if (latch.needLabel) out += Ind(indent + 1) + Label(L) + ":;\n";
        for (const auto& s : latch.stmts) out += Ind(indent + 1) + s + "\n";
        out += Ind(indent) + "} while (" + latch.condT + ");\n";
    }
    else
    {
        out += Ind(indent) + "while (1)\n" + Ind(indent) + "{\n";
        EmitRange(i, bodyEnd, indent + 1, brk, cont, cont, out, i);
        out += Ind(indent) + "}\n";
    }
}

void Lifter::EmitRange(int begin, int end, int indent, int brk, int cont, int natExit, std::string& out, int noLoopAt)
{
    int i = begin;
    while (i < end)
    {
        int latch = 0, exitIdx = 0;
        if (i != noLoopAt && DetectLoop(i, end, latch, exitIdx))
        {
            EmitLoop(i, latch, exitIdx, indent, out);
            i = latch + 1;
            continue;
        }

        Block& b = m_blocks[i];
        if (b.needLabel) out += Ind(indent) + Label(i) + ":;\n";
        for (const auto& s : b.stmts) out += Ind(indent) + s + "\n";

        const bool last = (i + 1 == end);
        switch (b.kind)
        {
        case Block::Return:
        {
            size_t at = 0;
            const std::string& r = b.retText;
            while (at <= r.size())
            {
                const size_t nl = r.find('\n', at);
                out += Ind(indent) + r.substr(at, nl == std::string::npos ? std::string::npos : nl - at) + "\n";
                if (nl == std::string::npos) break;
                at = nl + 1;
            }
            i++;
            break;
        }
        case Block::End: i++; break;
        case Block::Fall:
        {
            int f = Idx(b.fall);
            if ((f == natExit && last) || (f == i + 1 && !last)) { /* natural */ }
            else if (f == cont) out += Ind(indent) + "continue;\n";
            else if (f == brk) out += Ind(indent) + "break;\n";
            else if (f >= 0)
            {
                m_blocks[f].needLabel = true;
                out += Ind(indent) + "goto " + Label(f) + ";\n";
            }
            i++;
            break;
        }
        case Block::Jump:
        {
            int t = Idx(b.taken);
            if (t < 0) out += Ind(indent) + "goto loc_" + HexBare(b.taken) + "; /* outside */\n";
            else if (t == cont) { if (!last) out += Ind(indent) + "continue;\n"; }
            else if (t == brk) out += Ind(indent) + "break;\n";
            else if (t == i + 1) { /* natural */ }
            else if (t == natExit && last) { /* natural exit from the region */ }
            else { m_blocks[t].needLabel = true; out += Ind(indent) + "goto " + Label(t) + ";\n"; }
            i++;
            break;
        }
        case Block::Branch:
        {
            int t = Idx(b.taken), f = Idx(b.fall);
            if (t == i + 1 && f == i + 1) { i++; break; }

            // Reaching `end` is only falling through when `end` is where this region goes next
            // (in a loop body it's the loop's exit: a break, not the end of an if).
            if (f == i + 1 && t > i + 1 && (t < end || (t == end && end == natExit)) && SimpleRegion(i + 1, t, brk, cont))
            {
                int elseJoin = -1;
                if (t - 1 >= i + 1 && m_blocks[t - 1].kind == Block::Jump)
                {
                    int J = Idx(m_blocks[t - 1].taken);
                    if (J > t && (J < end || (J == end && end == natExit)) && SimpleRegion(t, J, brk, cont)) elseJoin = J;
                }
                out += Ind(indent) + "if (" + b.condF + ")\n" + Ind(indent) + "{\n";
                EmitRange(i + 1, t, indent + 1, brk, cont, elseJoin >= 0 ? elseJoin : t, out);
                if (elseJoin >= 0)
                {
                    out += Ind(indent) + "}\n" + Ind(indent) + "else\n" + Ind(indent) + "{\n";
                    EmitRange(t, elseJoin, indent + 1, brk, cont, elseJoin, out);
                    out += Ind(indent) + "}\n";
                    i = elseJoin;
                }
                else { out += Ind(indent) + "}\n"; i = t; }
                break;
            }

            // The last test of a loop body: if (x) continue; [break;]  ->  if (!x) break;
            const bool fallNatural = (f == natExit && last) || (f == i + 1 && !last);
            if (t == cont && f == brk && brk >= 0 && last && !fallNatural)
            {
                out += Ind(indent) + "if (" + b.condF + ") break;\n";
                i++;
                break;
            }
            if (t < 0) out += Ind(indent) + "if (" + b.condT + ") goto loc_" + HexBare(b.taken) + "; /* outside */\n";
            else if (t == cont) out += Ind(indent) + "if (" + b.condT + ") continue;\n";
            else if (t == brk) out += Ind(indent) + "if (" + b.condT + ") break;\n";
            else if (t == i + 1) { /* taken == fall */ }
            else { m_blocks[t].needLabel = true; out += Ind(indent) + "if (" + b.condT + ") goto " + Label(t) + ";\n"; }
            if (fallNatural) { /* natural */ }
            else if (f == cont) out += Ind(indent) + "continue;\n";
            else if (f == brk) out += Ind(indent) + "break;\n";
            else if (f >= 0)
            {
                m_blocks[f].needLabel = true;
                out += Ind(indent) + "goto " + Label(f) + ";\n";
            }
            i++;
            break;
        }
        }
    }
}

// --- finishing --------------------------------------------------------------

// Tidies the structured text: labels L1, L2, ...; empty if / else blocks dropped.
std::vector<std::string> Tidy(const std::string& body)
{
    std::vector<std::string> lines;
    {
        std::istringstream in(body);
        std::string l;
        while (std::getline(in, l)) lines.push_back(l);
    }
    auto trim = [](const std::string& s) {
        const size_t a = s.find_first_not_of(' ');
        return a == std::string::npos ? std::string() : s.substr(a);
    };
    auto indentOf = [](const std::string& s) { return s.find_first_not_of(' '); };
    auto labelOf = [&](const std::string& s) {
        const std::string t = trim(s);
        return t.size() > 4 && t.compare(0, 2, "L_") == 0 && t.compare(t.size() - 2, 2, ":;") == 0 ? t.substr(0, t.size() - 2) : std::string();
    };
    auto gotoOf = [&](const std::string& s) {
        const std::string t = trim(s);
        return t.rfind("goto L_", 0) == 0 && t.back() == ';' ? t.substr(5, t.size() - 6) : std::string();
    };
    auto terminal = [&](const std::string& s) {
        const std::string t = trim(s);
        return !gotoOf(s).empty() || t == "return;" || (t.rfind("return ", 0) == 0 && t.back() == ';') || t == "break;" || t == "continue;";
    };
    auto retarget = [&](const std::string& from, const std::string& to) {
        const std::string a = "goto " + from + ";", b = "goto " + to + ";";
        for (std::string& s : lines)
            for (size_t p = s.find(a); p != std::string::npos; p = s.find(a, p + b.size())) s.replace(p, a.size(), b);
    };
    for (bool again = true; again;)
    {
        again = false;
        for (size_t i = 0; i < lines.size() && !again; i++)
        {
            const std::string t = trim(lines[i]);
            if (t.empty()) continue;
            const size_t ia = indentOf(lines[i]);
            // if (...) { } / else { } with nothing inside.
            if (i + 2 < lines.size() && lines[i + 1] == std::string(ia, ' ') + "{" && lines[i + 2] == std::string(ia, ' ') + "}")
            {
                const bool elseNext = i + 3 < lines.size() && lines[i + 3] == std::string(ia, ' ') + "else";
                if (t == "else" || (t.rfind("if (", 0) == 0 && t.back() == ')' && !elseNext))
                {
                    lines.erase(lines.begin() + (long long)i, lines.begin() + (long long)i + 3);
                    again = true;
                    continue;
                }
            }
            // goto L; straight before L:
            const std::string g = gotoOf(lines[i]);
            if (!g.empty() && i + 1 < lines.size() && labelOf(lines[i + 1]) == g)
            {
                lines.erase(lines.begin() + (long long)i);
                again = true;
                continue;
            }
            // A statement after a jump, with no label in between, never runs.
            if (terminal(lines[i]) && i + 1 < lines.size())
            {
                const std::string n = trim(lines[i + 1]);
                if (!n.empty() && n.back() == ';' && labelOf(lines[i + 1]).empty() && indentOf(lines[i + 1]) == ia)
                {
                    lines.erase(lines.begin() + (long long)i + 1);
                    again = true;
                    continue;
                }
            }
            const std::string lab = labelOf(lines[i]);
            if (!lab.empty() && i + 1 < lines.size())
            {
                // L: return x;  ->  goto L; becomes return x;
                const std::string r = trim(lines[i + 1]);
                if ((r == "return;" || r.rfind("return ", 0) == 0) && r.back() == ';' && r.size() < 80)
                {
                    const std::string a = "goto " + lab + ";";
                    bool any = false;
                    for (std::string& s : lines)
                        for (size_t p = s.find(a); p != std::string::npos; p = s.find(a, p + r.size()))
                            s.replace(p, a.size(), r), any = true;
                    if (any)
                    {
                        again = true;
                        continue;
                    }
                }
                // Two labels in a row: one name.
                const std::string n = labelOf(lines[i + 1]);
                if (!n.empty())
                {
                    retarget(n, lab);
                    lines.erase(lines.begin() + (long long)i + 1);
                    again = true;
                    continue;
                }
                // L: goto M;  ->  jumps to L go straight to M.
                const std::string g2 = gotoOf(lines[i + 1]);
                if (!g2.empty() && g2 != lab)
                {
                    retarget(lab, g2);
                    lines.erase(lines.begin() + (long long)i);
                    again = true;
                    continue;
                }
            }
        }
        if (again) continue;
        // A label nothing jumps to any more.
        std::set<std::string> refs;
        for (const std::string& s : lines)
            for (size_t p = s.find("goto L_"); p != std::string::npos; p = s.find("goto L_", p + 1))
            {
                size_t j = p + 5;
                while (j < s.size() && IsIdent(s[j])) j++;
                refs.insert(s.substr(p + 5, j - p - 5));
            }
        for (size_t i = 0; i < lines.size(); i++)
        {
            const std::string lab = labelOf(lines[i]);
            if (!lab.empty() && !refs.count(lab))
            {
                lines.erase(lines.begin() + (long long)i);
                again = true;
                break;
            }
        }
    }
    // if (x) { one statement; }  ->  if (x) statement;
    for (size_t i = 0; i + 3 < lines.size(); i++)
    {
        const std::string t = trim(lines[i]);
        if (t.rfind("if (", 0) != 0 || t.back() != ')') continue;
        const size_t ia = indentOf(lines[i]);
        const std::string ind(ia, ' ');
        if (lines[i + 1] != ind + "{" || lines[i + 3] != ind + "}" || indentOf(lines[i + 2]) != ia + 4) continue;
        if (i + 4 < lines.size() && lines[i + 4] == ind + "else") continue;
        const std::string body = trim(lines[i + 2]);
        if (body.empty() || body.back() != ';' || body.rfind("if (", 0) == 0 || t.size() + body.size() > 110) continue;
        lines[i] = ind + t + " " + body;
        lines.erase(lines.begin() + (long long)i + 1, lines.begin() + (long long)i + 4);
    }
    // Labels L1, L2, ... in the order they appear.
    std::map<std::string, std::string> labels;
    for (std::string& s : lines)
        for (size_t at = s.find("L_"); at != std::string::npos; at = s.find("L_", at + 1))
        {
            if (at > 0 && IsIdent(s[at - 1])) continue;
            size_t j = at + 2;
            while (j < s.size() && isxdigit((unsigned char)s[j])) j++;
            if (j == at + 2 || (j < s.size() && IsIdent(s[j]))) continue;
            const std::string old = s.substr(at, j - at);
            auto it = labels.find(old);
            if (it == labels.end()) it = labels.emplace(old, "L" + std::to_string(labels.size() + 1)).first;
            s.replace(at, j - at, it->second);
        }
    return lines;
}

bool Lifter::Run(uint64_t address, const RenderStyle& style, std::string& out, std::string& error)
{
    m_style = style;
    const RuntimeFunction* f = m_pdata.Load(m_proc, address) ? m_pdata.Find(address) : nullptr;
    m_bounded = f != nullptr;
    if (m_bounded)
    {
        const RuntimeFunction root = m_pdata.Root(m_proc, *f);
        m_root = m_entry = m_pdata.base + root.begin;
        m_ranges = { { m_pdata.base + root.begin, m_pdata.base + root.end } };
        if (f->begin != root.begin) m_ranges.push_back({ m_pdata.base + f->begin, m_pdata.base + f->end });
    }
    else
    {
        m_entry = address;
        m_ranges = { { address > kUnboundedRange ? address - kUnboundedRange : 0, address + kUnboundedRange } };
    }

    if (!Collect(m_entry, error)) return false;
    BuildBlocks(m_entry);
    if (m_blocks.empty() || m_blocks[0].start != m_entry)
    {
        error = "Could not lift the function at " + Hex(m_entry);
        return false;
    }

    // Analysis.
    NumberDefs();
    ResolveUses(false);
    RemoveSaves();
    ResolveUses(false);
    ForEachRoot(m_blocks, [&](const EP& e) {
        ForEachNode(e, [&](Expr* x) {
            if (x->k == EK::Var)
                for (int d : x->defs)
                    if (m_defs[d].block < 0) m_usedEntry[m_defs[d].loc] = true;
        });
    });
    auto decideParams = [&] {
        if (!m_x64) return;
        static const int gpr[4] = { 1, 2, 8, 9 };
        int maxSlot = -1;
        for (int i = 0; i < 4; i++)
            if (m_usedEntry[gpr[i]] || m_usedEntry[kXmm0 + i]) maxSlot = i;
        for (int i = 0; i <= maxSlot; i++)
        {
            m_param[gpr[i]] = m_usedEntry[gpr[i]] || !m_usedEntry[kXmm0 + i];
            m_param[kXmm0 + i] = m_usedEntry[kXmm0 + i];
        }
    };
    decideParams();
    ResolveUses(true);
    // An argument handed on to a call untouched (a wrapper: CopyIcon(h) -> NtUserGetIconInfo(h, ...))
    // is a parameter too.
    ForEachRoot(m_blocks, [&](const EP& e) {
        ForEachNode(e, [&](Expr* x) {
            if (x->k != EK::Call) return;
            for (size_t i = (size_t)x->argFrom; i < x->a.size(); i++)
            {
                const Expr& v = *x->a[i];
                if (v.k == EK::Var && v.defs.size() == 1 && m_defs[v.defs[0]].block < 0) m_usedEntry[v.loc] = true;
            }
        });
    });
    decideParams();
    RemoveCookie();
    ResolveUses(false);
    DecideReturn();
    ResolveUses(false);
    BuildWebs();
    FoldAll();
    StackArgs();
    Simplify();
    if (SharedCompares()) Simplify();
    FlagsToBools();
    NameWebs();

    // Stack slots: the widest access names the type.
    m_slots.clear();
    ForEachRoot(m_blocks, [&](const EP& e) {
        ForEachNode(e, [&](Expr* x) {
            if (x->k == EK::Un && x->s == "&" && x->a[0]->k == EK::Stack) x->a[0]->bits = -1; // address only
        });
    });
    ForEachRoot(m_blocks, [&](const EP& e) {
        ForEachNode(e, [&](Expr* x) {
            if (x->k != EK::Stack) return;
            auto& sl = m_slots[x->off];
            if (x->bits < 0) return;
            if (x->bits > sl.first) sl = { x->bits, x->fp };
            else if (x->bits == sl.first) sl.second = sl.second || x->fp;
        });
    });

    // Render.
    m_omitted = 0;
    for (Block& b : m_blocks)
    {
        b.stmts.clear();
        for (const Stmt& s : b.st)
        {
            if (s.kind == Stmt::Nop || (s.kind == Stmt::Def && s.clobber)) continue;
            if (s.kind == Stmt::Asm)
            {
                m_omitted++;
                if (m_style.hook) continue;
            }
            const std::string t = RStmt(s);
            if (!t.empty()) b.stmts.push_back(t);
        }
        if (b.cond)
        {
            b.condT = R(b.cond, P_NONE);
            b.condF = R(Negate(b.cond), P_NONE);
        }
        if (b.kind == Block::Return)
        {
            if (b.tail)
            {
                const std::string c = R(b.tail, P_NONE);
                b.retText = m_returnsValue ? "return " + c + ";" : c + ";\nreturn;";
            }
            else b.retText = b.ret ? "return " + R(b.ret, P_ASSIGN) + ";" : "return;";
        }
    }

    const int N = (int)m_blocks.size();
    std::string scratch;
    EmitRange(0, N, 1, -1, -1, N, scratch); // the first pass marks backward goto labels
    std::string body;
    EmitRange(0, N, 1, -1, -1, N, body);
    std::vector<std::string> lines = Tidy(body);
    if (!m_returnsValue && !lines.empty() && lines.back() == Ind(1) + "return;") lines.pop_back();

    if (m_style.hook)
    {
        out.clear();
        for (std::string& l : lines)
        {
            if (l.compare(0, 4, "    ") == 0) l.erase(0, 4);
            if (l.size() > 2 && l.compare(l.size() - 2, 2, ":;") == 0) l.pop_back();
            out += l + "\n";
        }
        return true;
    }

    // The signature.
    std::vector<std::string> params;
    static const int gpr[4] = { 1, 2, 8, 9 };
    for (int i = 0; i <= m_maxParam; i++)
    {
        for (int l : { gpr[i], kXmm0 + i })
        {
            if (!m_param[l]) continue;
            std::string name, type = "uint64_t";
            for (const Web& w : m_webs)
                if (w.entry && w.loc == l) name = w.name, type = l >= kXmm0 ? TypeName(w.bits == 32 ? 32 : 64, false, true) : TypeName(std::max(w.bits, 8), false, false);
            if (l < kXmm0 && type != "uint64_t") type = "uint64_t";
            if (name.empty()) name = "a" + std::to_string(i + 1) + (l >= kXmm0 && m_param[gpr[i]] ? "f" : "");
            params.push_back(type + " " + name);
        }
    }
    std::string ret = m_returnsValue ? TypeName(m_retBits, false, m_retFp) : "void";
    out = "// " + m_proc.Symbolize(m_entry) + "\n";
    out += ret + " " + FuncName(m_entry) + "(" + (params.empty() ? "void" : Join(params, ", ")) + ")\n{\n";

    // Locals: the variables and stack slots the body shows.
    std::vector<std::pair<std::string, std::string>> decls;
    for (int w : m_shownWebs)
    {
        const Web& web = m_webs[w];
        if (web.loc == kFlags && !web.boolean) continue;
        if (web.entry && web.name.size() > 1 && web.name[0] == 'a' && isdigit((unsigned char)web.name[1])) continue;
        const bool fp = web.loc >= kXmm0 && web.loc < kFlags;
        if (web.boolean) { decls.push_back({ web.name, "bool" }); continue; }
        decls.push_back({ web.name, TypeName(fp ? (web.bits == 32 ? 32 : web.bits == 64 ? 64 : 128) : std::max(web.bits, 8), false, fp) });
    }
    std::sort(decls.begin(), decls.end(), [](const auto& a, const auto& b) {
        return a.first.size() != b.first.size() ? a.first.size() < b.first.size() : a.first < b.first;
    });
    for (const auto& d : decls) out += "    " + d.second + " " + d.first + ";\n";
    for (int64_t off : m_shownSlots)
    {
        if (off >= 0) continue;
        auto it = m_slots.find(off);
        const int bits = it == m_slots.end() || it->second.first <= 0 ? 8 : it->second.first;
        const bool fp = it != m_slots.end() && it->second.second;
        out += "    " + TypeName(bits, false, fp) + " " + StackName(off) + ";\n";
    }
    if (!decls.empty() || !m_shownSlots.empty()) out += "\n";
    for (const std::string& l : lines) out += l + "\n";
    out += "}\n";
    if (m_truncated) out += "// Truncated after " + std::to_string(kMaxInstructions) + " instructions.\n";
    return true;
}
} // namespace

bool DecompileFunction(const Process& proc, uint64_t address, std::string& out, std::string& error)
{
    if (!proc.IsOpen())
    {
        error = "No process attached";
        return false;
    }
    Lifter lifter(proc, proc.Is64());
    return lifter.Run(address, RenderStyle{}, out, error);
}

std::vector<std::string> DecompileForHook(const Process& proc, uint64_t address, int maxLines, int& omitted,
                                          const std::function<std::string(uint64_t)>& where)
{
    omitted = 0;
    if (!proc.IsOpen()) return {};
    RenderStyle style;
    style.hook = true;
    style.where = where;
    Lifter lifter(proc, proc.Is64());
    std::string text, error;
    if (!lifter.Run(address, style, text, error)) return {};
    omitted = lifter.Omitted();
    std::vector<std::string> out;
    std::istringstream in(text);
    std::string l;
    while (std::getline(in, l)) out.push_back(l);
    if (maxLines > 0 && (int)out.size() > maxLines)
    {
        const size_t more = out.size() - (size_t)maxLines;
        out.resize((size_t)maxLines);
        out.push_back("... " + std::to_string(more) + " more lines: Decompile function shows all of it");
    }
    return out;
}


// --- disassembly & patching -------------------------------------------------

namespace
{
// Operand that a patch may change: an immediate that is not a relative branch target.
int PatchableOperand(const ZydisDecodedInstruction& ins, const ZydisDecodedOperand* ops)
{
    for (int i = 0; i < ins.operand_count_visible; i++)
        if (ops[i].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !ops[i].imm.is_relative) return i;
    return -1;
}
} // namespace

bool DisassembleFunction(const Process& proc, uint64_t address, std::vector<InstructionRow>& out, std::string& error)
{
    if (!proc.IsOpen())
    {
        error = "No process attached";
        return false;
    }
    constexpr size_t kMaxRows = 4000;
    uint64_t begin = 0, end = 0;
    bool bounded = FindFunctionBounds(proc, address, begin, end);
    uint64_t a = bounded ? begin : address;

    ZydisDecoder dec = MakeDecoder(proc.Is64());
    ZydisFormatter fmt{};
    fmt = MakeFormatter();

    out.clear();
    while (out.size() < kMaxRows && (!bounded || a < end))
    {
        uint8_t buf[ZYDIS_MAX_INSTRUCTION_LENGTH];
        size_t got = proc.Read(a, buf, sizeof(buf));
        ZydisDecodedInstruction ins{};
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (got == 0 || !ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, buf, got, &ins, ops))) break;

        InstructionRow row;
        row.address = a;
        row.bytes.assign(buf, buf + ins.length);
        row.text = FormatInsn(fmt, ins, ops, a);
        int imm = PatchableOperand(ins, ops);
        if (imm >= 0)
        {
            row.hasImmediate = true;
            row.immediate = ops[imm].imm.value.u;
            if (ops[imm].size > 0 && ops[imm].size < 64) row.immediate &= (1ull << ops[imm].size) - 1;
        }
        bool branch = ins.meta.category == ZYDIS_CATEGORY_COND_BR || ins.meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
                      ins.meta.category == ZYDIS_CATEGORY_CALL;
        row.isBranch = branch;
        out.push_back(row);

        bool ret = ins.meta.category == ZYDIS_CATEGORY_RET;
        a += ins.length;
        if (!bounded && ret) break;
    }
    if (out.empty())
    {
        error = "Could not read code at " + Hex(address);
        return false;
    }
    return true;
}

void DisassembleBytes(const std::vector<uint8_t>& bytes, uint64_t base, bool x64, std::vector<InstructionRow>& out)
{
    out.clear();
    ZydisDecoder dec = MakeDecoder(x64);
    ZydisFormatter fmt{};
    fmt = MakeFormatter();

    size_t off = 0;
    while (off < bytes.size())
    {
        ZydisDecodedInstruction ins{};
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, bytes.data() + off, bytes.size() - off, &ins, ops))) break;

        InstructionRow row;
        row.address = base + off;
        row.bytes.assign(bytes.begin() + off, bytes.begin() + off + ins.length);
        row.text = FormatInsn(fmt, ins, ops, base + off);
        out.push_back(row);
        off += ins.length;
    }
}

bool EncodeImmediate(const std::vector<uint8_t>& insnBytes, bool x64, uint64_t value,
                     std::vector<uint8_t>& encoded, std::string& error)
{
    ZydisDecoder dec = MakeDecoder(x64);
    ZydisDecodedInstruction ins{};
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, insnBytes.data(), insnBytes.size(), &ins, ops)))
    {
        error = "Could not decode the instruction";
        return false;
    }
    int idx = PatchableOperand(ins, ops);
    if (idx < 0)
    {
        error = "This instruction has no immediate operand to change";
        return false;
    }

    ZydisEncoderRequest req{};
    if (!ZYAN_SUCCESS(ZydisEncoderDecodedInstructionToEncoderRequest(&ins, ops, ins.operand_count_visible, &req)))
    {
        error = "Could not turn the instruction back into an encoder request";
        return false;
    }
    req.operands[idx].imm.u = value;

    uint8_t enc[ZYDIS_MAX_INSTRUCTION_LENGTH]{};
    size_t len = sizeof(enc);
    if (!ZYAN_SUCCESS(ZydisEncoderEncodeInstruction(&req, enc, &len)))
    {
        error = "That value does not fit this instruction's immediate";
        return false;
    }
    if (len > insnBytes.size())
    {
        error = "The new encoding is " + std::to_string(len) + " bytes, the original is " +
                std::to_string(insnBytes.size()) + ". Pick a value that keeps the same size.";
        return false;
    }
    // A RIP-relative operand is relative to the end of the instruction: a shorter encoding (imm32 ->
    // imm8) ends earlier, so keep the same absolute address by growing the displacement to match.
    if (len != ins.length)
        for (int i = 0; i < ins.operand_count_visible; i++)
        {
            if (ops[i].type != ZYDIS_OPERAND_TYPE_MEMORY || ops[i].mem.base != ZYDIS_REGISTER_RIP) continue;
            req.operands[i].mem.displacement += (ZyanI64)ins.length - (ZyanI64)len;
            const size_t firstLen = len;
            len = sizeof(enc);
            if (!ZYAN_SUCCESS(ZydisEncoderEncodeInstruction(&req, enc, &len)) || len != firstLen)
            {
                error = "Could not re-encode the instruction's RIP-relative address for that value";
                return false;
            }
            break;
        }

    // Make sure the encoding carries the value we asked for before we hand it back.
    ZydisDecodedInstruction chk{};
    ZydisDecodedOperand chkOps[ZYDIS_MAX_OPERAND_COUNT]{};
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, enc, len, &chk, chkOps)))
    {
        error = "The new encoding does not decode";
        return false;
    }
    int ci = PatchableOperand(chk, chkOps);
    uint64_t mask = (ci < 0 || chkOps[ci].size >= 64) ? ~0ull : (1ull << chkOps[ci].size) - 1;
    if (ci < 0 || (chkOps[ci].imm.value.u & mask) != (value & mask))
    {
        error = "The assembler picked a different form; try another value";
        return false;
    }

    encoded.assign(enc, enc + len);
    encoded.resize(insnBytes.size(), 0x90); // pad a shorter encoding with NOPs
    return true;
}

namespace
{
const std::unordered_map<std::string, ZydisMnemonic>& MnemonicMap()
{
    static std::unordered_map<std::string, ZydisMnemonic> m = [] {
        std::unordered_map<std::string, ZydisMnemonic> r;
        for (int i = 1; i <= ZYDIS_MNEMONIC_MAX_VALUE; i++)
        {
            const char* s = ZydisMnemonicGetString((ZydisMnemonic)i);
            if (s) r[s] = (ZydisMnemonic)i;
        }
        return r;
    }();
    return m;
}

const std::unordered_map<std::string, ZydisRegister>& RegisterMap()
{
    static std::unordered_map<std::string, ZydisRegister> m = [] {
        std::unordered_map<std::string, ZydisRegister> r;
        for (int i = 1; i <= ZYDIS_REGISTER_MAX_VALUE; i++)
        {
            const char* s = ZydisRegisterGetString((ZydisRegister)i);
            if (s) r[s] = (ZydisRegister)i;
        }
        return r;
    }();
    return m;
}

// Parse a signed number: 0x.. hex, otherwise decimal. Leading '-' allowed.
bool ParseNum(const std::string& in, int64_t& out)
{
    std::string s = Trim(in);
    if (s.empty()) return false;
    bool neg = false;
    size_t i = 0;
    if (s[0] == '-') { neg = true; i = 1; }
    else if (s[0] == '+') i = 1;
    int base = 10;
    if (s.size() >= i + 2 && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) { base = 16; i += 2; }
    if (i >= s.size()) return false;
    char* end = nullptr;
    errno = 0;
    uint64_t v = strtoull(s.c_str() + i, &end, base);
    if (errno || end == s.c_str() + i || *end != '\0') return false;
    out = neg ? -(int64_t)v : (int64_t)v;
    return true;
}

// Split "a, b, c" at top-level commas (none are nested here, but keep it simple).
std::vector<std::string> SplitOps(const std::string& s)
{
    std::vector<std::string> out;
    std::string cur;
    for (char c : s)
    {
        if (c == ',') { out.push_back(Trim(cur)); cur.clear(); }
        else cur += c;
    }
    std::string last = Trim(cur);
    if (!last.empty()) out.push_back(last);
    return out;
}

struct ParsedMem
{
    bool absolute = false; // [0x...] with no register -> encode RIP-relative to reach it
    uint64_t absTarget = 0;
    ZydisRegister base = ZYDIS_REGISTER_NONE;
    ZydisRegister index = ZYDIS_REGISTER_NONE;
    uint8_t scale = 0;
    int64_t disp = 0;
    uint16_t size = 0; // bytes, from a size hint
};

bool ParseMem(const std::string& opIn, ParsedMem& m, std::string& error)
{
    std::string op = Lower(Trim(opIn));
    // size hint: "<sz> ptr [ ... ]"
    struct { const char* w; uint16_t n; } hints[] = { { "byte", 1 },  { "word", 2 },      { "dword", 4 },
                                                      { "qword", 8 }, { "xmmword", 16 },  { "tbyte", 10 } };
    for (auto& h : hints)
    {
        std::string pfx = std::string(h.w) + " ptr";
        if (op.rfind(pfx, 0) == 0) { m.size = h.n; op = Trim(op.substr(pfx.size())); break; }
        std::string pfx2 = std::string(h.w) + "ptr";
        if (op.rfind(pfx2, 0) == 0) { m.size = h.n; op = Trim(op.substr(pfx2.size())); break; }
    }
    if (op.size() < 2 || op.front() != '[' || op.back() != ']') { error = "bad memory operand: " + opIn; return false; }
    std::string inner = Trim(op.substr(1, op.size() - 2));

    // Split on '+' into terms; each term is reg, reg*scale, or a displacement number.
    std::vector<std::string> terms;
    std::string cur;
    for (char c : inner) { if (c == '+') { terms.push_back(Trim(cur)); cur.clear(); } else cur += c; }
    terms.push_back(Trim(cur));

    const auto& regs = RegisterMap();
    bool haveReg = false;
    int64_t dispSum = 0;
    bool haveDisp = false;
    for (auto& t : terms)
    {
        if (t.empty()) continue;
        size_t star = t.find('*');
        if (star != std::string::npos)
        {
            std::string rn = Trim(t.substr(0, star));
            int64_t sc = 0;
            auto it = regs.find(rn);
            if (it == regs.end() || !ParseNum(t.substr(star + 1), sc)) { error = "bad index term: " + t; return false; }
            m.index = it->second;
            m.scale = (uint8_t)sc;
            continue;
        }
        auto it = regs.find(t);
        if (it != regs.end())
        {
            if (!haveReg) { m.base = it->second; haveReg = true; }
            else { m.index = it->second; m.scale = 1; }
            continue;
        }
        int64_t d = 0;
        if (!ParseNum(t, d)) { error = "unknown term in [ ]: " + t; return false; }
        dispSum += d;
        haveDisp = true;
    }
    if (!haveReg && haveDisp)
    {
        m.absolute = true;
        m.absTarget = (uint64_t)dispSum;
    }
    else
    {
        m.disp = dispSum;
    }
    return true;
}
} // namespace

bool AssembleInstruction(const std::string& text, bool x64, uint64_t atAddr,
                         std::vector<uint8_t>& out, std::string& error)
{
    std::string line = Trim(text);
    if (line.empty()) { error = "Type an instruction"; return false; }

    // mnemonic is the first whitespace-delimited token.
    size_t sp = line.find_first_of(" \t");
    std::string mstr = Lower(sp == std::string::npos ? line : line.substr(0, sp));
    std::string rest = sp == std::string::npos ? "" : Trim(line.substr(sp));

    auto mit = MnemonicMap().find(mstr);
    if (mit == MnemonicMap().end()) { error = "Unknown mnemonic: " + mstr; return false; }

    std::vector<std::string> opers = SplitOps(rest);
    if (opers.size() > ZYDIS_ENCODER_MAX_OPERANDS) { error = "Too many operands"; return false; }

    ZydisEncoderRequest req{};
    req.mnemonic = mit->second;
    req.machine_mode = x64 ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LEGACY_32;
    req.operand_count = (ZyanU8)opers.size();

    const auto& regs = RegisterMap();
    int absMemIdx = -1; // operand index of an absolute [addr] needing RIP fixup
    ParsedMem absMem;

    for (size_t i = 0; i < opers.size(); i++)
    {
        const std::string low = Lower(opers[i]);
        if (!low.empty() && (low.find('[') != std::string::npos))
        {
            ParsedMem m;
            if (!ParseMem(opers[i], m, error)) return false;
            req.operands[i].type = ZYDIS_OPERAND_TYPE_MEMORY;
            req.operands[i].mem.size = m.size;
            if (m.absolute)
            {
                req.operands[i].mem.base = x64 ? ZYDIS_REGISTER_RIP : ZYDIS_REGISTER_NONE;
                req.operands[i].mem.displacement = x64 ? 0 : (int64_t)m.absTarget;
                if (x64) { absMemIdx = (int)i; absMem = m; }
            }
            else
            {
                req.operands[i].mem.base = m.base;
                req.operands[i].mem.index = m.index;
                req.operands[i].mem.scale = m.scale;
                req.operands[i].mem.displacement = m.disp;
            }
            continue;
        }
        auto rit = regs.find(low);
        if (rit != regs.end())
        {
            req.operands[i].type = ZYDIS_OPERAND_TYPE_REGISTER;
            req.operands[i].reg.value = rit->second;
            continue;
        }
        int64_t imm = 0;
        if (!ParseNum(opers[i], imm)) { error = "Can't parse operand: " + opers[i]; return false; }
        req.operands[i].type = ZYDIS_OPERAND_TYPE_IMMEDIATE;
        req.operands[i].imm.s = imm;
    }

    // If a memory operand has no size hint, borrow the width of a register operand.
    for (size_t i = 0; i < opers.size(); i++)
    {
        if (req.operands[i].type != ZYDIS_OPERAND_TYPE_MEMORY || req.operands[i].mem.size != 0) continue;
        for (size_t j = 0; j < opers.size(); j++)
            if (req.operands[j].type == ZYDIS_OPERAND_TYPE_REGISTER)
            {
                uint16_t bits = ZydisRegisterGetWidth(req.machine_mode, req.operands[j].reg.value);
                if (bits) req.operands[i].mem.size = bits / 8;
            }
        if (req.operands[i].mem.size == 0)
        {
            error = "Add a size to the memory operand, e.g. dword ptr [ ... ]";
            return false;
        }
    }

    auto emit = [&](std::vector<uint8_t>& dst) -> bool {
        uint8_t enc[ZYDIS_MAX_INSTRUCTION_LENGTH]{};
        size_t len = sizeof(enc);
        if (!ZYAN_SUCCESS(ZydisEncoderEncodeInstruction(&req, enc, &len))) { error = "Could not assemble that"; return false; }
        dst.assign(enc, enc + len);
        return true;
    };

    std::vector<uint8_t> first;
    if (!emit(first)) return false;
    if (absMemIdx >= 0)
    {
        // RIP-relative disp so the absolute [addr] is reached from atAddr.
        int64_t disp = (int64_t)absMem.absTarget - (int64_t)(atAddr + first.size());
        if (disp < INT32_MIN || disp > INT32_MAX) { error = "Address too far to reach RIP-relative"; return false; }
        req.operands[absMemIdx].mem.displacement = disp;
        return emit(out);
    }
    out = first;
    return true;
}

bool EncodeImmediateReloc(const std::vector<uint8_t>& insnBytes, bool x64, uint64_t value,
                          uint64_t origAddr, uint64_t newAddr, std::vector<uint8_t>& encoded,
                          std::string& error)
{
    ZydisDecoder dec = MakeDecoder(x64);
    ZydisDecodedInstruction ins{};
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, insnBytes.data(), insnBytes.size(), &ins, ops)))
    {
        error = "Could not decode the instruction";
        return false;
    }
    int idx = PatchableOperand(ins, ops);
    if (idx < 0)
    {
        error = "This instruction has no immediate operand to change";
        return false;
    }

    ZydisEncoderRequest req{};
    if (!ZYAN_SUCCESS(ZydisEncoderDecodedInstructionToEncoderRequest(&ins, ops, ins.operand_count_visible, &req)))
    {
        error = "Could not turn the instruction back into an encoder request";
        return false;
    }
    req.operands[idx].imm.u = value;

    // Is one operand a RIP-relative memory reference we must keep pointed at the same address?
    int memIdx = -1;
    for (int i = 0; i < ins.operand_count_visible; i++)
        if (ops[i].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[i].mem.base == ZYDIS_REGISTER_RIP) memIdx = i;
    const uint64_t ripTarget = origAddr + ins.length + (uint64_t)ins.raw.disp.value;

    auto emit = [&](std::vector<uint8_t>& out) -> bool {
        uint8_t enc[ZYDIS_MAX_INSTRUCTION_LENGTH]{};
        size_t len = sizeof(enc);
        if (!ZYAN_SUCCESS(ZydisEncoderEncodeInstruction(&req, enc, &len)))
        {
            error = "That value cannot be encoded for this instruction";
            return false;
        }
        out.assign(enc, enc + len);
        return true;
    };

    std::vector<uint8_t> first;
    if (!emit(first)) return false;

    // A RIP-relative displacement is always 32-bit, so the length is stable: fix the displacement
    // for the cave position now that we know how long the instruction is, then encode for real.
    if (memIdx >= 0)
    {
        int64_t newDisp = (int64_t)ripTarget - (int64_t)(newAddr + first.size());
        if (newDisp < INT32_MIN || newDisp > INT32_MAX)
        {
            error = "The target is too far from the cave for this instruction.";
            return false;
        }
        req.operands[memIdx].mem.displacement = newDisp;
        if (!emit(encoded)) return false;
    }
    else
    {
        encoded = first;
    }

    // Confirm the encoding really carries the value we asked for.
    ZydisDecodedInstruction chk{};
    ZydisDecodedOperand chkOps[ZYDIS_MAX_OPERAND_COUNT]{};
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, encoded.data(), encoded.size(), &chk, chkOps)))
    {
        error = "The new encoding does not decode";
        return false;
    }
    int ci = PatchableOperand(chk, chkOps);
    uint64_t mask = (ci < 0 || chkOps[ci].size >= 64) ? ~0ull : (1ull << chkOps[ci].size) - 1;
    if (ci < 0 || (chkOps[ci].imm.value.u & mask) != (value & mask))
    {
        error = "That value does not fit this instruction";
        return false;
    }
    return true;
}

bool PatchImmediate(const Process& proc, const InstructionRow& row, uint64_t value,
                    std::vector<uint8_t>& original, std::string& error)
{
    std::vector<uint8_t> encoded;
    if (!EncodeImmediate(row.bytes, proc.Is64(), value, encoded, error)) return false;
    original = row.bytes;
    if (!proc.Write(row.address, encoded.data(), encoded.size()))
    {
        error = "Write failed at " + Hex(row.address);
        return false;
    }
    return true;
}

namespace
{
// Argument number (0-3) of a Windows x64 integer argument register, or -1.
int GprArg(ZydisRegister r)
{
    switch (ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r))
    {
    case ZYDIS_REGISTER_RCX: return 0;
    case ZYDIS_REGISTER_RDX: return 1;
    case ZYDIS_REGISTER_R8: return 2;
    case ZYDIS_REGISTER_R9: return 3;
    default: return -1;
    }
}
// Argument number (0-3) of a float argument register (xmm0-3), or -1.
int XmmArg(ZydisRegister r)
{
    const ZydisRegisterClass c = ZydisRegisterGetClass(r);
    if (c != ZYDIS_REGCLASS_XMM && c != ZYDIS_REGCLASS_YMM && c != ZYDIS_REGCLASS_ZMM) return -1;
    const int id = ZydisRegisterGetId(r);
    return id < 4 ? id : -1;
}
bool IsVolatileGpr(ZydisRegister big)
{
    return big == ZYDIS_REGISTER_RAX || big == ZYDIS_REGISTER_RCX || big == ZYDIS_REGISTER_RDX ||
           (big >= ZYDIS_REGISTER_R8 && big <= ZYDIS_REGISTER_R11);
}
std::string IntType(int bits)
{
    return bits == 8 ? "uint8_t" : bits == 16 ? "int16_t" : bits == 32 ? "int" : "uint64_t";
}
std::string MemType(const ZydisDecodedOperand& op)
{
    if (op.element_type == ZYDIS_ELEMENT_TYPE_FLOAT32 && op.size == 32) return "float";
    if (op.element_type == ZYDIS_ELEMENT_TYPE_FLOAT64 && op.size == 64) return "double";
    if (op.size == 8 || op.size == 16 || op.size == 32 || op.size == 64) return IntType(op.size);
    return "";
}

struct Decoded
{
    uint64_t address;
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
};

// xor eax, eax and friends: a write, not a read of the old value.
bool IsZeroIdiom(const Decoded& d)
{
    switch (d.ins.mnemonic)
    {
    case ZYDIS_MNEMONIC_XOR: case ZYDIS_MNEMONIC_SUB: case ZYDIS_MNEMONIC_PXOR: case ZYDIS_MNEMONIC_XORPS:
    case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_VXORPS: case ZYDIS_MNEMONIC_VXORPD: case ZYDIS_MNEMONIC_VPXOR:
        break;
    default: return false;
    }
    const int n = d.ins.operand_count_visible;
    return n >= 2 && d.ops[n - 2].type == ZYDIS_OPERAND_TYPE_REGISTER && d.ops[n - 1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
           d.ops[n - 2].reg.value == d.ops[n - 1].reg.value;
}

// The type a path leaves in rax / xmm0, scanning back from instruction `i`: "?" after a call (the
// callee's result), "" when the block starts without a write.
std::string ReturnSource(const std::vector<Decoded>& code, int i)
{
    for (int k = i, steps = 0; k >= 0 && steps < 24; k--, steps++)
    {
        const Decoded& d = code[k];
        const ZydisInstructionCategory cat = d.ins.meta.category;
        if (cat == ZYDIS_CATEGORY_CALL) return "?";
        if (cat == ZYDIS_CATEGORY_RET || cat == ZYDIS_CATEGORY_UNCOND_BR) return "";
        for (int o = 0; o < d.ins.operand_count_visible; o++)
        {
            const ZydisDecodedOperand& op = d.ops[o];
            if (op.type != ZYDIS_OPERAND_TYPE_REGISTER || !(op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
            if (ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, op.reg.value) == ZYDIS_REGISTER_RAX)
                return op.size == 8 ? "bool" : IntType(op.size);
            if (XmmArg(op.reg.value) == 0)
            {
                for (int s = 0; s < d.ins.operand_count_visible; s++)
                {
                    if (d.ops[s].element_type == ZYDIS_ELEMENT_TYPE_FLOAT64) return "double";
                    if (d.ops[s].element_type == ZYDIS_ELEMENT_TYPE_FLOAT32) return "float";
                }
                return "double";
            }
        }
    }
    return "";
}
} // namespace

bool AnalyzeFunction(const Process& proc, uint64_t address, FunctionShape& out,
                     const std::vector<std::pair<uint64_t, std::vector<uint8_t>>>* originals)
{
    out = {};
    uint64_t begin = 0, end = 0;
    bool chained = false;
    if (!proc.Is64() || !FindFunctionBounds(proc, address, begin, end, &chained) || chained) return false;
    out.begin = begin;
    out.isEntry = address == begin;
    end = std::min(end, begin + 0x4000);

    std::vector<uint8_t> bytes(end - begin);
    proc.Read(begin, bytes.data(), bytes.size());
    if (originals) // see past our own patches
        for (const auto& [at, orig] : *originals)
            for (size_t k = 0; k < orig.size(); k++)
                if (at + k >= begin && at + k < end) bytes[at + k - begin] = orig[k];

    std::vector<Decoded> code;
    ZydisDecoder dec = MakeDecoder(true);
    for (size_t off = 0; off < bytes.size();)
    {
        Decoded d;
        d.address = begin + off;
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, bytes.data() + off, bytes.size() - off, &d.ins, d.ops))) break;
        code.push_back(d);
        off += d.ins.length;
    }
    if (code.empty()) return false;

    // Arguments: a register read before anything overwrote it. Copies of an integer argument into
    // another register (mov rbx, rcx) are followed too, so [rbx+8] still counts as a field of it.
    struct ArgUse
    {
        bool intDead = false, vecDead = false;
        bool seenInt = false, pointer = false;
        int intBits = 0;      // size of the first read that says something about the type
        std::string vecType;  // "float" / "double" once read as one
        std::map<int64_t, std::string> fields;
    } use[4];
    std::map<ZydisRegister, int> alias; // 64-bit register -> the argument it holds a copy of

    auto argOf = [&](ZydisRegister r) {
        const int a = GprArg(r);
        if (a >= 0 && !use[a].intDead) return a;
        auto it = alias.find(ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r));
        return it != alias.end() ? it->second : -1;
    };
    for (const Decoded& d : code)
    {
        const bool zero = IsZeroIdiom(d);
        const bool isLea = d.ins.mnemonic == ZYDIS_MNEMONIC_LEA;
        bool spill = false; // mov [rsp+x], rcx: homing an argument says nothing about its type
        for (int o = 0; o < d.ins.operand_count_visible; o++)
            if (d.ops[o].type == ZYDIS_OPERAND_TYPE_MEMORY && d.ops[o].mem.base == ZYDIS_REGISTER_RSP &&
                (d.ops[o].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE))
                spill = true;

        for (int o = 0; o < d.ins.operand_count_visible; o++)
        {
            const ZydisDecodedOperand& op = d.ops[o];
            if (op.type == ZYDIS_OPERAND_TYPE_MEMORY)
            {
                int a = op.mem.base != ZYDIS_REGISTER_NONE ? argOf(op.mem.base) : -1;
                if (a >= 0)
                {
                    use[a].seenInt = use[a].pointer = true;
                    const std::string t = isLea ? "" : MemType(op);
                    if (op.mem.index == ZYDIS_REGISTER_NONE && !t.empty() && op.mem.disp.value >= 0 &&
                        !use[a].fields.count(op.mem.disp.value))
                        use[a].fields[op.mem.disp.value] = t;
                }
                if (op.mem.index != ZYDIS_REGISTER_NONE && (a = argOf(op.mem.index)) >= 0) use[a].seenInt = true;
                continue;
            }
            if (op.type != ZYDIS_OPERAND_TYPE_REGISTER || !(op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) || zero) continue;
            const int g = GprArg(op.reg.value);
            if (g >= 0 && !use[g].intDead)
            {
                use[g].seenInt = true;
                if (!use[g].intBits && !spill) use[g].intBits = op.size;
            }
            const int x = XmmArg(op.reg.value);
            if (x >= 0 && !use[x].vecDead && use[x].vecType.empty() && !spill)
            {
                use[x].vecType = "float";
                for (int s = 0; s < d.ins.operand_count_visible; s++)
                    if (d.ops[s].element_type == ZYDIS_ELEMENT_TYPE_FLOAT64) use[x].vecType = "double";
            }
        }

        // A write ends an argument's life, and any copy held in the written register.
        for (int o = 0; o < d.ins.operand_count_visible; o++)
        {
            const ZydisDecodedOperand& op = d.ops[o];
            if (op.type != ZYDIS_OPERAND_TYPE_REGISTER || !(op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
            const ZydisRegister big = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, op.reg.value);
            if (big == ZYDIS_REGISTER_RSP) continue;
            if (const int g = GprArg(op.reg.value); g >= 0) use[g].intDead = true;
            if (const int x = XmmArg(op.reg.value); x >= 0) use[x].vecDead = true;
            alias.erase(big);
        }
        if (d.ins.mnemonic == ZYDIS_MNEMONIC_MOV && d.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            d.ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER && d.ops[0].size == 64)
        {
            // argOf after the kill above: mov rbx, rcx leaves rcx alive, so this still finds it
            const int a = argOf(d.ops[1].reg.value);
            if (a >= 0) alias[ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, d.ops[0].reg.value)] = a;
        }
        uint64_t target = 0;
        const bool tailJump = d.ins.meta.category == ZYDIS_CATEGORY_UNCOND_BR &&
                              (d.ops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
                               (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&d.ins, &d.ops[0], d.address, &target)) &&
                                (target < begin || target >= end)));
        if (d.ins.meta.category == ZYDIS_CATEGORY_CALL || tailJump)
        {
            // rcx handed on untouched (SetEvent(h) -> NtSetEvent(h, 0)) is still the first argument.
            if (!use[0].intDead) use[0].seenInt = true;
        }
        if (d.ins.meta.category == ZYDIS_CATEGORY_CALL)
        {
            for (auto& u : use) u.intDead = u.vecDead = true;
            for (auto it = alias.begin(); it != alias.end();)
                it = IsVolatileGpr(it->first) ? alias.erase(it) : std::next(it);
        }
    }

    // Windows x64 passes argument i in slot i, so the last one used says how many there are.
    int last = -1;
    for (int i = 0; i < 4; i++)
        if (use[i].seenInt || !use[i].vecType.empty()) last = i;
    for (int i = 0; i <= last; i++)
    {
        const ArgUse& u = use[i];
        FunctionShape::Arg a;
        if (!u.vecType.empty() && !u.seenInt) a.type = u.vecType;
        else a.type = u.pointer ? "uint64_t" : IntType(u.intBits);
        a.pointer = u.pointer;
        for (const auto& [off, t] : u.fields) a.fields.push_back({ off, t });
        out.args.push_back(a);
    }

    // Return type: what each path leaves in rax / xmm0 before its ret. Paths often jump to a shared
    // epilogue (pop rbx / add rsp / ret), so look before every jump into one as well.
    std::vector<std::string> votes;
    std::set<uint64_t> epilogue;
    for (int i = 0; i < (int)code.size(); i++)
    {
        if (code[i].ins.meta.category != ZYDIS_CATEGORY_RET) continue;
        int j = i;
        while (j > 0)
        {
            const Decoded& p = code[j - 1];
            const ZydisMnemonic m = p.ins.mnemonic;
            const bool restores = m == ZYDIS_MNEMONIC_POP || m == ZYDIS_MNEMONIC_LEAVE ||
                                  ((m == ZYDIS_MNEMONIC_ADD || m == ZYDIS_MNEMONIC_LEA) &&
                                   p.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && p.ops[0].reg.value == ZYDIS_REGISTER_RSP) ||
                                  (m == ZYDIS_MNEMONIC_MOV && p.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                                   p.ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY && p.ops[1].mem.base == ZYDIS_REGISTER_RSP &&
                                   GprArg(p.ops[0].reg.value) < 0 &&
                                   ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, p.ops[0].reg.value) != ZYDIS_REGISTER_RAX);
            if (!restores) break;
            j--;
        }
        for (int k = j; k <= i; k++) epilogue.insert(code[k].address);
        votes.push_back(ReturnSource(code, j - 1));
    }
    for (int i = 0; i < (int)code.size(); i++)
    {
        const Decoded& d = code[i];
        const ZydisInstructionCategory cat = d.ins.meta.category;
        if (cat != ZYDIS_CATEGORY_UNCOND_BR && cat != ZYDIS_CATEGORY_COND_BR) continue;
        uint64_t target = 0;
        if (d.ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
            ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&d.ins, &d.ops[0], d.address, &target)) && epilogue.count(target))
            votes.push_back(ReturnSource(code, i - 1));
    }
    auto voted = [&](const char* t) { return std::find(votes.begin(), votes.end(), t) != votes.end(); };
    if (voted("double")) out.ret = "double";
    else if (voted("float")) out.ret = "float";
    else if (voted("uint64_t")) out.ret = "uint64_t";
    else if (voted("bool")) out.ret = "bool";
    else if (voted("int") || voted("int16_t")) out.ret = "int";
    else if (voted("?") || votes.empty()) out.ret = "uint64_t"; // a callee's result or a tail call: unknown
    else out.ret = "void";
    return true;
}
