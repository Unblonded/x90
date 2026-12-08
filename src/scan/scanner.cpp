#include "scan/scanner.h"
#include "core/parallel.h"
#include "core/paths.h"

#include <algorithm>
#include <bit>
#include <chrono>
#include <cctype>
#include <cmath>
#include <cstring>
#include <type_traits>

#include <malloc.h>

const char* ScanCompareName(ScanCompare c)
{
    switch (c)
    {
    case ScanCompare::Exact: return "Exact value";
    case ScanCompare::NotEqual: return "Not equal to";
    case ScanCompare::Greater: return "Bigger than";
    case ScanCompare::Less: return "Smaller than";
    case ScanCompare::Between: return "Value between";
    case ScanCompare::Unknown: return "Unknown initial value";
    case ScanCompare::Changed: return "Changed value";
    case ScanCompare::Unchanged: return "Unchanged value";
    case ScanCompare::Increased: return "Increased value";
    case ScanCompare::Decreased: return "Decreased value";
    case ScanCompare::IncreasedBy: return "Increased by";
    case ScanCompare::DecreasedBy: return "Decreased by";
    default: return "?";
    }
}

bool CompareNeedsValue(ScanCompare c)
{
    switch (c)
    {
    case ScanCompare::Exact: case ScanCompare::NotEqual: case ScanCompare::Greater:
    case ScanCompare::Less: case ScanCompare::Between: case ScanCompare::IncreasedBy:
    case ScanCompare::DecreasedBy:
        return true;
    default:
        return false;
    }
}

bool CompareNeedsTwoValues(ScanCompare c) { return c == ScanCompare::Between; }

bool CompareNeedsPrevious(ScanCompare c)
{
    return c == ScanCompare::Changed || c == ScanCompare::Unchanged || c == ScanCompare::Increased ||
           c == ScanCompare::Decreased || c == ScanCompare::IncreasedBy || c == ScanCompare::DecreasedBy;
}

namespace
{
struct Ctx
{
    ValueType type = ValueType::Int32;
    ScanCompare cmp = ScanCompare::Exact;
    size_t vsize = 4;
    size_t step = 4;
    ParsedValue v1, v2;
    uint8_t a[8] = {}, b[8] = {};
    double tol = 0;
    bool cs = true;
};

template <typename T>
inline bool MatchNum(const Ctx& c, T cur, T prev)
{
    T a, b;
    memcpy(&a, c.a, sizeof(T));
    memcpy(&b, c.b, sizeof(T));
    if constexpr (std::is_floating_point_v<T>)
    {
        if (std::isnan(cur)) return false;
        switch (c.cmp)
        {
        case ScanCompare::Exact: return std::fabs((double)cur - (double)a) < c.tol;
        case ScanCompare::NotEqual: return !(std::fabs((double)cur - (double)a) < c.tol);
        case ScanCompare::Greater: return cur > a;
        case ScanCompare::Less: return cur < a;
        case ScanCompare::Between: return cur >= a && cur <= b;
        case ScanCompare::Unknown: return true;
        case ScanCompare::Changed: return cur != prev;
        case ScanCompare::Unchanged: return cur == prev;
        case ScanCompare::Increased: return cur > prev;
        case ScanCompare::Decreased: return cur < prev;
        case ScanCompare::IncreasedBy: return std::fabs(((double)cur - (double)prev) - (double)a) < c.tol;
        case ScanCompare::DecreasedBy: return std::fabs(((double)prev - (double)cur) - (double)a) < c.tol;
        default: return false;
        }
    }
    else
    {
        switch (c.cmp)
        {
        case ScanCompare::Exact: return cur == a;
        case ScanCompare::NotEqual: return cur != a;
        case ScanCompare::Greater: return cur > a;
        case ScanCompare::Less: return cur < a;
        case ScanCompare::Between: return cur >= a && cur <= b;
        case ScanCompare::Unknown: return true;
        case ScanCompare::Changed: return cur != prev;
        case ScanCompare::Unchanged: return cur == prev;
        case ScanCompare::Increased: return cur > prev;
        case ScanCompare::Decreased: return cur < prev;
        case ScanCompare::IncreasedBy: return (T)(cur - prev) == a;
        case ScanCompare::DecreasedBy: return (T)(prev - cur) == a;
        default: return false;
        }
    }
}

// Lower-case mapping for every UTF-16 code unit (invariant locale), built once. Per-byte tolower on
// UTF-16 is wrong both ways: it never folds non-ASCII (É/é) and it folds the low byte of an unrelated
// unit (U+0141 'Ł' is 41 01, so it matched U+0161 'š', 61 01).
const wchar_t* Utf16Lower()
{
    static const std::vector<wchar_t> table = [] {
        std::vector<wchar_t> t(0x10000);
        for (size_t i = 0; i < t.size(); i++) t[i] = (wchar_t)i;
        // Surrogates are left alone: halves of a pair have no case of their own.
        std::vector<wchar_t> src(t.begin(), t.end());
        for (size_t i = 0xD800; i < 0xE000; i++) src[i] = L' ';
        std::vector<wchar_t> dst(src.size());
        if (LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, src.data(), (int)src.size(), dst.data(),
                          (int)dst.size(), nullptr, nullptr, 0) == (int)dst.size())
        {
            for (size_t i = 0; i < t.size(); i++)
                if (i < 0xD800 || i >= 0xE000) t[i] = dst[i];
        }
        else
        {
            for (size_t i = 'A'; i <= 'Z'; i++) t[i] = (wchar_t)(i + 32);
        }
        return t;
    }();
    return table.data();
}

inline bool PatternAt(const Ctx& c, const uint8_t* p)
{
    const auto& v = c.v1;
    size_t n = v.bytes.size();
    if (c.cs)
    {
        for (size_t i = 0; i < n; i++)
            if (v.mask[i] && p[i] != v.bytes[i]) return false;
    }
    else if (c.type == ValueType::WString)
    {
        const wchar_t* lower = Utf16Lower();
        size_t i = 0;
        for (; i + 1 < n; i += 2)
        {
            if (v.mask[i] && v.mask[i + 1])
            {
                const wchar_t a = (wchar_t)(p[i] | (p[i + 1] << 8));
                const wchar_t b = (wchar_t)(v.bytes[i] | (v.bytes[i + 1] << 8));
                if (lower[a] != lower[b]) return false;
            }
            else
            {
                if (v.mask[i] && p[i] != v.bytes[i]) return false;
                if (v.mask[i + 1] && p[i + 1] != v.bytes[i + 1]) return false;
            }
        }
        if (i < n && v.mask[i] && p[i] != v.bytes[i]) return false;
    }
    else
    {
        for (size_t i = 0; i < n; i++)
            if (v.mask[i] && tolower(p[i]) != tolower(v.bytes[i])) return false;
    }
    return true;
}

inline bool MatchBytes(const Ctx& c, const uint8_t* cur, const uint8_t* prev)
{
    switch (c.cmp)
    {
    case ScanCompare::Exact: return PatternAt(c, cur);
    case ScanCompare::NotEqual: return !PatternAt(c, cur);
    case ScanCompare::Changed: return memcmp(cur, prev, c.vsize) != 0;
    case ScanCompare::Unchanged: return memcmp(cur, prev, c.vsize) == 0;
    default: return false;
    }
}

template <typename T>
bool MatchT(const Ctx& c, const uint8_t* cur, const uint8_t* prev)
{
    T x, y{};
    memcpy(&x, cur, sizeof(T));
    if (prev) memcpy(&y, prev, sizeof(T));
    return MatchNum<T>(c, x, y);
}

// Custom types compare their shown values (decoded, scaled) as doubles; c.a / c.b hold doubles.
bool MatchCustom(const Ctx& c, const uint8_t* cur, const uint8_t* prev)
{
    return MatchNum<double>(c, NumericAsDouble(c.type, cur), prev ? NumericAsDouble(c.type, prev) : 0.0);
}

using MatchFn = bool (*)(const Ctx&, const uint8_t*, const uint8_t*);

MatchFn PickMatcher(ValueType t)
{
    switch (t)
    {
    case ValueType::Int8: return &MatchT<int8_t>;
    case ValueType::UInt8: return &MatchT<uint8_t>;
    case ValueType::Int16: return &MatchT<int16_t>;
    case ValueType::UInt16: return &MatchT<uint16_t>;
    case ValueType::Int32: return &MatchT<int32_t>;
    case ValueType::UInt32: return &MatchT<uint32_t>;
    case ValueType::Int64: return &MatchT<int64_t>;
    case ValueType::UInt64: return &MatchT<uint64_t>;
    case ValueType::Float: return &MatchT<float>;
    case ValueType::Double: return &MatchT<double>;
    default: return IsCustom(t) ? &MatchCustom : &MatchBytes;
    }
}

// Collects match offsets (relative to the chunk being scanned).
struct Output
{
    std::vector<uint32_t>* offs;
    void Add(uint64_t at, const uint8_t*, size_t) { offs->push_back((uint32_t)at); }
};

// Scans one contiguous, fully-readable run. Positions are relative to `buf`;
// candidates are positions p in [from, posLimit) with p + vsize <= runEnd.
template <typename T>
void ScanRunNum(const Ctx& c, const uint8_t* buf, size_t from, size_t posLimit, size_t runEnd, Output& out)
{
    if (runEnd < sizeof(T)) return;
    size_t last = std::min(posLimit, runEnd - sizeof(T) + 1);
    size_t step = c.step;
    size_t p = (from + step - 1) / step * step;
    if (c.cmp == ScanCompare::Unknown)
    {
        for (; p < last; p += step) out.offs->push_back((uint32_t)p);
        return;
    }
    for (; p < last; p += step)
    {
        T cur;
        memcpy(&cur, buf + p, sizeof(T));
        if (MatchNum<T>(c, cur, T{})) out.Add(p, buf + p, sizeof(T));
    }
}

void ScanRunCustom(const Ctx& c, const uint8_t* buf, size_t from, size_t posLimit, size_t runEnd, Output& out)
{
    if (runEnd < c.vsize) return;
    const size_t last = std::min(posLimit, runEnd - c.vsize + 1);
    size_t p = (from + c.step - 1) / c.step * c.step;
    for (; p < last; p += c.step)
        if (c.cmp == ScanCompare::Unknown || MatchCustom(c, buf + p, nullptr)) out.Add(p, buf + p, c.vsize);
}

void ScanRunBytes(const Ctx& c, const uint8_t* buf, size_t from, size_t posLimit, size_t runEnd, Output& out)
{
    size_t n = c.vsize;
    if (runEnd < n) return;
    size_t last = std::min(posLimit, runEnd - n + 1);
    bool fastFirst = c.cmp == ScanCompare::Exact && c.cs && !c.v1.mask.empty() && c.v1.mask[0];
    uint8_t first = c.v1.bytes.empty() ? 0 : c.v1.bytes[0];
    for (size_t p = from; p < last; p++)
    {
        if (fastFirst)
        {
            const void* hit = memchr(buf + p, first, last - p);
            if (!hit) break;
            p = (const uint8_t*)hit - buf;
        }
        if (MatchBytes(c, buf + p, nullptr)) out.Add(p, buf + p, n);
    }
}

void ScanRun(const Ctx& c, const uint8_t* buf, size_t from, size_t posLimit, size_t runEnd, Output& out)
{
    switch (c.type)
    {
    case ValueType::Int8: ScanRunNum<int8_t>(c, buf, from, posLimit, runEnd, out); break;
    case ValueType::UInt8: ScanRunNum<uint8_t>(c, buf, from, posLimit, runEnd, out); break;
    case ValueType::Int16: ScanRunNum<int16_t>(c, buf, from, posLimit, runEnd, out); break;
    case ValueType::UInt16: ScanRunNum<uint16_t>(c, buf, from, posLimit, runEnd, out); break;
    case ValueType::Int32: ScanRunNum<int32_t>(c, buf, from, posLimit, runEnd, out); break;
    case ValueType::UInt32: ScanRunNum<uint32_t>(c, buf, from, posLimit, runEnd, out); break;
    case ValueType::Int64: ScanRunNum<int64_t>(c, buf, from, posLimit, runEnd, out); break;
    case ValueType::UInt64: ScanRunNum<uint64_t>(c, buf, from, posLimit, runEnd, out); break;
    case ValueType::Float: ScanRunNum<float>(c, buf, from, posLimit, runEnd, out); break;
    case ValueType::Double: ScanRunNum<double>(c, buf, from, posLimit, runEnd, out); break;
    default:
        if (IsCustom(c.type)) ScanRunCustom(c, buf, from, posLimit, runEnd, out);
        else ScanRunBytes(c, buf, from, posLimit, runEnd, out);
        break;
    }
}

// A byte range [begin, end) of a read buffer that could not be read (whole pages).
struct Gap
{
    size_t begin, end;
};

// Reads len bytes at addr. Unreadable pages are zeroed and listed in `gaps`. Returns the bytes read.
// Page granularity instead of a per-byte mask: a partly readable 1 MB chunk costs a few Gap entries,
// not another megabyte.
size_t ReadChunk(const Process* proc, uint64_t addr, uint8_t* buf, size_t len, std::vector<Gap>& gaps)
{
    gaps.clear();
    if (proc->ReadExact(addr, buf, len)) return len;
    size_t got = 0;
    uint64_t cur = addr, end = addr + len;
    while (cur < end)
    {
        uint64_t pageEnd = (cur & ~0xFFFull) + 0x1000;
        size_t n = (size_t)(std::min(pageEnd, end) - cur);
        uint8_t* dst = buf + (cur - addr);
        if (proc->ReadExact(cur, dst, n)) got += n;
        else
        {
            memset(dst, 0, n);
            size_t b = (size_t)(cur - addr);
            if (!gaps.empty() && gaps.back().end == b) gaps.back().end = b + n;
            else gaps.push_back({ b, b + n });
        }
        cur += n;
    }
    return got;
}

// True when [b, e) overlaps a gap. `gi` walks forward; call with ascending b.
inline bool HitsGap(const std::vector<Gap>& gaps, size_t& gi, size_t b, size_t e)
{
    while (gi < gaps.size() && gaps[gi].end <= b) gi++;
    return gi < gaps.size() && gaps[gi].begin < e;
}

// Scans each readable run of a chunk buffer. Candidate offsets are [0, scanLen); bufLen bytes loaded.
void ScanChunk(const Ctx& c, const uint8_t* buf, size_t scanLen, size_t bufLen, const std::vector<Gap>& gaps, Output& out)
{
    size_t s = 0;
    for (const Gap& g : gaps)
    {
        if (g.begin > s) ScanRun(c, buf, s, scanLen, g.begin, out);
        s = g.end;
    }
    if (s < bufLen) ScanRun(c, buf, s, scanLen, bufLen, out);
}

bool BuildCtx(const ScanOptions& o, Ctx& c, std::string& err)
{
    c.type = o.type;
    c.cmp = o.compare;
    c.cs = o.caseSensitive;
    if (CompareNeedsValue(o.compare))
    {
        c.v1 = ParseValue(o.type, o.value1, o.hexInput);
        if (!c.v1.ok) { err = "Invalid value: '" + o.value1 + "'"; return false; }
        if (CompareNeedsTwoValues(o.compare))
        {
            c.v2 = ParseValue(o.type, o.value2, o.hexInput);
            if (!c.v2.ok) { err = "Invalid second value: '" + o.value2 + "'"; return false; }
        }
    }
    if (IsCustom(o.type))
    {
        // Compared as shown values (doubles): "10.5" with a 0.01 scale finds a stored 1050.
        c.vsize = ValueTypeSize(o.type);
        if (!c.vsize) { err = "That custom type isn't defined"; return false; }
        c.step = o.fastScan ? (size_t)std::max(1, o.alignment) : 1;
        double a = c.v1.ok ? NumericAsDouble(o.type, c.v1.bytes.data()) : 0.0;
        double b = c.v2.ok ? NumericAsDouble(o.type, c.v2.bytes.data()) : 0.0;
        if (c.cmp == ScanCompare::Between && a > b) std::swap(a, b);
        memcpy(c.a, &a, 8);
        memcpy(c.b, &b, 8);
        // Whole numbers match exactly; decimals within half the last typed digit, like floats.
        c.tol = IsFloat(o.type) ? std::max(c.v1.floatTolerance, 1e-9) : 0.5;
    }
    else if (IsNumeric(o.type))
    {
        c.vsize = ValueTypeSize(o.type);
        c.step = o.fastScan ? (size_t)std::max(1, o.alignment) : 1;
        if (c.v1.ok) memcpy(c.a, c.v1.bytes.data(), c.vsize);
        if (c.v2.ok) memcpy(c.b, c.v2.bytes.data(), c.vsize);
        c.tol = c.v1.floatTolerance;
        if (c.cmp == ScanCompare::Between)
        {
            // Ordered in the value's own type: through double, 64-bit values past 2^53 round, so
            // 18446744073709551615 and ...614 compared equal and a reversed range stayed reversed.
            auto greater = [&]() -> bool {
                auto cmp = [&](auto tag) {
                    using T = decltype(tag);
                    T x, y;
                    memcpy(&x, c.a, sizeof(T));
                    memcpy(&y, c.b, sizeof(T));
                    return x > y;
                };
                switch (o.type)
                {
                case ValueType::Int8: return cmp(int8_t{});
                case ValueType::UInt8: return cmp(uint8_t{});
                case ValueType::Int16: return cmp(int16_t{});
                case ValueType::UInt16: return cmp(uint16_t{});
                case ValueType::Int32: return cmp(int32_t{});
                case ValueType::UInt32: return cmp(uint32_t{});
                case ValueType::Int64: return cmp(int64_t{});
                case ValueType::UInt64: return cmp(uint64_t{});
                case ValueType::Float: return cmp(float{});
                case ValueType::Double: return cmp(double{});
                default: return false;
                }
            };
            if (greater()) std::swap(c.a, c.b);
        }
    }
    else
    {
        if (o.compare == ScanCompare::Unknown) { err = "Unknown initial value requires a numeric type"; return false; }
        if (o.compare != ScanCompare::Exact && o.compare != ScanCompare::NotEqual &&
            o.compare != ScanCompare::Changed && o.compare != ScanCompare::Unchanged)
        {
            err = "This comparison is not supported for strings / byte arrays";
            return false;
        }
        c.step = 1;
        c.vsize = c.v1.ok ? c.v1.bytes.size() : 0;
    }
    return true;
}

// Scratch space owned by one worker thread and reused for every chunk it handles, so a scan
// allocates a handful of buffers per thread instead of several per chunk.
struct Workspace
{
    std::vector<uint8_t> buf;
    std::vector<Gap> gaps;
    std::vector<uint32_t> offs;
    std::vector<uint8_t> blob; // sparse chunk arrays before they go to the store
};

struct WorkItem
{
    uint64_t base;
    uint32_t span;
    uint32_t memLen;
};

// 1 MB keeps each worker's scratch small and lets the dense/sparse choice adapt to local density.
constexpr size_t kChunk = 1024 * 1024;

inline size_t Align8(size_t n) { return (n + 7) & ~size_t(7); }
inline size_t Align16(size_t n) { return (n + 15) & ~size_t(15); }
inline size_t BitWords(size_t span, size_t step) { return ((span + step - 1) / step + 63) / 64; }
inline size_t RankLen(size_t words) { return (words + 7) / 8; }
// Bytes a dense chunk takes: the memory copy, the bitset and its rank array.
inline size_t DenseBytes(size_t memLen, size_t words) { return Align8(memLen) + words * 8 + RankLen(words) * 4; }

// Stores a chunk's matches (ws.offs) the cheaper way. mem[0] is the byte at offset memOff of the chunk.
// Dense needs mem == ws.buf.data(), memOff == 0 and ws.buf sized to DenseBytes: the bitset and rank
// are written after the bytes so the whole layout goes to the store in one copy.
void BuildChunk(ResultChunk& ch, Workspace& ws, const uint8_t* mem, size_t memOff, size_t vs, size_t step,
                bool allowDense, ResultStore& store)
{
    const std::vector<uint32_t>& offs = ws.offs;
    ch.count = (uint32_t)offs.size();
    if (!ch.count) return;
    const size_t words = BitWords(ch.span, step);
    const size_t denseCost = DenseBytes(ch.memLen, words);
    const size_t sparseCost = (size_t)ch.count * (4 + vs);
    uint64_t at;
    if (allowDense && memOff == 0 && mem == ws.buf.data() && denseCost < sparseCost && ws.buf.size() >= denseCost)
    {
        ch.dense = true;
        ch.words = (uint32_t)words;
        uint8_t* p = ws.buf.data();
        uint64_t* bits = (uint64_t*)(p + Align8(ch.memLen));
        uint32_t* rank = (uint32_t*)(bits + words);
        memset(p + ch.memLen, 0, Align8(ch.memLen) - ch.memLen);
        memset(bits, 0, words * 8);
        for (uint32_t o : offs)
        {
            size_t k = o / step;
            bits[k >> 6] |= 1ull << (k & 63);
        }
        uint32_t sum = 0;
        for (size_t w = 0; w < words; w++)
        {
            if ((w & 7) == 0) rank[w >> 3] = sum;
            sum += (uint32_t)std::popcount(bits[w]);
        }
        at = store.Put(p, denseCost);
    }
    else
    {
        ws.blob.resize(sparseCost);
        memcpy(ws.blob.data(), offs.data(), (size_t)ch.count * 4);
        uint8_t* vals = ws.blob.data() + (size_t)ch.count * 4;
        for (size_t k = 0; k < ch.count; k++) memcpy(vals + k * vs, mem + (offs[k] - memOff), vs);
        at = store.Put(ws.blob.data(), sparseCost);
    }
    if (at == ResultStore::kFail) { ch.count = 0; ch.dense = false; return; }
    ch.at = at;
}

// Drops empty chunks and numbers the results.
void Finalize(ScanState& st)
{
    st.chunks.erase(std::remove_if(st.chunks.begin(), st.chunks.end(), [](const ResultChunk& c) { return c.count == 0; }),
                    st.chunks.end());
    st.chunks.shrink_to_fit();
    st.total = 0;
    for (auto& c : st.chunks)
    {
        c.first = st.total;
        st.total += c.count;
    }
}
} // namespace

const ScanState* ScanState::PartOf(size_t& i) const
{
    if (!all) return nullptr;
    for (const auto& p : parts)
    {
        if (i < p->total) return p.get();
        i -= (size_t)p->total;
    }
    return nullptr;
}

bool ScanState::At(size_t i, uint64_t& address, const uint8_t** previous) const
{
    if (i >= total) return false;
    if (all)
    {
        const ScanState* p = PartOf(i);
        return p && p->At(i, address, previous);
    }
    auto it = std::upper_bound(chunks.begin(), chunks.end(), (uint64_t)i,
                               [](uint64_t v, const ResultChunk& c) { return v < c.first; });
    const ResultChunk& c = *(it - 1);
    uint32_t k = (uint32_t)(i - c.first);
    size_t off;
    if (!c.dense)
    {
        off = Offs(c)[k];
        if (previous) *previous = Vals(c) + (size_t)k * valueSize;
    }
    else
    {
        // Last 8-word block whose running count is <= k, then the k-th set bit from there.
        const uint64_t* bits = Bits(c);
        const uint32_t* rank = Rank(c);
        const size_t nRank = RankLen(c.words);
        size_t j = (size_t)(std::upper_bound(rank, rank + nRank, k) - rank) - 1;
        uint32_t left = k - rank[j];
        size_t w = j * 8;
        for (;; w++)
        {
            uint32_t pc = (uint32_t)std::popcount(bits[w]);
            if (left < pc) break;
            left -= pc;
        }
        uint64_t x = bits[w];
        for (uint32_t n = 0; n < left; n++) x &= x - 1;
        off = (w * 64 + (size_t)std::countr_zero(x)) * step;
        if (previous) *previous = Mem(c) + off;
    }
    address = c.base + off;
    return true;
}

size_t ScanState::MemoryBytes() const
{
    size_t n = chunks.capacity() * sizeof(ResultChunk);
    if (store && !store->OnDisk()) n += (size_t)store->Size();
    for (const auto& p : parts) n += p->MemoryBytes();
    return n;
}

size_t ScanState::DiskBytes() const
{
    size_t n = store && store->OnDisk() ? (size_t)store->Size() : 0;
    for (const auto& p : parts) n += p->DiskBytes();
    return n;
}

// ---- ResultStore ----

ResultStore::~ResultStore()
{
    if (m_file != INVALID_HANDLE_VALUE)
    {
        if (m_view) UnmapViewOfFile(m_view);
        if (m_map) CloseHandle(m_map);
        CloseHandle(m_file); // FILE_FLAG_DELETE_ON_CLOSE removes it
    }
    else if (m_view) VirtualFree(m_view, 0, MEM_RELEASE);
}

bool ResultStore::Open(bool useFile, uint64_t maxBytes, std::string& error)
{
    if (useFile)
    {
        // In %APPDATA%\x90\scans, deleted when the scan is closed (and by Windows if x90 is killed).
        const std::wstring dir = DataDir() + L"\\scans";
        CreateDirectoryW(dir.c_str(), nullptr);
        wchar_t path[MAX_PATH + 1];
        if (dir.size() < MAX_PATH - 14 && GetTempFileNameW(dir.c_str(), L"mes", 0, path))
        {
            // TEMPORARY: the cache manager keeps it in RAM while there is room rather than flushing it.
            m_file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
                                 FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
            if (m_file != INVALID_HANDLE_VALUE) return true;
            DeleteFileW(path);
        }
        // No temp file: fall through to memory.
    }
    m_reserve = std::max<uint64_t>(maxBytes, 1);
    m_view = (uint8_t*)VirtualAlloc(nullptr, (SIZE_T)m_reserve, MEM_RESERVE, PAGE_READWRITE);
    if (!m_view) { error = "Not enough address space for the scan results"; return false; }
    return true;
}

uint64_t ResultStore::Put(const void* data, size_t n)
{
    if (m_failed) return kFail;
    const uint64_t off = m_size.fetch_add(Align16(n));
    if (m_file != INVALID_HANDLE_VALUE)
    {
        const uint8_t* p = (const uint8_t*)data;
        uint64_t pos = off;
        size_t left = n;
        while (left)
        {
            OVERLAPPED ov{};
            ov.Offset = (DWORD)pos;
            ov.OffsetHigh = (DWORD)(pos >> 32);
            DWORD want = (DWORD)std::min<size_t>(left, 1u << 30), wrote = 0;
            if (!WriteFile(m_file, p, want, &wrote, &ov) || !wrote) { m_failed = true; return kFail; }
            p += wrote;
            pos += wrote;
            left -= wrote;
        }
        return off;
    }
    if (off + n > m_reserve || !VirtualAlloc(m_view + off, n, MEM_COMMIT, PAGE_READWRITE))
    {
        m_failed = true;
        return kFail;
    }
    memcpy(m_view + off, data, n);
    return off;
}

bool ResultStore::Seal(std::string& error)
{
    if (m_failed)
    {
        error = OnDisk() ? "Couldn't write scan results to the temp file (disk full?)" : "Out of memory for scan results";
        return false;
    }
    if (m_file == INVALID_HANDLE_VALUE || m_size == 0) return true;
    // The padding after the last Put was never written; extend the file so the view covers it.
    LARGE_INTEGER end;
    end.QuadPart = (LONGLONG)m_size.load();
    SetFilePointerEx(m_file, end, nullptr, FILE_BEGIN);
    SetEndOfFile(m_file);
    m_map = CreateFileMappingW(m_file, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (m_map) m_view = (uint8_t*)MapViewOfFile(m_map, FILE_MAP_READ, 0, 0, 0);
    if (!m_view) { error = "Couldn't map the scan results file"; return false; }
    return true;
}

Scanner::~Scanner()
{
    Cancel();
    if (m_thread.joinable()) m_thread.join();
}

float Scanner::Progress() const
{
    const uint64_t t = m_total.load();
    const double f = t ? std::min(1.0, (double)m_done.load() / (double)t) : 0.0;
    return (float)((m_pass.load() + f) / std::max(1, m_passes.load()));
}

void Scanner::Cancel() { m_cancel = true; }

void Scanner::Reset()
{
    if (m_busy) return;
    m_state = ScanState{};
    m_undo.reset();
    m_lastError.clear();
    _heapmin();
}

bool Scanner::Undo()
{
    if (m_busy || !m_undo) return false;
    m_state = std::move(*m_undo);
    m_undo.reset();
    _heapmin();
    return true;
}

bool Scanner::Start(const Process& proc, const ScanOptions& opts, bool first, std::string& error)
{
    if (m_busy) { error = "A scan is already running"; return false; }
    if (!proc.IsOpen()) { error = "No process attached"; return false; }
    if (m_thread.joinable()) m_thread.join();

    if (first)
    {
        if (CompareNeedsPrevious(opts.compare)) { error = "That comparison needs a previous scan"; return false; }
    }
    else
    {
        if (!m_state.valid) { error = "No previous scan"; return false; }
        if (opts.compare == ScanCompare::Unknown) { error = "'Unknown initial value' is only for a first scan"; return false; }
        if (opts.allTypes != m_state.all || (!opts.allTypes && opts.type != m_state.type))
        {
            error = "Value type differs from the previous scan";
            return false;
        }
    }
    Ctx c;
    if (opts.allTypes)
    {
        // Fine as long as the value is a valid number of at least one of the types.
        std::string firstErr;
        bool any = false;
        for (ValueType t : kAllScanTypes)
        {
            ScanOptions o = opts;
            o.type = t;
            std::string e;
            if (BuildCtx(o, c, e)) any = true;
            else if (firstErr.empty()) firstErr = e;
        }
        if (!any) { error = firstErr; return false; }
    }
    else if (!BuildCtx(opts, c, error)) return false;
    if (!first && !opts.allTypes && !IsNumeric(opts.type) && c.vsize != 0 && c.vsize != m_state.valueSize)
    {
        error = "Pattern length differs from the previous scan";
        return false;
    }

    // A new first scan replaces everything: free the old results (and undo) before allocating new
    // ones so the two never coexist at the peak.
    if (first)
    {
        m_state = ScanState{};
        m_undo.reset();
        _heapmin();
    }

    m_cancel = false;
    m_done = 0;
    m_total = 1;
    m_pass = 0;
    m_passes = 1;
    m_busy = true;
    m_lastError.clear();
    const Process* p = &proc;
    if (first) m_thread = std::thread([this, p, opts]() { RunFirst(p, opts); });
    else m_thread = std::thread([this, p, opts]() { RunNext(p, opts); });
    return true;
}

void Scanner::Finish(std::unique_ptr<ScanState> st, double ms, const std::string& err)
{
    std::lock_guard<std::mutex> lock(m_pendingMutex);
    m_pending = std::move(st);
    m_pendingMs = ms;
    m_pendingError = err;
    m_pendingReady = true;
}

void Scanner::Update()
{
    {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        if (!m_pendingReady) return;
        m_pendingReady = false;
    }
    if (m_thread.joinable()) m_thread.join();
    m_lastError = m_pendingError;
    m_lastMs = m_pendingMs;
    if (m_pending)
    {
        if (m_state.valid && m_keepUndo) m_undo = std::make_unique<ScanState>(std::move(m_state));
        else m_undo.reset();
        m_state = std::move(*m_pending);
        m_pending.reset();
    }
    _heapmin(); // hand freed scratch and old results back to the OS
    m_busy = false;
}

std::unique_ptr<ScanState> Scanner::FirstPass(const Process* proc, const ScanOptions& o, std::string& err)
{
    Ctx c;
    if (!BuildCtx(o, c, err)) return nullptr;
    const size_t vs = c.vsize;
    const size_t overlap = vs > 0 ? vs - 1 : 0;

    // Adjacent regions that both qualify are scanned as one range, so a value that starts in the last
    // bytes of one region and ends in the next (same allocation, a protection change mid-way, or two
    // allocations back to back) is still found.
    struct Range { uint64_t b, e; };
    std::vector<Range> ranges;
    for (const auto& r : proc->QueryRegions(true))
    {
        if (!IsReadable(r.protect)) continue;
        if (o.requireWritable && !IsWritable(r.protect)) continue;
        if (!o.includeExecutable && IsExecutable(r.protect)) continue;
        if (r.type == MEM_IMAGE && !o.includeImage) continue;
        if (r.type == MEM_PRIVATE && !o.includePrivate) continue;
        if (r.type == MEM_MAPPED && !o.includeMapped) continue;
        const uint64_t b = std::max(r.base, o.startAddress), e = std::min(r.base + r.size, o.endAddress);
        if (b >= e) continue;
        if (!ranges.empty() && ranges.back().e == b) ranges.back().e = e;
        else ranges.push_back({ b, e });
    }

    // Candidates are aligned relative to the chunk base, so every chunk base must be aligned and every
    // chunk a whole number of steps long: 1 MB is not a multiple of 3 or 12, and with a non-power-of-two
    // alignment every chunk after the first was tested at misaligned addresses.
    const uint64_t chunkLen = c.step > 1 ? std::max<uint64_t>(c.step, kChunk / c.step * c.step) : kChunk;
    std::vector<WorkItem> items;
    uint64_t total = 0;
    for (const Range& rg : ranges)
    {
        // Keep the step on absolute addresses (a typed Start of ...1002 would otherwise test ...1002,
        // ...1006 and miss every 4-aligned value).
        uint64_t b = rg.b;
        if (c.step > 1) b = (b + c.step - 1) / c.step * c.step;
        const uint64_t e = rg.e;
        if (b >= e) continue;
        for (uint64_t x = b; x < e; x += chunkLen)
        {
            uint32_t span = (uint32_t)std::min<uint64_t>(chunkLen, e - x);
            uint32_t memLen = (uint32_t)std::min<uint64_t>(span + overlap, e - x);
            items.push_back({ x, span, memLen });
            total += span;
        }
    }
    m_done = 0;
    m_total = std::max<uint64_t>(1, total);

    // No chunk stores more than its dense layout, so that bounds an in-memory store.
    uint64_t bound = 16;
    for (const auto& it : items) bound += Align16(DenseBytes(it.memLen, BitWords(it.span, c.step)));

    auto st = std::make_unique<ScanState>();
    st->store = std::make_unique<ResultStore>();
    if (!st->store->Open(m_useTempFile, bound, err)) return nullptr;
    ResultStore& store = *st->store;
    st->type = o.type;
    st->valueSize = vs;
    st->step = c.step;
    st->scanNumber = 1;
    st->snapshot = o.compare == ScanCompare::Unknown;
    st->chunks.resize(items.size());

    ParallelForWith<Workspace>(items.size(), 32, [&](size_t i, Workspace& ws) {
        if (m_cancel) return;
        const WorkItem& it = items[i];
        ResultChunk& ch = st->chunks[i];
        ch.base = it.base;
        ch.span = it.span;
        ch.memLen = it.memLen;
        const size_t need = DenseBytes(it.memLen, BitWords(it.span, c.step));
        if (ws.buf.size() < need) ws.buf.resize(need);
        if (ReadChunk(proc, it.base, ws.buf.data(), it.memLen, ws.gaps) > 0)
        {
            ws.offs.clear();
            Output out{ &ws.offs };
            ScanChunk(c, ws.buf.data(), it.span, it.memLen, ws.gaps, out);
            BuildChunk(ch, ws, ws.buf.data(), 0, vs, c.step, true, store);
        }
        m_done += it.span;
    });

    if (m_cancel)
    {
        err = "Scan cancelled";
        return nullptr;
    }
    if (!store.Seal(err)) return nullptr;
    Finalize(*st);
    st->valid = true;
    return st;
}

std::unique_ptr<ScanState> Scanner::NextPass(const Process* proc, const ScanState& old, const ScanOptions& o, std::string& err)
{
    Ctx c;
    if (!BuildCtx(o, c, err)) return nullptr;
    c.vsize = old.valueSize;
    c.step = old.step;
    const size_t vs = old.valueSize, step = old.step;
    const MatchFn match = PickMatcher(old.type);

    auto st = std::make_unique<ScanState>();
    st->store = std::make_unique<ResultStore>();
    // A chunk never grows on a Next Scan, so the old size (plus alignment slack) bounds the new one.
    if (!st->store->Open(m_useTempFile, old.StoredBytes() + old.chunks.size() * 16 + 16, err)) return nullptr;
    ResultStore& store = *st->store;
    st->type = old.type;
    st->valueSize = vs;
    st->step = step;
    st->scanNumber = old.scanNumber + 1;
    st->chunks.resize(old.chunks.size());

    uint64_t total = 0;
    for (const auto& oc : old.chunks) total += oc.span;
    m_done = 0;
    m_total = std::max<uint64_t>(1, total);

    ParallelForWith<Workspace>(old.chunks.size(), 32, [&](size_t i, Workspace& ws) {
        if (m_cancel) return;
        const ResultChunk& oc = old.chunks[i];
        ResultChunk& ch = st->chunks[i];
        ch.base = oc.base;
        ch.span = oc.span;
        ch.memLen = oc.memLen;
        ws.offs.clear();
        size_t gi = 0;

        if (oc.dense)
        {
            // Re-read the whole chunk and test every remaining slot against the stored copy.
            const size_t need = DenseBytes(oc.memLen, oc.words);
            if (ws.buf.size() < need) ws.buf.resize(need);
            if (ReadChunk(proc, oc.base, ws.buf.data(), oc.memLen, ws.gaps) > 0)
            {
                const uint8_t* cur = ws.buf.data();
                const uint8_t* prev = old.Mem(oc);
                const uint64_t* bits = old.Bits(oc);
                for (size_t w = 0; w < oc.words; w++)
                {
                    for (uint64_t x = bits[w]; x; x &= x - 1)
                    {
                        size_t off = (w * 64 + (size_t)std::countr_zero(x)) * step;
                        if (HitsGap(ws.gaps, gi, off, off + vs)) continue;
                        if (match(c, cur + off, prev + off)) ws.offs.push_back((uint32_t)off);
                    }
                }
                BuildChunk(ch, ws, cur, 0, vs, step, true, store);
            }
        }
        else
        {
            // Only read the span the remaining results cover.
            const uint32_t* offs = old.Offs(oc);
            const uint8_t* vals = old.Vals(oc);
            const size_t lo = offs[0], hi = (size_t)offs[oc.count - 1] + vs;
            if (ws.buf.size() < hi - lo) ws.buf.resize(hi - lo);
            if (ReadChunk(proc, oc.base + lo, ws.buf.data(), hi - lo, ws.gaps) > 0)
            {
                const uint8_t* cur = ws.buf.data();
                for (size_t k = 0; k < oc.count; k++)
                {
                    size_t off = offs[k];
                    if (HitsGap(ws.gaps, gi, off - lo, off - lo + vs)) continue;
                    if (match(c, cur + (off - lo), vals + k * vs)) ws.offs.push_back((uint32_t)off);
                }
                BuildChunk(ch, ws, cur, lo, vs, step, false, store);
            }
        }
        m_done += oc.span;
    });

    if (m_cancel)
    {
        err = "Scan cancelled";
        return nullptr;
    }
    if (!store.Seal(err)) return nullptr;
    Finalize(*st);
    st->valid = true;
    return st;
}

namespace
{
// An "All" state from its parts: empty parts dropped, results counted.
std::unique_ptr<ScanState> Combine(std::vector<std::unique_ptr<ScanState>> parts, uint64_t scanNumber, bool snapshot)
{
    auto st = std::make_unique<ScanState>();
    st->all = true;
    st->valid = true;
    st->scanNumber = scanNumber;
    st->snapshot = snapshot;
    for (auto& p : parts)
        if (p && p->total)
        {
            st->total += p->total;
            st->parts.push_back(std::move(p));
        }
    // Something has to describe the state as a whole (results views fall back to these).
    if (!st->parts.empty())
    {
        st->type = st->parts[0]->type;
        st->valueSize = st->parts[0]->valueSize;
        st->step = st->parts[0]->step;
    }
    return st;
}
} // namespace

void Scanner::RunFirst(const Process* proc, ScanOptions o)
{
    const auto t0 = std::chrono::steady_clock::now();
    std::string err;
    std::unique_ptr<ScanState> st;
    if (!o.allTypes) st = FirstPass(proc, o, err);
    else
    {
        // One pass per type; a type the value isn't valid for (1.5 for the integers) is skipped.
        std::vector<std::unique_ptr<ScanState>> parts;
        m_passes = (int)std::size(kAllScanTypes);
        for (int k = 0; k < (int)std::size(kAllScanTypes) && !m_cancel; k++)
        {
            m_pass = k;
            ScanOptions po = o;
            po.type = kAllScanTypes[k];
            // A narrow type is aligned to its own size at most: a 2-byte value can sit at any even address.
            po.alignment = std::min<int>(o.alignment, (int)ValueTypeSize(po.type));
            std::string perr;
            Ctx probe;
            if (!BuildCtx(po, probe, perr)) continue;
            auto part = FirstPass(proc, po, perr);
            if (!part)
            {
                if (m_cancel) break;
                err = perr;
                parts.clear();
                break;
            }
            parts.push_back(std::move(part));
        }
        if (m_cancel) err = "Scan cancelled";
        if (err.empty()) st = Combine(std::move(parts), 1, o.compare == ScanCompare::Unknown);
    }
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    if (!st) Finish(nullptr, 0, err.empty() ? "Scan failed" : err);
    else Finish(std::move(st), ms, {});
}

void Scanner::RunNext(const Process* proc, ScanOptions o)
{
    const auto t0 = std::chrono::steady_clock::now();
    const ScanState& old = m_state; // read-only while busy
    std::string err;
    std::unique_ptr<ScanState> st;
    if (!old.all) st = NextPass(proc, old, o, err);
    else
    {
        std::vector<std::unique_ptr<ScanState>> parts;
        m_passes = std::max<int>(1, (int)old.parts.size());
        for (int k = 0; k < (int)old.parts.size() && !m_cancel; k++)
        {
            m_pass = k;
            const ScanState& op = *old.parts[k];
            ScanOptions po = o;
            po.type = op.type;
            std::string perr;
            Ctx probe;
            if (!BuildCtx(po, probe, perr)) continue; // can't hold that value: no results of this type left
            auto part = NextPass(proc, op, po, perr);
            if (!part)
            {
                if (m_cancel) break;
                err = perr;
                parts.clear();
                break;
            }
            parts.push_back(std::move(part));
        }
        if (m_cancel) err = "Scan cancelled";
        if (err.empty()) st = Combine(std::move(parts), old.scanNumber + 1, false);
    }
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    if (!st) Finish(nullptr, 0, err.empty() ? "Scan failed" : err);
    else Finish(std::move(st), ms, {});
}
