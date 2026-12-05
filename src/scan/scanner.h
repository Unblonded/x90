#pragma once
#include "core/target.h"
#include "core/values.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

enum class ScanCompare : int
{
    Exact, NotEqual, Greater, Less, Between, Unknown,
    Changed, Unchanged, Increased, Decreased, IncreasedBy, DecreasedBy,
    Count
};

const char* ScanCompareName(ScanCompare c);
bool CompareNeedsValue(ScanCompare c);
bool CompareNeedsTwoValues(ScanCompare c);
bool CompareNeedsPrevious(ScanCompare c);

struct ScanOptions
{
    ValueType type = ValueType::Int32;
    bool allTypes = false;      // "All": byte, 2, 4 and 8 byte ints, float and double at once (type unused)
    ScanCompare compare = ScanCompare::Exact;
    std::string value1;
    std::string value2;
    bool hexInput = false;
    bool caseSensitive = true;

    bool fastScan = true;       // only check addresses aligned to `alignment`
    int alignment = 4;
    bool requireWritable = true;
    bool includeExecutable = true;
    bool includeImage = true;
    bool includePrivate = true;
    bool includeMapped = false;
    uint64_t startAddress = 0;
    uint64_t endAddress = 0x00007FFFFFFFFFFFull;
};

// Append-only blob holding a scan's result arrays. By default it is a temporary file (deleted by the
// OS when closed) mapped read-only once the scan finishes: the bytes live in the file cache, which
// Windows can drop or write out under pressure, instead of the app's private heap. Without a file it
// is a reserved address range committed as it grows.
class ResultStore
{
public:
    ResultStore() = default;
    ResultStore(const ResultStore&) = delete;
    ResultStore& operator=(const ResultStore&) = delete;
    ~ResultStore();

    // `maxBytes` bounds the total only in memory mode (address space to reserve).
    bool Open(bool useFile, uint64_t maxBytes, std::string& error);
    // Thread-safe. Returns the 16-byte aligned offset of the copy, or kFail.
    uint64_t Put(const void* data, size_t n);
    // Call after the last Put; Data() is valid afterwards.
    bool Seal(std::string& error);

    const uint8_t* Data() const { return m_view; }
    uint64_t Size() const { return m_size.load(); }
    bool OnDisk() const { return m_file != INVALID_HANDLE_VALUE; }
    bool Failed() const { return m_failed.load(); }

    static constexpr uint64_t kFail = ~0ull;

private:
    HANDLE m_file = INVALID_HANDLE_VALUE;
    HANDLE m_map = nullptr;
    uint8_t* m_view = nullptr;   // file: read-only view after Seal; memory: the reserved range
    uint64_t m_reserve = 0;
    std::atomic<uint64_t> m_size{ 0 };
    std::atomic<bool> m_failed{ false };
};

// Results for one chunk (at most 1 MB) of target memory, stored whichever way is smaller:
//  - dense:  a copy of the chunk's bytes plus one bit per candidate slot (offset / step). Used when
//            most slots match, e.g. "unknown initial value" or a broad first scan. The copy doubles
//            as every result's previous value, so a hit costs a single bit.
//  - sparse: the matching offsets (4 bytes each) and their values.
// The arrays themselves sit in the scan's ResultStore at `at`:
//  dense:  mem[memLen] (padded to 8) | bits[words] (uint64) | rank[(words + 7) / 8] (uint32)
//  sparse: offs[count] (uint32) | vals[count * valueSize]
struct ResultChunk
{
    uint64_t base = 0;      // address of offset 0
    uint64_t first = 0;     // index of this chunk's first result across the whole scan
    uint64_t at = 0;        // offset of the arrays in the store
    uint32_t span = 0;      // candidate offsets are [0, span)
    uint32_t memLen = 0;    // bytes readable from base for values (span + value size - 1, clipped)
    uint32_t count = 0;     // results in this chunk
    uint32_t words = 0;     // dense: bitset words
    bool dense = false;
};

// The number types an "All" scan looks for.
inline constexpr ValueType kAllScanTypes[] = { ValueType::UInt8, ValueType::Int16, ValueType::Int32,
                                               ValueType::Int64, ValueType::Float, ValueType::Double };

struct ScanState
{
    bool valid = false;
    // An "All" scan: one part per number type that can still match, each a complete scan of its own;
    // results run through the parts in order. The fields below describe a single-type scan only.
    bool all = false;
    std::vector<std::unique_ptr<ScanState>> parts;
    bool snapshot = false;   // "unknown initial value": every readable slot is a candidate
    ValueType type = ValueType::Int32;
    size_t valueSize = 4;
    size_t step = 4;
    std::vector<ResultChunk> chunks; // ascending addresses, empty chunks dropped
    std::unique_ptr<ResultStore> store;
    uint64_t total = 0;
    uint64_t scanNumber = 0;

    size_t Count() const { return (size_t)total; }
    // Result i: its address and the value recorded when it was scanned (SizeAt(i) bytes).
    bool At(size_t i, uint64_t& address, const uint8_t** previous = nullptr) const;
    uint64_t Address(size_t i) const { uint64_t a = 0; At(i, a); return a; }
    // Result i's type and size: the scan's own, or in an "All" scan its part's.
    ValueType TypeAt(size_t i) const { const ScanState* p = PartOf(i); return p ? p->type : type; }
    size_t SizeAt(size_t i) const { const ScanState* p = PartOf(i); return p ? p->valueSize : valueSize; }
    // The part holding result i (i made relative to it); null for a single-type scan.
    const ScanState* PartOf(size_t& i) const;
    // Bytes the results hold in RAM (the index, plus the arrays when not in a temp file).
    size_t MemoryBytes() const;
    // Bytes of the arrays kept in the temp file.
    size_t DiskBytes() const;
    size_t StoredBytes() const { return store ? (size_t)store->Size() : 0; }

    const uint8_t* Mem(const ResultChunk& c) const { return store->Data() + c.at; }
    const uint64_t* Bits(const ResultChunk& c) const
    {
        return (const uint64_t*)(store->Data() + c.at + ((c.memLen + 7ull) & ~7ull));
    }
    const uint32_t* Rank(const ResultChunk& c) const { return (const uint32_t*)(Bits(c) + c.words); }
    const uint32_t* Offs(const ResultChunk& c) const { return (const uint32_t*)(store->Data() + c.at); }
    const uint8_t* Vals(const ResultChunk& c) const { return store->Data() + c.at + (size_t)c.count * 4; }
};

class Scanner
{
public:
    ~Scanner();

    // Starts an asynchronous scan. `first` = new scan, otherwise filters the current results.
    bool Start(const Process& proc, const ScanOptions& opts, bool first, std::string& error);
    void Cancel();
    // Must be called once per frame from the UI thread: commits finished scans.
    void Update();
    void Reset();
    bool Undo();
    bool CanUndo() const { return m_undo && m_undo->valid; }
    // Keeping the previous results for Undo can double the memory held after a scan.
    bool KeepUndo() const { return m_keepUndo; }
    void SetKeepUndo(bool on) { m_keepUndo = on; if (!on && !m_busy) m_undo.reset(); }
    size_t MemoryBytes() const { return m_state.MemoryBytes() + (m_undo ? m_undo->MemoryBytes() : 0); }
    size_t DiskBytes() const { return m_state.DiskBytes() + (m_undo ? m_undo->DiskBytes() : 0); }
    // Keep result arrays in a temp file instead of RAM (applies from the next scan).
    bool UseTempFile() const { return m_useTempFile; }
    void SetUseTempFile(bool on) { m_useTempFile = on; }

    bool Busy() const { return m_busy; }
    float Progress() const;
    double LastDurationMs() const { return m_lastMs; }
    const std::string& LastError() const { return m_lastError; }

    const ScanState& State() const { return m_state; }
    bool HasResults() const { return m_state.valid; }

private:
    void RunFirst(const Process* proc, ScanOptions opts);
    void RunNext(const Process* proc, ScanOptions opts);
    // One scan of one type: a new state, or null (and `err`) when it failed or was cancelled.
    std::unique_ptr<ScanState> FirstPass(const Process* proc, const ScanOptions& o, std::string& err);
    std::unique_ptr<ScanState> NextPass(const Process* proc, const ScanState& old, const ScanOptions& o, std::string& err);
    void Finish(std::unique_ptr<ScanState> st, double ms, const std::string& err);

    ScanState m_state;
    std::unique_ptr<ScanState> m_undo;
    std::unique_ptr<ScanState> m_pending;
    std::mutex m_pendingMutex;
    bool m_pendingReady = false;
    std::string m_pendingError;
    double m_pendingMs = 0;

    std::thread m_thread;
    std::atomic<bool> m_busy{ false };
    std::atomic<bool> m_cancel{ false };
    std::atomic<uint64_t> m_done{ 0 };
    std::atomic<uint64_t> m_total{ 1 };
    std::atomic<int> m_pass{ 0 }, m_passes{ 1 }; // "All" scans run one pass per type
    double m_lastMs = 0;
    std::string m_lastError;
    bool m_keepUndo = true;
    bool m_useTempFile = true;
};
