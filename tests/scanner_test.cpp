// Scanner edge cases, checked by scanning this process's own memory:
//   - a value that straddles two adjacent regions (protection change in one allocation)
//   - fast scan with an alignment that is not a power of two, past the first 1 MB chunk
//   - UInt64 "between" with a reversed range near 2^64 (no rounding through double)
//   - case-insensitive UTF-16: non-ASCII folds (É/é), unrelated units don't (Ł vs š)
// Build and run: .\tests\build_scanner_test.ps1
#include "scan/scanner.h"
#include "code/bpexpr.h"

#include <windows.h>
#include <cstdio>
#include <cstring>
#include <string>

static int g_fail = 0, g_pass = 0;
#define CHECK(cond, ...)                                              \
    do {                                                              \
        if (cond) g_pass++;                                           \
        else { g_fail++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } \
    } while (0)

static bool Run(Scanner& s, const Process& p, const ScanOptions& o, bool first)
{
    std::string err;
    if (!s.Start(p, o, first, err)) { printf("start: %s\n", err.c_str()); return false; }
    while (s.Busy()) { s.Update(); Sleep(5); }
    s.Update();
    if (!s.LastError().empty()) { printf("scan: %s\n", s.LastError().c_str()); return false; }
    return true;
}

static bool Has(const Scanner& s, uint64_t a)
{
    const ScanState& st = s.State();
    for (size_t i = 0; i < st.Count(); i++)
        if (st.Address(i) == a) return true;
    return false;
}

static ScanOptions Around(uint8_t* mem, size_t len)
{
    ScanOptions o;
    o.startAddress = (uint64_t)mem;
    o.endAddress = (uint64_t)mem + len;
    o.requireWritable = false;
    return o;
}

int main()
{
    Process p;
    std::string err;
    if (!p.Open(GetCurrentProcessId(), err)) { printf("open self: %s\n", err.c_str()); return 2; }
    Scanner s;
    s.SetUseTempFile(false);

    // 1. Straddling value: two pages, the second with another protection = two regions.
    {
        uint8_t* mem = (uint8_t*)VirtualAlloc(nullptr, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        const int32_t v = 0x5A17C0DE;
        memcpy(mem + 0x1000 - 2, &v, 4);
        DWORD old;
        VirtualProtect(mem + 0x1000, 0x1000, PAGE_EXECUTE_READWRITE, &old);
        MEMORY_BASIC_INFORMATION mbi{};
        VirtualQuery(mem, &mbi, sizeof(mbi));
        CHECK(mbi.RegionSize == 0x1000, "setup: expected the allocation split into two regions");
        ScanOptions o = Around(mem, 0x2000);
        o.type = ValueType::Int32;
        o.value1 = std::to_string(v);
        o.fastScan = false;
        if (Run(s, p, o, true)) CHECK(Has(s, (uint64_t)(mem + 0x1000 - 2)), "straddling value not found");
        // And a Next Scan keeps it.
        if (Run(s, p, o, false)) CHECK(Has(s, (uint64_t)(mem + 0x1000 - 2)), "straddling value lost on next scan");
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    // 2. Alignment 3 and 12 past the first 1 MB chunk.
    for (int align : { 3, 12 })
    {
        const size_t len = 4 << 20;
        uint8_t* mem = (uint8_t*)VirtualAlloc(nullptr, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        const int32_t v = 0x3C0FFEE3 + align;
        // Start the scan at a non-aligned address so the first base is rounded too.
        const uint64_t start = (uint64_t)mem + 1;
        const uint64_t aligned[] = { 0x100000, 0x100000 * 2 + 7, 0x100000 * 3 + 123 };
        std::vector<uint64_t> want;
        for (uint64_t off : aligned)
        {
            uint64_t a = ((uint64_t)mem + off + align - 1) / align * align;
            memcpy((void*)a, &v, 4);
            want.push_back(a);
        }
        // One misaligned copy that must not be reported.
        uint64_t bad = want[1] + 0x101; // 257: not a multiple of 3 or 12, and clear of want[1]
        memcpy((void*)bad, &v, 4);
        ScanOptions o = Around(mem, len);
        o.startAddress = start;
        o.type = ValueType::Int32;
        o.value1 = std::to_string(v);
        o.fastScan = true;
        o.alignment = align;
        if (Run(s, p, o, true))
        {
            for (uint64_t a : want)
                CHECK(Has(s, a), "align %d: aligned value at mem+%llx not found (%zu results)", align,
                      a - (uint64_t)mem, s.State().Count());
            if (getenv("SCANNER_TEST_VERBOSE"))
                for (size_t i = 0; i < s.State().Count(); i++)
                    printf("  result mem+%llx\n", s.State().Address(i) - (uint64_t)mem);
            CHECK(!Has(s, bad), "align %d: misaligned value reported", align);
            for (size_t i = 0; i < s.State().Count(); i++)
                CHECK(s.State().Address(i) % align == 0, "align %d: result %llx misaligned", align, s.State().Address(i));
        }
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    // 3. UInt64 between, range given high-to-low, values above 2^53.
    {
        uint8_t* mem = (uint8_t*)VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        const uint64_t top = 0xFFFFFFFFFFFFFFFFull, inside = 0xFFFFFFFFFFFFFFF0ull, below = 0xFFFFFFFFFFFFF000ull;
        memcpy(mem + 0x10, &top, 8);
        memcpy(mem + 0x20, &inside, 8);
        memcpy(mem + 0x30, &below, 8);
        ScanOptions o = Around(mem, 0x1000);
        o.type = ValueType::UInt64;
        o.compare = ScanCompare::Between;
        o.value1 = "18446744073709551615"; // 2^64-1
        o.value2 = "18446744073709551600"; // 2^64-16  (reversed: high first)
        o.alignment = 8;
        if (Run(s, p, o, true))
        {
            CHECK(Has(s, (uint64_t)(mem + 0x10)), "between: 2^64-1 not found");
            CHECK(Has(s, (uint64_t)(mem + 0x20)), "between: 2^64-16 not found");
            CHECK(!Has(s, (uint64_t)(mem + 0x30)), "between: value below the range reported");
        }
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    // 4. Case-insensitive UTF-16.
    {
        uint8_t* mem = (uint8_t*)VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        const wchar_t* ecole = L"\x00C9""COLE-x90";   // ÉCOLE-x90
        const wchar_t* lslash = L"\x0141""ODZ-x90";   // ŁODZ-x90
        wcscpy((wchar_t*)(mem + 0x100), ecole);
        wcscpy((wchar_t*)(mem + 0x200), lslash);
        ScanOptions o = Around(mem, 0x1000);
        o.type = ValueType::WString;
        o.caseSensitive = false;
        o.fastScan = false;
        o.value1 = "\xC3\xA9" "cole-X90"; // "école-X90" in UTF-8
        if (Run(s, p, o, true)) CHECK(Has(s, (uint64_t)(mem + 0x100)), "utf16 ci: ÉCOLE not matched by école");
        o.value1 = "\xC5\xA1" "odz-x90"; // "šodz-x90": U+0161, low byte 0x61 = tolower(0x41)
        if (Run(s, p, o, true)) CHECK(!Has(s, (uint64_t)(mem + 0x200)), "utf16 ci: Ł matched š");
        o.value1 = "\xC5\x82" "odz-X90"; // "łodz-X90" (lower Ł)
        if (Run(s, p, o, true)) CHECK(Has(s, (uint64_t)(mem + 0x200)), "utf16 ci: ŁODZ not matched by łodz");
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    // 5. "All" scan: one value stored as an int, a float and a double is found as each type; a
    // Next Scan with a value only a float can hold drops the integers.
    {
        uint8_t* mem = (uint8_t*)VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        const int32_t i = 1234567;
        const float f = 1234567.0f;
        const double d = 1234567.0;
        memcpy(mem + 0x100, &i, 4);
        memcpy(mem + 0x200, &f, 4);
        memcpy(mem + 0x300, &d, 8);
        ScanOptions o = Around(mem, 0x1000);
        o.allTypes = true;
        o.value1 = "1234567";
        auto typeOf = [&](uint64_t a) {
            const ScanState& st = s.State();
            for (size_t k = 0; k < st.Count(); k++)
                if (st.Address(k) == a) return st.TypeAt(k);
            return ValueType::Count;
        };
        if (Run(s, p, o, true))
        {
            CHECK(s.State().all, "all: state isn't marked as an All scan");
            CHECK(typeOf((uint64_t)(mem + 0x100)) == ValueType::Int32, "all: the int wasn't found as Int32");
            CHECK(typeOf((uint64_t)(mem + 0x200)) == ValueType::Float, "all: the float wasn't found as Float");
            CHECK(typeOf((uint64_t)(mem + 0x300)) == ValueType::Double, "all: the double wasn't found as Double");
        }
        const float f2 = 1234567.5f;
        memcpy(mem + 0x200, &f2, 4);
        o.value1 = "1234567.5";
        if (Run(s, p, o, false))
        {
            CHECK(s.State().Count() == 1, "all next: %zu results, expected just the float", s.State().Count());
            CHECK(typeOf((uint64_t)(mem + 0x200)) == ValueType::Float, "all next: the float is gone");
        }
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    // 6. Custom types: big-endian, XOR'd, and scaled values are found by their shown value.
    {
        CustomType& be = CustomTypeDef(ValueType::Custom1);
        be = CustomType{};
        be.used = true;
        be.name = "BE";
        be.bigEndian = true;
        CustomType& xr = CustomTypeDef(ValueType::Custom2);
        xr = CustomType{};
        xr.used = true;
        xr.name = "XOR";
        xr.xorKey = 0x5A5A5A5A;
        CustomType& sc = CustomTypeDef(ValueType::Custom3);
        sc = CustomType{};
        sc.used = true;
        sc.name = "Scaled";
        sc.scale = 0.01;
        uint8_t* mem = (uint8_t*)VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        const uint8_t beBytes[4] = { 0x00, 0x12, 0xD6, 0x87 }; // 1234567 big-endian
        memcpy(mem + 0x100, beBytes, 4);
        const uint32_t x = 1234567u ^ 0x5A5A5A5Au;
        memcpy(mem + 0x200, &x, 4);
        const int32_t raw = 1050; // shown 10.5
        memcpy(mem + 0x300, &raw, 4);
        ScanOptions o = Around(mem, 0x1000);
        o.type = ValueType::Custom1;
        o.value1 = "1234567";
        if (Run(s, p, o, true)) CHECK(Has(s, (uint64_t)(mem + 0x100)), "custom: big-endian value not found");
        o.type = ValueType::Custom2;
        if (Run(s, p, o, true)) CHECK(Has(s, (uint64_t)(mem + 0x200)), "custom: XOR'd value not found");
        o.type = ValueType::Custom3;
        o.value1 = "10.5";
        if (Run(s, p, o, true)) CHECK(Has(s, (uint64_t)(mem + 0x300)), "custom: scaled value not found");
        o.compare = ScanCompare::Between;
        o.value1 = "11";
        o.value2 = "10"; // reversed
        if (Run(s, p, o, true)) CHECK(Has(s, (uint64_t)(mem + 0x300)), "custom: scaled between not found");
        // Writing goes the other way: 12.34 is stored as 1234.
        const ParsedValue w = ParseValue(ValueType::Custom3, "12.34", false);
        int32_t stored = 0;
        if (w.ok) memcpy(&stored, w.bytes.data(), 4);
        CHECK(w.ok && stored == 1234, "custom: 12.34 encoded as %d", stored);
        CHECK(FormatValue(ValueType::Custom1, beBytes, 4, false) == "1234567", "custom: BE formats as %s",
              FormatValue(ValueType::Custom1, beBytes, 4, false).c_str());
        // A definition survives its settings line.
        CustomType back;
        CHECK(CustomTypeFromLine(CustomTypeToLine(xr), back) && back.xorKey == xr.xorKey && back.name == "XOR",
              "custom: line round trip");
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    // 7. Breakpoint conditions: registers, typed reads, floats, precedence, names, errors.
    {
        TraceRegs r;
        r.is64 = true;
        r.gp[0] = 5;            // rax
        r.gp[1] = 0x1234;       // rcx
        r.gp[3] = 0;            // rbx -> the buffer below
        r.ip = 0x7000;
        static uint8_t mem[64] = {};
        const float hp = 42.5f;
        memcpy(mem + 0x30, &hp, 4);
        const uint32_t gold = 1000;
        memcpy(mem + 0x10, &gold, 4);
        const uint64_t ptr = (uint64_t)(mem + 0x10);
        memcpy(mem + 0x20, &ptr, 8);
        r.gp[3] = (uint64_t)mem;
        BpExpr::Reader read = [](uint64_t a, void* out, size_t n) { memcpy(out, (const void*)a, n); return true; };
        BpExpr::Resolver names = [](const std::string& n, uint64_t& out) {
            if (n == "game.exe") { out = 0x400000; return true; }
            if (n == "kernel32!Sleep") { out = 0x77000010; return true; }
            return false;
        };
        auto eval = [&](const char* text, bool& ok, std::string* err = nullptr) {
            BpExpr e;
            std::string error;
            ok = e.Parse(text, true, names, error);
            if (err) *err = error;
            BpValue v;
            if (ok) ok = e.Eval(r, read, v);
            return v;
        };
        bool ok;
        CHECK(eval("rax == 5", ok).Truthy() && ok, "bpexpr: rax == 5");
        CHECK(!eval("rax == #6", ok).Truthy() && ok, "bpexpr: rax == #6 is false");
        CHECK(eval("ecx == 1234", ok).i == 1 && ok, "bpexpr: hex default (ecx == 1234)");
        CHECK(eval("cl == 34 && ch_x == 0", ok).i == 0 && !ok, "bpexpr: an unknown name fails to parse");
        CHECK(eval("cl == 34", ok).i == 1 && ok, "bpexpr: 8-bit register");
        CHECK(eval("1 + 2 * 3", ok).i == 7, "bpexpr: precedence");
        CHECK(eval("(1 + 2) * 3", ok).i == 9, "bpexpr: parentheses");
        CHECK(eval("float[rbx+30] < #50", ok).i == 1 && ok, "bpexpr: float read compare");
        CHECK(eval("float[rbx+30] > 42.4 && float[rbx+30] < #42.6", ok).i == 1 && ok, "bpexpr: float literals");
        CHECK(eval("dword[rbx+10] == #1000", ok).i == 1 && ok, "bpexpr: dword read");
        CHECK(eval("dword[[rbx+20]] == #1000", ok).i == 1 && ok, "bpexpr: pointer then dword");
        CHECK(eval("game.exe+10", ok).i == 0x400010 && ok, "bpexpr: module name");
        CHECK(eval("rip == kernel32!Sleep - 0x76FF9010", ok).i == 1 && ok, "bpexpr: module!symbol");
        CHECK(eval("!(rax != 5) || 0", ok).i == 1, "bpexpr: not / or");
        CHECK(eval("-1 < 0", ok).i == 1, "bpexpr: signed compare");
        CHECK(eval("rax << 4 | 1", ok).i == 0x51, "bpexpr: shift and or");
        std::string err;
        eval("rax ==", ok, &err);
        CHECK(!ok && !err.empty(), "bpexpr: incomplete expression is an error");
        eval("[rax", ok, &err);
        CHECK(!ok && err.find("[") != std::string::npos, "bpexpr: unclosed bracket names the bracket");
        BpExpr empty;
        CHECK(empty.Parse("   ", true, names, err) && empty.Empty(), "bpexpr: blank is no condition");
        BpExpr bad;
        bad.Parse("dword[0]", true, names, err);
        BpValue v;
        BpExpr::Reader fail = [](uint64_t, void*, size_t) { return false; };
        CHECK(!bad.Eval(r, fail, v), "bpexpr: unreadable memory makes evaluation fail");
    }

    printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
