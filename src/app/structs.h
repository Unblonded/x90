#pragma once
// Structure dissector: lay a block of target memory out as typed fields, guess the types, follow
// pointers, compare instances, and export the result as a C struct.
#include "core/target.h"

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

enum class FieldKind : uint8_t
{
    Hex8, Hex16, Hex32, Hex64,
    Int8, Int16, Int32, Int64,
    UInt8, UInt16, UInt32, UInt64,
    Float, Double, Pointer, Ascii, Utf16,
    Count
};

const char* FieldKindName(FieldKind k);
const char* FieldKindCType(FieldKind k); // C type for export ("int32_t", "float", ...)
// Size of a field: fixed types, or `len` for strings; pointers depend on the target's bitness.
uint32_t FieldSize(FieldKind k, uint32_t len, bool is64);

struct StructField
{
    uint32_t offset = 0;
    FieldKind kind = FieldKind::Hex8;
    uint32_t len = 0;    // characters for Ascii / Utf16
    std::string name;    // empty = unnamed (shown and exported as field_<offset>)
    bool user = false;   // type set by hand; re-guessing keeps it
};

constexpr size_t kMaxStructInstances = 8;

// Which fields the view lists when several instances are compared.
enum class StructFilter : uint8_t
{
    All,
    Differ,       // not the same in every instance
    SplitGroups,  // the same within group A and within group B, but A != B (team, is-player, ...)
    Same,         // the same in every instance
};

struct StructDef
{
    int id = 0;
    std::string name = "Struct";
    uint32_t size = 0x100;
    std::vector<std::string> instances{ "" };  // address expressions, one column each (kMaxStructInstances)
    std::vector<uint8_t> groups{ 0 };          // per instance: 0 = group A, 1 = group B
    std::vector<StructField> fields;           // sorted by offset, non-overlapping, cover [0, size)
    // Pointer fields expanded in the view, keyed by path ("10" or "10/28" for nested), each with the
    // layout guessed for its target when it was opened.
    std::map<std::string, std::vector<StructField>> expanded;
    // Live state, not saved.
    std::vector<std::vector<uint8_t>> last;   // previous bytes per instance
    std::vector<std::vector<float>> changedAt; // per instance, per byte: time it last changed
    StructFilter filter = StructFilter::All;
    bool hexInts = false;                      // show integer fields in hex
    int differCount = 0, splitCount = 0;       // top-level fields, from the last frame
    bool guessed = false;                      // fields guessed for the current address yet
    std::string guessedFor;                    // instance 0 expression the guess was made from
    std::set<std::string> openRuns;            // runs of identical filler fields the user expanded (by path key)
};

// One value-search hit: `path` is the pointer path it was reached through ("" = the struct itself,
// "20" = the object the pointer at +20 points to, "20/8" = one level further), `offset` is within that.
struct StructHit
{
    std::string path;
    uint32_t offset = 0;
    FieldKind kind = FieldKind::Hex8;
    uint32_t len = 0; // bytes matched
};

// What a value search looks for. Built from the text in the search box.
enum class FindMode : uint8_t { Auto, Number, Text, Bytes };
struct FindQuery
{
    bool ok = false;
    bool number = false, text = false, bytes = false;
    // Number
    bool integral = false;
    int64_t iv = 0;
    double dv = 0, tol = 0;
    // Text (lower-cased) / byte pattern (mask 0 = wildcard)
    std::string str;
    std::vector<uint8_t> pat, mask;
};
FindQuery ParseFindQuery(const std::string& text, FindMode mode);
// Hits for the query in `size` bytes (offsets relative to mem), at most one per offset.
std::vector<StructHit> FindInBytes(const uint8_t* mem, uint32_t size, const FindQuery& q, bool is64);

// Guesses a layout for `size` bytes at `mem` (read from `base`), keeping the `keep` fields the user
// typed by hand. Pointers are checked against the target's committed, readable memory.
std::vector<StructField> GuessLayout(const Process& proc, uint64_t base, const uint8_t* mem, uint32_t size,
                                     const std::vector<StructField>& keep);

// How one field compares across instances. `values[i]` = its bytes in instance i (nullptr when that
// instance can't be read, which is then left out).
struct FieldCompare
{
    bool allSame = true;
    bool splitsGroups = false; // A and B both present, each internally the same, A != B
};
FieldCompare CompareField(const std::vector<const uint8_t*>& values, const std::vector<uint8_t>& groups, uint32_t size);
bool FieldShown(StructFilter filter, const FieldCompare& c);

// MSVC RTTI class name of the object at `obj` ("Player", "game::Weapon"), or "" if it has none.
std::string RttiClassName(const Process& proc, uint64_t obj);

// Value of a field as text. `mem` points at the field's bytes (FieldSize of them).
std::string FormatField(const Process& proc, const StructField& f, const uint8_t* mem, bool is64);

// Packed C struct for the layout, offsets in comments.
std::string ExportStruct(const StructDef& s, bool is64);

// structs.txt
void SaveStructs(const std::vector<StructDef>& defs, const wchar_t* path);
std::vector<StructDef> LoadStructs(const wchar_t* path);
