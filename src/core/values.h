#pragma once
#include <cstdint>
#include <string>
#include <vector>

enum class ValueType : int
{
    Int8, UInt8, Int16, UInt16, Int32, UInt32, Int64, UInt64,
    Float, Double, String, WString, ByteArray,
    Custom1, Custom2, Custom3, Custom4, Custom5, Custom6, Custom7, Custom8, // the user's own (Settings > Types)
    Count
};

const char* ValueTypeName(ValueType t);
bool IsNumeric(ValueType t);
bool IsFloat(ValueType t);   // shown with decimals (floats, and custom types that scale)
size_t ValueTypeSize(ValueType t); // 0 for variable-length types
// Whether a type belongs in type lists: everything but the custom slots nobody has defined.
bool IsTypeListed(ValueType t);

// A custom type: a number stored differently from the plain types, e.g. big-endian, XOR'd with a key,
// or scaled (stored 1050, shown 10.5). Shown value = decode(bytes) * scale + offset. Up to eight, kept
// in the settings and written into the cheat tables that use them.
struct CustomType
{
    bool used = false;
    std::string name;            // also its name in tables ("type = Health x100")
    ValueType base = ValueType::Int32; // how the decoded bytes are read (a plain number type)
    bool bigEndian = false;
    uint64_t xorKey = 0;         // XOR'd over the stored bytes (little-endian, the base type's width)
    double scale = 1.0, offset = 0.0;
};
constexpr int kCustomTypeSlots = 8;
bool IsCustom(ValueType t);
CustomType& CustomTypeDef(ValueType t);  // t must be a custom slot
ValueType CustomSlot(int i);             // 0..7
// Finds a defined custom type by name (case-insensitive); ValueType::Count when there is none.
ValueType CustomTypeByName(const std::string& name);
// Settings / table line: "name|base|bigEndian|xorHex|scale|offset"; false if it doesn't parse.
std::string CustomTypeToLine(const CustomType& c);
bool CustomTypeFromLine(const std::string& line, CustomType& c);

// A parsed scan/write value. For numeric types `bytes` holds the native
// representation. For strings and AOBs it holds the pattern and `mask`
// marks which bytes must match (0 = wildcard).
struct ParsedValue
{
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> mask;
    double floatTolerance = 0.0;
    bool ok = false;
};

ParsedValue ParseValue(ValueType t, const std::string& text, bool hexInput);
std::string FormatValue(ValueType t, const uint8_t* data, size_t size, bool hex);

// A named value ("1" = On) of an address-list or cheat-table entry: the list shows the name and offers
// the names to pick from. Numeric types only.
struct NamedValue
{
    std::string value; // as typed: decimal, or 0x for hex
    std::string name;
};
ParsedValue ParseNamedValue(ValueType t, const std::string& value);
// The name whose value `data` holds, or null.
const NamedValue* MatchNamedValue(ValueType t, const std::vector<NamedValue>& names, const uint8_t* data, size_t size);

// Hex helpers
std::string ToHex(uint64_t v, int width = 0);
bool ParseHexU64(const std::string& s, uint64_t& out);
std::string BytesToHex(const uint8_t* data, size_t size);

// Read a numeric value as double (for increased/decreased comparisons).
double NumericAsDouble(ValueType t, const uint8_t* p);
