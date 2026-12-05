#include "core/values.h"
#include "core/strutil.h"

#include <windows.h>
#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>

const char* ValueTypeName(ValueType t)
{
    switch (t)
    {
    case ValueType::Int8: return "Int8";
    case ValueType::UInt8: return "Byte";
    case ValueType::Int16: return "Int16";
    case ValueType::UInt16: return "UInt16";
    case ValueType::Int32: return "Int32";
    case ValueType::UInt32: return "UInt32";
    case ValueType::Int64: return "Int64";
    case ValueType::UInt64: return "UInt64";
    case ValueType::Float: return "Float";
    case ValueType::Double: return "Double";
    case ValueType::String: return "String (ASCII)";
    case ValueType::WString: return "String (UTF-16)";
    case ValueType::ByteArray: return "Array of Bytes";
    default:
        if (IsCustom(t))
        {
            static const char* const unnamed[] = { "Custom 1", "Custom 2", "Custom 3", "Custom 4",
                                                   "Custom 5", "Custom 6", "Custom 7", "Custom 8" };
            const CustomType& c = CustomTypeDef(t);
            return c.used && !c.name.empty() ? c.name.c_str() : unnamed[(int)t - (int)ValueType::Custom1];
        }
        return "?";
    }
}

bool IsCustom(ValueType t) { return t >= ValueType::Custom1 && t <= ValueType::Custom8; }

CustomType& CustomTypeDef(ValueType t)
{
    static CustomType slots[kCustomTypeSlots];
    const int i = (int)t - (int)ValueType::Custom1;
    return slots[i >= 0 && i < kCustomTypeSlots ? i : 0];
}

ValueType CustomSlot(int i) { return (ValueType)((int)ValueType::Custom1 + i); }

bool IsTypeListed(ValueType t) { return !IsCustom(t) || CustomTypeDef(t).used; }

ValueType CustomTypeByName(const std::string& name)
{
    for (int i = 0; i < kCustomTypeSlots; i++)
    {
        const CustomType& c = CustomTypeDef(CustomSlot(i));
        if (c.used && _stricmp(c.name.c_str(), name.c_str()) == 0) return CustomSlot(i);
    }
    return ValueType::Count;
}

std::string CustomTypeToLine(const CustomType& c)
{
    char buf[160];
    snprintf(buf, sizeof(buf), "|%s|%d|%llX|%.17g|%.17g", ValueTypeName(c.base), c.bigEndian ? 1 : 0,
             (unsigned long long)c.xorKey, c.scale, c.offset);
    return c.name + buf;
}

bool CustomTypeFromLine(const std::string& line, CustomType& c)
{
    std::vector<std::string> f;
    std::stringstream ss(line);
    for (std::string part; std::getline(ss, part, '|');) f.push_back(Trim(part));
    if (f.size() < 6 || f[0].empty()) return false;
    CustomType n;
    n.name = f[0];
    bool found = false;
    for (int t = 0; t <= (int)ValueType::Double && !found; t++)
        if (_stricmp(ValueTypeName((ValueType)t), f[1].c_str()) == 0) n.base = (ValueType)t, found = true;
    if (!found) return false;
    n.bigEndian = f[2] == "1";
    if (!ParseHexU64(f[3], n.xorKey)) return false;
    char* end = nullptr;
    n.scale = strtod(f[4].c_str(), &end);
    if (*end || n.scale == 0 || !std::isfinite(n.scale)) return false;
    n.offset = strtod(f[5].c_str(), &end);
    if (*end || !std::isfinite(n.offset)) return false;
    n.used = true;
    c = n;
    return true;
}

namespace
{
// A custom type that only reorders / XORs the bytes keeps its base type's integer formatting.
bool CustomIsPlain(const CustomType& c) { return c.scale == 1.0 && c.offset == 0.0; }

// Stored bytes <-> the base type's own bytes (the XOR and byte order undone / applied).
void CustomUnmix(const CustomType& c, const uint8_t* in, uint8_t* out, size_t n)
{
    for (size_t i = 0; i < n; i++) out[i] = in[i] ^ (uint8_t)(i < 8 ? c.xorKey >> (8 * i) : 0);
    if (c.bigEndian) std::reverse(out, out + n);
}
void CustomMix(const CustomType& c, uint8_t* p, size_t n)
{
    if (c.bigEndian) std::reverse(p, p + n);
    for (size_t i = 0; i < n && i < 8; i++) p[i] ^= (uint8_t)(c.xorKey >> (8 * i));
}

// "1.5" means 1.5 give or take half its last typed digit: the tolerance a typed decimal implies.
double TypedTolerance(const std::string& text)
{
    const size_t ePos = text.find_first_of("eE");
    const std::string mant = text.substr(0, ePos);
    const size_t dot = mant.find('.');
    int decimals = dot == std::string::npos ? 0 : (int)(mant.size() - dot - 1);
    if (ePos != std::string::npos) decimals -= atoi(text.c_str() + ePos + 1);
    return 0.5 * std::pow(10.0, -decimals);
}
} // namespace

bool IsNumeric(ValueType t) { return t <= ValueType::Double || IsCustom(t); }
bool IsFloat(ValueType t)
{
    if (IsCustom(t))
    {
        const CustomType& c = CustomTypeDef(t);
        return !CustomIsPlain(c) || IsFloat(c.base);
    }
    return t == ValueType::Float || t == ValueType::Double;
}

size_t ValueTypeSize(ValueType t)
{
    switch (t)
    {
    case ValueType::Int8: case ValueType::UInt8: return 1;
    case ValueType::Int16: case ValueType::UInt16: return 2;
    case ValueType::Int32: case ValueType::UInt32: case ValueType::Float: return 4;
    case ValueType::Int64: case ValueType::UInt64: case ValueType::Double: return 8;
    default: return IsCustom(t) ? ValueTypeSize(CustomTypeDef(t).base) : 0;
    }
}

std::string ToHex(uint64_t v, int width)
{
    char buf[32];
    snprintf(buf, sizeof(buf), "%0*llX", width, (unsigned long long)v);
    return buf;
}

bool ParseHexU64(const std::string& in, uint64_t& out)
{
    std::string s = Trim(in);
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s = s.substr(2);
    if (s.empty() || s.size() > 16) return false;
    uint64_t v = 0;
    for (char c : s)
    {
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return false;
        v = (v << 4) | (uint64_t)d;
    }
    out = v;
    return true;
}

std::string BytesToHex(const uint8_t* data, size_t size)
{
    std::string r;
    r.reserve(size * 3);
    char buf[4];
    for (size_t i = 0; i < size; i++)
    {
        snprintf(buf, sizeof(buf), i + 1 < size ? "%02X " : "%02X", data[i]);
        r += buf;
    }
    return r;
}

template <typename T>
static void PutBytes(ParsedValue& pv, T v)
{
    pv.bytes.resize(sizeof(T));
    memcpy(pv.bytes.data(), &v, sizeof(T));
    pv.mask.assign(sizeof(T), 1);
    pv.ok = true;
}

// size: the value's width in bytes. A positive value must fit its unsigned range (so hex bit
// patterns like FF for an Int8 work) and a negative one its signed range; anything wider used to be
// truncated silently ("300" as a Byte scanned for 44).
static bool ParseInteger(const std::string& s, bool hex, bool isSigned, int size, uint64_t& out)
{
    if (s.empty()) return false;
    const char* p = s.c_str();
    char* end = nullptr;
    bool neg = false;
    if (*p == '-') { neg = true; p++; }
    int base = hex ? 16 : 10;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) { base = 16; p += 2; }
    if (*p == 0) return false;
    errno = 0;
    unsigned long long v = strtoull(p, &end, base);
    if (*end != 0 || errno == ERANGE) return false;
    const int bits = size * 8;
    if (neg)
    {
        if (!isSigned) return false;
        if (v > (1ull << (bits - 1))) return false; // below the signed minimum
        v = 0ull - v;
    }
    else if (bits < 64 && v > (1ull << bits) - 1)
        return false;
    out = v;
    return true;
}

ParsedValue ParseValue(ValueType t, const std::string& textIn, bool hexInput)
{
    ParsedValue pv;
    std::string text = (t == ValueType::String || t == ValueType::WString) ? textIn : Trim(textIn);

    switch (t)
    {
    case ValueType::Int8: case ValueType::UInt8:
    case ValueType::Int16: case ValueType::UInt16:
    case ValueType::Int32: case ValueType::UInt32:
    case ValueType::Int64: case ValueType::UInt64:
    {
        uint64_t v;
        bool sgn = t == ValueType::Int8 || t == ValueType::Int16 || t == ValueType::Int32 || t == ValueType::Int64;
        if (!ParseInteger(text, hexInput, sgn, (int)ValueTypeSize(t), v)) return pv;
        switch (ValueTypeSize(t))
        {
        case 1: PutBytes<uint8_t>(pv, (uint8_t)v); break;
        case 2: PutBytes<uint16_t>(pv, (uint16_t)v); break;
        case 4: PutBytes<uint32_t>(pv, (uint32_t)v); break;
        case 8: PutBytes<uint64_t>(pv, v); break;
        }
        return pv;
    }
    case ValueType::Float:
    case ValueType::Double:
    {
        if (text.empty()) return pv;
        char* end = nullptr;
        double d = strtod(text.c_str(), &end);
        if (*end != 0) return pv;
        // Tolerance follows the precision the user typed: "1.5" matches [1.45, 1.55).
        // With an exponent ("1.5e3", "1e-5") the last typed digit is worth 10^(exp - decimals).
        pv.floatTolerance = TypedTolerance(text);
        if (t == ValueType::Float) PutBytes<float>(pv, (float)d);
        else PutBytes<double>(pv, d);
        return pv;
    }
    case ValueType::String:
        if (text.empty()) return pv;
        pv.bytes.assign(text.begin(), text.end());
        pv.mask.assign(pv.bytes.size(), 1);
        pv.ok = true;
        return pv;
    case ValueType::WString:
    {
        if (text.empty()) return pv;
        int n = MultiByteToWideChar(CP_UTF8, 0, text.c_str(), (int)text.size(), nullptr, 0);
        std::wstring w(n, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, text.c_str(), (int)text.size(), w.data(), n);
        pv.bytes.resize(w.size() * 2);
        memcpy(pv.bytes.data(), w.data(), pv.bytes.size());
        pv.mask.assign(pv.bytes.size(), 1);
        pv.ok = true;
        return pv;
    }
    case ValueType::ByteArray:
    {
        std::istringstream ss(text);
        std::string tok;
        while (ss >> tok)
        {
            if (tok.find_first_not_of('?') == std::string::npos || tok == "**")
            {
                pv.bytes.push_back(0);
                pv.mask.push_back(0);
                continue;
            }
            if (tok.size() % 2 != 0) return ParsedValue{};
            for (size_t i = 0; i < tok.size(); i += 2)
            {
                uint64_t b;
                if (!ParseHexU64(tok.substr(i, 2), b)) return ParsedValue{};
                pv.bytes.push_back((uint8_t)b);
                pv.mask.push_back(1);
            }
        }
        pv.ok = !pv.bytes.empty();
        return pv;
    }
    default:
        break;
    }
    if (!IsCustom(t)) return pv;
    // A custom type: the base type's bytes for the stored number, then the byte order and XOR applied.
    const CustomType& c = CustomTypeDef(t);
    const size_t n = ValueTypeSize(c.base);
    if (CustomIsPlain(c)) pv = ParseValue(c.base, text, hexInput);
    else
    {
        if (text.empty()) return pv;
        char* end = nullptr;
        const double shown = strtod(text.c_str(), &end);
        if (*end != 0 || !std::isfinite(shown)) return pv;
        const double raw = (shown - c.offset) / c.scale;
        pv.floatTolerance = TypedTolerance(text);
        if (IsFloat(c.base))
        {
            if (c.base == ValueType::Float) PutBytes<float>(pv, (float)raw);
            else PutBytes<double>(pv, raw);
        }
        else
        {
            // The nearest whole number the base type can hold.
            const double r = std::round(raw);
            char num[64];
            snprintf(num, sizeof(num), "%.0f", r);
            ParsedValue iv = ParseValue(c.base, num, false);
            if (!iv.ok) return pv;
            pv.bytes = iv.bytes;
            pv.mask = iv.mask;
            pv.ok = true;
        }
    }
    if (pv.ok && pv.bytes.size() == n) CustomMix(c, pv.bytes.data(), n);
    return pv;
}

std::string FormatValue(ValueType t, const uint8_t* p, size_t size, bool hex)
{
    char buf[128];
    auto fmtInt = [&](long long sv, unsigned long long uv, int bytes, bool sgn) -> std::string {
        if (hex) snprintf(buf, sizeof(buf), "%0*llX", bytes * 2, uv);
        else if (sgn) snprintf(buf, sizeof(buf), "%lld", sv);
        else snprintf(buf, sizeof(buf), "%llu", uv);
        return buf;
    };
    size_t need = ValueTypeSize(t);
    if (need && size < need) return "??";

    switch (t)
    {
    case ValueType::Int8: { int8_t v; memcpy(&v, p, 1); return fmtInt(v, (uint8_t)v, 1, true); }
    case ValueType::UInt8: { uint8_t v; memcpy(&v, p, 1); return fmtInt(v, v, 1, false); }
    case ValueType::Int16: { int16_t v; memcpy(&v, p, 2); return fmtInt(v, (uint16_t)v, 2, true); }
    case ValueType::UInt16: { uint16_t v; memcpy(&v, p, 2); return fmtInt(v, v, 2, false); }
    case ValueType::Int32: { int32_t v; memcpy(&v, p, 4); return fmtInt(v, (uint32_t)v, 4, true); }
    case ValueType::UInt32: { uint32_t v; memcpy(&v, p, 4); return fmtInt(v, v, 4, false); }
    case ValueType::Int64: { int64_t v; memcpy(&v, p, 8); return fmtInt(v, (uint64_t)v, 8, true); }
    case ValueType::UInt64: { uint64_t v; memcpy(&v, p, 8); return fmtInt((long long)v, v, 8, false); }
    case ValueType::Float:
    {
        float v; memcpy(&v, p, 4);
        if (hex) { uint32_t u; memcpy(&u, p, 4); snprintf(buf, sizeof(buf), "%08X", u); }
        else snprintf(buf, sizeof(buf), "%.6g", v);
        return buf;
    }
    case ValueType::Double:
    {
        double v; memcpy(&v, p, 8);
        if (hex) { uint64_t u; memcpy(&u, p, 8); snprintf(buf, sizeof(buf), "%016llX", (unsigned long long)u); }
        else snprintf(buf, sizeof(buf), "%.10g", v);
        return buf;
    }
    case ValueType::String:
    {
        std::string s;
        for (size_t i = 0; i < size && p[i]; i++)
            s += (p[i] >= 32 && p[i] < 127) ? (char)p[i] : '.';
        return s;
    }
    case ValueType::WString:
    {
        size_t n = 0;
        const wchar_t* w = (const wchar_t*)p;
        while (n < size / 2 && w[n]) n++;
        if (n == 0) return {};
        int len = WideCharToMultiByte(CP_UTF8, 0, w, (int)n, nullptr, 0, nullptr, nullptr);
        std::string s(len, '\0');
        WideCharToMultiByte(CP_UTF8, 0, w, (int)n, s.data(), len, nullptr, nullptr);
        return s;
    }
    case ValueType::ByteArray:
        return BytesToHex(p, size);
    default:
        break;
    }
    if (!IsCustom(t)) return "?";
    const CustomType& c = CustomTypeDef(t);
    if (hex) return BytesToHex(p, need); // the stored bytes as they are
    uint8_t plain[8];
    CustomUnmix(c, p, plain, need);
    if (CustomIsPlain(c)) return FormatValue(c.base, plain, need, false);
    snprintf(buf, sizeof(buf), "%.10g", NumericAsDouble(c.base, plain) * c.scale + c.offset);
    return buf;
}

double NumericAsDouble(ValueType t, const uint8_t* p)
{
    switch (t)
    {
    case ValueType::Int8: return (double)*(const int8_t*)p;
    case ValueType::UInt8: return (double)*(const uint8_t*)p;
    case ValueType::Int16: { int16_t v; memcpy(&v, p, 2); return v; }
    case ValueType::UInt16: { uint16_t v; memcpy(&v, p, 2); return v; }
    case ValueType::Int32: { int32_t v; memcpy(&v, p, 4); return v; }
    case ValueType::UInt32: { uint32_t v; memcpy(&v, p, 4); return v; }
    case ValueType::Int64: { int64_t v; memcpy(&v, p, 8); return (double)v; }
    case ValueType::UInt64: { uint64_t v; memcpy(&v, p, 8); return (double)v; }
    case ValueType::Float: { float v; memcpy(&v, p, 4); return v; }
    case ValueType::Double: { double v; memcpy(&v, p, 8); return v; }
    default:
        if (IsCustom(t))
        {
            const CustomType& c = CustomTypeDef(t);
            uint8_t plain[8];
            CustomUnmix(c, p, plain, ValueTypeSize(c.base));
            return NumericAsDouble(c.base, plain) * c.scale + c.offset;
        }
        return 0.0;
    }
}

ParsedValue ParseNamedValue(ValueType t, const std::string& value)
{
    const bool hex = value.size() > 2 && value[0] == '0' && (value[1] == 'x' || value[1] == 'X') && !IsFloat(t);
    return ParseValue(t, hex ? value.substr(2) : value, hex);
}

const NamedValue* MatchNamedValue(ValueType t, const std::vector<NamedValue>& names, const uint8_t* data, size_t size)
{
    if (!IsNumeric(t)) return nullptr;
    for (const auto& n : names)
    {
        const ParsedValue v = ParseNamedValue(t, n.value);
        if (v.ok && v.bytes.size() <= size && memcmp(v.bytes.data(), data, v.bytes.size()) == 0) return &n;
    }
    return nullptr;
}
