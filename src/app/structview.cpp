// Structures window: the UI over structs.h (layout guessing, RTTI names, export).
#include "app/app.h"
#include "core/paths.h"
#include "app/app_ui.h"
#include "ui/ui.h"
#include "imgui_internal.h"
#include "misc/cpp/imgui_stdlib.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <set>
#include <unordered_map>
#include <utility>

namespace
{
const std::wstring& StructFile()
{
    static const std::wstring path = DataPath(L"structs.txt", L"x90_structs.txt");
    return path;
}

std::string OffKey(const std::string& path, uint32_t off)
{
    char b[16];
    snprintf(b, sizeof(b), "%X", off);
    return path.empty() ? std::string(b) : path + "/" + b;
}

uint32_t Span(const std::vector<StructField>& f, bool is64)
{
    return f.empty() ? 0 : f.back().offset + FieldSize(f.back().kind, f.back().len, is64);
}

// Value type + hex flag used to parse an edited value for a field.
ValueType EditType(FieldKind k, bool is64, bool& hex)
{
    hex = false;
    switch (k)
    {
    case FieldKind::Hex8: hex = true; return ValueType::UInt8;
    case FieldKind::Hex16: hex = true; return ValueType::UInt16;
    case FieldKind::Hex32: hex = true; return ValueType::UInt32;
    case FieldKind::Hex64: hex = true; return ValueType::UInt64;
    case FieldKind::Int8: return ValueType::Int8;
    case FieldKind::UInt8: return ValueType::UInt8;
    case FieldKind::Int16: return ValueType::Int16;
    case FieldKind::UInt16: return ValueType::UInt16;
    case FieldKind::Int32: return ValueType::Int32;
    case FieldKind::UInt32: return ValueType::UInt32;
    case FieldKind::Int64: return ValueType::Int64;
    case FieldKind::UInt64: return ValueType::UInt64;
    case FieldKind::Float: return ValueType::Float;
    case FieldKind::Double: return ValueType::Double;
    case FieldKind::Pointer: hex = true; return is64 ? ValueType::UInt64 : ValueType::UInt32;
    case FieldKind::Ascii: return ValueType::String;
    case FieldKind::Utf16: return ValueType::WString;
    default: return ValueType::UInt8;
    }
}

// The address-list type closest to a field, for "Add to address list".
ValueType WatchType(FieldKind k, bool is64)
{
    bool hex;
    return EditType(k, is64, hex);
}

// Keys that set a hovered row's type, and how the Type menu groups the kinds.
struct KindKey
{
    FieldKind kind;
    ImGuiKey key;
    const char* label;
};
const KindKey kKindKeys[] = {
    { FieldKind::Hex8, ImGuiKey_1, "1" },      { FieldKind::Hex16, ImGuiKey_2, "2" },   { FieldKind::Hex32, ImGuiKey_4, "4" },
    { FieldKind::Hex64, ImGuiKey_8, "8" },     { FieldKind::Int32, ImGuiKey_I, "I" },   { FieldKind::UInt32, ImGuiKey_U, "U" },
    { FieldKind::Int64, ImGuiKey_Q, "Q" },     { FieldKind::Float, ImGuiKey_F, "F" },   { FieldKind::Double, ImGuiKey_D, "D" },
    { FieldKind::Pointer, ImGuiKey_P, "P" },   { FieldKind::Ascii, ImGuiKey_S, "S" },   { FieldKind::Utf16, ImGuiKey_W, "W" },
};
const char* KindShortcut(FieldKind k)
{
    for (const KindKey& kk : kKindKeys)
        if (kk.kind == k) return kk.label;
    return nullptr;
}
struct KindGroup
{
    const char* title;
    FieldKind kinds[4];
    int n;
};
const KindGroup kKindGroups[] = {
    { "Hex", { FieldKind::Hex8, FieldKind::Hex16, FieldKind::Hex32, FieldKind::Hex64 }, 4 },
    { "Signed", { FieldKind::Int8, FieldKind::Int16, FieldKind::Int32, FieldKind::Int64 }, 4 },
    { "Unsigned", { FieldKind::UInt8, FieldKind::UInt16, FieldKind::UInt32, FieldKind::UInt64 }, 4 },
    { "Real", { FieldKind::Float, FieldKind::Double }, 2 },
    { "Other", { FieldKind::Pointer, FieldKind::Ascii, FieldKind::Utf16 }, 3 },
};

bool IsIntKind(FieldKind k)
{
    return k >= FieldKind::Int8 && k <= FieldKind::UInt64;
}

// What a pointer points at, in a few characters: a string, another pointer, or its first value.
std::string PointeePreview(const Process& proc, uint64_t v)
{
    static std::unordered_map<uint64_t, std::string> cache;
    static double at = 0;
    const double now = ImGui::GetTime();
    if (now - at > 0.5) { cache.clear(); at = now; }
    if (auto it = cache.find(v); it != cache.end()) return it->second;

    uint8_t b[32] = {};
    std::string out;
    if (proc.Read(v, b, sizeof(b)) == sizeof(b))
    {
        uint32_t n = 0;
        while (n < 24 && b[n] >= 0x20 && b[n] < 0x7F) n++;
        uint32_t w = 0;
        while (w < 12 && b[w * 2] >= 0x20 && b[w * 2] < 0x7F && b[w * 2 + 1] == 0) w++;
        if (n >= 3 && (n == 24 || b[n] == 0)) out = "\"" + std::string((const char*)b, n) + (n == 24 ? "...\"" : "\"");
        else if (w >= 3)
        {
            std::string s;
            for (uint32_t i = 0; i < w; i++) s += (char)b[i * 2];
            out = "L\"" + s + (w == 12 ? "...\"" : "\"");
        }
        else
        {
            int32_t i;
            float f;
            memcpy(&i, b, 4);
            memcpy(&f, b, 4);
            char t[48];
            if (i > -1000000 && i < 1000000) snprintf(t, sizeof(t), "%d", i);
            else if (std::isfinite(f) && std::fabs(f) > 1e-4f && std::fabs(f) < 1e7f) snprintf(t, sizeof(t), "%gf", f);
            else
            {
                uint64_t q = 0;
                memcpy(&q, b, proc.Is64() ? 8 : 4);
                snprintf(t, sizeof(t), "%llX", (unsigned long long)q);
            }
            out = t;
        }
    }
    cache[v] = out;
    return out;
}

// Small disclosure triangle; returns true when clicked.
bool Disclosure(bool open)
{
    const float h = ImGui::GetTextLineHeight();
    ImVec2 p = ImGui::GetCursorScreenPos();
    bool clicked = ImGui::InvisibleButton("##disc", ImVec2(h, h));
    ImU32 col = ImGui::GetColorU32(ImGui::IsItemHovered() ? ImGuiCol_Text : ImGuiCol_TextDisabled);
    ImGui::RenderArrow(ImGui::GetWindowDrawList(), ImVec2(p.x + h * 0.15f, p.y + h * 0.1f), col,
                       open ? ImGuiDir_Down : ImGuiDir_Right, 0.7f);
    return clicked;
}
} // namespace

namespace
{
// "20/8" -> {0x20, 0x8}
std::vector<uint32_t> PathParts(const std::string& path)
{
    std::vector<uint32_t> out;
    size_t pos = 0;
    while (pos < path.size())
    {
        size_t slash = path.find('/', pos);
        out.push_back((uint32_t)strtoul(path.substr(pos, slash == std::string::npos ? std::string::npos : slash - pos).c_str(), nullptr, 16));
        if (slash == std::string::npos) break;
        pos = slash + 1;
    }
    return out;
}

// Table order: a hit inside the object behind +20 comes right after the row for +20.
bool HitBefore(const StructHit& a, const StructHit& b)
{
    std::vector<uint32_t> x = PathParts(a.path), y = PathParts(b.path);
    x.push_back(a.offset);
    y.push_back(b.offset);
    return x < y;
}

bool SameHit(const StructHit& a, const StructHit& b) { return a.path == b.path && a.offset == b.offset; }

// Type column colour by family; guessed types are dimmer than ones typed by hand.
ImVec4 KindColor(FieldKind k, bool user)
{
    ImVec4 c;
    if (k == FieldKind::Pointer) c = kColAccent;
    else if (k == FieldKind::Float || k == FieldKind::Double) c = ImVec4(0.62f, 0.76f, 0.95f, 1.0f);
    else if (k == FieldKind::Ascii || k == FieldKind::Utf16) c = kColOk;
    else if (k <= FieldKind::Hex64) c = ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled);
    else c = ImGui::GetStyleColorVec4(ImGuiCol_Text);
    if (!user) c.w *= 0.62f;
    return c;
}

const ImVec4 kHitBg(0.95f, 0.80f, 0.42f, 0.13f);
const ImVec4 kHitCurBg(0.95f, 0.80f, 0.42f, 0.34f);

bool Fillerable(const StructField& f)
{
    return !f.user && f.name.empty() && f.kind != FieldKind::Pointer && f.kind != FieldKind::Ascii && f.kind != FieldKind::Utf16;
}

// Hover card for a value: the same bytes read every common way.
void ValueCard(const Process& proc, uint64_t addr, const uint8_t* p, uint32_t avail, bool is64, ImFont* mono)
{
    if (mono) ImGui::PushFont(mono);
    ImGui::TextDisabled("%s", ToHex(addr, is64 ? 12 : 8).c_str());
    char line[160];
    const uint32_t nb = std::min<uint32_t>(avail, 8);
    std::string hex;
    for (uint32_t i = 0; i < nb; i++)
    {
        snprintf(line, sizeof(line), "%02X ", p[i]);
        hex += line;
    }
    ImGui::Text("bytes   %s", hex.c_str());
    if (avail >= 4)
    {
        int32_t i;
        uint32_t u;
        float f;
        memcpy(&i, p, 4);
        memcpy(&u, p, 4);
        memcpy(&f, p, 4);
        ImGui::Text("int32   %d", i);
        ImGui::Text("uint32  %u  (0x%X)", u, u);
        ImGui::Text("float   %.9g", f);
    }
    else if (avail >= 2)
    {
        int16_t s;
        memcpy(&s, p, 2);
        ImGui::Text("int16   %d", (int)s);
    }
    else if (avail >= 1)
        ImGui::Text("int8    %d / %u", (int)(int8_t)p[0], (unsigned)p[0]);
    if (avail >= 8)
    {
        int64_t q;
        double d;
        memcpy(&q, p, 8);
        memcpy(&d, p, 8);
        ImGui::Text("int64   %lld", (long long)q);
        ImGui::Text("double  %.12g", d);
    }
    if (avail >= (is64 ? 8u : 4u))
    {
        uint64_t v = 0;
        memcpy(&v, p, is64 ? 8 : 4);
        RegionInfo r;
        if (v >= 0x10000 && v <= proc.MaxAddress() && proc.QueryRegion(v, r) && r.state == MEM_COMMIT)
            ImGui::Text("pointer %s", proc.Symbolize(v).c_str());
    }
    if (mono) ImGui::PopFont();
}
} // namespace

bool App::ResolveStructPath(const StructDef& s, size_t inst, const std::string& path, uint64_t& out)
{
    out = 0;
    if (inst >= s.instances.size() || s.instances[inst].empty()) return false;
    uint64_t at = 0;
    if (!EvaluateAddress(m_proc, s.instances[inst], at) || !at) return false;
    for (uint32_t off : PathParts(path))
    {
        uint64_t next = 0;
        if (!m_proc.ReadPointer(at + off, next) || !next) return false;
        at = next;
    }
    out = at;
    return true;
}

// Re-guesses the fields of the struct (or the pointed-to object at `path`) around the ones typed by
// hand, after a type change moved field boundaries. Expanded children whose pointer went away close.
void App::ReflowStructFields(StructDef& s, const std::string& path, uint32_t minSize)
{
    const bool is64 = m_proc.Is64();
    std::vector<StructField>* fields = &s.fields;
    if (!path.empty())
    {
        auto it = s.expanded.find(path);
        if (it == s.expanded.end()) return;
        fields = &it->second;
    }
    const uint32_t size = path.empty() ? s.size : std::max(Span(*fields, is64), minSize);
    uint64_t base = 0;
    std::vector<uint8_t> mem(size);
    if (ResolveStructPath(s, 0, path, base) && m_proc.Read(base, mem.data(), size) > 0)
        *fields = GuessLayout(m_proc, base, mem.data(), size, *fields);
    else
    {
        std::vector<StructField> out;
        uint32_t end = 0;
        for (auto& f : *fields)
        {
            if (f.offset < end) continue;
            out.push_back(f);
            end = f.offset + FieldSize(f.kind, f.len, is64);
        }
        *fields = out;
    }
    // Close children of pointers that are no longer pointers.
    std::set<uint32_t> ptrs;
    for (const auto& f : *fields)
        if (f.kind == FieldKind::Pointer) ptrs.insert(f.offset);
    const std::string prefix = path.empty() ? "" : path + "/";
    std::vector<std::string> gone;
    for (const auto& [key, _] : s.expanded)
    {
        if (key.size() <= prefix.size() || key.compare(0, prefix.size(), prefix) != 0) continue;
        const std::string rest = key.substr(prefix.size());
        const size_t slash = rest.find('/');
        const uint32_t off = (uint32_t)strtoul(rest.substr(0, slash).c_str(), nullptr, 16);
        if (!ptrs.count(off)) gone.push_back(key);
    }
    for (const auto& g : gone) s.expanded.erase(g);
    m_structSaveAt = ImGui::GetTime() + 1.0;
}

void App::OpenStructPath(StructDef& s, const std::string& path)
{
    std::string cur;
    for (uint32_t off : PathParts(path))
    {
        std::vector<StructField>* fields = cur.empty() ? &s.fields : &s.expanded[cur];
        auto f = std::find_if(fields->begin(), fields->end(), [&](const StructField& x) { return x.offset == off; });
        if (f == fields->end() || f->kind != FieldKind::Pointer)
        {
            if (f != fields->end()) { f->kind = FieldKind::Pointer; f->user = true; }
            else
            {
                StructField p;
                p.offset = off;
                p.kind = FieldKind::Pointer;
                p.user = true;
                fields->insert(std::upper_bound(fields->begin(), fields->end(), p,
                                                [](const StructField& a, const StructField& b) { return a.offset < b.offset; }),
                               p);
            }
            ReflowStructFields(s, cur, off + 8);
        }
        const std::string key = OffKey(cur, off);
        if (!s.expanded.count(key))
        {
            uint64_t target = 0;
            std::vector<uint8_t> mem(0x80);
            if (ResolveStructPath(s, 0, key, target) && m_proc.Read(target, mem.data(), mem.size()) > 0)
                s.expanded[key] = GuessLayout(m_proc, target, mem.data(), (uint32_t)mem.size(), {});
            else return;
        }
        cur = key;
    }
}

void App::RunStructFind(StructDef& s, StructFind& f)
{
    const bool is64 = m_proc.Is64();
    const uint32_t ps = is64 ? 8 : 4;
    StructHit prev;
    const bool hadCur = f.cur >= 0 && f.cur < (int)f.hits.size();
    if (hadCur) prev = f.hits[f.cur];
    const std::string key = f.query + "\x1f" + std::to_string(f.mode) + "\x1f" + std::to_string(f.depth);
    const bool sameQuery = key == f.ran;
    f.ran = key;
    f.at = ImGui::GetTime();
    f.hits.clear();
    f.byPath.clear();
    f.nodes = 0;

    const FindQuery q = ParseFindQuery(f.query, (FindMode)f.mode);
    uint64_t base = 0;
    if (!q.ok || !ResolveStructPath(s, 0, "", base)) { f.cur = -1; return; }

    // Breadth first through the struct and what its pointers point to (writable memory only, so
    // vtables and code are skipped); each object once, under the shortest path to it.
    struct Node { uint64_t addr; std::string path; uint32_t size; int depth; };
    std::vector<Node> queue{ { base, "", s.size, 0 } };
    std::set<uint64_t> seen{ base };
    std::map<uint64_t, bool> writable; // per 64 KB
    std::unordered_map<uint64_t, size_t> byAddr;
    auto isObj = [&](uint64_t v) {
        if (v < 0x10000 || v > m_proc.MaxAddress() || (v & 3)) return false;
        auto it = writable.find(v >> 16);
        if (it != writable.end()) return it->second;
        RegionInfo r;
        const bool ok = m_proc.QueryRegion(v, r) && r.state == MEM_COMMIT && IsWritable(r.protect);
        writable[v >> 16] = ok;
        return ok;
    };
    for (size_t qi = 0; qi < queue.size() && qi < 1500 && f.hits.size() < 5000; qi++)
    {
        const Node nd = queue[qi];
        std::vector<uint8_t> mem(nd.size);
        const size_t got = m_proc.Read(nd.addr, mem.data(), nd.size);
        if (!got) continue;
        f.nodes++;
        for (StructHit h : FindInBytes(mem.data(), (uint32_t)got, q, is64))
        {
            h.path = nd.path;
            // Objects are read as fixed windows, so one address can show up in several (an object
            // and the one after it in the heap). Keep it where it's nearest an object's start.
            auto [it, fresh] = byAddr.try_emplace(nd.addr + h.offset, f.hits.size());
            if (fresh) f.hits.push_back(h);
            else if (h.offset < f.hits[it->second].offset) f.hits[it->second] = h;
        }
        if (nd.depth >= f.depth) continue;
        for (uint32_t o = 0; o + ps <= got; o += ps)
        {
            uint64_t v = 0;
            memcpy(&v, mem.data() + o, ps);
            if (!isObj(v) || !seen.insert(v).second) continue;
            const std::string child = OffKey(nd.path, o);
            uint32_t size = 0x100;
            if (auto it = s.expanded.find(child); it != s.expanded.end()) size = std::max(size, Span(it->second, is64));
            queue.push_back({ v, child, size, nd.depth + 1 });
        }
    }
    std::sort(f.hits.begin(), f.hits.end(), HitBefore);
    for (int i = 0; i < (int)f.hits.size(); i++) f.byPath[f.hits[i].path].push_back({ f.hits[i].offset, i });

    // Stay on the same hit while the values refresh.
    f.cur = f.hits.empty() ? -1 : 0;
    if (hadCur && sameQuery)
    {
        f.cur = -1;
        for (int i = 0; i < (int)f.hits.size(); i++)
            if (SameHit(f.hits[i], prev)) { f.cur = i; break; }
    }
}

void App::DrawStructFind(StructDef& s, StructFind& f)
{
    const bool is64 = m_proc.Is64();
    auto go = [&](int i) {
        if (f.hits.empty()) return;
        f.cur = ((i % (int)f.hits.size()) + (int)f.hits.size()) % (int)f.hits.size();
        const StructHit& h = f.hits[f.cur];
        OpenStructPath(s, h.path);
        if (!h.path.empty()) ReflowStructFields(s, h.path, h.offset + h.len);
        f.scroll = true;
    };
    auto step = [&](int dir) {
        if (f.ran != f.query + "\x1f" + std::to_string(f.mode) + "\x1f" + std::to_string(f.depth)) { RunStructFind(s, f); go(0); }
        else go(f.cur < 0 ? 0 : f.cur + dir);
    };

    // F3 / Shift+F3 anywhere in the window.
    if (ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows) && ImGui::IsKeyPressed(ImGuiKey_F3, false))
        step(ImGui::GetIO().KeyShift ? -1 : 1);
    if (!f.open) return;

    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(Px(6), Px(4)));
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled(ICON_SEARCH);
    ImGui::SameLine();
    const ImGuiID inputId = ImGui::GetID("##findq");
    if (ImGui::GetActiveID() == inputId && ImGui::IsKeyPressed(ImGuiKey_Escape, false))
    {
        ImGui::ClearActiveID();
        f.open = false;
    }
    if (f.focus) { ImGui::SetKeyboardFocusHere(); f.focus = false; }
    ImGui::SetNextItemWidth(Px(250));
    if (ImGui::InputTextWithHint("##findq", "100   1.5   \"name\"   DE C0 ?? 0B", &f.query, ImGuiInputTextFlags_EnterReturnsTrue))
    {
        step(ImGui::GetIO().KeyShift ? -1 : 1);
        f.focus = true;
    }
    if (ImGui::IsItemEdited()) f.editedAt = ImGui::GetTime();
    ImGui::SetItemTooltip("A number finds ints, floats and doubles (\"30\" also finds 30.25; \"1.5\" finds 1.45 to 1.55).\n"
                          "\"Quoted\" or other text finds ASCII and UTF-16 strings, any case.\n"
                          "Hex bytes with ?? wildcards find a byte pattern.\n"
                          "Enter / F3 next, Shift+Enter / Shift+F3 previous, Esc closes.");
    ImGui::SameLine();
    static const char* const kModes[] = { "Any", "Number", "Text", "Bytes" };
    ImGui::SetNextItemWidth(Px(86));
    if (ImGui::Combo("##findmode", &f.mode, kModes, IM_ARRAYSIZE(kModes))) f.editedAt = ImGui::GetTime();
    ImGui::SameLine();
    static const char* const kDepths[] = { "This struct only", "+ what it points to", "+ 2 pointer levels", "+ 3 pointer levels" };
    ImGui::SetNextItemWidth(Px(150));
    if (ImGui::Combo("##finddepth", &f.depth, kDepths, IM_ARRAYSIZE(kDepths))) f.editedAt = ImGui::GetTime();
    ImGui::SetItemTooltip("Also search the objects this struct's pointers lead to.");
    ImGui::SameLine();
    ImGui::BeginDisabled(f.hits.empty());
    if (ImGui::Button(ICON_ARROW_UP "##prev")) step(-1);
    ImGui::SetItemTooltip("Previous (Shift+F3)");
    ImGui::SameLine(0, Px(2));
    if (ImGui::Button(ICON_ARROW_DOWN "##next")) step(1);
    ImGui::SetItemTooltip("Next (F3)");
    ImGui::EndDisabled();
    ImGui::SameLine();
    const FindQuery q = ParseFindQuery(f.query, (FindMode)f.mode);
    if (f.query.empty()) ImGui::TextDisabled("type a value");
    else if (!q.ok) ImGui::TextColored(kColErr, "not a %s", kModes[f.mode]);
    else if (f.hits.empty()) ImGui::TextColored(kColErr, "no match in %d object%s", f.nodes, f.nodes == 1 ? "" : "s");
    else if (f.cur < 0) ImGui::TextDisabled("%d found", (int)f.hits.size());
    else ImGui::Text("%d of %d", f.cur + 1, (int)f.hits.size());
    ImGui::SameLine();
    ImGui::SetCursorPosX(ImGui::GetCursorPosX() + std::max(0.0f, ImGui::GetContentRegionAvail().x - ImGui::GetFrameHeight()));
    if (ImGui::Button(ICON_WIN_CLOSE "##closefind")) f.open = false;
    ImGui::SetItemTooltip("Close (Esc)");
    ImGui::PopStyleVar();

    // Run as the query changes, then keep the hits live.
    const double now = ImGui::GetTime();
    const std::string key = f.query + "\x1f" + std::to_string(f.mode) + "\x1f" + std::to_string(f.depth);
    if ((key != f.ran && now - f.editedAt > 0.2) || (key == f.ran && now - f.at > 1.0)) RunStructFind(s, f);

    if (f.hits.empty()) return;

    // Hit list: where each one is (field names along the pointer path) and its value now.
    const float rowH = ImGui::GetTextLineHeightWithSpacing();
    const float listH = std::min<float>((float)f.hits.size(), 6.0f) * rowH + ImGui::GetStyle().WindowPadding.y;
    if (ImGui::BeginChild("##findhits", ImVec2(0, listH), ImGuiChildFlags_Borders))
    {
        ImGuiListClipper clip;
        clip.Begin((int)f.hits.size());
        if (f.scroll && f.cur >= 0) clip.IncludeItemByIndex(f.cur);
        while (clip.Step())
            for (int i = clip.DisplayStart; i < clip.DisplayEnd; i++)
            {
                const StructHit& h = f.hits[i];
                // "inv -> weapon -> ammo" using the names given so far, offsets otherwise.
                std::string where, cur;
                const std::vector<StructField>* level = &s.fields;
                auto nameAt = [&](uint32_t off) {
                    if (level)
                        for (const auto& x : *level)
                            if (x.offset == off && !x.name.empty()) return x.name;
                    char b[16];
                    snprintf(b, sizeof(b), "+%X", off);
                    return std::string(b);
                };
                for (uint32_t off : PathParts(h.path))
                {
                    where += nameAt(off) + " -> ";
                    cur = OffKey(cur, off);
                    auto it = s.expanded.find(cur);
                    level = it == s.expanded.end() ? nullptr : &it->second;
                }
                where += nameAt(h.offset);
                StructField tf;
                tf.offset = h.offset;
                tf.kind = h.kind;
                tf.len = h.kind == FieldKind::Utf16 ? h.len / 2 : h.len;
                uint64_t obj = 0;
                std::string val = "??";
                uint8_t buf[256] = {};
                const uint32_t want = std::min<uint32_t>(FieldSize(tf.kind, tf.len, is64), sizeof(buf));
                if (ResolveStructPath(s, 0, h.path, obj) && m_proc.Read(obj + h.offset, buf, want) == want)
                    val = FormatField(m_proc, tf, buf, is64);
                ImGui::PushID(i);
                char label[64];
                snprintf(label, sizeof(label), "%-8s", FieldKindName(h.kind));
                if (ImGui::Selectable("##hit", i == f.cur, ImGuiSelectableFlags_AllowOverlap)) go(i);
                if (i == f.cur && f.scroll) ImGui::SetScrollHereY(0.5f);
                ImGui::SameLine(0, 0);
                ImGui::TextUnformatted(where.c_str());
                ImGui::SameLine(std::max(ImGui::GetCursorPosX() + Px(12), Px(230)));
                if (m_mono) ImGui::PushFont(m_mono);
                ImGui::TextColored(KindColor(h.kind, true), "%s", label);
                ImGui::SameLine();
                ImGui::TextUnformatted(val.c_str());
                if (m_mono) ImGui::PopFont();
                ImGui::PopID();
            }
    }
    ImGui::EndChild();

    // The current hit read as another type than the row shows: offer to retype the field.
    if (f.cur >= 0 && f.cur < (int)f.hits.size())
    {
        const StructHit& h = f.hits[f.cur];
        std::vector<StructField>* fields = h.path.empty() ? &s.fields : nullptr;
        if (!fields)
            if (auto it = s.expanded.find(h.path); it != s.expanded.end()) fields = &it->second;
        StructField* at = nullptr;
        if (fields)
            for (auto& x : *fields)
                if (h.offset >= x.offset && h.offset < x.offset + FieldSize(x.kind, x.len, is64)) at = &x;
        const uint32_t hitChars = h.kind == FieldKind::Utf16 ? h.len / 2 : h.len;
        const bool textHit = h.kind == FieldKind::Ascii || h.kind == FieldKind::Utf16;
        if (at && (at->offset != h.offset || at->kind != h.kind) && !(textHit && at->kind == h.kind))
        {
            char b[64];
            snprintf(b, sizeof(b), ICON_EDIT "  Show +%X as %s", h.offset, FieldKindName(h.kind));
            if (ImGui::SmallButton(b))
            {
                StructField nf;
                nf.offset = h.offset;
                nf.kind = h.kind;
                nf.user = true;
                if (textHit)
                {
                    // The whole string up to its terminator, not just the part that matched.
                    uint64_t obj = 0;
                    uint8_t t[256] = {};
                    uint32_t n = hitChars;
                    if (ResolveStructPath(s, 0, h.path, obj) && m_proc.Read(obj + h.offset, t, sizeof(t)) > 0)
                    {
                        n = 0;
                        if (h.kind == FieldKind::Ascii) while (n < 255 && t[n]) n++;
                        else while (n < 127 && (t[n * 2] || t[n * 2 + 1])) n++;
                        n = std::max(n + 1, hitChars);
                    }
                    nf.len = n;
                }
                // Drop whatever the new field overlaps that was only a guess.
                const uint32_t end = h.offset + FieldSize(nf.kind, nf.len, is64);
                std::vector<StructField> kept;
                for (auto& x : *fields)
                {
                    const uint32_t xe = x.offset + FieldSize(x.kind, x.len, is64);
                    if (xe > h.offset && x.offset < end) continue;
                    kept.push_back(x);
                }
                kept.push_back(nf);
                std::sort(kept.begin(), kept.end(), [](const StructField& a, const StructField& c) { return a.offset < c.offset; });
                *fields = kept;
                ReflowStructFields(s, h.path);
            }
            ImGui::SameLine();
            ImGui::TextDisabled("the row there is %s at +%X", FieldKindName(at->kind), at->offset);
        }
    }
}

void App::LoadStructsOnce()
{
    if (m_structsLoaded) return;
    m_structs = LoadStructs(StructFile().c_str());
    for (auto& s : m_structs) m_structNextId = std::max(m_structNextId, s.id + 1);
    m_structsLoaded = true;
}

void App::OpenStructure(uint64_t address)
{
    if (m_structDrawing) { m_structOpenQueue.push_back({ address, false }); return; }
    LoadStructsOnce(); // loading later would replace the tab made here
    m_showStructs = true;
    // Reuse an empty tab, otherwise open a new one.
    StructDef* target = nullptr;
    for (auto& s : m_structs)
        if (s.instances.size() == 1 && s.instances[0].empty() && s.fields.empty()) { target = &s; break; }
    if (!target)
    {
        m_structs.push_back(StructDef{});
        target = &m_structs.back();
        target->id = m_structNextId++;
        target->name = "Struct" + std::to_string(target->id);
    }
    target->instances = { AddrText(address) };
    target->groups = { 0 };
    target->fields.clear();
    target->expanded.clear();
    target->openRuns.clear();
    target->guessed = false;
    m_structFind.erase(target->id);
    m_structFocus = target->id;
    ImGui::SetWindowFocus(kWinStruct);
    m_structSaveAt = ImGui::GetTime() + 1.0;
}

void App::StructFlushSave()
{
    if (m_structSaveAt == 0 || !m_structsLoaded) return;
    SaveStructs(m_structs, StructFile().c_str());
    m_structSaveAt = 0;
}

void App::NewStructTab(uint64_t address)
{
    if (m_structDrawing) { m_structOpenQueue.push_back({ address, true }); return; }
    LoadStructsOnce();
    m_showStructs = true;
    m_structs.push_back(StructDef{});
    StructDef& d = m_structs.back();
    d.id = m_structNextId++;
    d.name = "Struct" + std::to_string(d.id);
    d.instances = { address ? AddrText(address) : std::string() };
    d.groups = { 0 };
    m_structFocus = d.id;
    m_structSaveAt = ImGui::GetTime() + 1.0;
}

void App::StructRows(StructDef& s, std::vector<StructField>& fields, const std::vector<uint64_t>& bases, int depth,
                     const std::string& path)
{
    const bool is64 = m_proc.Is64();
    const uint32_t span = Span(fields, is64);
    const size_t n = bases.size();
    std::vector<std::vector<uint8_t>> mem(n, std::vector<uint8_t>(span));
    std::vector<char> ok(n, 0);
    for (size_t i = 0; i < n; i++)
        ok[i] = bases[i] && span && m_proc.Read(bases[i], mem[i].data(), span) == span;

    // Change tracking (top level): remember when each byte last changed, to flash the value.
    const float now = (float)ImGui::GetTime();
    if (depth == 0)
    {
        s.last.resize(n);
        s.changedAt.resize(n);
        for (size_t i = 0; i < n; i++)
        {
            if (!ok[i]) continue;
            if (s.last[i].size() == span)
            {
                for (uint32_t b = 0; b < span; b++)
                    if (s.last[i][b] != mem[i][b]) s.changedAt[i][b] = now;
            }
            else s.changedAt[i].assign(span, -100.0f);
            s.last[i] = mem[i];
        }
    }

    // Search hits in this object: 0 none, 1 hit, 2 the current one.
    StructFind* find = m_structFindDraw;
    const std::vector<std::pair<uint32_t, int>>* hitsHere = nullptr;
    if (find && find->open)
        if (auto it = find->byPath.find(path); it != find->byPath.end()) hitsHere = &it->second;
    auto hitState = [&](uint32_t off, uint32_t size) {
        int st = 0;
        if (hitsHere)
            for (const auto& [o, idx] : *hitsHere)
                if (o >= off && o < off + size) st = std::max(st, idx == find->cur ? 2 : 1);
        return st;
    };

    s.groups.resize(s.instances.size(), 0);
    const bool haveB = std::any_of(s.groups.begin(), s.groups.end(), [](uint8_t g) { return g != 0; });
    const bool filtering = n > 1 && s.filter != StructFilter::All;
    if (depth == 0) s.differCount = s.splitCount = 0;
    const float indent = Px(14);
    const float lineH = ImGui::GetTextLineHeight();

    // Nesting guides: a faint line per level down the offset column.
    auto guides = [&]() {
        if (depth == 0) return;
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const ImVec2 cell = ImGui::GetCursorScreenPos();
        const float top = cell.y - ImGui::GetStyle().CellPadding.y, bottom = cell.y + lineH + ImGui::GetStyle().CellPadding.y;
        const ImU32 c = ImGui::GetColorU32(ImGuiCol_Separator, 0.55f);
        for (int d = 0; d < depth; d++)
        {
            const float x = cell.x + d * indent + lineH * 0.5f;
            dl->AddLine(ImVec2(x, top), ImVec2(x, bottom), c);
        }
    };

    for (size_t fi = 0; fi < fields.size(); fi++)
    {
        StructField& f = fields[fi];
        const uint32_t fs = FieldSize(f.kind, f.len, is64);
        const std::string key = OffKey(path, f.offset);
        const bool isPtr = f.kind == FieldKind::Pointer;
        const bool open = isPtr && s.expanded.count(key);

        // Compare the instances: list only what the filter asks for.
        FieldCompare cmp;
        if (n > 1)
        {
            std::vector<const uint8_t*> vals(n);
            for (size_t i = 0; i < n; i++) vals[i] = ok[i] && f.offset + fs <= span ? mem[i].data() + f.offset : nullptr;
            cmp = CompareField(vals, s.groups, fs);
            if (depth == 0)
            {
                s.differCount += !cmp.allSame;
                s.splitCount += cmp.splitsGroups;
            }
            if (!FieldShown(s.filter, cmp)) continue;
        }

        // A run of 4+ identical filler values (zeros, -1, padding) folds into one row.
        size_t run = 1;
        if (!filtering && Fillerable(f) && std::all_of(ok.begin(), ok.end(), [](char c) { return c != 0; }))
        {
            size_t j = fi + 1;
            while (j < fields.size())
            {
                const StructField& b = fields[j];
                if (!Fillerable(b) || b.kind != f.kind || b.offset != fields[j - 1].offset + fs) break;
                bool same = true;
                for (size_t i = 0; i < n && same; i++) same = memcmp(mem[i].data() + b.offset, mem[i].data() + f.offset, fs) == 0;
                if (!same) break;
                j++;
            }
            run = j - fi;
            if (run >= 4 && hitState(f.offset, fields[j - 1].offset + fs - f.offset)) run = 1;
        }
        const std::string runKey = "run:" + key;
        const bool runFolds = run >= 4;
        if (runFolds && !s.openRuns.count(runKey))
        {
            const StructField& last = fields[fi + run - 1];
            const uint32_t end = last.offset + fs;
            ImGui::TableNextRow();
            ImGui::PushID(runKey.c_str());
            ImGui::TableNextColumn();
            guides();
            if (ImGui::Selectable("##run", false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap)) s.openRuns.insert(runKey);
            ImGui::SetItemTooltip("%u identical %s values. Click to list them.", (unsigned)run, FieldKindName(f.kind));
            ImGui::SameLine(0, 0);
            ImGui::SetCursorPosX(ImGui::GetCursorPosX() + depth * indent);
            if (Disclosure(false)) s.openRuns.insert(runKey);
            ImGui::SameLine(0, Px(2));
            if (m_mono) ImGui::PushFont(m_mono);
            ImGui::TextDisabled("%04X", f.offset);
            if (m_mono) ImGui::PopFont();
            ImGui::TableNextColumn();
            ImGui::TextColored(KindColor(f.kind, false), "%s", FieldKindName(f.kind));
            ImGui::SameLine(0, 0);
            ImGui::TextDisabled(" x%u", (unsigned)run);
            ImGui::TableNextColumn();
            ImGui::TextDisabled("%04X - %04X", f.offset, end - 1);
            if (m_mono) ImGui::PushFont(m_mono);
            for (size_t i = 0; i < n; i++)
            {
                ImGui::TableNextColumn();
                ImGui::TextDisabled("%s  (all)", FormatField(m_proc, f, mem[i].data() + f.offset, is64).c_str());
            }
            if (m_mono) ImGui::PopFont();
            ImGui::PopID();
            fi += run - 1;
            continue;
        }

        ImGui::TableNextRow();
        const int hit = hitState(f.offset, fs);
        if (hit) ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, ImGui::GetColorU32(hit == 2 ? kHitCurBg : kHitBg));
        ImGui::PushID(key.c_str());
        ImGui::TableNextColumn();
        guides();
        ImGui::Selectable("##row", false,
                          ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap |
                              ImGuiSelectableFlags_AllowDoubleClick);
        if (hit == 2 && find->scroll)
        {
            ImGui::SetScrollHereY(0.4f);
            find->scroll = false;
        }
        const int col = ImGui::TableGetHoveredColumn();
        const int inst = col >= 3 ? std::min<int>(col - 3, (int)n - 1) : 0;
        const bool rowHovered = ImGui::IsItemHovered();
        // A key over a row sets its type (1 2 4 8 hex, I int, F float, P pointer, S text, ...).
        if (rowHovered && !ImGui::GetIO().WantTextInput && !ImGui::GetIO().KeyCtrl &&
            !ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopupId))
            for (const KindKey& kk : kKindKeys)
                if (ImGui::IsKeyPressed(kk.key, false) && kk.kind != f.kind) m_structPending = { s.id, path, f.offset, kk.kind, true };
        if (rowHovered && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left))
        {
            if (col == 2)
            {
                m_structEdit = { s.id, path, f.offset, 0, 2 };
                snprintf(m_structBuf, sizeof(m_structBuf), "%s", f.name.c_str());
                m_structOpenEdit = true;
            }
            else if (col >= 3 && ok[inst])
            {
                m_structEdit = { s.id, path, f.offset, inst, 1 };
                std::string v = FormatField(m_proc, f, mem[inst].data() + f.offset, is64);
                if (f.kind == FieldKind::Ascii || f.kind == FieldKind::Utf16)
                    v = v.substr(v.find('"') + 1, v.size() - v.find('"') - 2);
                if (isPtr) v = v == "null" ? "0" : v.substr(0, v.find(' '));
                snprintf(m_structBuf, sizeof(m_structBuf), "%s", v.c_str());
                m_structOpenEdit = true;
            }
        }
        // Hovering a value shows it read every common way.
        if (rowHovered && col >= 3 && ok[inst] && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal | ImGuiHoveredFlags_NoSharedDelay) &&
            !ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopupId) && ImGui::BeginTooltip())
        {
            ValueCard(m_proc, bases[inst] + f.offset, mem[inst].data() + f.offset, span - f.offset, is64, m_mono);
            ImGui::EndTooltip();
        }
        if (ImGui::BeginPopupContextItem("##sctx"))
        {
            const uint64_t a = bases[inst] ? bases[inst] + f.offset : 0;
            if (ImGui::BeginMenu("Type"))
            {
                for (const KindGroup& g : kKindGroups)
                {
                    ImGui::SeparatorText(g.title);
                    for (int k = 0; k < g.n; k++)
                        if (ImGui::MenuItem(FieldKindName(g.kinds[k]), KindShortcut(g.kinds[k]), f.kind == g.kinds[k]))
                            m_structPending = { s.id, path, f.offset, g.kinds[k], true };
                }
                ImGui::EndMenu();
            }
            if (ImGui::MenuItem(ICON_EDIT "  Rename...", "double-click"))
            {
                m_structEdit = { s.id, path, f.offset, 0, 2 };
                snprintf(m_structBuf, sizeof(m_structBuf), "%s", f.name.c_str());
                m_structOpenEdit = true;
            }
            if (runFolds && ImGui::MenuItem(ICON_LIST "  Fold identical values")) s.openRuns.erase(runKey);
            ImGui::Separator();
            if (n > 1) ImGui::TextDisabled("Instance #%d", inst + 1);
            ImGui::BeginDisabled(!a);
            if (ImGui::MenuItem(ICON_ADD "  Add to address list")) AddWatch(a, WatchType(f.kind, is64), (int)fs);
            DrawAddressTools(a, WatchType(f.kind, is64), (int)fs);
            if (ImGui::MenuItem(ICON_COPY "  Copy address")) ImGui::SetClipboardText(AddrText(a).c_str());
            ImGui::EndDisabled();
            char offText[32];
            snprintf(offText, sizeof(offText), "0x%X", f.offset);
            if (ImGui::MenuItem(ICON_COPY "  Copy offset")) ImGui::SetClipboardText(offText);
            if (ImGui::MenuItem(ICON_SEARCH "  Find this value"))
                if (ok[inst])
                {
                    StructFind& sf = m_structFind[s.id];
                    std::string v = FormatField(m_proc, f, mem[inst].data() + f.offset, is64);
                    if (isPtr) v = v == "null" ? "0" : "0x" + v.substr(0, v.find(' '));
                    else if (f.kind <= FieldKind::Hex64) v = "0x" + v;
                    sf.query = v;
                    sf.open = sf.focus = true;
                    sf.editedAt = 0;
                }
            if (isPtr && ok[inst])
            {
                uint64_t target = 0;
                memcpy(&target, mem[inst].data() + f.offset, is64 ? 8 : 4);
                ImGui::Separator();
                if (ImGui::MenuItem(ICON_LAYERS "  Dissect target in a new tab", nullptr, false, target != 0))
                    NewStructTab(target);
            }
            ImGui::EndPopup();
        }

        // Offset column: indent + disclosure for pointers (and for an unfolded run).
        ImGui::SameLine(0, 0);
        ImGui::SetCursorPosX(ImGui::GetCursorPosX() + depth * indent);
        if (isPtr)
        {
            if (Disclosure(open)) m_structToggle = { s.id, key, path, f.offset };
        }
        else if (runFolds)
        {
            if (Disclosure(true)) s.openRuns.erase(runKey);
        }
        else ImGui::Dummy(ImVec2(lineH, lineH));
        ImGui::SameLine(0, Px(2));
        if (m_mono) ImGui::PushFont(m_mono);
        if (hit) ImGui::Text("%04X", f.offset);
        else ImGui::TextDisabled("%04X", f.offset);
        if (m_mono) ImGui::PopFont();

        ImGui::TableNextColumn();
        ImGui::TextColored(KindColor(f.kind, f.user), "%s", FieldKindName(f.kind));
        if (f.kind == FieldKind::Ascii || f.kind == FieldKind::Utf16)
        {
            ImGui::SameLine(0, 0);
            ImGui::TextDisabled("[%u]", f.len);
        }

        ImGui::TableNextColumn();
        if (f.name.empty()) ImGui::TextDisabled("field_%03X", f.offset);
        else ImGui::TextUnformatted(f.name.c_str());

        if (m_mono) ImGui::PushFont(m_mono);
        for (size_t i = 0; i < n; i++)
        {
            ImGui::TableNextColumn();
            if (!ok[i]) { ImGui::TextDisabled("??"); continue; }
            const uint8_t* p = mem[i].data() + f.offset;
            std::string text = FormatField(m_proc, f, p, is64);
            if (s.hexInts && IsIntKind(f.kind))
            {
                uint64_t v = 0;
                memcpy(&v, p, fs);
                char hb[24];
                snprintf(hb, sizeof(hb), "0x%llX", (unsigned long long)v);
                text = hb;
            }
            ImVec4 colr = ImGui::GetStyleColorVec4(ImGuiCol_Text);
            if (haveB && cmp.splitsGroups) colr = kColAccent; // tells group A from group B
            else if (n > 1 && i > 0 && ok[0] && memcmp(p, mem[0].data() + f.offset, fs) != 0) colr = kColOk;
            if (depth == 0 && i < s.changedAt.size() && s.changedAt[i].size() >= f.offset + fs)
            {
                float t = -100.0f;
                for (uint32_t b = 0; b < fs; b++) t = std::max(t, s.changedAt[i][f.offset + b]);
                float age = now - t;
                if (age < 1.5f) colr = ImLerp(colr, kColChanged, 1.0f - age / 1.5f);
            }
            if (isPtr)
            {
                uint64_t v = 0;
                memcpy(&v, p, is64 ? 8 : 4);
                if (!v) { ImGui::TextDisabled("null"); continue; }
                ImGui::TextColored(colr, "%s", text.c_str());
                const std::string cls = CachedRtti(v);
                ImGui::SameLine();
                if (!cls.empty()) ImGui::TextColored(kColAccent, "-> %s", cls.c_str());
                else
                {
                    const std::string pv = PointeePreview(m_proc, v);
                    if (!pv.empty()) ImGui::TextDisabled("-> %s", pv.c_str());
                }
                continue;
            }
            if ((f.kind <= FieldKind::Hex64) && colr.x == ImGui::GetStyleColorVec4(ImGuiCol_Text).x) colr.w *= 0.7f;
            ImGui::TextColored(colr, "%s", text.c_str());
        }
        if (m_mono) ImGui::PopFont();
        ImGui::PopID();

        if (open && depth < 8)
        {
            std::vector<uint64_t> child(n, 0);
            for (size_t i = 0; i < n; i++)
                if (ok[i]) memcpy(&child[i], mem[i].data() + f.offset, is64 ? 8 : 4);
            StructRows(s, s.expanded[key], child, depth + 1, key);
        }
    }

    // The end of a pointed-to object: it was guessed at 0x80 bytes, let it grow.
    if (depth > 0 && !filtering)
    {
        ImGui::TableNextRow();
        ImGui::PushID(("more:" + path).c_str());
        ImGui::TableNextColumn();
        guides();
        ImGui::SetCursorPosX(ImGui::GetCursorPosX() + depth * indent + lineH + Px(2));
        ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
        if (ImGui::Selectable("+ more", false, ImGuiSelectableFlags_SpanAllColumns)) m_structMore = { s.id, path };
        ImGui::SetItemTooltip("Show 0x80 more bytes of this object");
        ImGui::PopStyleColor();
        ImGui::PopID();
    }
}

std::string App::CachedRtti(uint64_t obj)
{
    const double now = ImGui::GetTime();
    if (now - m_rttiCacheTime > 1.0) { m_rttiCache.clear(); m_rttiCacheTime = now; }
    auto it = m_rttiCache.find(obj);
    if (it != m_rttiCache.end()) return it->second;
    std::string n = RttiClassName(m_proc, obj);
    m_rttiCache[obj] = n;
    return n;
}

void App::DrawStructHeader(StructDef& s, const std::vector<uint64_t>& bases)
{
    const bool is64 = m_proc.Is64();
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(Px(6), Px(5)));
    const float labelW = ImGui::CalcTextSize("Address").x + Px(8);

    // Row 1: where it is.
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("Address");
    ImGui::SameLine(labelW + ImGui::GetStyle().WindowPadding.x * 0.0f + ImGui::GetCursorStartPos().x);
    ImGui::SetNextItemWidth(Px(250));
    if (ImGui::InputTextWithHint("##addr0", "game.exe+1F0  or  [[game.exe+10]+8]", &s.instances[0])) m_structSaveAt = ImGui::GetTime() + 1.0;
    ImGui::SameLine();
    if (s.instances[0].empty()) ImGui::TextDisabled("an address or pointer expression");
    else if (!bases[0]) ImGui::TextColored(kColErr, ICON_WARNING "  can't read that address");
    else
    {
        if (m_mono) ImGui::PushFont(m_mono);
        ImGui::TextDisabled("%s", AddrText(bases[0]).c_str());
        if (m_mono) ImGui::PopFont();
        const std::string cls = CachedRtti(bases[0]);
        if (!cls.empty())
        {
            ImGui::SameLine();
            ImGui::TextColored(kColAccent, "class %s", cls.c_str());
            if (s.name == "Struct" + std::to_string(s.id)) { s.name = cls; m_structSaveAt = ImGui::GetTime() + 1.0; }
        }
    }

    // Row 2: what it is, and actions.
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("Name");
    ImGui::SameLine(labelW + ImGui::GetCursorStartPos().x);
    ImGui::SetNextItemWidth(Px(150));
    if (ImGui::InputText("##name", &s.name)) m_structSaveAt = ImGui::GetTime() + 1.0;
    ImGui::SameLine(0, Px(12));
    ImGui::TextDisabled("Size 0x");
    ImGui::SameLine(0, Px(2));
    ImGui::SetNextItemWidth(Px(105));
    uint32_t size = s.size, step = 0x40;
    if (ImGui::InputScalar("##size", ImGuiDataType_U32, &size, &step, &step, "%X", ImGuiInputTextFlags_CharsHexadecimal))
    {
        s.size = std::clamp<uint32_t>(size, 4, 0x4000);
        s.guessed = false;
        m_structSaveAt = ImGui::GetTime() + 1.0;
    }
    ImGui::SetItemTooltip("Bytes to lay out (hex).");
    ImGui::SameLine(0, Px(12));
    if (ImGui::Button(ICON_REFRESH "##reguess")) { s.guessed = false; s.openRuns.clear(); }
    ImGui::SetItemTooltip("Guess the types again from the current memory\n(fields you typed or named by hand stay).");
    ImGui::SameLine(0, Px(4));
    StructFind& sf = m_structFind[s.id];
    if (Glass::SegmentedButton(ICON_SEARCH "  Find", sf.open)) { sf.open = !sf.open; sf.focus = sf.open; }
    ImGui::SetItemTooltip("Search the values in this struct and what it points to (Ctrl+F).");
    ImGui::SameLine(0, Px(4));
    if (s.instances.size() < kMaxStructInstances && ImGui::Button(ICON_ADD "  Compare"))
    {
        s.instances.push_back("");
        s.groups.resize(s.instances.size(), 0);
        s.groups.back() = s.instances.size() > 2 ? s.groups[s.instances.size() - 2] : 1;
        s.last.clear();
        s.changedAt.clear();
        m_structSaveAt = ImGui::GetTime() + 1.0;
    }
    ImGui::SetItemTooltip("Add another object of the same type as a column, to see which fields differ.");
    ImGui::SameLine(0, Px(4));
    if (Glass::SegmentedButton("0x##hexints", s.hexInts)) s.hexInts = !s.hexInts;
    ImGui::SetItemTooltip("Show integer fields in hex");
    ImGui::SameLine(0, Px(4));
    if (ImGui::Button(ICON_COPY "##copyc")) ImGui::SetClipboardText(ExportStruct(s, is64).c_str());
    ImGui::SetItemTooltip("Copy as a C struct");
    ImGui::SameLine(0, Px(4));
    if (ImGui::Button(ICON_CODE "##toscripts"))
    {
        CppLoadSource();
        std::string code = ExportStruct(s, is64);
        // Replace an earlier export of the same struct, otherwise insert after the using line.
        const std::string head = "#pragma pack(push, 1)\nstruct " + code.substr(code.find("struct ") + 7, code.find(" {") - code.find("struct ") - 7) + " {";
        size_t at = m_cppSource.find(head);
        if (at != std::string::npos)
        {
            size_t end = m_cppSource.find("layout\");\n", at);
            if (end != std::string::npos) m_cppSource.replace(at, end + 10 - at, code);
        }
        else
        {
            size_t ins = m_cppSource.find("using namespace memhook;\n");
            ins = ins == std::string::npos ? 0 : ins + 25;
            m_cppSource.insert(ins, "\n" + code);
        }
        m_cppSaveAt = ImGui::GetTime() + 0.5;
        OpenWindow(m_showCppHook, kWinCppHook);
        Log("Sent struct " + s.name + " to Scripts");
    }
    ImGui::SetItemTooltip("Send the C struct to Scripts");
    ImGui::SameLine(0, Px(10));
    ImGui::TextDisabled(ICON_HELP);
    if (ImGui::BeginItemTooltip())
    {
        ImGui::TextUnformatted("Hover a row and press a key to set its type:");
        if (m_mono) ImGui::PushFont(m_mono);
        ImGui::TextDisabled("1 2 4 8  hex      I  int32    U  uint32\n"
                            "Q        int64    F  float    D  double\n"
                            "P        pointer  S  text     W  UTF-16");
        if (m_mono) ImGui::PopFont();
        ImGui::Spacing();
        ImGui::TextUnformatted("Double-click a value to write it, a name to rename it.\n"
                               "Hover a value for every way to read it. Right-click for more.\n"
                               "Ctrl+F searches values, F3 jumps to the next hit.\n"
                               "Changed values flash; brighter types were set by hand.");
        ImGui::EndTooltip();
    }

    // Extra instances, for comparing.
    for (size_t i = 1; i < s.instances.size(); i++)
    {
        ImGui::PushID((int)i);
        s.groups.resize(s.instances.size(), 0);
        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("#%d", (int)i + 1);
        ImGui::SameLine(labelW + ImGui::GetCursorStartPos().x);
        ImGui::SetNextItemWidth(Px(250));
        if (ImGui::InputTextWithHint("##addr", "another object's address", &s.instances[i])) m_structSaveAt = ImGui::GetTime() + 1.0;
        ImGui::SameLine();
        if (ImGui::SmallButton(s.groups[i] ? "B##grp" : "A##grp")) s.groups[i] ^= 1, m_structSaveAt = ImGui::GetTime() + 1.0;
        ImGui::SetItemTooltip("Compare group. Put e.g. your own player in A and enemies in B, then show\n"
                              "fields that are the same within each group but differ between them.");
        ImGui::SameLine();
        bool removed = ImGui::SmallButton(ICON_DELETE "##rm");
        ImGui::SetItemTooltip("Stop comparing with this one");
        ImGui::SameLine();
        if (s.instances[i].empty()) ImGui::TextDisabled("enter an address");
        else if (!bases[i]) ImGui::TextColored(kColErr, "can't read that address");
        else
        {
            if (m_mono) ImGui::PushFont(m_mono);
            ImGui::TextDisabled("%s", AddrText(bases[i]).c_str());
            if (m_mono) ImGui::PopFont();
        }
        ImGui::PopID();
        if (removed)
        {
            s.instances.erase(s.instances.begin() + i);
            if (i < s.groups.size()) s.groups.erase(s.groups.begin() + i);
            s.last.clear();
            s.changedAt.clear();
            m_structSaveAt = ImGui::GetTime() + 1.0;
            break;
        }
    }
    if (s.instances.size() > 1)
    {
        static const char* const kFilters[] = { "All fields", "Fields that differ", "Same in each group, A != B", "Fields that are the same" };
        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("Show");
        ImGui::SameLine(labelW + ImGui::GetCursorStartPos().x);
        ImGui::SetNextItemWidth(Px(250));
        int fsel = (int)s.filter;
        if (ImGui::Combo("##sfilter", &fsel, kFilters, IM_ARRAYSIZE(kFilters))) s.filter = (StructFilter)fsel;
        ImGui::SameLine();
        ImGui::TextDisabled("%d differ, %d split A/B", s.differCount, s.splitCount);
    }
    ImGui::PopStyleVar();
}

void App::DrawStructures()
{
    LoadStructsOnce();

    if (!Glass::BeginPanel(kWinStruct, &m_showStructs, ImVec2(Px(820), Px(620)))) return;

    if (EndIfNoProcess(ICON_LAYERS, "Attach to a process, then right-click any address and choose Dissect structure here.")) return;

    // Nothing open: say what this is and take an address right here.
    if (m_structs.empty())
    {
        // The message and the address box as one block, a little above the middle.
        const ImVec2 avail = ImGui::GetContentRegionAvail();
        const float em = ImGui::GetFontSize(), blockH = em * 13.0f;
        ImGui::Dummy(ImVec2(0, std::max(0.0f, (avail.y - blockH - ImGui::GetFrameHeight() * 2) * 0.4f)));
        if (ImGui::BeginChild("##empty", ImVec2(0, blockH)))
            Glass::EmptyState(ICON_LAYERS, "Dissect a structure",
                              "Lays memory out as typed fields, follows pointers and compares objects. Enter an "
                              "address, or right-click one anywhere in x90 and choose Dissect structure here.");
        ImGui::EndChild();
        const float w = Px(300), bw = Px(90);
        ImGui::SetCursorPosX(std::max(0.0f, (ImGui::GetContentRegionAvail().x - w - bw - Px(6)) * 0.5f));
        ImGui::SetNextItemWidth(w);
        bool enter = ImGui::InputTextWithHint("##newaddr", "game.exe+1F0  or  [[game.exe+10]+8]", &m_structNewAddr,
                                              ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SameLine(0, Px(6));
        uint64_t a = 0;
        const bool valid = !m_structNewAddr.empty() && EvaluateAddress(m_proc, m_structNewAddr, a) && a;
        ImGui::BeginDisabled(!valid);
        if ((Glass::AccentButton("Dissect", ImVec2(bw, 0)) || enter) && valid)
        {
            NewStructTab(0);
            m_structs.back().instances[0] = m_structNewAddr;
            m_structNewAddr.clear();
        }
        ImGui::EndDisabled();
        if (!m_structNewAddr.empty() && !valid)
        {
            const char* msg = "can't read that address";
            ImGui::SetCursorPosX(std::max(0.0f, (ImGui::GetContentRegionAvail().x - ImGui::CalcTextSize(msg).x) * 0.5f));
            ImGui::TextColored(kColErr, "%s", msg);
        }
        if (m_structSaveAt != 0 && ImGui::GetTime() >= m_structSaveAt) StructFlushSave();
        ImGui::End();
        return;
    }

    if (ImGui::BeginTabBar("##structs", ImGuiTabBarFlags_Reorderable | ImGuiTabBarFlags_FittingPolicyScroll |
                                            ImGuiTabBarFlags_TabListPopupButton | ImGuiTabBarFlags_AutoSelectNewTabs))
    {
        if (ImGui::TabItemButton(ICON_ADD, ImGuiTabItemFlags_Trailing | ImGuiTabItemFlags_NoTooltip)) NewStructTab(0);
        ImGui::SetItemTooltip("New structure");

        m_structDrawing = true;
        for (size_t si = 0; si < m_structs.size(); si++)
        {
            StructDef& s = m_structs[si];
            bool keep = true;
            std::string label = s.name + "###st" + std::to_string(s.id);
            ImGuiTabItemFlags tf = m_structFocus == s.id ? ImGuiTabItemFlags_SetSelected : 0;
            if (ImGui::BeginTabItem(label.c_str(), &keep, tf))
            {
                ImGui::PushID(s.id);
                if (s.instances.empty()) { s.instances.push_back(""); s.groups.assign(1, 0); }
                // Resolve instance addresses.
                std::vector<uint64_t> bases(s.instances.size(), 0);
                for (size_t i = 0; i < s.instances.size(); i++)
                    if (!s.instances[i].empty()) EvaluateAddress(m_proc, s.instances[i], bases[i]);

                DrawStructHeader(s, bases);

                StructFind& sf = m_structFind[s.id];
                if (ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows) && ImGui::GetIO().KeyCtrl &&
                    ImGui::IsKeyPressed(ImGuiKey_F, false))
                    sf.open = sf.focus = true;
                if (bases[0]) DrawStructFind(s, sf);

                // (Re)guess the layout from instance #1 when needed.
                if (bases[0] && (!s.guessed || s.guessedFor != s.instances[0]))
                {
                    std::vector<uint8_t> mem(s.size);
                    if (m_proc.Read(bases[0], mem.data(), s.size) > 0)
                    {
                        s.fields = GuessLayout(m_proc, bases[0], mem.data(), s.size, s.fields);
                        s.expanded.clear();
                        s.openRuns.clear();
                        s.guessed = true;
                        s.guessedFor = s.instances[0];
                        s.last.clear();
                        s.changedAt.clear();
                        sf.ran.clear();
                    }
                }

                ImGui::Spacing();
                if (s.fields.empty() || !bases[0])
                {
                    if (s.instances[0].empty())
                        Glass::EmptyState(ICON_LAYERS, "Enter an address",
                                          "Type it in the Address box above: a plain address, module+offset, or a pointer "
                                          "path like [[game.exe+10]+8]. Right-click an address anywhere in x90 and choose "
                                          "Dissect structure here to open one directly.");
                    else
                        Glass::EmptyState(ICON_WARNING, "Can't read that address",
                                          "The expression doesn't resolve to readable memory in this process right now. "
                                          "Check the module name and offsets, or that the object still exists.");
                }
                else
                {
                    const int cols = 3 + (int)s.instances.size();
                    if (ImGui::BeginTable("##fields", cols, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable |
                                                                ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_SizingFixedFit |
                                                                ImGuiTableFlags_PadOuterX))
                    {
                        ImGui::TableSetupScrollFreeze(0, 1);
                        ImGui::TableSetupColumn("Offset", ImGuiTableColumnFlags_WidthFixed, Px(96));
                        ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed, Px(80));
                        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthFixed, Px(130));
                        for (size_t i = 0; i < s.instances.size(); i++)
                            ImGui::TableSetupColumn((s.instances.size() > 1 ? "#" + std::to_string(i + 1) + (i < s.groups.size() && s.groups[i] ? "  B" : "  A")
                                                                            : std::string("Value"))
                                                        .c_str(),
                                                    ImGuiTableColumnFlags_WidthStretch);
                        ImGui::TableHeadersRow();
                        m_structFindDraw = &sf;
                        StructRows(s, s.fields, bases, 0, "");
                        m_structFindDraw = nullptr;
                        ImGui::EndTable();
                    }
                }
                ImGui::PopID();
                ImGui::EndTabItem();
            }
            if (!keep)
            {
                m_structFind.erase(s.id);
                m_structs.erase(m_structs.begin() + si);
                m_structSaveAt = ImGui::GetTime() + 0.2;
                break;
            }
        }
        m_structDrawing = false;
        ImGui::EndTabBar();
    }
    m_structFocus = 0;
    for (const auto& [address, newTab] : std::exchange(m_structOpenQueue, {}))
        newTab ? NewStructTab(address) : OpenStructure(address); // sets m_structFocus for next frame

    // Deferred edits (the row loop holds references into the field vectors).
    auto fieldsAt = [&](StructDef& s, const std::string& path) -> std::vector<StructField>* {
        if (path.empty()) return &s.fields;
        auto it = s.expanded.find(path);
        return it == s.expanded.end() ? nullptr : &it->second;
    };
    auto findDef = [&](int id) -> StructDef* {
        for (auto& s : m_structs) if (s.id == id) return &s;
        return nullptr;
    };
    if (m_structToggle.id)
    {
        if (StructDef* s = findDef(m_structToggle.id))
        {
            if (s->expanded.count(m_structToggle.key))
            {
                // Collapse it and everything below it.
                for (auto it = s->expanded.begin(); it != s->expanded.end();)
                    if (it->first == m_structToggle.key || it->first.rfind(m_structToggle.key + "/", 0) == 0) it = s->expanded.erase(it);
                    else ++it;
            }
            else
            {
                // Guess the target's layout from instance #1's pointer.
                uint64_t target = 0;
                std::vector<uint8_t> mem(0x80);
                if (ResolveStructPath(*s, 0, m_structToggle.key, target) && m_proc.Read(target, mem.data(), mem.size()) > 0)
                    s->expanded[m_structToggle.key] = GuessLayout(m_proc, target, mem.data(), (uint32_t)mem.size(), {});
            }
        }
        m_structToggle = {};
    }
    if (m_structMore.id)
    {
        if (StructDef* s = findDef(m_structMore.id))
            if (std::vector<StructField>* fields = fieldsAt(*s, m_structMore.path))
                ReflowStructFields(*s, m_structMore.path, Span(*fields, m_proc.Is64()) + 0x80);
        m_structMore = {};
    }
    if (m_structPending.id)
    {
        if (StructDef* s = findDef(m_structPending.id))
            if (std::vector<StructField>* fields = fieldsAt(*s, m_structPending.path))
            {
                for (auto& f : *fields)
                    if (f.offset == m_structPending.offset)
                    {
                        f.kind = m_structPending.kind;
                        f.user = true;
                        if ((f.kind == FieldKind::Ascii || f.kind == FieldKind::Utf16) && f.len == 0) f.len = 16;
                    }
                // Re-flow the fields after it around the new size (guesses only; typed fields stay).
                ReflowStructFields(*s, m_structPending.path);
            }
        m_structPending = {};
    }

    // Rename / edit-value popup.
    if (m_structOpenEdit)
    {
        ImGui::OpenPopup("##structedit");
        m_structOpenEdit = false;
    }
    if (ImGui::BeginPopup("##structedit"))
    {
        const bool is64 = m_proc.Is64();
        StructDef* s = findDef(m_structEdit.id);
        std::vector<StructField>* fields = s ? fieldsAt(*s, m_structEdit.path) : nullptr;
        StructField* f = nullptr;
        if (fields)
            for (auto& x : *fields) if (x.offset == m_structEdit.offset) f = &x;
        if (!f) ImGui::CloseCurrentPopup();
        else
        {
            ImGui::TextDisabled(m_structEdit.mode == 2 ? "Rename field %04X" : "New value for field %04X (Enter to write)", f->offset);
            if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
            ImGui::SetNextItemWidth(Px(240));
            bool enter = ImGui::InputText("##v", m_structBuf, sizeof(m_structBuf), ImGuiInputTextFlags_EnterReturnsTrue);
            if (enter)
            {
                if (m_structEdit.mode == 2)
                {
                    f->name = m_structBuf;
                    f->user = true; // a named field keeps its type when re-guessing
                    m_structSaveAt = ImGui::GetTime() + 1.0;
                }
                else
                {
                    uint64_t at = 0;
                    const bool okAddr = ResolveStructPath(*s, (size_t)m_structEdit.inst, m_structEdit.path, at);
                    bool hex;
                    ValueType vt = EditType(f->kind, is64, hex);
                    ParsedValue pv = ParseValue(vt, m_structBuf, hex);
                    const uint32_t room = FieldSize(f->kind, f->len, is64);
                    if (okAddr && pv.ok)
                    {
                        std::vector<uint8_t> bytes = pv.bytes;
                        if (bytes.size() > room) bytes.resize(room);
                        if ((vt == ValueType::String || vt == ValueType::WString) && bytes.size() < room) bytes.resize(bytes.size() + (vt == ValueType::WString ? 2 : 1), 0);
                        if (!m_proc.Write(at + f->offset, bytes.data(), bytes.size())) Log("Write failed at " + AddrText(at + f->offset));
                    }
                    else Log(pv.ok ? "Could not resolve the field's address" : std::string("Not a valid ") + ValueTypeName(vt) + " value");
                }
                ImGui::CloseCurrentPopup();
            }
        }
        ImGui::EndPopup();
    }

    if (m_structSaveAt != 0 && ImGui::GetTime() >= m_structSaveAt) StructFlushSave();
    ImGui::End();
}
