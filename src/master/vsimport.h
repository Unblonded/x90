#pragma once
// Reads Visual Studio solutions (.sln, .slnx) and C++ projects (.vcxproj, with their .vcxproj.filters)
// for x90 master: which projects a solution has, and for one project its files, filters and the
// settings a script DLL build uses (include and library folders, defines, libraries, runtime).
// Release|x64 is the configuration read when the project has it (x90 builds 64-bit DLLs only).
// Included by master.cpp only.
#include <algorithm>
#include <cstring>
#include <iterator>
#include <string>
#include <vector>
#include <windows.h>
#include "../core/strutil.h"

namespace vsimport
{
struct ProjectRef
{
    std::string name;
    std::string path; // full path of the .vcxproj
};

struct Project
{
    struct Item
    {
        std::string path;   // full
        std::string filter; // "" when the .filters file doesn't place it
    };
    std::string name;       // ProjectName, or the file's name
    std::string targetName; // TargetName, if set
    std::string config;     // the configuration read, "Release|x64"
    std::string configType; // DynamicLibrary, Application, StaticLibrary, ...
    std::vector<std::string> filters;
    std::vector<Item> items;
    std::string includeDirs, defines, libDirs, libs; // ';'-separated, full paths, macros expanded
    bool md = false;                 // RuntimeLibrary MultiThreadedDLL (/MD)
    std::vector<std::string> notes;  // what was left out, for the Output window
};

namespace detail
{
inline std::string Low(std::string s)
{
    for (char& c : s) c = (char)tolower((unsigned char)c);
    return s;
}
inline std::string Dir(const std::string& p)
{
    const size_t s = p.find_last_of("\\/");
    return s == std::string::npos ? std::string(".") : p.substr(0, s);
}
inline std::string FileNameOf(const std::string& p)
{
    const size_t s = p.find_last_of("\\/");
    return s == std::string::npos ? p : p.substr(s + 1);
}
inline std::string StemOf(const std::string& p)
{
    const std::string f = FileNameOf(p);
    const size_t d = f.find_last_of('.');
    return d == std::string::npos ? f : f.substr(0, d);
}
inline bool IsAbs(const std::string& p) { return (p.size() > 1 && p[1] == ':') || p.rfind("\\\\", 0) == 0; }
inline bool EndsWithI(const std::string& s, const char* tail)
{
    const size_t n = strlen(tail);
    return s.size() >= n && !_stricmp(s.c_str() + s.size() - n, tail);
}

inline std::wstring Wide(const std::string& s)
{
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), w.data(), n);
    return w;
}
inline std::string Utf8(const std::wstring& w)
{
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

// a/b\..\c -> a\c, full.
inline std::string Normal(std::string p)
{
    std::replace(p.begin(), p.end(), '/', '\\');
    std::wstring w(32768, L'\0');
    const DWORD len = GetFullPathNameW(Wide(p).c_str(), (DWORD)w.size(), w.data(), nullptr);
    if (!len || len >= w.size()) return p;
    w.resize(len);
    std::string out = Utf8(w);
    while (out.size() > 3 && out.back() == '\\') out.pop_back();
    return out;
}
inline std::string Join(const std::string& dir, const std::string& rel) { return Normal(IsAbs(rel) ? rel : dir + "\\" + rel); }

// The file as UTF-8 (VS writes UTF-8 with a BOM; older files are sometimes UTF-16).
inline bool ReadUtf8(const std::string& path, std::string& out)
{
    if (!ReadTextFile(Wide(path), out)) return false;
    if (out.size() >= 2 && (unsigned char)out[0] == 0xFF && (unsigned char)out[1] == 0xFE)
        out = Utf8(std::wstring((const wchar_t*)(out.data() + 2), (out.size() - 2) / 2));
    else if (out.size() >= 3 && (unsigned char)out[0] == 0xEF && (unsigned char)out[1] == 0xBB && (unsigned char)out[2] == 0xBF)
        out.erase(0, 3);
    return true;
}

inline std::string Unescape(std::string s)
{
    static const struct { const char* from; char to; } kEnt[] = { { "&lt;", '<' }, { "&gt;", '>' }, { "&quot;", '"' }, { "&apos;", '\'' }, { "&amp;", '&' } };
    for (const auto& e : kEnt)
        for (size_t at = 0; (at = s.find(e.from, at)) != std::string::npos; at++) s.replace(at, strlen(e.from), 1, e.to);
    return s;
}

// A small XML reader: enough for MSBuild and .slnx files (elements, attributes, text).
struct Node
{
    std::string tag; // without any namespace prefix
    std::vector<std::pair<std::string, std::string>> attrs;
    std::string text;
    std::vector<Node> kids;
    const std::string* Attr(const char* name) const
    {
        for (const auto& a : attrs)
            if (!_stricmp(a.first.c_str(), name)) return &a.second;
        return nullptr;
    }
    const Node* Kid(const char* name) const
    {
        for (const Node& k : kids)
            if (!_stricmp(k.tag.c_str(), name)) return &k;
        return nullptr;
    }
    bool Is(const char* name) const { return !_stricmp(tag.c_str(), name); }
};

inline void ParseXml(const std::string& s, Node& root)
{
    std::vector<Node*> stack{ &root };
    size_t i = 0;
    while (i < s.size())
    {
        const size_t lt = s.find('<', i);
        if (lt == std::string::npos || lt + 1 >= s.size()) break;
        if (lt > i) stack.back()->text += Unescape(s.substr(i, lt - i));
        if (s.compare(lt, 4, "<!--") == 0)
        {
            const size_t e = s.find("-->", lt);
            i = e == std::string::npos ? s.size() : e + 3;
            continue;
        }
        if (s.compare(lt, 9, "<![CDATA[") == 0)
        {
            const size_t e = s.find("]]>", lt);
            stack.back()->text += s.substr(lt + 9, (e == std::string::npos ? s.size() : e) - lt - 9);
            i = e == std::string::npos ? s.size() : e + 3;
            continue;
        }
        if (s[lt + 1] == '?' || s[lt + 1] == '!')
        {
            const size_t e = s.find('>', lt);
            i = e == std::string::npos ? s.size() : e + 1;
            continue;
        }
        // The tag's end, past quoted attribute values (they may hold '>').
        size_t e = lt + 1;
        char q = 0;
        for (; e < s.size(); e++)
        {
            if (q) { if (s[e] == q) q = 0; }
            else if (s[e] == '"' || s[e] == '\'') q = s[e];
            else if (s[e] == '>') break;
        }
        if (e >= s.size()) break;
        std::string body = s.substr(lt + 1, e - lt - 1);
        i = e + 1;
        if (!body.empty() && body[0] == '/')
        {
            if (stack.size() > 1) stack.pop_back();
            continue;
        }
        const bool selfClose = !body.empty() && body.back() == '/';
        if (selfClose) body.pop_back();
        Node n;
        size_t k = 0;
        while (k < body.size() && !isspace((unsigned char)body[k])) k++;
        n.tag = body.substr(0, k);
        if (const size_t colon = n.tag.find(':'); colon != std::string::npos) n.tag = n.tag.substr(colon + 1);
        while (k < body.size())
        {
            while (k < body.size() && isspace((unsigned char)body[k])) k++;
            const size_t ns = k;
            while (k < body.size() && body[k] != '=' && !isspace((unsigned char)body[k])) k++;
            const std::string name = body.substr(ns, k - ns);
            while (k < body.size() && (isspace((unsigned char)body[k]) || body[k] == '=')) k++;
            if (k >= body.size() || (body[k] != '"' && body[k] != '\'')) break;
            const char qc = body[k++];
            const size_t vs = k;
            while (k < body.size() && body[k] != qc) k++;
            if (!name.empty()) n.attrs.push_back({ name, Unescape(body.substr(vs, k - vs)) });
            k++;
        }
        stack.back()->kids.push_back(std::move(n));
        if (!selfClose) stack.push_back(&stack.back()->kids.back());
    }
}

// Does an MSBuild Condition hold for the configuration? Knows the usual '$(Configuration)|$(Platform)'=='X|Y'
// and tests on $(Configuration) or $(Platform) alone; anything else is taken to hold.
inline bool ConditionHolds(const std::string* cond, const std::string& config)
{
    if (!cond || Trim(*cond).empty()) return true;
    const std::string c = Low(*cond);
    const bool negated = c.find("!=") != std::string::npos;
    bool holds = true;
    if (c.find("$(configuration)|$(platform)") != std::string::npos) holds = c.find("'" + Low(config) + "'") != std::string::npos;
    else
    {
        const size_t bar = config.find('|');
        const std::string cfg = Low(config.substr(0, bar)), plat = Low(bar == std::string::npos ? std::string() : config.substr(bar + 1));
        if (c.find("$(configuration)") != std::string::npos && c.find("'" + cfg + "'") == std::string::npos) holds = false;
        if (c.find("$(platform)") != std::string::npos && c.find("'" + plat + "'") == std::string::npos) holds = false;
        if (c.find("$(configuration)") == std::string::npos && c.find("$(platform)") == std::string::npos) return true;
    }
    return negated ? !holds : holds;
}

using Macros = std::vector<std::pair<std::string, std::string>>;

inline std::string ExpandOne(std::string v, const Macros& macros)
{
    for (const auto& m : macros)
    {
        const std::string key = "$(" + Low(m.first) + ")";
        for (size_t at = 0; (at = Low(v).find(key, at)) != std::string::npos; at += m.second.size()) v.replace(at, key.size(), m.second);
    }
    return v;
}

// Each ';' entry with the $(Macro)s it knows expanded; one with a macro it doesn't know, or %(...), is
// dropped (and noted when `what` is set).
inline std::vector<std::string> ExpandList(const std::string& list, const Macros& macros, const char* what, std::vector<std::string>& notes)
{
    std::vector<std::string> out;
    size_t start = 0;
    while (start <= list.size())
    {
        size_t semi = list.find(';', start);
        if (semi == std::string::npos) semi = list.size();
        std::string v = Trim(list.substr(start, semi - start));
        start = semi + 1;
        if (v.empty() || v.find("%(") != std::string::npos) continue;
        v = ExpandOne(v, macros);
        if (v.find("$(") != std::string::npos)
        {
            // VS's own folders ($(VC_IncludePath) and friends) come with the compiler anyway.
            if (what && Low(v).find("$(vc_") == std::string::npos && Low(v).find("$(windowssdk_") == std::string::npos &&
                Low(v).find("$(netfx") == std::string::npos)
                notes.push_back(std::string(what) + " " + v + " left out: x90 doesn't know that macro.");
            continue;
        }
        if (std::find(out.begin(), out.end(), v) == out.end()) out.push_back(v);
    }
    return out;
}
inline std::string JoinList(const std::vector<std::string>& v)
{
    std::string s;
    for (const std::string& x : v) s += (s.empty() ? "" : ";") + x;
    return s;
}
} // namespace detail

// The C++ projects a solution lists (.sln text or .slnx XML), in its order.
inline bool ReadSln(const std::string& sln, std::vector<ProjectRef>& out, std::string& error)
{
    using namespace detail;
    out.clear();
    std::string text;
    if (!ReadUtf8(sln, text))
    {
        error = "Couldn't read " + sln + ".";
        return false;
    }
    const std::string dir = Dir(sln);
    if (EndsWithI(sln, ".slnx"))
    {
        Node root;
        ParseXml(text, root);
        // In document order; folders hold projects too.
        auto walk = [&](auto&& self, const Node& n) -> void {
            for (const Node& k : n.kids)
            {
                if (k.Is("Project"))
                    if (const std::string* p = k.Attr("Path"); p && EndsWithI(*p, ".vcxproj")) out.push_back({ StemOf(*p), Join(dir, *p) });
                self(self, k);
            }
        };
        walk(walk, root);
    }
    else
    {
        // Project("{type}") = "Name", "relative\path.vcxproj", "{guid}"
        size_t at = 0;
        while ((at = text.find("Project(\"", at)) != std::string::npos)
        {
            const size_t eol = text.find('\n', at);
            const std::string line = text.substr(at, eol == std::string::npos ? std::string::npos : eol - at);
            at = eol == std::string::npos ? text.size() : eol;
            std::vector<std::string> q;
            for (size_t k = line.find('='); k != std::string::npos && q.size() < 2;)
            {
                const size_t a = line.find('"', k);
                if (a == std::string::npos) break;
                const size_t b = line.find('"', a + 1);
                if (b == std::string::npos) break;
                q.push_back(line.substr(a + 1, b - a - 1));
                k = b + 1;
            }
            if (q.size() == 2 && EndsWithI(q[1], ".vcxproj")) out.push_back({ q[0], Join(dir, q[1]) });
        }
    }
    if (out.empty())
    {
        error = FileNameOf(sln) + " has no C++ projects (.vcxproj) in it.";
        return false;
    }
    return true;
}

// slnPath: the solution it came from, for $(SolutionDir); "" when the project is opened on its own.
inline bool ReadVcxproj(const std::string& vcxproj, const std::string& slnPath, Project& out, std::string& error)
{
    using namespace detail;
    out = Project{};
    std::string text;
    if (!ReadUtf8(vcxproj, text))
    {
        error = "Couldn't read " + vcxproj + ".";
        return false;
    }
    Node root;
    ParseXml(text, root);
    const Node* proj = root.Kid("Project");
    if (!proj)
    {
        error = FileNameOf(vcxproj) + " isn't an MSBuild project.";
        return false;
    }
    const std::string dir = Dir(vcxproj);

    // The configuration: Release|x64, else any x64 one, else the first.
    std::vector<std::string> configs;
    for (const Node& g : proj->kids)
        if (g.Is("ItemGroup"))
            for (const Node& k : g.kids)
                if (k.Is("ProjectConfiguration"))
                    if (const std::string* inc = k.Attr("Include")) configs.push_back(*inc);
    out.config = "Release|x64";
    if (!configs.empty() && std::none_of(configs.begin(), configs.end(), [](const std::string& c) { return !_stricmp(c.c_str(), "Release|x64"); }))
    {
        auto x64 = std::find_if(configs.begin(), configs.end(), [](const std::string& c) { return Low(c).find("|x64") != std::string::npos; });
        out.config = x64 != configs.end() ? *x64 : configs.front();
        out.notes.push_back("The project has no Release|x64 configuration: read " + out.config + " instead.");
    }
    auto each = [&](const char* groupTag, auto&& fn) {
        for (const Node& g : proj->kids)
            if (g.Is(groupTag) && ConditionHolds(g.Attr("Condition"), out.config))
                for (const Node& k : g.kids)
                    if (ConditionHolds(k.Attr("Condition"), out.config)) fn(k);
    };

    // Properties.
    std::string projectName, includePath, libraryPath;
    each("PropertyGroup", [&](const Node& k) {
        const std::string v = Trim(k.text);
        if (k.Is("ProjectName")) projectName = v;
        else if (k.Is("TargetName")) out.targetName = v;
        else if (k.Is("ConfigurationType")) out.configType = v;
        else if (k.Is("IncludePath")) includePath += ";" + v; // VC++ Directories
        else if (k.Is("LibraryPath")) libraryPath += ";" + v;
    });
    out.name = !projectName.empty() && projectName.find("$(") == std::string::npos ? projectName : StemOf(vcxproj);

    const size_t bar = out.config.find('|');
    const std::string slnDir = slnPath.empty() ? dir : Dir(slnPath);
    const Macros macros = {
        { "ProjectDir", dir + "\\" },
        { "SolutionDir", slnDir + "\\" },
        { "MSBuildProjectDirectory", dir },
        { "MSBuildThisFileDirectory", dir + "\\" },
        { "ProjectName", out.name },
        { "MSBuildProjectName", StemOf(vcxproj) },
        { "SolutionName", slnPath.empty() ? out.name : StemOf(slnPath) },
        { "Configuration", out.config.substr(0, bar) },
        { "Platform", bar == std::string::npos ? std::string("x64") : out.config.substr(bar + 1) },
        { "PlatformTarget", "x64" },
        { "PlatformShortName", "x64" },
    };
    out.targetName = ExpandOne(out.targetName, macros);
    if (out.targetName.find("$(") != std::string::npos) out.targetName.clear();

    // Compiler and linker settings.
    std::string inc = includePath, def, libDirs = libraryPath, libs, runtime;
    each("ItemDefinitionGroup", [&](const Node& tool) {
        for (const Node& k : tool.kids)
        {
            if (!ConditionHolds(k.Attr("Condition"), out.config)) continue;
            if (tool.Is("ClCompile"))
            {
                if (k.Is("AdditionalIncludeDirectories")) inc += ";" + k.text;
                else if (k.Is("PreprocessorDefinitions")) def += ";" + k.text;
                else if (k.Is("RuntimeLibrary")) runtime = Trim(k.text);
            }
            else if (tool.Is("Link") || tool.Is("Lib"))
            {
                if (k.Is("AdditionalLibraryDirectories")) libDirs += ";" + k.text;
                else if (k.Is("AdditionalDependencies")) libs += ";" + k.text;
            }
        }
    });
    std::vector<std::string> dirs = ExpandList(inc, macros, "Include folder", out.notes);
    for (std::string& d : dirs) d = Join(dir, d);
    out.includeDirs = JoinList(dirs);
    dirs = ExpandList(libDirs, macros, "Library folder", out.notes);
    for (std::string& d : dirs) d = Join(dir, d);
    out.libDirs = JoinList(dirs);
    // Defines x90 sets itself, or that only mean something to a VS build, are left out.
    std::vector<std::string> defs;
    for (const std::string& d : ExpandList(def, macros, nullptr, out.notes))
    {
        const std::string l = Low(d);
        if (l == "ndebug" || l == "_debug" || l == "_windows" || l == "_usrdll" || l == "win32" || l == "_console" || l == "_lib" ||
            EndsWithI(l, "_exports"))
            continue;
        defs.push_back(d);
    }
    out.defines = JoinList(defs);
    // Libraries x90 links anyway (kernel32, user32, ...) are left out.
    static const char* const kDefault[] = { "kernel32.lib", "user32.lib", "gdi32.lib", "winspool.lib", "comdlg32.lib", "advapi32.lib",
                                            "shell32.lib",  "ole32.lib",  "oleaut32.lib", "uuid.lib", "odbc32.lib",   "odbccp32.lib" };
    std::vector<std::string> keep;
    for (const std::string& l : ExpandList(libs, macros, "Library", out.notes))
        if (std::none_of(std::begin(kDefault), std::end(kDefault), [&](const char* d) { return !_stricmp(d, l.c_str()); })) keep.push_back(l);
    out.libs = JoinList(keep);
    out.md = runtime == "MultiThreadedDLL" || runtime == "MultiThreadedDebugDLL";

    // Files.
    static const char* const kItemTags[] = { "ClCompile", "ClInclude", "None", "Text", "ResourceCompile", "Image", "MASM", "CustomBuild", "Natvis" };
    for (const Node& g : proj->kids)
    {
        if (!g.Is("ItemGroup") || !ConditionHolds(g.Attr("Condition"), out.config)) continue;
        for (const Node& k : g.kids)
        {
            if (std::none_of(std::begin(kItemTags), std::end(kItemTags), [&](const char* t) { return k.Is(t); })) continue;
            const std::string* inc = k.Attr("Include");
            if (!inc || inc->empty() || !ConditionHolds(k.Attr("Condition"), out.config)) continue;
            std::string path = ExpandOne(*inc, macros);
            if (path.find('*') != std::string::npos || path.find("$(") != std::string::npos || path.find("@(") != std::string::npos)
            {
                out.notes.push_back(*inc + " left out: x90 doesn't expand wildcards or unknown macros in file lists.");
                continue;
            }
            // Excluded from this configuration's build: left out, as VS leaves it out of the build.
            bool excluded = false;
            for (const Node& m : k.kids)
                if (m.Is("ExcludedFromBuild") && ConditionHolds(m.Attr("Condition"), out.config) && Low(Trim(m.text)) == "true") excluded = true;
            if (excluded && k.Is("ClCompile"))
            {
                out.notes.push_back(FileNameOf(path) + " left out: it's excluded from the " + out.config + " build.");
                continue;
            }
            const std::string full = Join(dir, path);
            if (std::none_of(out.items.begin(), out.items.end(), [&](const Project::Item& it) { return !_stricmp(it.path.c_str(), full.c_str()); }))
                out.items.push_back({ full, "" });
        }
    }

    // Filters (Solution Explorer's folders), from <project>.vcxproj.filters.
    std::string ftext;
    if (ReadUtf8(vcxproj + ".filters", ftext))
    {
        Node froot;
        ParseXml(ftext, froot);
        if (const Node* fp = froot.Kid("Project"))
            for (const Node& g : fp->kids)
            {
                if (!g.Is("ItemGroup")) continue;
                for (const Node& k : g.kids)
                {
                    const std::string* inc = k.Attr("Include");
                    if (!inc) continue;
                    if (k.Is("Filter"))
                    {
                        if (std::find(out.filters.begin(), out.filters.end(), *inc) == out.filters.end()) out.filters.push_back(*inc);
                        continue;
                    }
                    const Node* f = k.Kid("Filter");
                    if (!f) continue;
                    const std::string full = Join(dir, ExpandOne(*inc, macros));
                    for (Project::Item& it : out.items)
                        if (!_stricmp(it.path.c_str(), full.c_str())) it.filter = Trim(f->text);
                }
            }
    }
    for (const Project::Item& it : out.items)
    {
        if (it.filter.empty()) continue;
        // A nested filter's parents ("A" for "A\B") are filters too.
        for (size_t s = 0; (s = it.filter.find('\\', s)) != std::string::npos; s++)
            if (std::find(out.filters.begin(), out.filters.end(), it.filter.substr(0, s)) == out.filters.end()) out.filters.push_back(it.filter.substr(0, s));
        if (std::find(out.filters.begin(), out.filters.end(), it.filter) == out.filters.end()) out.filters.push_back(it.filter);
    }
    if (!out.configType.empty() && out.configType != "DynamicLibrary")
        out.notes.push_back("Visual Studio builds it as " + out.configType + "; x90 master builds it as a DLL for the game.");
    return true;
}
} // namespace vsimport
