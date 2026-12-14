#include "master/master.h"

#include "app/app.h"    // App::CodeDoc, App::MenuKeyCombo
#include "app/app_ui.h" // colours, ErrorText, PickFile
#include "code/detour.h"
#include "code/embedded.h"
#include "code/headerindex.h"
#include "core/paths.h"
#include "core/strutil.h"
#include "master/vsimport.h"
#include "scan/aobscan.h"
#include "ui/icons.h"
#include "ui/ui.h"

#include "imgui.h"
#include "imgui_internal.h"
#include "misc/cpp/imgui_stdlib.h"

#include <windows.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>

namespace
{
const char* const kWinSolution = ICON_LIST "  Solution Explorer###mExplorer";
const char* const kWinProps = ICON_SETTINGS "  Properties###mProps";
const char* const kWinEditor = ICON_CODE "  Editor###mEditor";
const char* const kWinOutput = ICON_LOG "  Output###mOutput";
const char* const kWinErrors = ICON_WARNING "  Error List###mProblems";
const char* const kWinFind = ICON_SEARCH "  Find Results###mFind";

// Icon colours, after Visual Studio's dark theme: C++ files blue, headers purple, filters gold, the
// solution purple, the project blue; green to start or add, red to stop or remove.
constexpr ImU32 kIcoSource = IM_COL32(94, 172, 240, 255);
constexpr ImU32 kIcoHeader = IM_COL32(196, 134, 224, 255);
constexpr ImU32 kIcoText = IM_COL32(168, 176, 190, 255);
constexpr ImU32 kIcoResource = IM_COL32(232, 160, 86, 255);
constexpr ImU32 kIcoFolder = IM_COL32(224, 186, 110, 255);
constexpr ImU32 kIcoSolution = IM_COL32(178, 124, 230, 255);
constexpr ImU32 kIcoProject = IM_COL32(92, 160, 232, 255);
constexpr ImU32 kIcoGreen = IM_COL32(108, 202, 120, 255);
constexpr ImU32 kIcoRed = IM_COL32(236, 96, 90, 255);
constexpr ImU32 kIcoOrange = IM_COL32(234, 152, 72, 255);
constexpr ImU32 kIcoTeal = IM_COL32(78, 201, 176, 255);
constexpr ImU32 kIcoBlue = IM_COL32(110, 178, 255, 255);
constexpr ImU32 kIcoGray = IM_COL32(158, 166, 180, 255);

// The colour that goes with each icon in menus and on buttons.
ImU32 IconColor(const char* icon)
{
    struct Pair { const char* icon; ImU32 col; };
    static const Pair pairs[] = {
        { ICON_ADD, kIcoGreen },        { ICON_OPEN, kIcoFolder },     { ICON_FOLDER, kIcoFolder },  { ICON_FOLDER_OPEN, kIcoFolder },
        { ICON_SAVE, kIcoBlue },        { ICON_LAYERS, kIcoBlue },     { ICON_PLAY, kIcoGreen },     { ICON_CHECK, kIcoGreen },
        { ICON_STOP, kIcoRed },         { ICON_DELETE, kIcoRed },      { ICON_REFRESH, kIcoOrange }, { ICON_NEEDLE, kIcoTeal },
        { ICON_SETTINGS, kIcoGray },    { ICON_SEARCH, kIcoBlue },     { ICON_CODE, kIcoSource },    { ICON_PAGE, kIcoHeader },
        { ICON_MONITOR, kIcoTeal },     { ICON_LOG, kIcoGray },        { ICON_EYE, kIcoSolution },   { ICON_EDIT, kIcoOrange },
        { ICON_COPY, kIcoGray },        { ICON_PACKAGE, kIcoProject }, { ICON_LIST, kIcoSolution },  { ICON_WARNING, kIcoOrange },
        { ICON_ERROR, kIcoRed },        { ICON_FLASH, kIcoOrange },    { ICON_SLIDERS, kIcoTeal },   { ICON_DOC, kIcoText },
        { ICON_ARROW_UP, kIcoBlue },    { ICON_WIN_CLOSE, kIcoGray },
    };
    for (const Pair& pr : pairs)
        if (!strcmp(pr.icon, icon)) return pr.col;
    return kIcoGray;
}

// A file's icon and colour, by its extension.
void FileIcon(const std::string& path, const char*& icon, ImU32& col)
{
    std::string e = path.substr(path.find_last_of('.') == std::string::npos ? path.size() : path.find_last_of('.'));
    for (char& c : e) c = (char)tolower((unsigned char)c);
    if (e == ".cpp" || e == ".c" || e == ".cc" || e == ".cxx") { icon = ICON_CODE; col = kIcoSource; }
    else if (e == ".h" || e == ".hpp" || e == ".hh" || e == ".hxx" || e == ".inl") { icon = ICON_PAGE; col = kIcoHeader; }
    else if (e == ".rc" || e == ".ico" || e == ".png" || e == ".bmp" || e == ".def" || e == ".res") { icon = ICON_PACKAGE; col = kIcoResource; }
    else if (e == ".asm") { icon = ICON_CHIP; col = kIcoOrange; }
    else { icon = ICON_DOC; col = kIcoText; }
}

const char* FileIconOf(const std::string& path)
{
    const char* icon;
    ImU32 col;
    FileIcon(path, icon, col);
    return icon;
}
ImU32 FileColorOf(const std::string& path)
{
    const char* icon;
    ImU32 col;
    FileIcon(path, icon, col);
    return col;
}

// Dims a colour for a disabled item.
ImU32 Faded(ImU32 c) { return (c & 0x00FFFFFF) | ((ImU32)((c >> 24) * 0.35f) << 24); }

// Spaces as wide as an icon and a gap: menu labels start after it, the icon is drawn in it.
const char* IconPad()
{
    static float size = 0;
    static std::string pad;
    if (size != ImGui::GetFontSize())
    {
        size = ImGui::GetFontSize();
        const float want = ImGui::CalcTextSize(ICON_CODE).x + ImGui::GetFontSize() * 0.55f;
        pad.clear();
        while (ImGui::CalcTextSize(pad.c_str()).x < want) pad += ' ';
    }
    return pad.c_str();
}

// A menu item with a coloured icon in front (icon may be null: the label still lines up with the others).
bool IconItem(const char* icon, ImU32 col, const char* label, const char* shortcut = nullptr, bool selected = false, bool enabled = true)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 at = ImGui::GetCursorScreenPos();
    const bool r = ImGui::MenuItem((std::string(IconPad()) + label).c_str(), shortcut, selected, enabled);
    if (icon) dl->AddText(at, enabled ? col : Faded(col), icon);
    return r;
}
bool IconItem(const char* icon, ImU32 col, const std::string& label, const char* shortcut = nullptr, bool selected = false, bool enabled = true)
{
    return IconItem(icon, col, label.c_str(), shortcut, selected, enabled);
}
// A submenu with a coloured icon in front.
bool IconMenu(const char* icon, ImU32 col, const char* label, bool enabled = true)
{
    ImDrawList* dl = ImGui::GetWindowDrawList(); // the parent menu's (BeginMenu switches to the submenu)
    const ImVec2 at = ImGui::GetCursorScreenPos();
    const bool open = ImGui::BeginMenu((std::string(IconPad()) + label).c_str(), enabled);
    if (icon) dl->AddText(at, enabled ? col : Faded(col), icon);
    return open;
}

// Draws a coloured icon and text where the tree node just drawn puts its label (its own label is empty).
void TreeLabel(const char* icon, ImU32 iconCol, const std::string& text, ImU32 textCol = 0, ImFont* font = nullptr)
{
    const ImVec2 mn = ImGui::GetItemRectMin(), mx = ImGui::GetItemRectMax();
    const float fs = ImGui::GetFontSize();
    float x = mn.x + ImGui::GetTreeNodeToLabelSpacing();
    const float y = mn.y + (mx.y - mn.y - ImGui::GetTextLineHeight()) * 0.5f;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddText(ImGui::GetFont(), fs, ImVec2(x, y), iconCol, icon);
    x += ImGui::CalcTextSize(icon).x + fs * 0.4f;
    dl->AddText(font ? font : ImGui::GetFont(), fs, ImVec2(x, y), textCol ? textCol : ImGui::GetColorU32(ImGuiCol_Text), text.c_str());
}

std::wstring W(const std::string& s) { return Utf8ToWide(s); }
std::string U(const std::wstring& s) { return WideToUtf8(s.c_str()); }

bool Exists(const std::string& p) { return GetFileAttributesW(W(p).c_str()) != INVALID_FILE_ATTRIBUTES; }
bool IsDir(const std::string& p)
{
    const DWORD a = GetFileAttributesW(W(p).c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}
std::string Parent(const std::string& p)
{
    const size_t s = p.find_last_of("\\/");
    return s == std::string::npos ? std::string() : p.substr(0, s);
}
std::string FileName(const std::string& p)
{
    const size_t s = p.find_last_of("\\/");
    return s == std::string::npos ? p : p.substr(s + 1);
}
std::string Ext(const std::string& p)
{
    const std::string f = FileName(p);
    const size_t d = f.find_last_of('.');
    return d == std::string::npos ? std::string() : Lower(f.substr(d));
}
std::string Stem(const std::string& p)
{
    const std::string f = FileName(p);
    const size_t d = f.find_last_of('.');
    return d == std::string::npos ? f : f.substr(0, d);
}
bool IsSource(const std::string& p)
{
    const std::string e = Ext(p);
    return e == ".cpp" || e == ".cc" || e == ".cxx" || e == ".c";
}
bool IsCode(const std::string& p)
{
    const std::string e = Ext(p);
    return IsSource(p) || e == ".h" || e == ".hpp" || e == ".hh" || e == ".hxx" || e == ".inl";
}
bool IsText(const std::string& p)
{
    static const char* const kText[] = { ".cpp", ".cc", ".cxx", ".c",   ".h",    ".hpp", ".hh",  ".hxx", ".inl", ".txt",
                                         ".md",  ".ini", ".json", ".asm", ".x90proj", ".def", ".rc", ".py",  ".bat", ".ps1",
                                         ".cmake", ".xml", ".yml", ".yaml", ".log" };
    const std::string e = Ext(p);
    for (const char* t : kText)
        if (e == t) return true;
    return e.empty();
}
// Folders the project view and the build leave out.
bool Skipped(const std::string& name)
{
    return name == ".x90" || name == "bin" || name == ".git" || name == ".vs" || name == "x64" || name == "obj";
}
FILETIME Stamp(const std::string& p)
{
    WIN32_FILE_ATTRIBUTE_DATA d{};
    if (!GetFileAttributesExW(W(p).c_str(), GetFileExInfoStandard, &d)) return FILETIME{};
    return d.ftLastWriteTime;
}
bool SameStamp(const FILETIME& a, const FILETIME& b) { return a.dwLowDateTime == b.dwLowDateTime && a.dwHighDateTime == b.dwHighDateTime; }

bool PickFolder(void* owner, std::string& out)
{
    IFileOpenDialog* dlg = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) return false;
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
    bool ok = false;
    if (SUCCEEDED(dlg->Show((HWND)owner)))
    {
        IShellItem* item = nullptr;
        if (SUCCEEDED(dlg->GetResult(&item)))
        {
            PWSTR path = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)))
            {
                out = U(path);
                CoTaskMemFree(path);
                ok = true;
            }
            item->Release();
        }
    }
    dlg->Release();
    return ok;
}

// "key=value" lines.
std::map<std::string, std::string> ReadKeyValues(const std::string& path)
{
    std::map<std::string, std::string> kv;
    std::string text;
    if (!ReadTextFile(W(path), text)) return kv;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line))
    {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t eq = line.find('=');
        if (eq == std::string::npos || line[0] == '#' || line[0] == ';') continue;
        kv[Trim(line.substr(0, eq))] = Trim(line.substr(eq + 1));
    }
    return kv;
}

bool IsAob(const std::string& expr)
{
    const size_t i = expr.find_first_not_of(" \t");
    return i != std::string::npos && expr.size() >= i + 4 && _strnicmp(expr.c_str() + i, "aob:", 4) == 0;
}

// A HOOK's address text -> the address in the running game ("game.exe+1A2B", pointer paths, "aob:...").
bool Resolve(const Process& proc, const std::string& expr, uint64_t& out, std::string& error)
{
    if (!IsAob(expr)) return EvaluateAddress(proc, expr, out, &error);
    std::string body = expr.substr(expr.find_first_not_of(" \t") + 4), module;
    const size_t colon = body.find(':');
    if (colon != std::string::npos)
    {
        module = Trim(body.substr(0, colon));
        body = body.substr(colon + 1);
    }
    AobPattern pat;
    AobScanOptions o;
    o.executableOnly = true;
    o.includeMapped = false;
    ModuleInfo mod;
    if (!pat.Parse(body, error)) { error = "bad pattern: " + error; return false; }
    if (!module.empty())
    {
        if (!proc.FindModule(module, mod)) { error = "no module named \"" + module + "\" is loaded"; return false; }
        o.start = mod.base;
        o.end = mod.base + mod.size;
    }
    const std::vector<uint64_t> hits = AobFind(proc, pat, o, 2);
    if (hits.empty()) { error = "the pattern isn't in the game"; return false; }
    if (hits.size() > 1) { error = "the pattern matches more than one place: make it longer"; return false; }
    out = hits[0];
    return true;
}

std::string Hex2(const std::vector<uint8_t>& b)
{
    std::string s;
    char t[4];
    for (uint8_t x : b) { snprintf(t, sizeof(t), "%02X", x); s += t; }
    return s;
}
std::vector<uint8_t> Unhex(const std::string& s)
{
    std::vector<uint8_t> b;
    for (size_t i = 0; i + 1 < s.size(); i += 2) b.push_back((uint8_t)strtoul(s.substr(i, 2).c_str(), nullptr, 16));
    return b;
}

const char* kMainTemplate =
    "// %NAME% - an x90 master project. Build (F7) makes bin\\%NAME%.dll; F5 builds it and loads it into the\n"
    "// game. The DLL works on its own too: load it with any injector.\n"
    "//\n"
    "// Every .cpp in the project folder is part of the DLL. memhook.h (x90's hook library) is available\n"
    "// in each of them: HOOK, ctx, Mem, Read/Write, Ptr, Print, Checkbox, SliderInt, ... (see x90's\n"
    "// Scripting Guide, or hover a name here).\n"
    "#include \"memhook.h\"\n"
    "#include \"features.h\"\n"
    "using namespace memhook;\n"
    "\n"
    "// Runs once, right after the DLL is loaded into the game.\n"
    "void OnEnable()\n"
    "{\n"
    "    Print(\"%NAME% loaded\\n\");\n"
    "}\n"
    "\n"
    "// Runs when the DLL is unloaded (Shift+F5).\n"
    "void OnDisable()\n"
    "{\n"
    "    Print(\"%NAME% unloaded\\n\");\n"
    "}\n";
const char* kFeaturesH =
    "#pragma once\n"
    "// What the project's files share: declare a variable here (extern bool godMode;) to use it in\n"
    "// another .cpp.\n"
    "\n"
    "extern bool godMode;\n"
    "extern int goldPerPickup;\n";
const char* kFeaturesCpp =
    "#include \"memhook.h\"\n"
    "#include \"features.h\"\n"
    "using namespace memhook;\n"
    "\n"
    "// The menu's controls are tied to these: ticking \"God mode\" in the game sets godMode.\n"
    "bool godMode = false;\n"
    "int goldPerPickup = 100;\n"
    "\n"
    "// The in-game menu (Insert shows it; Project > Properties > In-Game Menu picks the key). x90 runs\n"
    "// SetUpMenu once when the DLL loads.\n"
    "void SetUpMenu()\n"
    "{\n"
    "    Header(\"Player\");\n"
    "    Checkbox(\"God mode\", &godMode);\n"
    "    SliderInt(\"Gold per pickup\", &goldPerPickup, 0, 1000);\n"
    "}\n"
    "\n"
    "// A HOOK runs every time the game reaches that instruction, just before it runs. Put your game's\n"
    "// address in (find one with x90: right-click an instruction > Copy address), then F5.\n"
    "//\n"
    "// HOOK(\"%TARGET%+1A2B30\")\n"
    "// {\n"
    "//     if (godMode) ctx.Skip();          // don't run the instruction that takes damage\n"
    "//     ctx.rax += goldPerPickup;\n"
    "// }\n";

std::string Fill(std::string t, const std::string& name, const std::string& target)
{
    for (size_t p; (p = t.find("%NAME%")) != std::string::npos;) t.replace(p, 6, name);
    for (size_t p; (p = t.find("%TARGET%")) != std::string::npos;) t.replace(p, 8, target.empty() ? "game.exe" : target);
    return t;
}

// The x90.exe running this (to start x90 itself from the menu).
std::wstring SelfExe()
{
    wchar_t buf[MAX_PATH * 2];
    const DWORD n = GetModuleFileNameW(nullptr, buf, (DWORD)std::size(buf));
    return std::wstring(buf, n);
}
} // namespace

// =====================================================================================================

MasterApp::MasterApp(std::string openPath) : m_openPath(std::move(openPath)) {}

MasterApp::~MasterApp()
{
    m_pollStop = true;
    if (m_pollThread.joinable()) m_pollThread.join();
    if (m_buildThread.joinable()) m_buildThread.join();
}

void MasterApp::Init(void* hwnd, ImFont* uiFont, ImFont* monoFont)
{
    (void)uiFont;
    m_hwnd = hwnd;
    m_mono = monoFont;
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    DragAcceptFiles((HWND)hwnd, FALSE);
    CppHook::WarmUp();
    LoadPrefs();
    std::string open = m_openPath;
    if (open.empty() && !m_recent.empty() && Exists(m_recent.front())) open = m_recent.front();
    if (!open.empty()) OpenProject(open);

    // Is the game running, and is our DLL loaded in it? Checked in the background, every second or so.
    m_pollThread = std::thread([this] {
        while (!m_pollStop)
        {
            std::string name, dll;
            {
                std::lock_guard<std::mutex> l(m_pollLock);
                name = m_pollName;
                dll = m_pollDll;
            }
            DWORD pid = 0;
            std::vector<std::string> loaded;
            if (!name.empty())
            {
                HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if (snap != INVALID_HANDLE_VALUE)
                {
                    PROCESSENTRY32W pe{ sizeof(pe) };
                    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe))
                        if (!_stricmp(U(pe.szExeFile).c_str(), name.c_str())) { pid = pe.th32ProcessID; break; }
                    CloseHandle(snap);
                }
                if (pid)
                {
                    HANDLE ms = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
                    if (ms != INVALID_HANDLE_VALUE)
                    {
                        MODULEENTRY32W me{ sizeof(me) };
                        for (BOOL ok = Module32FirstW(ms, &me); ok; ok = Module32NextW(ms, &me))
                            if (!dll.empty() && !_stricmp(U(me.szModule).c_str(), dll.c_str())) loaded.push_back(U(me.szExePath));
                        CloseHandle(ms);
                    }
                }
            }
            {
                std::lock_guard<std::mutex> l(m_pollLock);
                m_targetPid = pid;
                m_loadedHere = loaded;
            }
            for (int i = 0; i < 10 && !m_pollStop; i++) Sleep(100);
        }
    });
}

void MasterApp::Log(const std::string& s)
{
    m_output += s;
    if (!s.empty() && s.back() != '\n') m_output += "\n";
    TrimLog(m_output, 400000, 300000);
    m_scrollOutput = true;
}

// ------------------------------------------------------------------------------------------ prefs

void MasterApp::LoadPrefs()
{
    std::string text;
    if (!ReadTextFile(DataPath(L"master.ini"), text)) return;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line))
    {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("recent=", 0) == 0 && m_recent.size() < 12) m_recent.push_back(line.substr(7));
    }
}

void MasterApp::SavePrefs()
{
    std::string text = "# x90 master\n";
    for (const std::string& r : m_recent) text += "recent=" + r + "\n";
    WriteTextFile(DataPath(L"master.ini"), text);
}

void MasterApp::AddRecent(const std::string& file)
{
    m_recent.erase(std::remove_if(m_recent.begin(), m_recent.end(), [&](const std::string& r) { return !_stricmp(r.c_str(), file.c_str()); }),
                   m_recent.end());
    m_recent.insert(m_recent.begin(), file);
    if (m_recent.size() > 12) m_recent.resize(12);
    SavePrefs();
}

// ---------------------------------------------------------------------------------------- project

std::string MasterApp::OutDll() const { return m_proj.dir + "\\bin\\" + m_proj.name + ".dll"; }
std::string MasterApp::WorkDir() const { return m_proj.dir + "\\.x90"; }

bool MasterApp::OpenProject(const std::string& pathIn)
{
    std::string path = pathIn;
    while (!path.empty() && (path.back() == '\\' || path.back() == '/')) path.pop_back();
    // Visual Studio: a solution (its C++ project, or a choice of them) or a project.
    if (Ext(path) == ".sln" || Ext(path) == ".slnx")
    {
        std::vector<vsimport::ProjectRef> refs;
        std::string error;
        if (!vsimport::ReadSln(path, refs, error))
        {
            Log(error);
            m_showOutput = true;
            m_selectTab = kWinOutput;
            return false;
        }
        if (refs.size() == 1) return ImportVcxproj(refs[0].path, path);
        m_slnChoices.clear();
        for (const auto& r : refs) m_slnChoices.push_back({ r.name, r.path });
        m_slnPath = path;
        m_openPickSln = true;
        return true;
    }
    if (Ext(path) == ".vcxproj") return ImportVcxproj(path, "");
    std::string dir, file;
    if (IsDir(path))
    {
        dir = path;
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(W(dir + "\\*.x90proj").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE)
        {
            file = dir + "\\" + U(fd.cFileName);
            FindClose(h);
        }
        else file = dir + "\\" + FileName(dir) + ".x90proj"; // a plain folder becomes a project
    }
    else if (Exists(path)) { dir = Parent(path); file = path; }
    else
    {
        Log("Can't open " + path + ": it isn't there any more.");
        return false;
    }
    if (m_haveProject) CloseProject();

    m_proj = Project{};
    m_proj.dir = dir;
    m_proj.file = file;
    m_proj.name = Stem(file);
    auto kv = ReadKeyValues(file);
    if (kv.count("name") && !kv["name"].empty()) m_proj.name = kv["name"];
    m_proj.target = kv["target"];
    m_proj.smallDll = kv["smallDll"] == "1";
    m_proj.warnings = kv.count("warnings") ? kv["warnings"] != "0" : true;
    if (kv.count("menuKey")) m_proj.menuKey = std::clamp(atoi(kv["menuKey"].c_str()), 1, 254);
    m_proj.includeDirs = kv["includeDirs"];
    m_proj.libDirs = kv["libDirs"];
    m_proj.libs = kv["libs"];
    m_proj.defines = kv["defines"];
    m_proj.vcxproj = kv["vcxproj"];
    m_proj.sln = kv["sln"];
    // The project's items, like a .vcxproj: filter=<name> and file=<filter>|<path relative to the folder>.
    bool listed = false;
    {
        std::string text;
        ReadTextFile(W(file), text);
        std::istringstream in(text);
        std::string line;
        while (std::getline(in, line))
        {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.rfind("filter=", 0) == 0) { AddFilter(Trim(line.substr(7))); listed = true; }
            else if (line.rfind("file=", 0) == 0)
            {
                listed = true; // even an empty "file=|": the list is the project's, not the folder's
                const std::string v = line.substr(5);
                const size_t bar = v.find('|');
                std::string f = bar == std::string::npos ? std::string() : Trim(v.substr(0, bar));
                std::string rel = Trim(bar == std::string::npos ? v : v.substr(bar + 1));
                if (rel.empty()) continue;
                const std::string full = rel.find(':') == std::string::npos && rel.rfind("\\\\", 0) != 0 ? dir + "\\" + rel : rel;
                if (!f.empty()) AddFilter(f);
                m_proj.files.push_back({ full, f });
                listed = true;
            }
        }
    }
    if (!listed)
    {
        // An older project, or a plain folder: its code files go in, sorted into the usual filters.
        AddFilter("Header Files");
        AddFilter("Source Files");
        AddFilter("Resource Files");
        Node root;
        root.path = dir;
        root.dir = true;
        ScanDir(root, 0);
        std::vector<const Node*> stack{ &root };
        while (!stack.empty())
        {
            const Node* n = stack.back();
            stack.pop_back();
            for (const Node& k : n->kids)
                if (k.dir) stack.push_back(&k);
                else if (IsCode(k.path) || Ext(k.path) == ".txt" || Ext(k.path) == ".md") m_proj.files.push_back({ k.path, DefaultFilter(k.path) });
        }
        SortFiles();
        SaveProject();
    }
    if (!Exists(file)) SaveProject();
    m_haveProject = true;
    {
        std::lock_guard<std::mutex> l(m_pollLock);
        m_pollName = m_proj.target;
        m_pollDll = m_proj.name + ".dll";
    }
    CreateDirectoryW(W(WorkDir()).c_str(), nullptr);
    SetFileAttributesW(W(WorkDir()).c_str(), FILE_ATTRIBUTE_HIDDEN);
    ScanTree();
    m_selKind = SelKind::Project;
    m_selId.clear();
    LoadRecipes();
    LoadSession();
    AddRecent(file);
    m_problems.clear();
    m_output.clear();
    Log("Opened " + m_proj.name + " (" + dir + ")");
    return true;
}

bool MasterApp::CreateProject(const std::string& parent, const std::string& nameIn, const std::string& target, std::string& error)
{
    const std::string name = Trim(nameIn);
    if (name.empty() || name.find_first_of("\\/:*?\"<>|") != std::string::npos)
    {
        error = "Pick a name that works as a file name.";
        return false;
    }
    if (!IsDir(parent)) { error = "That folder doesn't exist."; return false; }
    const std::string dir = parent + "\\" + name;
    if (Exists(dir))
    {
        error = "There's already a folder called " + name + " there.";
        return false;
    }
    if (SHCreateDirectoryExW(nullptr, W(dir).c_str(), nullptr) != ERROR_SUCCESS)
    {
        error = "Couldn't create " + dir + ".";
        return false;
    }
    std::string t = Trim(target);
    WriteTextFile(W(dir + "\\main.cpp"), Fill(kMainTemplate, name, t));
    WriteTextFile(W(dir + "\\features.h"), Fill(kFeaturesH, name, t));
    WriteTextFile(W(dir + "\\features.cpp"), Fill(kFeaturesCpp, name, t));
    WriteTextFile(W(dir + "\\" + name + ".x90proj"), "name=" + name + "\ntarget=" + t +
                                                     "\nfilter=Header Files\nfilter=Source Files\nfilter=Resource Files\n"
                                                     "file=Header Files|features.h\nfile=Source Files|features.cpp\nfile=Source Files|main.cpp\n");
    if (!OpenProject(dir + "\\" + name + ".x90proj")) { error = "Created, but couldn't open it."; return false; }
    OpenFile(dir + "\\features.cpp");
    OpenFile(dir + "\\main.cpp");
    return true;
}

bool MasterApp::ImportVcxproj(const std::string& vcxproj, const std::string& sln)
{
    vsimport::Project vp;
    std::string error;
    if (!vsimport::ReadVcxproj(vcxproj, sln, vp, error))
    {
        Log(error);
        m_showOutput = true;
        m_selectTab = kWinOutput;
        return false;
    }
    const std::string dir = Parent(vcxproj);
    const std::string file = dir + "\\" + Stem(vcxproj) + ".x90proj";
    // What only x90 knows (the game, the menu key, ...) stays from the last import.
    auto kv = Exists(file) ? ReadKeyValues(file) : std::map<std::string, std::string>{};
    std::string t = "# x90 master project, made from " + FileName(vcxproj) + " (opening the .sln or .vcxproj again refreshes it)\n";
    t += "name=" + (vp.targetName.empty() ? vp.name : vp.targetName) + "\n";
    t += "target=" + kv["target"] + "\n";
    t += std::string("smallDll=") + (vp.md ? "1" : "0") + "\n";
    t += "warnings=" + (kv.count("warnings") ? kv["warnings"] : std::string("1")) + "\n";
    if (kv.count("menuKey")) t += "menuKey=" + kv["menuKey"] + "\n";
    t += "includeDirs=" + vp.includeDirs + "\n";
    t += "libDirs=" + vp.libDirs + "\n";
    t += "libs=" + vp.libs + "\n";
    t += "defines=" + vp.defines + "\n";
    t += "vcxproj=" + vcxproj + "\n";
    if (!sln.empty()) t += "sln=" + sln + "\n";
    for (const std::string& f : vp.filters) t += "filter=" + f + "\n";
    for (const auto& it : vp.items)
    {
        const std::string rel = it.path.size() > dir.size() + 1 && !_strnicmp(it.path.c_str(), (dir + "\\").c_str(), dir.size() + 1)
                                    ? it.path.substr(dir.size() + 1)
                                    : it.path;
        t += "file=" + it.filter + "|" + rel + "\n";
    }
    if (vp.items.empty()) t += "file=|\n"; // listed, though empty: don't fill it from the folder
    if (!WriteTextFile(W(file), t))
    {
        Log("Couldn't write " + file + ".");
        return false;
    }
    if (!OpenProject(file)) return false;
    Log("Imported " + FileName(vcxproj) + (sln.empty() ? std::string() : " from " + FileName(sln)) + " (" + vp.config + "): " +
        std::to_string(vp.items.size()) + " files, " + std::to_string(vp.filters.size()) + " filters.");
    for (const std::string& n : vp.notes) Log("  note: " + n);
    if (vp.notes.size()) { m_showOutput = true; m_selectTab = kWinOutput; }
    return true;
}

void MasterApp::SaveProject()
{
    if (m_proj.file.empty()) return;
    std::string t = "# x90 master project\n";
    t += "name=" + m_proj.name + "\n";
    t += "target=" + m_proj.target + "\n";
    t += std::string("smallDll=") + (m_proj.smallDll ? "1" : "0") + "\n";
    t += std::string("warnings=") + (m_proj.warnings ? "1" : "0") + "\n";
    t += "menuKey=" + std::to_string(m_proj.menuKey) + "\n";
    t += "includeDirs=" + m_proj.includeDirs + "\n";
    t += "libDirs=" + m_proj.libDirs + "\n";
    t += "libs=" + m_proj.libs + "\n";
    t += "defines=" + m_proj.defines + "\n";
    if (!m_proj.vcxproj.empty()) t += "vcxproj=" + m_proj.vcxproj + "\n";
    if (!m_proj.sln.empty()) t += "sln=" + m_proj.sln + "\n";
    for (const std::string& f : m_proj.filters) t += "filter=" + f + "\n";
    for (const ProjFile& f : m_proj.files) t += "file=" + f.filter + "|" + Rel(f.path) + "\n";
    WriteTextFile(W(m_proj.file), t);
    std::lock_guard<std::mutex> l(m_pollLock);
    m_pollName = m_proj.target;
    m_pollDll = m_proj.name + ".dll";
}

void MasterApp::CloseProject()
{
    SaveSession();
    m_tabs.clear();
    m_active = -1;
    m_haveProject = false;
    m_proj = Project{};
    m_tree = Node{};
    m_recipes.clear();
    m_hits.clear();
    m_problems.clear();
    std::lock_guard<std::mutex> l(m_pollLock);
    m_pollName.clear();
    m_pollDll.clear();
}

void MasterApp::SaveSession()
{
    if (!m_haveProject) return;
    std::string t;
    for (size_t i = 0; i < m_tabs.size(); i++)
        t += std::string((int)i == m_active ? "active=" : "open=") + Rel(m_tabs[i]->path) + "\n";
    WriteTextFile(W(WorkDir() + "\\session.txt"), t);
}

void MasterApp::LoadSession()
{
    std::string text;
    if (!ReadTextFile(W(WorkDir() + "\\session.txt"), text))
    {
        if (Exists(m_proj.dir + "\\main.cpp")) OpenFile(m_proj.dir + "\\main.cpp");
        return;
    }
    std::istringstream in(text);
    std::string line, active;
    while (std::getline(in, line))
    {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string p = line.substr(eq + 1);
        if (p.find(':') == std::string::npos) p = m_proj.dir + "\\" + p;
        if (!Exists(p)) continue;
        OpenFile(p);
        if (line.rfind("active=", 0) == 0) active = p;
    }
    if (!active.empty()) OpenFile(active);
}

// ------------------------------------------------------------------------------------------ files

std::string MasterApp::Rel(const std::string& full) const
{
    if (m_haveProject && full.size() > m_proj.dir.size() + 1 && !_strnicmp(full.c_str(), m_proj.dir.c_str(), m_proj.dir.size()) &&
        (full[m_proj.dir.size()] == '\\' || full[m_proj.dir.size()] == '/'))
        return full.substr(m_proj.dir.size() + 1);
    return full;
}

void MasterApp::ScanDir(Node& n, int depth)
{
    n.kids.clear();
    if (depth > 12) return;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(W(n.path + "\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do
    {
        const std::string name = U(fd.cFileName);
        if (name == "." || name == "..") continue;
        const bool dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (dir && (Skipped(name) || (fd.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN))) continue;
        Node k;
        k.name = name;
        k.path = n.path + "\\" + name;
        k.dir = dir;
        if (dir) ScanDir(k, depth + 1);
        n.kids.push_back(std::move(k));
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    std::sort(n.kids.begin(), n.kids.end(), [](const Node& a, const Node& b) {
        if (a.dir != b.dir) return a.dir;
        return _stricmp(a.name.c_str(), b.name.c_str()) < 0;
    });
}

void MasterApp::ScanTree()
{
    m_tree = Node{};
    m_tree.name = m_proj.name;
    m_tree.path = m_proj.dir;
    m_tree.dir = true;
    ScanDir(m_tree, 0);
    m_treeAt = ImGui::GetCurrentContext() ? ImGui::GetTime() : 0;
}

std::vector<std::string> MasterApp::ProjectFiles(bool sourcesOnly) const
{
    std::vector<std::string> out;
    for (const ProjFile& f : m_proj.files)
        if (sourcesOnly ? IsSource(f.path) : IsText(f.path)) out.push_back(f.path);
    return out;
}

MasterApp::ProjFile* MasterApp::FindItem(const std::string& path)
{
    for (ProjFile& f : m_proj.files)
        if (!_stricmp(f.path.c_str(), path.c_str())) return &f;
    return nullptr;
}

std::string MasterApp::DefaultFilter(const std::string& path) const
{
    const std::string e = Ext(path);
    const char* want = IsSource(path) ? "Source Files"
                       : (e == ".h" || e == ".hpp" || e == ".hh" || e == ".hxx" || e == ".inl") ? "Header Files"
                       : (e == ".rc" || e == ".ico" || e == ".png" || e == ".bmp" || e == ".def") ? "Resource Files"
                                                                                              : "";
    for (const std::string& f : m_proj.filters)
        if (f == want) return f;
    return "";
}

void MasterApp::AddFilter(const std::string& name)
{
    if (name.empty()) return;
    // Its parents too ("Source Files\\Hooks" needs "Source Files").
    const size_t slash = name.find_last_of('\\');
    if (slash != std::string::npos) AddFilter(name.substr(0, slash));
    for (const std::string& f : m_proj.filters)
        if (!_stricmp(f.c_str(), name.c_str())) return;
    m_proj.filters.push_back(name);
}

void MasterApp::SortFiles()
{
    std::sort(m_proj.filters.begin(), m_proj.filters.end(), [](const std::string& a, const std::string& b) { return _stricmp(a.c_str(), b.c_str()) < 0; });
    std::sort(m_proj.files.begin(), m_proj.files.end(), [](const ProjFile& a, const ProjFile& b) {
        return _stricmp(FileName(a.path).c_str(), FileName(b.path).c_str()) < 0;
    });
}

bool MasterApp::AddItem(const std::string& path, const std::string& filter)
{
    if (FindItem(path)) return false;
    m_proj.files.push_back({ path, filter });
    SortFiles();
    SaveProject();
    return true;
}

MasterApp::Tab* MasterApp::OpenFile(const std::string& path, int line, bool error)
{
    if (line > 0) Glass::CodeEditorGoTo(("##ed" + path).c_str(), line);
    for (size_t i = 0; i < m_tabs.size(); i++)
        if (!_stricmp(m_tabs[i]->path.c_str(), path.c_str()))
        {
            Tab& t = *m_tabs[i];
            t.select = true;
            m_active = (int)i;
            t.markLine = error ? line : 0;
            return &t;
        }
    auto t = std::make_unique<Tab>();
    t->path = path;
    if (!ReadTextFile(W(path), t->text))
    {
        Log("Couldn't read " + path);
        return nullptr;
    }
    // The editor works in \n; the file keeps whatever it had (\r\n is put back on save).
    if (t->text.find("\r\n") != std::string::npos)
    {
        std::string s;
        s.reserve(t->text.size());
        for (size_t i = 0; i < t->text.size(); i++)
            if (!(t->text[i] == '\r' && i + 1 < t->text.size() && t->text[i + 1] == '\n')) s += t->text[i];
        t->text.swap(s);
    }
    t->saved = t->text;
    t->stamp = Stamp(path);
    t->select = true;
    t->markLine = error ? line : 0;
    m_tabs.push_back(std::move(t));
    m_active = (int)m_tabs.size() - 1;
    return m_tabs.back().get();
}

bool MasterApp::SaveTab(Tab& t)
{
    if (!t.Dirty()) return true;
    // Keep the file's line endings: \r\n if it had them (or it's new on Windows... it's \n then).
    std::string disk;
    std::string old;
    const bool crlf = ReadTextFile(W(t.path), old) && old.find("\r\n") != std::string::npos;
    if (crlf)
    {
        disk.reserve(t.text.size() + t.text.size() / 30);
        for (char c : t.text)
        {
            if (c == '\n') disk += '\r';
            disk += c;
        }
    }
    else disk = t.text;
    if (!WriteTextFile(W(t.path), disk))
    {
        Log("Couldn't save " + t.path + " (read-only, or open in another program?)");
        return false;
    }
    t.saved = t.text;
    t.stamp = Stamp(t.path);
    return true;
}

bool MasterApp::SaveAll()
{
    bool ok = true;
    for (auto& t : m_tabs) ok &= SaveTab(*t);
    return ok;
}

bool MasterApp::AnyDirty() const
{
    for (const auto& t : m_tabs)
        if (t->Dirty()) return true;
    return false;
}

void MasterApp::CloseTab(size_t i)
{
    if (i >= m_tabs.size()) return;
    m_tabs.erase(m_tabs.begin() + i);
    if (m_active >= (int)m_tabs.size()) m_active = (int)m_tabs.size() - 1;
    if (m_active >= 0) m_tabs[m_active]->select = true;
    SaveSession();
}

void MasterApp::ReloadChangedTabs()
{
    // Edited outside (another editor, git): reload tabs without unsaved changes.
    for (auto& t : m_tabs)
    {
        const FILETIME now = Stamp(t->path);
        if ((now.dwLowDateTime || now.dwHighDateTime) && !SameStamp(now, t->stamp))
        {
            t->stamp = now;
            if (t->Dirty()) continue;
            std::string text;
            if (!ReadTextFile(W(t->path), text)) continue;
            std::string s;
            for (size_t i = 0; i < text.size(); i++)
                if (!(text[i] == '\r' && i + 1 < text.size() && text[i + 1] == '\n')) s += text[i];
            t->text = t->saved = s;
        }
    }
}

// ------------------------------------------------------------------------------------------ build

void MasterApp::LoadRecipes()
{
    m_recipes.clear();
    std::string text;
    if (!ReadTextFile(W(WorkDir() + "\\recipes.txt"), text)) return;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line))
    {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        // module \t rva \t moduleSize \t bytes \t firstLen \t flags \t expr
        std::vector<std::string> f;
        size_t s = 0;
        for (int k = 0; k < 6; k++)
        {
            const size_t tab = line.find('\t', s);
            if (tab == std::string::npos) break;
            f.push_back(line.substr(s, tab - s));
            s = tab + 1;
        }
        if (f.size() != 6) continue;
        CppHook::SiteRecipe r;
        r.module = f[0];
        r.rva = strtoull(f[1].c_str(), nullptr, 16);
        r.moduleSize = strtoull(f[2].c_str(), nullptr, 16);
        r.original = Unhex(f[3]);
        r.firstLen = (uint32_t)atoi(f[4].c_str());
        r.flags = (uint32_t)atoi(f[5].c_str());
        r.expr = line.substr(s);
        m_recipes[r.expr] = r;
    }
}

void MasterApp::SaveRecipes()
{
    std::string t;
    char buf[64];
    for (const auto& [expr, r] : m_recipes)
    {
        t += r.module + "\t";
        snprintf(buf, sizeof(buf), "%llX\t%llX\t", (unsigned long long)r.rva, (unsigned long long)r.moduleSize);
        t += buf + Hex2(r.original) + "\t" + std::to_string(r.firstLen) + "\t" + std::to_string(r.flags) + "\t" + expr + "\n";
    }
    WriteTextFile(W(WorkDir() + "\\recipes.txt"), t);
}

// Each HOOK in the project -> where it goes in the game, for memhook_sites.h. Read from the running game
// when it is (and kept), else from the last time it was.
bool MasterApp::PrepareSites(std::string& header, std::string& notes, std::string& error)
{
    struct Decl { std::string expr, file; int line; };
    std::vector<Decl> decls;
    for (const std::string& f : ProjectFiles(false))
    {
        if (!IsCode(f)) continue;
        std::string text;
        if (!ReadTextFile(W(f), text)) continue;
        if (text.find("HOOK") == std::string::npos) continue;
        std::vector<CppHook::HookDecl> d;
        std::string err;
        if (!CppHook::ParseHooks(text, d, err))
        {
            error = Rel(f) + ": " + err;
            return false;
        }
        for (auto& h : d)
        {
            for (const Decl& o : decls)
                if (o.expr == h.expr)
                {
                    error = Rel(f) + "(" + std::to_string(h.line) + "): HOOK(\"" + h.expr + "\") is also in " + Rel(o.file) + " line " +
                            std::to_string(o.line) + ": one HOOK per address.";
                    return false;
                }
            decls.push_back({ h.expr, f, h.line });
        }
    }
    if (decls.size() > cpphookipc::kMaxSites)
    {
        error = "More than " + std::to_string(cpphookipc::kMaxSites) + " HOOKs in the project.";
        return false;
    }

    DWORD pid;
    {
        std::lock_guard<std::mutex> l(m_pollLock);
        pid = m_targetPid;
    }
    Process proc;
    std::string openErr;
    const bool live = pid && !decls.empty() && proc.Open(pid, openErr);
    if (live) proc.RefreshModules();
    std::vector<CppHook::SiteRecipe> recipes;
    bool changed = false;
    for (const Decl& d : decls)
    {
        const std::string where = Rel(d.file) + "(" + std::to_string(d.line) + ")";
        if (live)
        {
            uint64_t a = 0;
            std::string err;
            std::vector<uint8_t> orig;
            size_t first = 0;
            if (!Resolve(proc, d.expr, a, err))
            {
                notes += where + ": warning: HOOK(\"" + d.expr + "\") is left out: " + err + "\n";
                continue;
            }
            // Our own jump from an earlier build is there: keep the recipe from when the code was the game's.
            uint8_t head[1] = {};
            const bool ours = proc.ReadExact(a, head, 1) && (head[0] == 0xE9 || head[0] == 0xFF) && m_recipes.count(d.expr);
            if (!ours)
            {
                if (!DetourManager::PlanHook(proc, a, 5, orig, first, err))
                {
                    notes += where + ": warning: HOOK(\"" + d.expr + "\") is left out: " + err + "\n";
                    continue;
                }
                CppHook::Site s;
                s.expr = d.expr;
                s.address = a;
                s.trampoline = 0x1000; // only the distance to skipTo matters: the hooked instruction's length
                s.skipTo = 0x1000 + first;
                s.flags = SkipMovesStack(orig) ? cpphookipc::kSiteSkipMovesStack : 0u;
                s.original = orig;
                CppHook::SiteRecipe r;
                if (!CppHook::DescribeSite(proc, s, r, err))
                {
                    notes += where + ": warning: HOOK(\"" + d.expr + "\") only works with x90 attached: " + err + "\n";
                    continue;
                }
                auto it = m_recipes.find(d.expr);
                if (it == m_recipes.end() || it->second.original != r.original || it->second.rva != r.rva) changed = true;
                m_recipes[d.expr] = r;
            }
        }
        auto it = m_recipes.find(d.expr);
        if (it == m_recipes.end())
        {
            notes += where + ": warning: HOOK(\"" + d.expr + "\") is left out: start " +
                     (m_proj.target.empty() ? std::string("the game (and set it in Project > Settings)") : m_proj.target) +
                     " and build again, so x90 master can read the code there.\n";
            continue;
        }
        recipes.push_back(it->second);
    }
    if (changed) SaveRecipes();
    header = CppHook::SitesHeader(recipes, notes);
    if (!decls.empty())
        notes += std::to_string(recipes.size()) + " of " + std::to_string(decls.size()) + " HOOKs built in" +
                 (live ? " (read from " + m_proj.target + ")" : recipes.empty() ? "" : " (from the last time the game ran)") + ".\n";
    return true;
}

void MasterApp::StartBuild(bool thenInject)
{
    if (!m_haveProject || m_building) return;
    std::string why;
    if (!m_builder.Available(why))
    {
        Log(why + (CppHook::Searching() ? "" : " Open x90 > Tools > Scripts to set up the built-in compiler."));
        m_outputTab = 0;
        return;
    }
    SaveAll();
    m_outputTab = 0;
    m_output.clear();
    m_problems.clear();

    CppHook::ProjectBuild pb;
    pb.dir = m_proj.dir;
    for (const std::string& f : ProjectFiles(true)) pb.sources.push_back(Rel(f));
    for (const std::string& f : ProjectFiles(true))
        if (!Exists(f))
        {
            m_output.clear();
            Log(f + ": error: the file is in the project but not on disk (Solution Explorer > Remove, or put it back).");
            ParseProblems(m_output);
            m_showProblems = true;
            m_selectTab = kWinErrors;
            return;
        }
    if (pb.sources.empty())
    {
        Log("Nothing to build: the project has no .cpp files.");
        return;
    }
    std::string notes, error;
    if (!PrepareSites(pb.sitesHeader, notes, error))
    {
        Log(error);
        ParseProblems(error + "\n");
        return;
    }
    std::string all;
    for (const std::string& f : ProjectFiles(false))
        if (IsCode(f))
        {
            std::string t;
            if (ReadTextFile(W(f), t)) all += t;
        }
    pb.usesGui = CppHook::UsesScriptGui(all);
    pb.objDir = WorkDir() + "\\build";
    CreateDirectoryW(W(m_proj.dir + "\\bin").c_str(), nullptr);
    SHCreateDirectoryExW(nullptr, W(pb.objDir).c_str(), nullptr);
    pb.outDll = OutDll();
    pb.includeDirs = m_proj.includeDirs;
    pb.libDirs = m_proj.libDirs;
    pb.libs = m_proj.libs;
    pb.defines = m_proj.defines;
    pb.opt.smallDll = m_proj.smallDll;
    pb.opt.warnings = m_proj.warnings;
    pb.opt.menuKey = m_proj.menuKey;

    m_selectTab = kWinOutput;
    Log("Building " + m_proj.name + " (" + std::to_string(pb.sources.size()) + " file" + (pb.sources.size() == 1 ? "" : "s") + ")...");
    if (!notes.empty()) Log(notes);
    m_injectAfter = thenInject;
    m_building = true;
    m_buildDone = false;
    m_buildStart = ImGui::GetTime();
    if (m_buildThread.joinable()) m_buildThread.join();
    m_buildThread = std::thread([this, pb] {
        std::string log;
        const bool ok = m_builder.BuildProject(pb, log);
        m_buildLog = log;
        m_buildOk = ok;
        m_buildDone = true;
    });
}

void MasterApp::FinishBuild()
{
    if (!m_buildDone) return;
    m_buildDone = false;
    m_building = false;
    if (m_buildThread.joinable()) m_buildThread.join();
    if (!m_buildLog.empty()) Log(m_buildLog);
    char secs[32];
    snprintf(secs, sizeof(secs), "%.1f s", ImGui::GetTime() - m_buildStart);
    ParseProblems(m_output);
    int errors = 0, warnings = 0;
    for (const MasterProblem& p : m_problems) (p.error ? errors : warnings)++;
    if (m_buildOk)
    {
        Log("Built " + OutDll() + " in " + secs + (warnings ? " (" + std::to_string(warnings) + " warning" + (warnings == 1 ? "" : "s") + ")" : ""));
        m_buildState = "Build succeeded";
        Log("========== Build: 1 succeeded, 0 failed ==========");
        if (m_injectAfter) Inject();
    }
    else
    {
        m_buildState = "Build failed";
        Log("========== Build: 0 succeeded, 1 failed ==========");
        Log(std::string("Build failed") + (errors ? " (" + std::to_string(errors) + " error" + (errors == 1 ? "" : "s") + ")" : "") + ".");
        // The first error, opened.
        for (const MasterProblem& p : m_problems)
            if (p.error && !p.file.empty() && Exists(p.file)) { OpenFile(p.file, p.line, true); break; }
        if (!m_problems.empty()) { m_showProblems = true; m_selectTab = kWinErrors; }
    }
    WriteTextFile(W(WorkDir() + "\\build\\output.txt"), m_output); // the last build's output, to look at later
}

// "C:\dir\file.cpp(12): error C2065: ..." / "file.cpp(12,5): warning: ..." (clang-cl) -> problems.
namespace
{
bool ParseProblemLine(const std::string& lineIn, const std::string& dir, MasterProblem& p)
{
    std::string line = lineIn;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    const bool isErr = line.find(": error") != std::string::npos || line.find(": fatal error") != std::string::npos;
    const bool isWarn = line.find(": warning") != std::string::npos;
    if (!isErr && !isWarn) return false;
    p = MasterProblem{};
    p.error = isErr;
    const size_t open = line.find('(');
    const size_t close = open == std::string::npos ? std::string::npos : line.find("):", open);
    if (close != std::string::npos && open > 0 && line.find_first_not_of("0123456789,", open + 1) == close)
    {
        std::string f = line.substr(0, open);
        if (f.find(':') == std::string::npos) f = dir + "\\" + f;
        p.file = f;
        p.line = atoi(line.c_str() + open + 1);
        p.text = Trim(line.substr(close + 2));
        // Generated files (memhook.h, x90_main.cpp) are x90's: shown, but named in the text.
        if (p.file.find("\\.x90\\build\\gen\\") != std::string::npos) p.text = FileName(p.file) + ": " + p.text;
    }
    else p.text = line;
    // "error C2065: 'x': ..." -> code C2065, text "'x': ..."
    for (const char* lead : { "fatal error ", "error ", "warning ", "fatal error: ", "error: ", "warning: " })
        if (p.text.rfind(lead, 0) == 0)
        {
            std::string rest = p.text.substr(strlen(lead));
            const size_t colon = rest.find(':');
            if (lead[strlen(lead) - 1] == ' ' && lead[strlen(lead) - 2] != ':' && colon != std::string::npos && colon < 12 &&
                rest.find(' ') > colon)
            {
                p.code = rest.substr(0, colon);
                rest = Trim(rest.substr(colon + 1));
            }
            p.text = rest;
            break;
        }
    return true;
}
} // namespace

// "C:\dir\file.cpp(12): error C2065: ..." / "file.cpp(12,5): warning: ..." (clang-cl) -> problems.
void MasterApp::ParseProblems(const std::string& log)
{
    m_problems.clear();
    std::istringstream in(log);
    std::string line;
    MasterProblem p;
    while (std::getline(in, line))
        if (ParseProblemLine(line, m_proj.dir, p)) m_problems.push_back(p);
}

void MasterApp::Inject()
{
    DWORD pid;
    {
        std::lock_guard<std::mutex> l(m_pollLock);
        pid = m_targetPid;
    }
    if (m_proj.target.empty()) { Log("Set the game first: Debug > Choose game, or Project > Properties > Debugging."); m_openPickGame = true; return; }
    if (!pid) { Log(m_proj.target + " isn't running: start it, then F5 again."); return; }
    if (!Exists(OutDll())) { Log("Build it first (F7)."); return; }
    std::string err;
    void* h = OpenForInjection(pid, err);
    if (!h) { Log("Can't open " + m_proj.target + ": " + err + (IsElevated() ? "" : " (running x90 as administrator may help)")); return; }
    // The game keeps the DLL it loaded open, so it gets a copy (.x90\run\<n>\<name>.dll): bin\<name>.dll stays
    // free for the next build. A build of this project still loaded there goes first (its HOOKs come off;
    // the new build puts them back).
    std::vector<std::string> loaded;
    {
        std::lock_guard<std::mutex> l(m_pollLock);
        loaded = m_loadedHere;
    }
    const std::string dllName = m_proj.name + ".dll";
    if (!loaded.empty())
    {
        std::string e;
        for (size_t k = 0; k < loaded.size(); k++)
            if (EjectDll(h, W(dllName).c_str(), 5000, e)) Log("Unloaded the earlier build (" + loaded[k] + ")");
            else { Log("Couldn't unload the earlier build: " + e); break; }
    }
    const std::string runDir = WorkDir() + "\\run";
    CreateDirectoryW(W(runDir).c_str(), nullptr);
    // Copies no game holds any more can go.
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(W(runDir + "\\*").c_str(), &fd);
    if (f != INVALID_HANDLE_VALUE)
    {
        do
        {
            const std::string sub = U(fd.cFileName);
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || sub == "." || sub == "..") continue;
            const std::string d = runDir + "\\" + sub;
            WIN32_FIND_DATAW fd2;
            HANDLE f2 = FindFirstFileW(W(d + "\\*").c_str(), &fd2);
            if (f2 != INVALID_HANDLE_VALUE)
            {
                do
                    if (!(fd2.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) DeleteFileW(W(d + "\\" + U(fd2.cFileName)).c_str());
                while (FindNextFileW(f2, &fd2));
                FindClose(f2);
            }
            RemoveDirectoryW(W(d).c_str());
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    std::string copy;
    for (int n = 1; n < 10000; n++)
    {
        const std::string d = runDir + "\\" + std::to_string(n);
        if (Exists(d)) continue;
        CreateDirectoryW(W(d).c_str(), nullptr);
        copy = d + "\\" + dllName;
        break;
    }
    if (copy.empty() || !CopyFileW(W(OutDll()).c_str(), W(copy).c_str(), FALSE))
    {
        CloseHandle(h);
        Log("Couldn't copy the DLL to " + runDir);
        return;
    }
    InjectMethod used;
    const bool ok = InjectDll(h, W(copy), 10000, InjectMethod::Auto, used, err);
    CloseHandle(h);
    if (!ok) { Log("Injecting failed: " + err); return; }
    Log("Loaded into " + m_proj.target + " (pid " + std::to_string(pid) + "). What it prints is in Output > Game.");
    m_injected = copy;
    m_injectedPid = pid;
    m_gameLog.clear();
    m_gameLogPos = 0;
    m_outputTab = 1;
}

void MasterApp::Unload()
{
    DWORD pid;
    std::vector<std::string> loaded;
    {
        std::lock_guard<std::mutex> l(m_pollLock);
        pid = m_targetPid;
        loaded = m_loadedHere;
    }
    if (!pid) { Log("The game isn't running."); return; }
    std::string err;
    void* h = OpenForInjection(pid, err);
    if (!h) { Log("Can't open " + m_proj.target + ": " + err); return; }
    int n = 0;
    for (size_t k = 0; k < loaded.size(); k++)
    {
        std::string e;
        if (EjectDll(h, W(m_proj.name + ".dll").c_str(), 5000, e)) { Log("Unloaded " + loaded[k]); n++; }
        else { Log("Couldn't unload " + loaded[k] + ": " + e); break; }
    }
    CloseHandle(h);
    if (!n) Log("Nothing of " + m_proj.name + " is loaded in " + m_proj.target + ".");
}

// What the loaded DLL prints goes to <its file>.log beside it (memhook.h, when there's no x90).
void MasterApp::TailGameLog()
{
    if (m_injected.empty()) return;
    const std::string path = m_injected.substr(0, m_injected.size() - 4) + ".log";
    HANDLE f = CreateFileW(W(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    LARGE_INTEGER size{};
    GetFileSizeEx(f, &size);
    if ((uint64_t)size.QuadPart < m_gameLogPos) m_gameLogPos = 0;
    if ((uint64_t)size.QuadPart > m_gameLogPos)
    {
        LARGE_INTEGER at;
        at.QuadPart = (LONGLONG)m_gameLogPos;
        SetFilePointerEx(f, at, nullptr, FILE_BEGIN);
        std::string buf((size_t)std::min<uint64_t>(size.QuadPart - m_gameLogPos, 1 << 20), '\0');
        DWORD got = 0;
        if (ReadFile(f, buf.data(), (DWORD)buf.size(), &got, nullptr) && got)
        {
            buf.resize(got);
            buf.erase(std::remove(buf.begin(), buf.end(), '\r'), buf.end());
            m_gameLog += buf;
            m_gameLogPos += got;
            TrimLog(m_gameLog, 400000, 300000);
            m_scrollGame = true;
        }
    }
    CloseHandle(f);
}

// --------------------------------------------------------------------------------------------- UI

namespace
{
// A Visual Studio-style item template (Add > New Item).
struct ItemTemplate { const char* name; const char* icon; const char* desc; const char* file; const char* body; };
const ItemTemplate kTemplates[] = {
    { "C++ File (.cpp)", ICON_CODE, "A file of C++ source code, with x90's hook library included.", "Source.cpp",
      "#include \"memhook.h\"\nusing namespace memhook;\n\n" },
    { "Header File (.h)", ICON_PAGE, "A C++ header, to share declarations between the project's files.", "Header.h", "#pragma once\n\n" },
    { "HOOK File (.cpp)", ICON_FLASH,
      "A HOOK: code that runs every time the game reaches an instruction, with its registers in ctx.", "Hooks.cpp",
      "#include \"memhook.h\"\nusing namespace memhook;\n\n"
      "// A HOOK runs every time the game reaches an instruction, just before it runs. Find the instruction in\n"
      "// x90 (right-click it > Copy address), put the address in, and take the // off the lines below.\n"
      "//\n"
      "// HOOK(\"%TARGET%+1234\")\n// {\n//     ctx.rax += 100;   // change a register\n//     // ctx.Skip();    // don't run the instruction\n// }\n" },
    { "In-Game Menu File (.cpp)", ICON_SLIDERS,
      "Switches and sliders for the in-game menu, each tied to a variable: Checkbox(\"God mode\", &godMode).", "Menu.cpp",
      "#include \"memhook.h\"\nusing namespace memhook;\n\n"
      "bool infiniteAmmo = false;\nint speed = 1;\n\n"
      "// x90 runs SetUpMenu once when the DLL loads (one SetUpMenu per project). Ticking a box sets its variable.\n"
      "void SetUpMenu()\n{\n    Header(\"Cheats\");\n    Checkbox(\"Infinite ammo\", &infiniteAmmo);\n"
      "    SliderInt(\"Speed\", &speed, 1, 10);\n}\n" },
    { "Text File (.txt)", ICON_DOC, "A plain text file: notes, addresses, offsets.", "Notes.txt", "" },
};

bool PickFiles(void* owner, std::vector<std::string>& out)
{
    std::vector<wchar_t> buf(32768, 0);
    OPENFILENAMEW ofn{ sizeof(ofn) };
    ofn.hwndOwner = (HWND)owner;
    ofn.lpstrFilter = L"C++ files (*.cpp;*.h;*.hpp;*.c;*.inl)\0*.cpp;*.h;*.hpp;*.c;*.cc;*.inl\0All files (*.*)\0*.*\0";
    ofn.lpstrFile = buf.data();
    ofn.nMaxFile = (DWORD)buf.size();
    ofn.Flags = OFN_NOCHANGEDIR | OFN_FILEMUSTEXIST | OFN_ALLOWMULTISELECT | OFN_EXPLORER;
    if (!GetOpenFileNameW(&ofn)) return false;
    // One file: its full path. Several: the folder, then each name, each \0-terminated.
    std::wstring first(buf.data());
    const wchar_t* p = buf.data() + first.size() + 1;
    if (!*p) { out.push_back(U(first)); return true; }
    for (; *p; p += wcslen(p) + 1) out.push_back(U(first + L"\\" + p));
    return true;
}

std::string FilterParent(const std::string& f)
{
    const size_t s = f.find_last_of('\\');
    return s == std::string::npos ? std::string() : f.substr(0, s);
}
std::string FilterLeaf(const std::string& f)
{
    const size_t s = f.find_last_of('\\');
    return s == std::string::npos ? f : f.substr(s + 1);
}

// Functions and HOOKs in a file, for the editor's navigation bar: name and line.
std::vector<std::pair<std::string, int>> Members(const std::string& text)
{
    std::vector<std::pair<std::string, int>> out;
    std::istringstream in(text);
    std::string line;
    int n = 0;
    while (std::getline(in, line))
    {
        n++;
        if (line.empty() || line[0] == ' ' || line[0] == '\t' || line[0] == '#' || line[0] == '/' || line[0] == '}' || line[0] == '{')
            continue;
        if (line.rfind("HOOK(", 0) == 0)
        {
            const size_t close = line.find(')');
            out.push_back({ line.substr(0, close == std::string::npos ? line.size() : close + 1), n });
            continue;
        }
        // "type name(args)" with no ';' at the end: a definition.
        const size_t paren = line.find('(');
        if (paren == std::string::npos || line.find(';') != std::string::npos || line.find('=') < paren) continue;
        size_t e = paren;
        while (e > 0 && line[e - 1] == ' ') e--;
        size_t b = e;
        while (b > 0 && (isalnum((unsigned char)line[b - 1]) || line[b - 1] == '_' || line[b - 1] == ':' || line[b - 1] == '~')) b--;
        if (b == e || b == 0) continue; // no name, or no return type before it
        const std::string name = line.substr(b, e - b);
        if (name == "if" || name == "while" || name == "for" || name == "switch" || name == "return") continue;
        out.push_back({ name + "()", n });
    }
    return out;
}

// A section heading inside a property grid.
void PropCategory(const char* name)
{
    ImGui::TableNextRow();
    ImGui::TableNextColumn();
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
    ImGui::TextUnformatted(name);
    ImGui::PopStyleColor();
    ImGui::TableNextColumn();
}
// A read-only row of a property grid.
void PropRow(const char* name, const std::string& value, const char* tip = nullptr)
{
    ImGui::TableNextRow();
    ImGui::TableNextColumn();
    ImGui::Indent(Px(10));
    ImGui::TextUnformatted(name);
    ImGui::Unindent(Px(10));
    if (tip) ImGui::SetItemTooltip("%s", tip);
    ImGui::TableNextColumn();
    ImGui::TextUnformatted(value.c_str());
    if (ImGui::IsItemHovered() && ImGui::CalcTextSize(value.c_str()).x > ImGui::GetContentRegionAvail().x) ImGui::SetTooltip("%s", value.c_str());
}
} // namespace

void MasterApp::RequestQuit()
{
    if (AnyDirty()) { m_quitAsked = true; return; }
    SaveSession();
    m_quit = true;
}

void MasterApp::FlushPendingSaves() { SaveSession(); }

void MasterApp::Clean()
{
    std::error_code ec;
    std::filesystem::remove_all(std::filesystem::path(W(WorkDir() + "\\build")), ec);
    DeleteFileW(W(OutDll()).c_str());
    m_output.clear();
    m_problems.clear();
    Log("Cleaned: " + Rel(WorkDir() + "\\build") + " and " + Rel(OutDll()) + (Exists(OutDll()) ? " (the DLL is in use: unload it first)" : "") + ".");
    m_buildState = "Clean succeeded";
}

void MasterApp::Frame()
{
    FinishBuild();
    const double now = ImGui::GetTime();
    if (m_haveProject && m_showAllFiles && now - m_treeAt > 3.0) ScanTree();
    if (now - m_stampAt > 1.0) { m_stampAt = now; ReloadChangedTabs(); }
    if (now - m_tailAt > 0.25) { m_tailAt = now; TailGameLog(); }

    Glass::DrawBackdrop();
    Glass::PrepareWindow("##MainMenuBar");
    DrawMenuBar();
    Glass::PrepareWindow("##toolbar");
    DrawToolbar();
    Glass::PrepareWindow("##statusbar");
    DrawStatusBar();
    Glass::PrepareMain();
    Shortcuts();

    const ImGuiID dock = ImGui::DockSpaceOverViewport(0, ImGui::GetMainViewport(), (ImGuiDockNodeFlags)ImGuiDockNodeFlags_NoCloseButton);
    if (!m_layoutInit)
    {
        m_layoutInit = true;
        ImGuiDockNode* node = ImGui::DockBuilderGetNode(dock);
        if (m_forceLayout || !node || node->IsLeafNode())
        {
            BuildLayout(dock);
            m_selectTab = kWinOutput;
        }
        m_forceLayout = false;
    }

    DrawEditor();
    if (m_showSolution) DrawSolutionExplorer();
    if (m_showProps) DrawProperties();
    if (m_showProblems) DrawErrorList();
    if (m_showOutput) DrawOutput();
    if (m_showFind) DrawFind();
    if (m_selectTab)
    {
        // Bring a docked window to the front of its tab group (without taking the keyboard from the editor).
        if (ImGuiWindow* w = ImGui::FindWindowByName(m_selectTab); w && w->DockNode && w->DockNode->TabBar)
        {
            w->DockNode->TabBar->NextSelectedTabId = w->TabId;
            w->DockNode->SelectedTabId = w->TabId;
        }
        m_selectTab = nullptr;
    }

    Glass::PrepareMain();
    DrawPopups();
    DrawPropertyPages();
    DrawAddNewItem();
    Glass::DecorateWindows();
}

void MasterApp::BuildLayout(unsigned id)
{
    // Visual Studio's: Solution Explorer and Properties on the right, Error List and Output below the code.
    ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::DockBuilderRemoveNode(id);
    ImGui::DockBuilderAddNode(id, ImGuiDockNodeFlags_DockSpace);
    ImGui::DockBuilderSetNodeSize(id, vp->WorkSize);
    ImGuiID right, rest, rightTop, rightBottom, bottom, center;
    ImGui::DockBuilderSplitNode(id, ImGuiDir_Right, 0.22f, &right, &rest);
    ImGui::DockBuilderSplitNode(right, ImGuiDir_Down, 0.40f, &rightBottom, &rightTop);
    ImGui::DockBuilderSplitNode(rest, ImGuiDir_Down, 0.28f, &bottom, &center);
    ImGui::DockBuilderDockWindow(kWinSolution, rightTop);
    ImGui::DockBuilderDockWindow(kWinProps, rightBottom);
    ImGui::DockBuilderDockWindow(kWinEditor, center);
    ImGui::DockBuilderDockWindow(kWinErrors, bottom);
    ImGui::DockBuilderDockWindow(kWinOutput, bottom);
    ImGui::DockBuilderDockWindow(kWinFind, bottom);
    ImGui::DockBuilderFinish(id);
}

void MasterApp::AddExisting(const std::string& filter)
{
    std::vector<std::string> files;
    if (!PickFiles(m_hwnd, files)) return;
    int added = 0;
    for (const std::string& f : files)
        if (AddItem(f, filter.empty() && !m_popupFilter.empty() ? m_popupFilter : filter.empty() ? DefaultFilter(f) : filter)) added++;
    if (added) Log("Added " + std::to_string(added) + " file" + (added == 1 ? "" : "s") + " to " + m_proj.name + ".");
}

void MasterApp::RenameFilter(const std::string& from, const std::string& to)
{
    if (to.empty() || from == to) return;
    auto moved = [&](const std::string& f) {
        if (f == from) return to;
        if (f.size() > from.size() && !f.compare(0, from.size(), from) && f[from.size()] == '\\') return to + f.substr(from.size());
        return f;
    };
    for (std::string& f : m_proj.filters) f = moved(f);
    for (ProjFile& f : m_proj.files) f.filter = moved(f.filter);
    AddFilter(to);
    SortFiles();
    SaveProject();
    if (m_selKind == SelKind::Filter) m_selId = moved(m_selId);
}

void MasterApp::RemoveFilter(const std::string& name)
{
    // Its files and sub-filters move up a level; nothing leaves the project.
    const std::string up = FilterParent(name);
    auto moved = [&](const std::string& f) {
        if (f == name) return up;
        if (f.size() > name.size() && !f.compare(0, name.size(), name) && f[name.size()] == '\\')
            return (up.empty() ? "" : up + "\\") + f.substr(name.size() + 1);
        return f;
    };
    std::vector<std::string> keep;
    for (const std::string& f : m_proj.filters)
        if (f != name) keep.push_back(moved(f));
    m_proj.filters = keep;
    for (ProjFile& f : m_proj.files) f.filter = moved(f.filter);
    SortFiles();
    SaveProject();
    Select(SelKind::Project, "");
}

void MasterApp::Shortcuts()
{
    if (ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopupId)) return;
    const ImGuiIO& io = ImGui::GetIO();
    const bool ctrl = io.KeyCtrl, shift = io.KeyShift, alt = io.KeyAlt;
    auto key = [](ImGuiKey k) { return ImGui::IsKeyPressed(k, false); };
    if (ctrl && shift && key(ImGuiKey_N)) m_openNewProject = true;
    if (ctrl && shift && key(ImGuiKey_O))
    {
        std::wstring p;
        if (PickFile(m_hwnd, false, L"Projects (*.x90proj;*.sln;*.slnx;*.vcxproj)\0*.x90proj;*.sln;*.slnx;*.vcxproj\0x90 master project (*.x90proj)\0*.x90proj\0Visual Studio (*.sln;*.slnx;*.vcxproj)\0*.sln;*.slnx;*.vcxproj\0", L"x90proj", p)) OpenProject(U(p));
    }
    if (!m_haveProject) return;
    Tab* t = m_active >= 0 && m_active < (int)m_tabs.size() ? m_tabs[m_active].get() : nullptr;
    if (ctrl && key(ImGuiKey_S))
    {
        if (shift) SaveAll();
        else if (t) SaveTab(*t);
    }
    if ((ctrl && shift && key(ImGuiKey_B)) || (!ctrl && !shift && key(ImGuiKey_F7))) StartBuild(false);
    if (key(ImGuiKey_F5))
    {
        if (shift) Unload();
        else if (ctrl) Inject();
        else StartBuild(true);
    }
    if (t && ((ctrl && !shift && key(ImGuiKey_W)) || (ctrl && key(ImGuiKey_F4))))
    {
        if (t->Dirty()) m_closing = m_active;
        else CloseTab(m_active);
    }
    if (ctrl && shift && key(ImGuiKey_F)) { m_showFind = true; m_focusFind = true; m_selectTab = kWinFind; }
    if (ctrl && !shift && (key(ImGuiKey_P) || key(ImGuiKey_Comma))) m_openQuickOpen = true;
    if (ctrl && shift && key(ImGuiKey_A)) { m_popupFilter.clear(); m_openAddNew = true; }
    if (shift && alt && key(ImGuiKey_A)) AddExisting("");
    if (alt && key(ImGuiKey_F7)) m_openPages = true;
    if (ctrl && alt && key(ImGuiKey_L)) { m_showSolution = true; ImGui::SetWindowFocus(kWinSolution); }
    if (!ctrl && !alt && key(ImGuiKey_F4) && !ImGui::GetIO().WantTextInput) { m_showProps = true; m_selectTab = kWinProps; }
    if (ctrl && alt && key(ImGuiKey_O)) { m_showOutput = true; m_selectTab = kWinOutput; }
    const bool next = ctrl && key(ImGuiKey_PageDown), prev = ctrl && key(ImGuiKey_PageUp);
    if ((next || prev) && m_tabs.size() > 1)
    {
        m_active = (m_active + (prev ? (int)m_tabs.size() - 1 : 1)) % (int)m_tabs.size();
        m_tabs[m_active]->select = true;
    }
}

// -------------------------------------------------------------------------------------- menu bar

void MasterApp::DrawMenuBar()
{
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(ImGui::GetStyle().FramePadding.x, (Px(33) - ImGui::GetFontSize()) * 0.5f));
    const bool barOpen = ImGui::BeginMainMenuBar();
    ImGui::PopStyleVar();
    if (!barOpen) return;

    ImGuiContext& g = *GImGui;
    Glass::Caption& cap = Glass::GetCaption();
    cap.solid.clear();
    const ImVec2 barMin = ImGui::GetWindowPos();
    const ImVec2 barMax(barMin.x + ImGui::GetWindowWidth(), barMin.y + ImGui::GetWindowHeight());
    cap.barMin = barMin;
    cap.barMax = barMax;
    cap.blocked = ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopupId) || (g.HoveredWindow && g.HoveredWindow != ImGui::GetCurrentWindow());
    ImDrawList* bar = ImGui::GetWindowDrawList();
    bar->AddLine(ImVec2(barMin.x, barMax.y - 1), ImVec2(barMax.x, barMax.y - 1), IM_COL32(255, 255, 255, 18));
    const float logo = IM_ROUND(Px(22));
    Glass::AsmLogo(bar, ImVec2(IM_ROUND(barMin.x + Px(12)), IM_ROUND(barMin.y + (barMax.y - barMin.y - logo) * 0.5f)), logo, m_mono);
    ImGui::SetCursorPosX(Px(12) + logo + Px(10));
    const float menusX0 = ImGui::GetCursorScreenPos().x;

    const bool p = m_haveProject;
    DWORD pid;
    bool loaded;
    {
        std::lock_guard<std::mutex> l(m_pollLock);
        pid = m_targetPid;
        loaded = !m_loadedHere.empty();
    }
    Tab* t = m_active >= 0 && m_active < (int)m_tabs.size() ? m_tabs[m_active].get() : nullptr;
    if (ImGui::BeginMenu("File"))
    {
        if (IconMenu(ICON_ADD, kIcoGreen, "New"))
        {
            if (IconItem(ICON_ADD, IconColor(ICON_ADD), "Project...", "Ctrl+Shift+N")) m_openNewProject = true;
            if (IconItem(ICON_CODE, IconColor(ICON_CODE), "File...", "Ctrl+Shift+A", false, p)) { m_popupFilter.clear(); m_openAddNew = true; }
            ImGui::EndMenu();
        }
        if (IconMenu(ICON_OPEN, kIcoFolder, "Open"))
        {
            if (IconItem(ICON_OPEN, IconColor(ICON_OPEN), "Project...", "Ctrl+Shift+O"))
            {
                std::wstring path;
                if (PickFile(m_hwnd, false, L"Projects (*.x90proj;*.sln;*.slnx;*.vcxproj)\0*.x90proj;*.sln;*.slnx;*.vcxproj\0x90 master project (*.x90proj)\0*.x90proj\0Visual Studio (*.sln;*.slnx;*.vcxproj)\0*.sln;*.slnx;*.vcxproj\0", L"x90proj", path)) OpenProject(U(path));
            }
            if (IconItem(ICON_FOLDER, IconColor(ICON_FOLDER), "Folder..."))
            {
                std::string dir;
                if (PickFolder(m_hwnd, dir)) OpenProject(dir);
            }
            if (IconItem(ICON_LAYERS, kIcoSolution, "Visual Studio Solution..."))
            {
                std::wstring path;
                if (PickFile(m_hwnd, false, L"Visual Studio solution or project (*.sln;*.slnx;*.vcxproj)\0*.sln;*.slnx;*.vcxproj\0", L"sln", path))
                    OpenProject(U(path));
            }
            ImGui::EndMenu();
        }
        if (IconItem(nullptr, 0, "Close", "Ctrl+F4", false, t != nullptr))
        {
            if (t->Dirty()) m_closing = m_active;
            else CloseTab(m_active);
        }
        if (IconItem(nullptr, 0, "Close Project", nullptr, false, p))
        {
            if (AnyDirty()) Log("Save or close the edited files first.");
            else CloseProject();
        }
        ImGui::Separator();
        if (IconItem(ICON_SAVE, IconColor(ICON_SAVE), "Save", "Ctrl+S", false, t != nullptr)) SaveTab(*t);
        if (IconItem(ICON_SAVE, IconColor(ICON_SAVE), "Save All", "Ctrl+Shift+S", false, p)) SaveAll();
        ImGui::Separator();
        if (IconMenu(ICON_LAYERS, kIcoSolution, "Recent Projects", !m_recent.empty()))
        {
            for (const std::string& r : std::vector<std::string>(m_recent))
                if (IconItem(ICON_LAYERS, kIcoSolution, r.c_str())) OpenProject(r);
            ImGui::EndMenu();
        }
        ImGui::Separator();
        if (IconItem(ICON_WIN_CLOSE, IconColor(ICON_WIN_CLOSE), "Exit", "Alt+F4")) RequestQuit();
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Edit"))
    {
        if (IconItem(ICON_SEARCH, IconColor(ICON_SEARCH), "Go To File...", "Ctrl+,", false, p)) m_openQuickOpen = true;
        if (IconItem(ICON_SEARCH, IconColor(ICON_SEARCH), "Find in Files...", "Ctrl+Shift+F", false, p)) { m_showFind = true; m_focusFind = true; m_selectTab = kWinFind; }
        ImGui::Separator();
        ImGui::TextDisabled("In the editor: Ctrl+F find, Ctrl+H replace, Ctrl+G go to line");
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("View"))
    {
        if (IconItem(ICON_LIST, IconColor(ICON_LIST), "Solution Explorer", "Ctrl+Alt+L", m_showSolution)) { m_showSolution = true; ImGui::SetWindowFocus(kWinSolution); }
        if (IconItem(ICON_WARNING, IconColor(ICON_WARNING), "Error List", nullptr, m_showProblems)) { m_showProblems = true; m_selectTab = kWinErrors; }
        if (IconItem(ICON_LOG, IconColor(ICON_LOG), "Output", "Ctrl+Alt+O", m_showOutput)) { m_showOutput = true; m_selectTab = kWinOutput; }
        if (IconItem(ICON_SETTINGS, IconColor(ICON_SETTINGS), "Properties", "F4", m_showProps)) { m_showProps = true; m_selectTab = kWinProps; }
        if (IconItem(ICON_SEARCH, IconColor(ICON_SEARCH), "Find Results", nullptr, m_showFind)) { m_showFind = true; m_selectTab = kWinFind; }
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Project", p))
    {
        if (IconItem(ICON_ADD, IconColor(ICON_ADD), "Add New Item...", "Ctrl+Shift+A")) { m_popupFilter.clear(); m_openAddNew = true; }
        if (IconItem(ICON_ADD, IconColor(ICON_ADD), "Add Existing Item...", "Shift+Alt+A")) AddExisting("");
        if (IconItem(ICON_FOLDER, IconColor(ICON_FOLDER), "New Filter...")) { m_popupFilter.clear(); m_openNewFilter = true; }
        if (!m_proj.vcxproj.empty())
        {
            ImGui::Separator();
            if (IconItem(ICON_REFRESH, kIcoOrange, "Reload From " + FileName(m_proj.vcxproj)))
            {
                const std::string vcx = m_proj.vcxproj, sln = m_proj.sln;
                SaveAll();
                ImportVcxproj(vcx, sln);
            }
            ImGui::SetItemTooltip("Read the files, filters and settings from the Visual Studio project again.");
        }
        ImGui::Separator();
        if (IconItem(ICON_FOLDER_OPEN, IconColor(ICON_FOLDER_OPEN), "Open Folder in File Explorer"))
            ShellExecuteW(nullptr, L"open", W(m_proj.dir).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        IconItem(ICON_EYE, IconColor(ICON_EYE), "Show All Files", nullptr, &m_showAllFiles);
        ImGui::Separator();
        if (IconItem(ICON_SETTINGS, IconColor(ICON_SETTINGS), "Properties", "Alt+F7")) m_openPages = true;
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Build", p))
    {
        if (IconItem(ICON_CHECK, IconColor(ICON_CHECK), "Build Solution", "Ctrl+Shift+B", false, !m_building)) StartBuild(false);
        if (IconItem(ICON_REFRESH, IconColor(ICON_REFRESH), "Rebuild Solution", nullptr, false, !m_building)) { Clean(); StartBuild(false); }
        if (IconItem(ICON_DELETE, IconColor(ICON_DELETE), "Clean Solution", nullptr, false, !m_building)) Clean();
        ImGui::Separator();
        if (IconItem(ICON_CHECK, kIcoGreen, "Build " + m_proj.name, "F7", false, !m_building)) StartBuild(false);
        ImGui::Separator();
        if (IconItem(ICON_FOLDER_OPEN, IconColor(ICON_FOLDER_OPEN), "Show the DLL in File Explorer", nullptr, false, Exists(OutDll())))
        {
            const std::wstring arg = L"/select,\"" + W(OutDll()) + L"\"";
            ShellExecuteW(nullptr, L"open", L"explorer.exe", arg.c_str(), nullptr, SW_SHOWNORMAL);
        }
        if (IconItem(ICON_DELETE, IconColor(ICON_DELETE), "Forget HOOK Addresses", nullptr, false, !m_recipes.empty()))
        {
            m_recipes.clear();
            SaveRecipes();
            Log("HOOK addresses forgotten: the next build reads them from the running game again.");
        }
        ImGui::SetItemTooltip("Each build remembers where every HOOK goes from the last time the game ran, so it\n"
                              "builds with the game closed. After a game update, forget them and build with it running.");
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Debug", p))
    {
        const std::string game = m_proj.target.empty() ? std::string("the game") : m_proj.target;
        if (IconItem(ICON_PLAY, kIcoGreen, "Start (build and load into " + game + ")", "F5", false, !m_building)) StartBuild(true);
        if (IconItem(ICON_NEEDLE, IconColor(ICON_NEEDLE), "Load Without Building", "Ctrl+F5", false, pid && Exists(OutDll()))) Inject();
        if (IconItem(ICON_STOP, IconColor(ICON_STOP), "Unload", "Shift+F5", false, pid && loaded)) Unload();
        ImGui::Separator();
        if (IconItem(ICON_MONITOR, IconColor(ICON_MONITOR), "Choose Game...")) m_openPickGame = true;
        if (IconItem(ICON_LOG, IconColor(ICON_LOG), "Game Output")) { m_showOutput = true; m_outputTab = 1; m_selectTab = kWinOutput; }
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Tools"))
    {
        if (IconItem(ICON_CODE, IconColor(ICON_CODE), "Open x90")) ShellExecuteW(nullptr, L"open", SelfExe().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        ImGui::SetItemTooltip("x90 itself: find addresses for your HOOKs, read its Scripting Guide.");
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Window"))
    {
        if (IconItem(ICON_WIN_CLOSE, IconColor(ICON_WIN_CLOSE), "Close All Documents", nullptr, false, !m_tabs.empty()))
            for (size_t k = m_tabs.size(); k-- > 0;)
                if (!m_tabs[k]->Dirty()) CloseTab(k);
        if (IconItem(ICON_REFRESH, IconColor(ICON_REFRESH), "Reset Window Layout"))
        {
            m_layoutInit = false;
            m_forceLayout = true;
            m_showSolution = m_showProps = m_showOutput = m_showProblems = true;
            m_showFind = false;
        }
        if (!m_tabs.empty())
        {
            ImGui::Separator();
            for (size_t k = 0; k < m_tabs.size() && k < 20; k++)
                if (IconItem(FileIconOf(m_tabs[k]->path), FileColorOf(m_tabs[k]->path), FileName(m_tabs[k]->path).c_str(), nullptr, (int)k == m_active)) { m_active = (int)k; m_tabs[k]->select = true; }
        }
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Help"))
    {
        ImGui::TextDisabled("F5 build + load      Ctrl+F5 load      Shift+F5 unload");
        ImGui::TextDisabled("F7 / Ctrl+Shift+B build      Alt+F7 project properties");
        ImGui::TextDisabled("Ctrl+Shift+A add new item      Shift+Alt+A add existing item");
        ImGui::TextDisabled("Ctrl+, go to file      Ctrl+Shift+F find in files");
        ImGui::TextDisabled("Ctrl+PgUp / PgDn switch document      Ctrl+F4 close document");
        ImGui::EndMenu();
    }
    cap.solid.push_back(ImVec4(menusX0, barMin.y, ImGui::GetItemRectMax().x, barMax.y));
    const float menusX1 = ImGui::GetItemRectMax().x;

    HWND hwnd = (HWND)m_hwnd;
    const float capW = Px(46);
    const float capX = barMax.x - capW * 3;
    auto captionButton = [&](int i, const char* icon, const char* id, bool danger) {
        ImVec2 b0(capX + capW * i, barMin.y), b1(b0.x + capW, barMax.y);
        bool pressed = false, hovered, held = false;
        if (id)
        {
            ImGui::SetCursorScreenPos(b0);
            pressed = ImGui::InvisibleButton(id, ImVec2(capW, b1.y - b0.y));
            hovered = ImGui::IsItemHovered();
            held = ImGui::IsItemActive();
            cap.solid.push_back(ImVec4(b0.x, b0.y, b1.x, b1.y));
        }
        else
        {
            hovered = !cap.blocked && ImGui::IsMouseHoveringRect(b0, b1, false);
            cap.maxMin = b0;
            cap.maxMax = b1;
        }
        if (hovered) bar->AddRectFilled(b0, b1, danger ? IM_COL32(196, 43, 28, held ? 190 : 230) : IM_COL32(255, 255, 255, held ? 14 : 24));
        ImVec2 ts = ImGui::CalcTextSize(icon);
        bar->AddText(ImVec2(b0.x + (capW - ts.x) * 0.5f, b0.y + (b1.y - b0.y - ts.y) * 0.5f), ImGui::GetColorU32(ImGuiCol_Text, hovered ? 1.f : 0.8f), icon);
        return pressed;
    };
    if (captionButton(0, ICON_WIN_MIN, "##capmin", false)) ShowWindow(hwnd, SW_MINIMIZE);
    captionButton(1, IsZoomed(hwnd) ? ICON_WIN_RESTORE : ICON_WIN_MAX, nullptr, false);
    if (captionButton(2, ICON_WIN_CLOSE, "##capclose", true)) RequestQuit();

    // Like Visual Studio: the solution's name in a pill right of the menus.
    const std::string title = p ? m_proj.name : std::string("x90 master");
    const ImVec2 ts = ImGui::CalcTextSize(title.c_str());
    const float pw = ts.x + Px(24), ph = ts.y + Px(8);
    const ImVec2 p0(menusX1 + Px(16), barMin.y + (barMax.y - barMin.y - ph) * 0.5f);
    if (p0.x + pw < capX - Px(10))
    {
        bar->AddRectFilled(p0, ImVec2(p0.x + pw, p0.y + ph), p ? IM_COL32(150, 90, 210, 90) : IM_COL32(255, 255, 255, 18), Px(4));
        bar->AddText(ImVec2(p0.x + Px(12), p0.y + Px(4)), ImGui::GetColorU32(ImGuiCol_Text, 0.85f), title.c_str());
    }
    ImGui::EndMainMenuBar();
}

void MasterApp::DrawToolbar()
{
    const ImGuiWindowFlags flags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_MenuBar;
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(Px(6), Px(4)));
    const float h = ImGui::GetFrameHeight() + Px(6);
    const bool open = ImGui::BeginViewportSideBar("##toolbar", ImGui::GetMainViewport(), ImGuiDir_Up, h, flags);
    ImGui::PopStyleVar();
    if (!open) { ImGui::End(); return; }
    if (ImGui::BeginMenuBar())
    {
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const ImVec2 wp = ImGui::GetWindowPos();
        dl->AddLine(ImVec2(wp.x, wp.y + ImGui::GetWindowHeight() - 1), ImVec2(wp.x + ImGui::GetWindowWidth(), wp.y + ImGui::GetWindowHeight() - 1),
                    IM_COL32(255, 255, 255, 14));
        const bool p = m_haveProject;
        DWORD pid;
        bool loaded;
        {
            std::lock_guard<std::mutex> l(m_pollLock);
            pid = m_targetPid;
            loaded = !m_loadedHere.empty();
        }
        Tab* t = m_active >= 0 && m_active < (int)m_tabs.size() ? m_tabs[m_active].get() : nullptr;
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0, 0, 0, 0));
        auto tool = [&](const char* icon, const char* tip, bool enabled) {
            ImGui::BeginDisabled(!enabled);
            ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(IconColor(icon)));
            const bool r = ImGui::Button(icon);
            ImGui::PopStyleColor();
            ImGui::EndDisabled();
            ImGui::SetItemTooltip("%s", tip);
            return r && enabled;
        };
        auto sep = [&] {
            ImGui::SameLine(0, Px(6));
            const ImVec2 c = ImGui::GetCursorScreenPos();
            dl->AddLine(ImVec2(c.x, c.y + Px(3)), ImVec2(c.x, c.y + ImGui::GetFrameHeight() - Px(3)), IM_COL32(255, 255, 255, 30));
            ImGui::Dummy(ImVec2(1, 1));
            ImGui::SameLine(0, Px(6));
        };
        ImGui::SetCursorPosX(Px(8));
        if (tool(ICON_ADD, "New Project (Ctrl+Shift+N)", true)) m_openNewProject = true;
        ImGui::SameLine(0, Px(2));
        if (tool(ICON_OPEN, "Open Project (Ctrl+Shift+O)", true))
        {
            std::wstring path;
            if (PickFile(m_hwnd, false, L"Projects (*.x90proj;*.sln;*.slnx;*.vcxproj)\0*.x90proj;*.sln;*.slnx;*.vcxproj\0x90 master project (*.x90proj)\0*.x90proj\0Visual Studio (*.sln;*.slnx;*.vcxproj)\0*.sln;*.slnx;*.vcxproj\0", L"x90proj", path)) OpenProject(U(path));
        }
        ImGui::SameLine(0, Px(2));
        if (tool(ICON_SAVE, "Save (Ctrl+S)", t && t->Dirty())) SaveTab(*t);
        ImGui::SameLine(0, Px(2));
        if (tool(ICON_LAYERS, "Save All (Ctrl+Shift+S)", AnyDirty())) SaveAll();
        sep();
        // Configuration and platform, as Visual Studio shows them (x90 builds Release x64 only).
        ImGui::BeginDisabled();
        ImGui::SetNextItemWidth(Px(84));
        if (ImGui::BeginCombo("##cfg", "Release")) ImGui::EndCombo();
        ImGui::SameLine(0, Px(4));
        ImGui::SetNextItemWidth(Px(64));
        if (ImGui::BeginCombo("##plat", "x64")) ImGui::EndCombo();
        ImGui::EndDisabled();
        ImGui::SetItemTooltip("Script DLLs are built for 64-bit games, optimised (/O1).");
        sep();
        // The Start button: build, then load into the game.
        ImGui::PopStyleColor();
        const std::string game = !p ? std::string("Start") : m_proj.target.empty() ? std::string("Choose game...") : m_proj.target;
        ImGui::BeginDisabled(!p || m_building);
        ImGui::PushStyleColor(ImGuiCol_Text, p && !m_building ? ImVec4(0.55f, 0.92f, 0.58f, 1) : ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.20f, 0.55f, 0.28f, 0.22f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.24f, 0.65f, 0.33f, 0.38f));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.24f, 0.65f, 0.33f, 0.55f));
        const bool start = ImGui::Button((std::string(ICON_PLAY "  ") + game).c_str());
        ImGui::PopStyleColor(4);
        ImGui::EndDisabled();
        if (p) ImGui::SetItemTooltip("%s", m_proj.target.empty() ? "Pick the game to load the DLL into." :
                                              pid ? "Build, then load the DLL into the game (F5)." : "Build, then load it once the game runs (F5): start the game first.");
        if (start)
        {
            if (m_proj.target.empty()) m_openPickGame = true;
            else StartBuild(true);
        }
        ImGui::SameLine(0, Px(2));
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0, 0, 0, 0));
        if (tool(ICON_NEEDLE, "Load Without Building (Ctrl+F5)", p && pid && Exists(OutDll()))) Inject();
        ImGui::SameLine(0, Px(2));
        if (tool(ICON_STOP, "Unload (Shift+F5)", p && pid && loaded)) Unload();
        ImGui::SameLine(0, Px(2));
        if (tool(ICON_REFRESH, "Restart: unload, rebuild, load again", p && pid && loaded && !m_building)) StartBuild(true);
        sep();
        if (tool(ICON_CHECK, "Build Solution (Ctrl+Shift+B)", p && !m_building)) StartBuild(false);
        ImGui::SameLine(0, Px(2));
        if (tool(ICON_SEARCH, "Find in Files (Ctrl+Shift+F)", p)) { m_showFind = true; m_focusFind = true; m_selectTab = kWinFind; }
        ImGui::SameLine(0, Px(2));
        if (tool(ICON_SETTINGS, "Project Properties (Alt+F7)", p)) m_openPages = true;
        ImGui::PopStyleColor();
        ImGui::EndMenuBar();
    }
    ImGui::End();
}

void MasterApp::DrawStatusBar()
{
    DWORD pid;
    size_t loaded;
    {
        std::lock_guard<std::mutex> l(m_pollLock);
        pid = m_targetPid;
        loaded = m_loadedHere.size();
    }
    // Coloured like Visual Studio's: blue, orange while the DLL runs in the game (VS: debugging), red after
    // a failed build, purple while building.
    const bool live = m_haveProject && pid && loaded;
    const ImVec4 barCol = live                             ? ImVec4(0.72f, 0.33f, 0.06f, 1.f)
                          : m_building                     ? ImVec4(0.40f, 0.22f, 0.62f, 1.f)
                          : m_buildState == "Build failed" ? ImVec4(0.62f, 0.16f, 0.16f, 1.f)
                                                           : ImVec4(0.00f, 0.40f, 0.70f, 1.f);
    ImGui::PushStyleColor(ImGuiCol_MenuBarBg, barCol);
    ImGui::PushStyleColor(ImGuiCol_WindowBg, barCol);
    const ImGuiWindowFlags flags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_MenuBar;
    const bool open = ImGui::BeginViewportSideBar("##statusbar", ImGui::GetMainViewport(), ImGuiDir_Down, ImGui::GetFrameHeight(), flags);
    ImGui::PopStyleColor(2);
    if (!open) { ImGui::End(); return; }
    if (ImGui::BeginMenuBar())
    {
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const ImVec2 wp = ImGui::GetWindowPos();
        dl->AddLine(wp, ImVec2(wp.x + ImGui::GetWindowWidth(), wp.y), IM_COL32(255, 255, 255, 18));
        std::string why;
        if (m_building)
        {
            static const char* dots[] = { "", ".", "..", "..." };
            ImGui::TextColored(kColAccent, ICON_REFRESH "  Build started%s", dots[(int)(ImGui::GetTime() * 3) % 4]);
        }
        else if (!m_builder.Available(why) && !CppHook::Searching()) ImGui::TextColored(kColErr, ICON_WARNING "  %s", why.c_str());
        else if (m_buildState == "Build failed") ImGui::TextColored(kColErr, ICON_ERROR "  %s", m_buildState.c_str());
        else ImGui::TextUnformatted(m_buildState.c_str());

        // Right side: the game, then Ln / Ch.
        std::string right;
        if (m_haveProject)
        {
            if (m_proj.target.empty()) right = "No game chosen";
            else if (!pid) right = m_proj.target + " not running";
            else if (loaded) right = ICON_SHIELD_FILL "  " + m_proj.name + ".dll running in " + m_proj.target + " (" + std::to_string(pid) + ")";
            else right = ICON_MONITOR "  " + m_proj.target + " running (" + std::to_string(pid) + ")";
        }
        int ln = 0, ch = 0;
        if (m_active >= 0 && m_active < (int)m_tabs.size() && Glass::CodeEditorCaret(("##ed" + m_tabs[m_active]->path).c_str(), ln, ch))
            right += "        Ln " + std::to_string(ln) + "    Ch " + std::to_string(ch);
        const float w = ImGui::CalcTextSize(right.c_str()).x;
        ImGui::SameLine(ImGui::GetWindowWidth() - w - Px(16));
        ImGui::TextUnformatted(right.c_str());
        ImGui::EndMenuBar();
    }
    ImGui::End();
}

// ------------------------------------------------------------------------------------ start page

void MasterApp::DrawStartPage()
{
    // Visual Studio's start window: recent projects on the left, ways to begin on the right.
    const ImVec2 avail = ImGui::GetContentRegionAvail();
    const float w = std::min(avail.x - Px(40), Px(980));
    ImGui::SetCursorPos(ImVec2(std::max(Px(20), (avail.x - w) * 0.5f), Px(30)));
    ImGui::BeginGroup();
    ImFont* title = Glass::GetFonts().title;
    if (title) ImGui::PushFont(title);
    ImGui::TextUnformatted("x90 master");
    if (title) ImGui::PopFont();
    ImGui::TextDisabled("Script projects for games: many files, one DLL, any injector.");
    ImGui::Dummy(ImVec2(0, Px(18)));

    const float colL = w * 0.55f, colR = w - colL - Px(40);
    ImGui::BeginChild("##recent", ImVec2(colL, std::max(Px(200), avail.y - Px(140))));
    if (Glass::GetFonts().bold) ImGui::PushFont(Glass::GetFonts().bold);
    ImGui::TextUnformatted("Open recent");
    if (Glass::GetFonts().bold) ImGui::PopFont();
    ImGui::SetNextItemWidth(-FLT_MIN);
    ImGui::InputTextWithHint("##rs", ICON_SEARCH "  Search recent", m_startSearch, sizeof(m_startSearch));
    ImGui::Dummy(ImVec2(0, Px(4)));
    if (m_recent.empty()) ImGui::TextDisabled("Projects you open show up here.");
    const std::string q = Lower(m_startSearch);
    for (const std::string& r : std::vector<std::string>(m_recent))
    {
        if (!q.empty() && Lower(r).find(q) == std::string::npos) continue;
        ImGui::PushID(r.c_str());
        const ImVec2 c = ImGui::GetCursorScreenPos();
        const float rowH = ImGui::GetTextLineHeight() * 2 + Px(12);
        if (ImGui::Selectable("##r", false, 0, ImVec2(0, rowH))) OpenProject(r);
        ImGui::SetItemTooltip("%s", r.c_str());
        ImDrawList* dl = ImGui::GetWindowDrawList();
        dl->AddText(ImVec2(c.x + Px(8), c.y + Px(6) + ImGui::GetTextLineHeight() * 0.5f), kIcoSolution, ICON_LAYERS);
        dl->AddText(ImVec2(c.x + Px(34), c.y + Px(5)), ImGui::GetColorU32(ImGuiCol_Text), Stem(r).c_str());
        dl->AddText(ImVec2(c.x + Px(34), c.y + Px(7) + ImGui::GetTextLineHeight()), ImGui::GetColorU32(ImGuiCol_TextDisabled), Parent(r).c_str());
        ImGui::PopID();
    }
    ImGui::EndChild();
    ImGui::SameLine(0, Px(40));
    ImGui::BeginGroup();
    if (Glass::GetFonts().bold) ImGui::PushFont(Glass::GetFonts().bold);
    ImGui::TextUnformatted("Get started");
    if (Glass::GetFonts().bold) ImGui::PopFont();
    auto card = [&](const char* id, const char* icon, const char* head, const char* desc) {
        const ImVec2 c = ImGui::GetCursorScreenPos();
        const float hh = ImGui::GetTextLineHeight() * 2 + Px(26);
        const bool hit = ImGui::InvisibleButton(id, ImVec2(colR, hh));
        const bool hov = ImGui::IsItemHovered();
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const ImU32 col = IconColor(icon);
        dl->AddRectFilled(c, ImVec2(c.x + colR, c.y + hh), IM_COL32(255, 255, 255, hov ? 26 : 12), Px(6));
        dl->AddRect(c, ImVec2(c.x + colR, c.y + hh), hov ? (col & 0x00FFFFFF) | 0xA0000000 : IM_COL32(255, 255, 255, 24), Px(6));
        dl->AddRectFilled(c, ImVec2(c.x + Px(4), c.y + hh), col, Px(6), ImDrawFlags_RoundCornersLeft); // a stripe in its colour
        ImFont* big = Glass::GetFonts().iconLarge;
        if (big)
            dl->AddText(big, Glass::FontPx(big) * 0.55f, ImVec2(c.x + Px(14), c.y + hh * 0.5f - Glass::FontPx(big) * 0.3f), col, icon);
        else dl->AddText(ImVec2(c.x + Px(14), c.y + Px(12)), col, icon);
        dl->AddText(ImVec2(c.x + Px(58), c.y + Px(10)), ImGui::GetColorU32(ImGuiCol_Text), head);
        dl->AddText(nullptr, 0, ImVec2(c.x + Px(58), c.y + Px(14) + ImGui::GetTextLineHeight()), ImGui::GetColorU32(ImGuiCol_TextDisabled), desc,
                    nullptr, colR - Px(70));
        ImGui::Dummy(ImVec2(0, Px(4)));
        return hit;
    };
    if (card("##c1", ICON_ADD, "Create a new project", "Starter code with a HOOK and an in-game menu")) m_openNewProject = true;
    if (card("##c2", ICON_OPEN, "Open a project", "Open an x90 master project (.x90proj)"))
    {
        std::wstring path;
        if (PickFile(m_hwnd, false, L"Projects (*.x90proj;*.sln;*.slnx;*.vcxproj)\0*.x90proj;*.sln;*.slnx;*.vcxproj\0x90 master project (*.x90proj)\0*.x90proj\0Visual Studio (*.sln;*.slnx;*.vcxproj)\0*.sln;*.slnx;*.vcxproj\0", L"x90proj", path)) OpenProject(U(path));
    }
    if (card("##c3", ICON_FOLDER_OPEN, "Open a local folder", "A folder of .cpp and .h files becomes a project"))
    {
        std::string dir;
        if (PickFolder(m_hwnd, dir)) OpenProject(dir);
    }
    if (card("##c4", ICON_CODE, "Open x90", "Find the addresses your HOOKs need"))
        ShellExecuteW(nullptr, L"open", SelfExe().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    ImGui::EndGroup();
    ImGui::EndGroup();
}

// ------------------------------------------------------------------------------- Solution Explorer

void MasterApp::ItemMenu(SelKind kind, const std::string& id)
{
    if (kind == SelKind::Solution || kind == SelKind::Project)
    {
        if (IconItem(ICON_CHECK, IconColor(ICON_CHECK), "Build", "Ctrl+Shift+B", false, !m_building)) StartBuild(false);
        if (IconItem(ICON_REFRESH, IconColor(ICON_REFRESH), "Rebuild", nullptr, false, !m_building)) { Clean(); StartBuild(false); }
        if (IconItem(ICON_DELETE, IconColor(ICON_DELETE), "Clean", nullptr, false, !m_building)) Clean();
        ImGui::Separator();
        if (IconMenu(ICON_ADD, kIcoGreen, "Add"))
        {
            if (IconItem(ICON_CODE, IconColor(ICON_CODE), "New Item...", "Ctrl+Shift+A")) { m_popupFilter.clear(); m_openAddNew = true; }
            if (IconItem(ICON_OPEN, IconColor(ICON_OPEN), "Existing Item...", "Shift+Alt+A")) AddExisting("");
            if (IconItem(ICON_FOLDER, IconColor(ICON_FOLDER), "New Filter")) { m_popupFilter.clear(); m_openNewFilter = true; }
            ImGui::EndMenu();
        }
        ImGui::Separator();
        if (IconItem(ICON_PLAY, IconColor(ICON_PLAY), "Start (F5)", nullptr, false, !m_building)) StartBuild(true);
        if (IconItem(ICON_MONITOR, IconColor(ICON_MONITOR), "Choose Game...")) m_openPickGame = true;
        ImGui::Separator();
        if (IconItem(ICON_FOLDER_OPEN, IconColor(ICON_FOLDER_OPEN), "Open Folder in File Explorer"))
            ShellExecuteW(nullptr, L"open", W(m_proj.dir).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        if (IconItem(ICON_SETTINGS, IconColor(ICON_SETTINGS), "Properties", "Alt+F7")) m_openPages = true;
    }
    else if (kind == SelKind::Filter)
    {
        if (IconMenu(ICON_ADD, kIcoGreen, "Add"))
        {
            if (IconItem(ICON_CODE, IconColor(ICON_CODE), "New Item...")) { m_popupFilter = id; m_openAddNew = true; }
            if (IconItem(ICON_OPEN, IconColor(ICON_OPEN), "Existing Item...")) { m_popupFilter = id; AddExisting(id); m_popupFilter.clear(); }
            if (IconItem(ICON_FOLDER, IconColor(ICON_FOLDER), "New Filter")) { m_popupFilter = id; m_openNewFilter = true; }
            ImGui::EndMenu();
        }
        ImGui::Separator();
        if (IconItem(ICON_EDIT, IconColor(ICON_EDIT), "Rename", "F2")) { m_renaming = "filter:" + id; strncpy_s(m_renameBuf, FilterLeaf(id).c_str(), _TRUNCATE); m_renameFocus = true; }
        if (IconItem(ICON_DELETE, IconColor(ICON_DELETE), "Remove", "Del")) { m_popupPath = "filter:" + id; m_openRemove = true; }
    }
    else if (kind == SelKind::File || kind == SelKind::DiskFile)
    {
        if (IconItem(ICON_OPEN, IconColor(ICON_OPEN), "Open")) OpenFile(id);
        if (IconItem(ICON_OPEN, IconColor(ICON_OPEN), "Open With Default App")) ShellExecuteW(nullptr, L"open", W(id).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        ImGui::Separator();
        if (kind == SelKind::DiskFile)
        {
            if (IconItem(ICON_ADD, IconColor(ICON_ADD), "Include In Project")) AddItem(id, DefaultFilter(id));
        }
        else
        {
            if (IconItem(ICON_DELETE, IconColor(ICON_DELETE), "Exclude From Project")) { m_proj.files.erase(std::remove_if(m_proj.files.begin(), m_proj.files.end(), [&](const ProjFile& f) { return !_stricmp(f.path.c_str(), id.c_str()); }), m_proj.files.end()); SaveProject(); }
            if (IconMenu(ICON_FOLDER, kIcoFolder, "Move To Filter"))
            {
                if (IconItem(ICON_PACKAGE, kIcoProject, ("(" + m_proj.name + ")").c_str()))
                    if (ProjFile* f = FindItem(id)) { f->filter.clear(); SaveProject(); }
                for (const std::string& fl : m_proj.filters)
                    if (IconItem(ICON_FOLDER, kIcoFolder, fl.c_str()))
                        if (ProjFile* f = FindItem(id)) { f->filter = fl; SaveProject(); }
                ImGui::EndMenu();
            }
        }
        if (IconItem(ICON_EDIT, IconColor(ICON_EDIT), "Rename", "F2")) { m_renaming = id; strncpy_s(m_renameBuf, FileName(id).c_str(), _TRUNCATE); m_renameFocus = true; }
        if (IconItem(ICON_DELETE, IconColor(ICON_DELETE), "Remove", "Del")) { m_popupPath = id; m_openRemove = true; }
        ImGui::Separator();
        if (IconItem(ICON_COPY, IconColor(ICON_COPY), "Copy Full Path")) ImGui::SetClipboardText(id.c_str());
        if (IconItem(ICON_FOLDER_OPEN, IconColor(ICON_FOLDER_OPEN), "Open Containing Folder"))
        {
            const std::wstring arg = L"/select,\"" + W(id) + L"\"";
            ShellExecuteW(nullptr, L"open", L"explorer.exe", arg.c_str(), nullptr, SW_SHOWNORMAL);
        }
        if (IconItem(ICON_SETTINGS, IconColor(ICON_SETTINGS), "Properties", "F4")) { m_showProps = true; m_selectTab = kWinProps; }
    }
}

namespace
{
// The inline rename box in the tree: true when Enter accepted it (Esc or clicking away cancels).
bool RenameBox(char* buf, size_t size, bool& focus, bool& cancel)
{
    if (focus) { ImGui::SetKeyboardFocusHere(); focus = false; }
    ImGui::SetNextItemWidth(-FLT_MIN);
    const bool ok = ImGui::InputText("##rn", buf, size, ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_AutoSelectAll);
    cancel = !ok && (ImGui::IsKeyPressed(ImGuiKey_Escape) || (!ImGui::IsItemActive() && !ImGui::IsItemFocused() && ImGui::IsMouseClicked(0)));
    return ok;
}
} // namespace

bool MasterApp::Missing(const std::string& path)
{
    const double now = ImGui::GetTime();
    if (now - m_missingAt > 1.0)
    {
        m_missing.clear();
        m_missingAt = now;
    }
    auto it = m_missing.find(path);
    if (it == m_missing.end()) it = m_missing.emplace(path, !Exists(path)).first;
    return it->second;
}

bool MasterApp::RowHidden()
{
    const float h = m_rowH > 0 ? m_rowH : ImGui::GetFontSize();
    if (ImGui::IsRectVisible(ImVec2(1, h))) return false;
    ImGui::Dummy(ImVec2(1, h));
    return true;
}

void MasterApp::DrawFileItem(ProjFile& f)
{
    if (m_renaming != f.path && RowHidden()) return;
    ImGui::PushID(f.path.c_str());
    const bool sel = m_selKind == SelKind::File && !_stricmp(m_selId.c_str(), f.path.c_str());
    const bool missing = Missing(f.path);
    if (m_renaming == f.path)
    {
        ImGui::TreeNodeEx("##ren", ImGuiTreeNodeFlags_Leaf | ImGuiTreeNodeFlags_NoTreePushOnOpen | ImGuiTreeNodeFlags_Selected);
        ImGui::SameLine();
        bool cancel = false;
        if (RenameBox(m_renameBuf, sizeof(m_renameBuf), m_renameFocus, cancel))
        {
            const std::string to = Parent(f.path) + "\\" + Trim(m_renameBuf);
            if (to == f.path) {}
            else if (Exists(to)) Log("Can't rename: " + FileName(to) + " already exists.");
            else if (!missing && !MoveFileW(W(f.path).c_str(), W(to).c_str())) Log("Couldn't rename " + FileName(f.path) + " (open in another program?).");
            else
            {
                for (auto& t : m_tabs)
                    if (!_stricmp(t->path.c_str(), f.path.c_str())) t->path = to;
                if (sel) m_selId = to;
                f.path = to;
                SortFiles();
                SaveProject();
                SaveSession();
            }
            m_renaming.clear();
        }
        else if (cancel) m_renaming.clear();
        ImGui::PopID();
        return;
    }
    const char* icon;
    ImU32 iconCol;
    FileIcon(f.path, icon, iconCol);
    ImGui::TreeNodeEx("##file", ImGuiTreeNodeFlags_Leaf | ImGuiTreeNodeFlags_NoTreePushOnOpen | ImGuiTreeNodeFlags_SpanAvailWidth | (sel ? ImGuiTreeNodeFlags_Selected : 0),
                      "%s", "");
    m_rowH = ImGui::GetItemRectSize().y;
    if (missing) TreeLabel(ICON_WARNING, kIcoRed, FileName(f.path), kIcoRed);
    else
    {
        // Open in the editor with unsaved changes: a dot after the name, as on its tab.
        bool dirty = false;
        for (const auto& t : m_tabs)
            if (!_stricmp(t->path.c_str(), f.path.c_str())) dirty = t->Dirty();
        TreeLabel(icon, iconCol, FileName(f.path) + (dirty ? " *" : ""));
    }
    if (missing) ImGui::SetItemTooltip("%s isn't on disk any more.", f.path.c_str());
    else ImGui::SetItemTooltip("%s", Rel(f.path).c_str());
    if (ImGui::IsItemClicked() || ImGui::IsItemClicked(ImGuiMouseButton_Right)) Select(SelKind::File, f.path);
    if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(0) && !missing)
    {
        if (IsText(f.path)) OpenFile(f.path);
        else ShellExecuteW(nullptr, L"open", W(f.path).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
    // Drag onto a filter (or the project) to move it there.
    if (ImGui::BeginDragDropSource())
    {
        ImGui::SetDragDropPayload("X90M_ITEM", f.path.c_str(), f.path.size() + 1);
        ImGui::Text("%s  %s", icon, FileName(f.path).c_str());
        ImGui::EndDragDropSource();
    }
    if (ImGui::BeginPopupContextItem("##ctx"))
    {
        ItemMenu(SelKind::File, f.path);
        ImGui::EndPopup();
    }
    ImGui::PopID();
}

void MasterApp::DrawFilter(const std::string& filter)
{
    ImGui::PushID(("filter:" + filter).c_str());
    const bool sel = m_selKind == SelKind::Filter && m_selId == filter;
    if (m_collapseAll) ImGui::SetNextItemOpen(false);
    else ImGui::SetNextItemOpen(true, ImGuiCond_Once);
    bool open;
    if (m_renaming == "filter:" + filter)
    {
        open = ImGui::TreeNodeEx("##fren", ImGuiTreeNodeFlags_Selected | ImGuiTreeNodeFlags_OpenOnArrow);
        ImGui::SameLine();
        bool cancel = false;
        if (RenameBox(m_renameBuf, sizeof(m_renameBuf), m_renameFocus, cancel))
        {
            const std::string leaf = Trim(m_renameBuf);
            if (!leaf.empty() && leaf.find('\\') == std::string::npos)
            {
                const std::string up = FilterParent(filter);
                RenameFilter(filter, up.empty() ? leaf : up + "\\" + leaf);
            }
            m_renaming.clear();
        }
        else if (cancel) m_renaming.clear();
    }
    else
    {
        const bool isOpen = ImGui::TreeNodeUpdateNextOpen(ImGui::GetID("##f"), 0);
        open = ImGui::TreeNodeEx("##f", ImGuiTreeNodeFlags_SpanAvailWidth | ImGuiTreeNodeFlags_OpenOnArrow | ImGuiTreeNodeFlags_OpenOnDoubleClick |
                                            (sel ? ImGuiTreeNodeFlags_Selected : 0),
                                 "%s", "");
        TreeLabel(isOpen ? ICON_FOLDER_OPEN : ICON_FOLDER, kIcoFolder, FilterLeaf(filter));
        if (ImGui::IsItemClicked() || ImGui::IsItemClicked(ImGuiMouseButton_Right)) Select(SelKind::Filter, filter);
        if (ImGui::BeginDragDropTarget())
        {
            if (const ImGuiPayload* pl = ImGui::AcceptDragDropPayload("X90M_ITEM"))
                if (ProjFile* f = FindItem((const char*)pl->Data)) { f->filter = filter; SaveProject(); }
            ImGui::EndDragDropTarget();
        }
        if (ImGui::BeginPopupContextItem("##ctx"))
        {
            ItemMenu(SelKind::Filter, filter);
            ImGui::EndPopup();
        }
    }
    if (open)
    {
        for (const std::string& sub : std::vector<std::string>(m_proj.filters))
            if (FilterParent(sub) == filter) DrawFilter(sub);
        for (size_t i = 0; i < m_proj.files.size(); i++)
            if (m_proj.files[i].filter == filter) DrawFileItem(m_proj.files[i]);
        ImGui::TreePop();
    }
    ImGui::PopID();
}

void MasterApp::DrawDiskNode(Node& n)
{
    ImGui::PushID(n.path.c_str());
    if (n.dir)
    {
        const bool isOpen = ImGui::TreeNodeUpdateNextOpen(ImGui::GetID("##d"), 0);
        const bool dirOpen = ImGui::TreeNodeEx("##d", ImGuiTreeNodeFlags_SpanAvailWidth | ImGuiTreeNodeFlags_OpenOnArrow | ImGuiTreeNodeFlags_OpenOnDoubleClick, "%s", "");
        TreeLabel(isOpen ? ICON_FOLDER_OPEN : ICON_FOLDER, kIcoFolder, n.name);
        if (dirOpen)
        {
            for (Node& k : n.kids) DrawDiskNode(k);
            ImGui::TreePop();
        }
    }
    else if (RowHidden()) {}
    else
    {
        const bool in = FindItem(n.path) != nullptr;
        const bool sel = (m_selKind == SelKind::File || m_selKind == SelKind::DiskFile) && !_stricmp(m_selId.c_str(), n.path.c_str());
        // Files outside the project: dimmed, as Visual Studio shows them.
        const char* icon;
        ImU32 iconCol;
        FileIcon(n.path, icon, iconCol);
        ImGui::TreeNodeEx("##file", ImGuiTreeNodeFlags_Leaf | ImGuiTreeNodeFlags_NoTreePushOnOpen | ImGuiTreeNodeFlags_SpanAvailWidth | (sel ? ImGuiTreeNodeFlags_Selected : 0),
                          "%s", "");
        if (in) TreeLabel(icon, iconCol, n.name);
        else TreeLabel(icon, Faded(iconCol), n.name, ImGui::GetColorU32(ImGuiCol_TextDisabled));
        if (ImGui::IsItemClicked() || ImGui::IsItemClicked(ImGuiMouseButton_Right)) Select(in ? SelKind::File : SelKind::DiskFile, n.path);
        if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(0) && IsText(n.path)) OpenFile(n.path);
        if (ImGui::BeginPopupContextItem("##ctx"))
        {
            ItemMenu(in ? SelKind::File : SelKind::DiskFile, n.path);
            ImGui::EndPopup();
        }
    }
    ImGui::PopID();
}

namespace
{
bool ColorSmallButton(const char* icon)
{
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(IconColor(icon)));
    const bool r = ImGui::SmallButton(icon);
    ImGui::PopStyleColor();
    return r;
}
} // namespace

void MasterApp::DrawSolutionExplorer()
{
    if (!Glass::BeginPanel(kWinSolution, &m_showSolution, ImVec2(Px(300), Px(500)))) return;
    const bool focused = ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows);
    // Its toolbar: collapse all, show all files, refresh, properties.
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0, 0, 0, 0));
    ImGui::BeginDisabled(!m_haveProject);
    if (ColorSmallButton(ICON_ARROW_UP)) m_collapseAll = true;
    ImGui::SetItemTooltip("Collapse All");
    ImGui::SameLine(0, Px(2));
    if (m_showAllFiles) ImGui::PushStyleColor(ImGuiCol_Button, ImGui::GetStyleColorVec4(ImGuiCol_ButtonActive));
    if (ColorSmallButton(ICON_EYE)) { m_showAllFiles = !m_showAllFiles; ScanTree(); }
    if (m_showAllFiles) ImGui::PopStyleColor();
    ImGui::SetItemTooltip("Show All Files: the folder as it is on disk, files outside the project dimmed");
    ImGui::SameLine(0, Px(2));
    if (ColorSmallButton(ICON_REFRESH)) { ScanTree(); }
    ImGui::SetItemTooltip("Refresh");
    ImGui::SameLine(0, Px(2));
    if (ColorSmallButton(ICON_SETTINGS)) { m_showProps = true; m_selectTab = kWinProps; }
    ImGui::SetItemTooltip("Properties (F4)");
    ImGui::EndDisabled();
    ImGui::PopStyleColor();
    ImGui::SetNextItemWidth(-FLT_MIN);
    if (focused && ImGui::GetIO().KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_Semicolon, false)) ImGui::SetKeyboardFocusHere();
    ImGui::InputTextWithHint("##solsearch", "Search Solution Explorer (Ctrl+;)", m_solSearch, sizeof(m_solSearch));

    ImGui::BeginChild("##soltree", ImVec2(0, 0), 0);
    if (!m_haveProject)
    {
        ImGui::TextDisabled("No project open.");
        ImGui::EndChild();
        ImGui::End();
        return;
    }
    const std::string q = Lower(m_solSearch);
    ImGui::PushStyleVar(ImGuiStyleVar_IndentSpacing, Px(16));
    if (!q.empty())
    {
        // Searching: the matching files, flat.
        for (ProjFile& f : m_proj.files)
            if (Lower(FileName(f.path)).find(q) != std::string::npos) DrawFileItem(f);
    }
    else
    {
        ImGui::SetNextItemOpen(true, ImGuiCond_Once);
        const bool solSel = m_selKind == SelKind::Solution;
        const bool solOpen = ImGui::TreeNodeEx("##sol", ImGuiTreeNodeFlags_SpanAvailWidth | ImGuiTreeNodeFlags_OpenOnArrow | (solSel ? ImGuiTreeNodeFlags_Selected : 0),
                                               "%s", "");
        TreeLabel(ICON_LAYERS, kIcoSolution, "Solution '" + m_proj.name + "' (1 of 1 project)");
        if (ImGui::IsItemClicked() || ImGui::IsItemClicked(ImGuiMouseButton_Right)) Select(SelKind::Solution, "");
        if (ImGui::BeginPopupContextItem("##solctx"))
        {
            ItemMenu(SelKind::Solution, "");
            ImGui::EndPopup();
        }
        if (solOpen)
        {
            ImGui::SetNextItemOpen(true, ImGuiCond_Once);
            if (m_collapseAll) ImGui::SetNextItemOpen(true);
            const bool projSel = m_selKind == SelKind::Project;
            ImFont* bold = Glass::GetFonts().bold;
            const bool projOpen = ImGui::TreeNodeEx("##proj", ImGuiTreeNodeFlags_SpanAvailWidth | ImGuiTreeNodeFlags_OpenOnArrow | (projSel ? ImGuiTreeNodeFlags_Selected : 0),
                                                    "%s", "");
            TreeLabel(ICON_PACKAGE, kIcoProject, m_proj.name, 0, bold);
            if (ImGui::IsItemClicked() || ImGui::IsItemClicked(ImGuiMouseButton_Right)) Select(SelKind::Project, "");
            if (ImGui::BeginDragDropTarget())
            {
                if (const ImGuiPayload* pl = ImGui::AcceptDragDropPayload("X90M_ITEM"))
                    if (ProjFile* f = FindItem((const char*)pl->Data)) { f->filter.clear(); SaveProject(); }
                ImGui::EndDragDropTarget();
            }
            if (ImGui::BeginPopupContextItem("##projctx"))
            {
                ItemMenu(SelKind::Project, "");
                ImGui::EndPopup();
            }
            if (projOpen)
            {
                if (m_showAllFiles)
                    for (Node& k : m_tree.kids) DrawDiskNode(k);
                else
                {
                    for (const std::string& f : std::vector<std::string>(m_proj.filters))
                        if (FilterParent(f).empty()) DrawFilter(f);
                    // Files in no filter: a folder of their own when there are many (one level, as VS has none).
                    size_t loose = 0;
                    for (const ProjFile& f : m_proj.files) loose += f.filter.empty();
                    bool looseOpen = true;
                    if (loose > 5)
                    {
                        if (m_collapseAll) ImGui::SetNextItemOpen(false);
                        looseOpen = ImGui::TreeNodeEx("##loose", ImGuiTreeNodeFlags_SpanAvailWidth | ImGuiTreeNodeFlags_OpenOnArrow | ImGuiTreeNodeFlags_OpenOnDoubleClick,
                                                      "%s", "");
                        TreeLabel(ICON_FOLDER, kIcoGray, "No filter (" + std::to_string(loose) + ")", ImGui::GetColorU32(ImGuiCol_TextDisabled));
                        ImGui::SetItemTooltip("Files in no filter. Drag one onto a filter to move it there.");
                        if (ImGui::BeginDragDropTarget())
                        {
                            if (const ImGuiPayload* pl = ImGui::AcceptDragDropPayload("X90M_ITEM"))
                                if (ProjFile* f = FindItem((const char*)pl->Data)) { f->filter.clear(); SaveProject(); }
                            ImGui::EndDragDropTarget();
                        }
                    }
                    if (looseOpen)
                    {
                        for (size_t i = 0; i < m_proj.files.size(); i++)
                            if (m_proj.files[i].filter.empty()) DrawFileItem(m_proj.files[i]);
                        if (loose > 5) ImGui::TreePop();
                    }
                }
                ImGui::TreePop();
            }
            ImGui::TreePop();
        }
    }
    ImGui::PopStyleVar();
    m_collapseAll = false;
    // Empty space: the project's menu.
    if (ImGui::BeginPopupContextWindow("##bg", ImGuiPopupFlags_MouseButtonRight | ImGuiPopupFlags_NoOpenOverItems))
    {
        ItemMenu(SelKind::Project, "");
        ImGui::EndPopup();
    }
    // Keys on the selection, as in Visual Studio.
    if (focused && m_renaming.empty() && !ImGui::GetIO().WantTextInput)
    {
        if (ImGui::IsKeyPressed(ImGuiKey_F2, false))
        {
            if (m_selKind == SelKind::File) { m_renaming = m_selId; strncpy_s(m_renameBuf, FileName(m_selId).c_str(), _TRUNCATE); m_renameFocus = true; }
            else if (m_selKind == SelKind::Filter) { m_renaming = "filter:" + m_selId; strncpy_s(m_renameBuf, FilterLeaf(m_selId).c_str(), _TRUNCATE); m_renameFocus = true; }
        }
        if (ImGui::IsKeyPressed(ImGuiKey_Delete, false))
        {
            if (m_selKind == SelKind::File) { m_popupPath = m_selId; m_openRemove = true; }
            else if (m_selKind == SelKind::Filter) { m_popupPath = "filter:" + m_selId; m_openRemove = true; }
        }
        if (ImGui::IsKeyPressed(ImGuiKey_Enter, false) && m_selKind == SelKind::File && IsText(m_selId)) OpenFile(m_selId);
    }
    ImGui::EndChild();
    ImGui::End();
}

void MasterApp::DrawProperties()
{
    if (!Glass::BeginPanel(kWinProps, &m_showProps, ImVec2(Px(300), Px(300)))) return;
    if (!m_haveProject) { ImGui::TextDisabled("Nothing selected."); ImGui::End(); return; }
    // The selection's name and kind, like Visual Studio's object box.
    std::string head;
    switch (m_selKind)
    {
    case SelKind::Solution: head = m_proj.name + "  Solution Properties"; break;
    case SelKind::Filter: head = FilterLeaf(m_selId) + "  Filter Properties"; break;
    case SelKind::File:
    case SelKind::DiskFile: head = FileName(m_selId) + "  File Properties"; break;
    default: head = m_proj.name + "  Project Properties"; break;
    }
    ImGui::BeginDisabled();
    ImGui::SetNextItemWidth(-FLT_MIN);
    if (ImGui::BeginCombo("##obj", head.c_str())) ImGui::EndCombo();
    ImGui::EndDisabled();
    if (ImGui::BeginTable("##props", 2, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY))
    {
        ImGui::TableSetupColumn("name", ImGuiTableColumnFlags_WidthStretch, 0.42f);
        ImGui::TableSetupColumn("value", ImGuiTableColumnFlags_WidthStretch, 0.58f);
        if (m_selKind == SelKind::File || m_selKind == SelKind::DiskFile)
        {
            ProjFile* f = FindItem(m_selId);
            PropCategory("Misc");
            PropRow("(Name)", FileName(m_selId));
            PropRow("Full Path", m_selId);
            PropRow("Relative Path", Rel(m_selId));
            PropRow("Included In Project", f ? "True" : "False");
            PropRow("Filter", f ? (f->filter.empty() ? "(none)" : f->filter) : "");
            PropRow("Item Type", IsSource(m_selId) ? "C/C++ compiler" : IsCode(m_selId) ? "C/C++ header" : "Does not participate in build");
            WIN32_FILE_ATTRIBUTE_DATA d{};
            if (GetFileAttributesExW(W(m_selId).c_str(), GetFileExInfoStandard, &d))
            {
                PropRow("Size", HumanSize(((uint64_t)d.nFileSizeHigh << 32) | d.nFileSizeLow));
                SYSTEMTIME st;
                FILETIME local;
                FileTimeToLocalFileTime(&d.ftLastWriteTime, &local);
                FileTimeToSystemTime(&local, &st);
                char buf[64];
                snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
                PropRow("Date Modified", buf);
                PropRow("Read Only", (d.dwFileAttributes & FILE_ATTRIBUTE_READONLY) ? "True" : "False");
            }
            else PropRow("On Disk", "Missing");
        }
        else if (m_selKind == SelKind::Filter)
        {
            int n = 0;
            for (const ProjFile& f : m_proj.files) n += f.filter == m_selId;
            PropCategory("Misc");
            PropRow("(Name)", FilterLeaf(m_selId));
            PropRow("Path", m_selId);
            PropRow("Files", std::to_string(n));
        }
        else if (m_selKind == SelKind::Solution)
        {
            PropCategory("Misc");
            PropRow("(Name)", m_proj.name);
            PropRow("Path", m_proj.file);
            PropRow("Projects", "1");
            PropRow("Active config", "Release|x64");
        }
        else
        {
            int src = 0, hdr = 0;
            for (const ProjFile& f : m_proj.files) (IsSource(f.path) ? src : hdr) += IsCode(f.path) ? 1 : 0;
            PropCategory("Misc");
            PropRow("(Name)", m_proj.name);
            PropRow("Project File", m_proj.file);
            PropRow("Project Folder", m_proj.dir);
            PropRow("Output File", OutDll());
            PropRow("Source / header files", std::to_string(src) + " / " + std::to_string(hdr));
            PropCategory("Debugging");
            PropRow("Game", m_proj.target.empty() ? "(none)" : m_proj.target, "The exe F5 loads the DLL into (Alt+F7 > Debugging).");
            PropRow("In-game menu key", App::MenuKeyName(m_proj.menuKey));
            PropCategory("Build");
            PropRow("Runtime Library", m_proj.smallDll ? "Multi-threaded DLL (/MD)" : "Multi-threaded (/MT)");
            PropRow("HOOK addresses known", std::to_string(m_recipes.size()));
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

// ------------------------------------------------------------------------------------------ editor

void MasterApp::DrawNavBar(Tab& t)
{
    // Visual Studio's navigation bar: the project, then the file's functions and HOOKs to jump to.
    ImGui::BeginDisabled();
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x * 0.3f);
    if (ImGui::BeginCombo("##navproj", (ICON_PACKAGE "  " + m_proj.name).c_str())) ImGui::EndCombo();
    ImGui::EndDisabled();
    ImGui::SameLine(0, Px(4));
    ImGui::SetNextItemWidth(-FLT_MIN);
    if (ImGui::BeginCombo("##navmembers", ICON_CODE "  (Global Scope)", ImGuiComboFlags_HeightLarge))
    {
        const auto members = Members(t.text);
        if (members.empty()) ImGui::TextDisabled("No functions or HOOKs in this file.");
        for (size_t i = 0; i < members.size(); i++)
        {
            ImGui::PushID((int)i);
            if (ImGui::Selectable(members[i].first.c_str())) Glass::CodeEditorGoTo(("##ed" + t.path).c_str(), members[i].second);
            ImGui::SameLine(ImGui::GetContentRegionAvail().x - Px(40));
            ImGui::TextDisabled("%d", members[i].second);
            ImGui::PopID();
        }
        ImGui::EndCombo();
    }
}

void MasterApp::DrawEditor()
{
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(Px(4), Px(4)));
    const bool open = Glass::BeginPanel(kWinEditor, nullptr, ImVec2(Px(900), Px(600)));
    ImGui::PopStyleVar();
    if (!open) return;
    if (!m_haveProject)
    {
        DrawStartPage();
        ImGui::End();
        return;
    }
    if (m_tabs.empty())
    {
        Glass::EmptyState(ICON_CODE, "No document open", "Double-click a file in Solution Explorer, or press Ctrl+, to find one.");
        ImGui::End();
        return;
    }
    if (ImGui::BeginTabBar("##tabs", ImGuiTabBarFlags_Reorderable | ImGuiTabBarFlags_FittingPolicyScroll | ImGuiTabBarFlags_AutoSelectNewTabs |
                                         ImGuiTabBarFlags_TabListPopupButton))
    {
        int closeAsk = -1, closeOthers = -1;
        for (size_t i = 0; i < m_tabs.size(); i++)
        {
            Tab& t = *m_tabs[i];
            bool openTab = true;
            ImGuiTabItemFlags f = t.Dirty() ? ImGuiTabItemFlags_UnsavedDocument : 0;
            if (t.select) { f |= ImGuiTabItemFlags_SetSelected; t.select = false; }
            const std::string label = std::string(IconPad()) + FileName(t.path) + "###" + t.path;
            const bool shown = ImGui::BeginTabItem(label.c_str(), &openTab, f);
            {
                // The file's icon in its colour, where the label's leading spaces leave room for it.
                static ImVec2 lastTab(-1, -1);
                const ImVec2 mn = ImGui::GetItemRectMin();
                if (i == 0) lastTab = ImVec2(-1, -1);
                if (mn.x != lastTab.x || mn.y != lastTab.y)
                {
                    const char* icon;
                    ImU32 col;
                    FileIcon(t.path, icon, col);
                    ImGui::GetWindowDrawList()->AddText(ImVec2(mn.x + ImGui::GetStyle().FramePadding.x, mn.y + ImGui::GetStyle().FramePadding.y), col, icon);
                    lastTab = mn;
                }
            }
            ImGui::SetItemTooltip("%s", t.path.c_str());
            if (ImGui::IsItemHovered() && ImGui::IsMouseClicked(ImGuiMouseButton_Middle)) closeAsk = (int)i;
            if (ImGui::BeginPopupContextItem())
            {
                if (IconItem(ICON_SAVE, kIcoBlue, "Save " + FileName(t.path), "Ctrl+S", false, t.Dirty())) SaveTab(t);
                if (IconItem(nullptr, 0, "Close", "Ctrl+F4")) closeAsk = (int)i;
                if (IconItem(nullptr, 0, "Close All But This")) closeOthers = (int)i;
                ImGui::Separator();
                if (IconItem(ICON_COPY, IconColor(ICON_COPY), "Copy Full Path")) ImGui::SetClipboardText(t.path.c_str());
                if (IconItem(ICON_FOLDER_OPEN, IconColor(ICON_FOLDER_OPEN), "Open Containing Folder"))
                {
                    const std::wstring arg = L"/select,\"" + W(t.path) + L"\"";
                    ShellExecuteW(nullptr, L"open", L"explorer.exe", arg.c_str(), nullptr, SW_SHOWNORMAL);
                }
                if (IconItem(ICON_LIST, IconColor(ICON_LIST), "Select in Solution Explorer")) { Select(SelKind::File, t.path); m_showSolution = true; }
                ImGui::EndPopup();
            }
            if (!openTab) closeAsk = (int)i;
            if (shown)
            {
                if (m_active != (int)i) { m_active = (int)i; SaveSession(); }
                if (IsCode(t.path)) DrawNavBar(t);
                // Code assist: names from the project's headers and the compiler's, the hook library's docs,
                // Ctrl+click opens a header here; errors while typing, checked with the project's folders.
                static Glass::CodeAssist assist;
                const std::string userDirs = WideToUtf8(DataDir().c_str()) + "\\include;" + m_proj.dir + ";" + Parent(t.path) + ";" + m_proj.includeDirs;
                const std::string id = "##ed" + t.path;
                if (IsCode(t.path))
                {
                    HeaderIndex::Watch(id, t.text, userDirs, CppHook::SystemIncludeDirs());
                    assist.headers = HeaderIndex::Current();
                    assist.headerStatus = HeaderIndex::Status();
                }
                if (!assist.doc) assist.doc = [](const std::string& name) { return App::CodeDoc(name); };
                assist.openHeader = [this](const std::string& path, int line) { OpenFile(path, line); };
                assist.diags.clear();
                std::string why;
                if (IsCode(t.path) && m_builder.Available(why))
                {
                    if (!t.lint) t.lint = std::make_unique<CppLinter>();
                    t.lint->SetIncludeDirs(m_proj.dir + ";" + Parent(t.path) + ";" + m_proj.includeDirs);
                    t.lint->Update(t.text);
                    for (const CppLinter::Diag& d : t.lint->Diags()) assist.diags.push_back({ d.line, d.error, d.text });
                }
                const bool changed = Glass::CodeEditor(id.c_str(), t.text, ImVec2(-FLT_MIN, -FLT_MIN), Ext(t.path) == ".asm" ? 1 : 0, m_mono,
                                                       t.markLine, t.scrollToMark, IsCode(t.path) ? &assist : nullptr);
                t.scrollToMark = false;
                if (changed) t.markLine = 0;
                ImGui::EndTabItem();
            }
        }
        ImGui::EndTabBar();
        if (closeOthers >= 0)
        {
            Tab* keep = m_tabs[closeOthers].get();
            for (size_t k = m_tabs.size(); k-- > 0;)
                if (m_tabs[k].get() != keep && !m_tabs[k]->Dirty()) CloseTab(k);
            closeAsk = -1;
        }
        if (closeAsk >= 0 && closeAsk < (int)m_tabs.size())
        {
            if (m_tabs[closeAsk]->Dirty()) m_closing = closeAsk;
            else CloseTab(closeAsk);
        }
    }
    ImGui::End();
}

// ------------------------------------------------------------------------------- output / errors

void MasterApp::DrawOutput()
{
    if (!Glass::BeginPanel(kWinOutput, &m_showOutput, ImVec2(Px(900), Px(240)))) return;
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Show output from:");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(Px(200));
    const char* sources[] = { "Build", "Game (what the DLL prints)" };
    ImGui::Combo("##src", &m_outputTab, sources, 2);
    ImGui::SameLine();
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0, 0, 0, 0));
    if (ImGui::Button(ICON_DELETE))
    {
        if (m_outputTab == 0) m_output.clear();
        else m_gameLog.clear();
    }
    ImGui::SetItemTooltip("Clear All");
    ImGui::PopStyleColor();
    if (m_outputTab == 1)
    {
        ImGui::SameLine();
        if (m_injected.empty()) ImGui::TextDisabled("Shows up once x90 master loads the DLL (F5).");
        else ImGui::TextDisabled("%s", Rel(m_injected).c_str());
    }
    ImGui::BeginChild("##out", ImVec2(0, 0), ImGuiChildFlags_Borders, ImGuiWindowFlags_HorizontalScrollbar);
    if (m_mono) ImGui::PushFont(m_mono);
    const std::string& text = m_outputTab == 0 ? m_output : m_gameLog;
    std::vector<std::pair<size_t, size_t>> lines;
    for (size_t at = 0; at < text.size();)
    {
        size_t nl = text.find('\n', at);
        if (nl == std::string::npos) nl = text.size();
        lines.push_back({ at, nl - at });
        at = nl + 1;
    }
    ImGuiListClipper clip;
    clip.Begin((int)lines.size());
    while (clip.Step())
        for (int n = clip.DisplayStart; n < clip.DisplayEnd; n++)
        {
            const std::string line = text.substr(lines[n].first, lines[n].second);
            const bool err = line.find(": error") != std::string::npos || line.find(": fatal error") != std::string::npos || line.rfind("Build failed", 0) == 0 ||
                             line.rfind("========== Build: 0 succeeded", 0) == 0;
            const bool warn = line.find(": warning") != std::string::npos;
            ImGui::PushID(n);
            if (err) ImGui::PushStyleColor(ImGuiCol_Text, kColErr);
            else if (warn) ImGui::PushStyleColor(ImGuiCol_Text, kColChanged);
            ImGui::Selectable(line.empty() ? " " : line.c_str(), false, ImGuiSelectableFlags_AllowDoubleClick);
            if (err || warn) ImGui::PopStyleColor();
            MasterProblem p;
            if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(0) && m_outputTab == 0 && ParseProblemLine(line, m_proj.dir, p) &&
                !p.file.empty() && Exists(p.file))
                OpenFile(p.file, p.line, p.error);
            if (ImGui::BeginPopupContextItem())
            {
                if (IconItem(ICON_COPY, IconColor(ICON_COPY), "Copy")) ImGui::SetClipboardText(line.c_str());
                if (IconItem(ICON_COPY, IconColor(ICON_COPY), "Copy All")) ImGui::SetClipboardText(text.c_str());
                ImGui::EndPopup();
            }
            ImGui::PopID();
        }
    if (m_mono) ImGui::PopFont();
    bool& scroll = m_outputTab == 0 ? m_scrollOutput : m_scrollGame;
    if (scroll) { ImGui::SetScrollHereY(1.f); scroll = false; }
    ImGui::EndChild();
    ImGui::End();
}

void MasterApp::DrawErrorList()
{
    if (!Glass::BeginPanel(kWinErrors, &m_showProblems, ImVec2(Px(900), Px(240)))) return;
    // The build's problems, plus (like IntelliSense) what the live check finds in open files.
    std::vector<MasterProblem> all = m_problems;
    if (m_errScope == 0)
        for (const auto& t : m_tabs)
            if (t->lint)
                for (const CppLinter::Diag& d : t->lint->Diags())
                {
                    MasterProblem p;
                    p.file = t->path;
                    p.line = d.line;
                    p.error = d.error;
                    p.live = true;
                    const size_t colon = d.text.find(':');
                    if (colon != std::string::npos && colon < 10 && d.text.find(' ') > colon) { p.code = d.text.substr(0, colon); p.text = Trim(d.text.substr(colon + 1)); }
                    else p.text = d.text;
                    bool dup = false;
                    for (const MasterProblem& b : m_problems) dup |= b.line == p.line && !_stricmp(b.file.c_str(), p.file.c_str()) && b.text == p.text;
                    if (!dup) all.push_back(p);
                }
    int ne = 0, nw = 0;
    for (const MasterProblem& p : all) (p.error ? ne : nw)++;

    ImGui::SetNextItemWidth(Px(170));
    const char* scopes[] = { "Build + IntelliSense", "Build Only" };
    ImGui::Combo("##scope", &m_errScope, scopes, 2);
    ImGui::SameLine();
    auto toggle = [&](const char* icon, const ImVec4& col, int n, const char* what, bool& on) {
        ImGui::PushStyleColor(ImGuiCol_Button, on ? ImGui::GetStyleColorVec4(ImGuiCol_ButtonActive) : ImVec4(0, 0, 0, 0));
        char label[64];
        snprintf(label, sizeof(label), "%s %d %s%s###%s", icon, n, what, n == 1 ? "" : "s", what);
        ImGui::PushStyleColor(ImGuiCol_Text, n ? col : ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
        if (ImGui::Button(label)) on = !on;
        ImGui::PopStyleColor(2);
    };
    toggle(ICON_ERROR, kColErr, ne, "Error", m_errShowErr);
    ImGui::SameLine(0, Px(4));
    toggle(ICON_WARNING, kColChanged, nw, "Warning", m_errShowWarn);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(-FLT_MIN);
    ImGui::InputTextWithHint("##errsearch", ICON_SEARCH "  Search Error List", m_errSearch, sizeof(m_errSearch));

    if (ImGui::BeginTable("##errors", 6, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_BordersInnerV |
                                             ImGuiTableFlags_BordersOuterH))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, Px(22));
        ImGui::TableSetupColumn("Code", ImGuiTableColumnFlags_WidthFixed, Px(70));
        ImGui::TableSetupColumn("Description", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Project", ImGuiTableColumnFlags_WidthFixed, Px(90));
        ImGui::TableSetupColumn("File", ImGuiTableColumnFlags_WidthFixed, Px(140));
        ImGui::TableSetupColumn("Line", ImGuiTableColumnFlags_WidthFixed, Px(44));
        ImGui::TableHeadersRow();
        const std::string q = Lower(m_errSearch);
        for (size_t i = 0; i < all.size(); i++)
        {
            const MasterProblem& p = all[i];
            if ((p.error && !m_errShowErr) || (!p.error && !m_errShowWarn)) continue;
            if (!q.empty() && Lower(p.text + " " + p.code + " " + p.file).find(q) == std::string::npos) continue;
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::PushID((int)i);
            const bool hit = ImGui::Selectable("##row", false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick);
            if (ImGui::BeginPopupContextItem())
            {
                if (IconItem(ICON_COPY, IconColor(ICON_COPY), "Copy")) ImGui::SetClipboardText((p.code + " " + p.text + " " + Rel(p.file) + "(" + std::to_string(p.line) + ")").c_str());
                ImGui::EndPopup();
            }
            ImGui::PopID();
            if (hit && !p.file.empty() && Exists(p.file)) OpenFile(p.file, p.line, p.error && !p.live);
            ImGui::SameLine(0, 0);
            ImGui::TextColored(p.error ? kColErr : kColChanged, p.error ? ICON_ERROR : ICON_WARNING);
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(p.code.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(p.text.c_str());
            if (p.live) { ImGui::SameLine(); ImGui::TextDisabled("(while typing)"); }
            if (ImGui::IsItemHovered() && ImGui::CalcTextSize(p.text.c_str()).x > ImGui::GetColumnWidth()) ImGui::SetTooltip("%s", p.text.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(m_proj.name.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(p.file.empty() ? "" : FileName(p.file).c_str());
            ImGui::TableNextColumn();
            if (p.line) ImGui::Text("%d", p.line);
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void MasterApp::DrawFind()
{
    if (!Glass::BeginPanel(kWinFind, &m_showFind, ImVec2(Px(900), Px(240)))) return;
    if (!m_haveProject) { ImGui::TextDisabled("No project open."); ImGui::End(); return; }
    if (m_focusFind) { ImGui::SetKeyboardFocusHere(); m_focusFind = false; }
    ImGui::SetNextItemWidth(Px(320));
    const bool go = ImGui::InputTextWithHint("##find", "Find what (Enter: Find All)", m_findText, sizeof(m_findText), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    ImGui::Checkbox("Match case", &m_findCase);
    ImGui::SameLine();
    if ((ImGui::Button(ICON_SEARCH "  Find All") || go) && m_findText[0])
    {
        m_hits.clear();
        const std::string needle = m_findCase ? std::string(m_findText) : Lower(m_findText);
        for (const std::string& f : ProjectFiles(false))
        {
            std::string text;
            bool fromTab = false;
            for (auto& t : m_tabs)
                if (!_stricmp(t->path.c_str(), f.c_str())) { text = t->text; fromTab = true; }
            if (!fromTab && !ReadTextFile(W(f), text)) continue;
            std::istringstream in(text);
            std::string line;
            int n = 0;
            while (std::getline(in, line) && m_hits.size() < 5000)
            {
                n++;
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if ((m_findCase ? line : Lower(line)).find(needle) != std::string::npos) m_hits.push_back({ f, n, Trim(line) });
            }
        }
    }
    ImGui::SameLine();
    std::set<std::string> files;
    for (const Hit& h : m_hits) files.insert(h.file);
    ImGui::TextDisabled("Matching lines: %zu    Matching files: %zu", m_hits.size(), files.size());
    ImGui::BeginChild("##hits", ImVec2(0, 0), ImGuiChildFlags_Borders);
    if (m_mono) ImGui::PushFont(m_mono);
    for (size_t i = 0; i < m_hits.size(); i++)
    {
        const Hit& h = m_hits[i];
        ImGui::PushID((int)i);
        const std::string row = h.file + "(" + std::to_string(h.line) + "):  " + h.text;
        if (ImGui::Selectable(row.c_str(), false, ImGuiSelectableFlags_AllowDoubleClick) ) OpenFile(h.file, h.line);
        ImGui::PopID();
    }
    if (m_mono) ImGui::PopFont();
    ImGui::EndChild();
    ImGui::End();
}

// -------------------------------------------------------------------------------- Property Pages

void MasterApp::DrawPropertyPages()
{
    if (m_openPages && m_haveProject)
    {
        m_openPages = false;
        m_pages = m_proj;
        ImGui::OpenPopup("##pages");
    }
    const ImVec2 size(Px(860), Px(540));
    ImGui::SetNextWindowSize(size, ImGuiCond_Appearing);
    ImGui::SetNextWindowPos(ImGui::GetMainViewport()->GetCenter(), ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    if (!ImGui::BeginPopupModal("##pages", nullptr, ImGuiWindowFlags_NoTitleBar)) return;
    if (Glass::GetFonts().bold) ImGui::PushFont(Glass::GetFonts().bold);
    ImGui::Text("%s Property Pages", m_pages.name.c_str());
    if (Glass::GetFonts().bold) ImGui::PopFont();
    ImGui::Separator();
    ImGui::BeginDisabled();
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Configuration:");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(Px(200));
    if (ImGui::BeginCombo("##pc", "Active(Release)")) ImGui::EndCombo();
    ImGui::SameLine(0, Px(20));
    ImGui::TextUnformatted("Platform:");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(Px(160));
    if (ImGui::BeginCombo("##pp", "Active(x64)")) ImGui::EndCombo();
    ImGui::EndDisabled();
    ImGui::Separator();

    struct Section { const char* name; int depth; int id; };
    static const Section kSections[] = {
        { "Configuration Properties", 0, -1 }, { "General", 1, 0 },       { "Debugging", 1, 1 },     { "C/C++", 1, -1 },
        { "General", 2, 2 },                   { "Preprocessor", 2, 3 },  { "Code Generation", 2, 4 }, { "Linker", 1, -1 },
        { "General", 2, 5 },                   { "Input", 2, 6 },         { "In-Game Menu", 1, 7 },
    };
    const float footer = ImGui::GetFrameHeightWithSpacing() + Px(70);
    ImGui::BeginChild("##sections", ImVec2(Px(220), -footer), ImGuiChildFlags_Borders);
    for (const Section& s : kSections)
    {
        // Headings with their arrow; pages lined up under the heading's text.
        const float in = Px(16) * s.depth + (s.id < 0 ? 0.f : Px(4));
        ImGui::Indent(in + 1.f);
        if (s.id < 0)
        {
            ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
            ImGui::TextUnformatted(s.name);
            ImGui::PopStyleColor();
        }
        else if (ImGui::Selectable(s.name, m_pagesSection == s.id)) m_pagesSection = s.id;
        ImGui::Unindent(in + 1.f);
    }
    ImGui::EndChild();
    ImGui::SameLine();
    std::string desc; // the hovered property's description, shown below like Visual Studio's
    ImGui::BeginChild("##grid", ImVec2(0, -footer), ImGuiChildFlags_Borders);
    if (ImGui::BeginTable("##pg", 2, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable))
    {
        ImGui::TableSetupColumn("name", ImGuiTableColumnFlags_WidthStretch, 0.4f);
        ImGui::TableSetupColumn("value", ImGuiTableColumnFlags_WidthStretch, 0.6f);
        auto row = [&](const char* name, const char* d, auto&& widget) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::AlignTextToFramePadding();
            ImGui::TextUnformatted(name);
            const bool hov = ImGui::IsItemHovered();
            ImGui::TableNextColumn();
            ImGui::PushID(name);
            ImGui::SetNextItemWidth(-FLT_MIN);
            widget();
            ImGui::PopID();
            if (hov || ImGui::IsItemHovered() || ImGui::IsItemActive()) desc = std::string(name) + "\n" + d;
        };
        auto text = [&](std::string& v, const char* hint) { return [&v, hint] { ImGui::InputTextWithHint("##v", hint, &v); }; };
        auto fixed = [&](std::string v) { return [v] { ImGui::TextDisabled("%s", v.c_str()); }; };
        switch (m_pagesSection)
        {
        case 0:
            row("Target Name", "The DLL's name: bin\\<Target Name>.dll.", text(m_pages.name, "MyTrainer"));
            row("Output Directory", "Where the DLL goes.", fixed(m_pages.dir + "\\bin\\"));
            row("Intermediate Directory", "Object files and generated headers.", fixed(m_pages.dir + "\\.x90\\build\\"));
            row("Configuration Type", "What the project builds.", fixed("Dynamic Library (.dll)"));
            row("C++ Language Standard", "The language version the compiler uses.", fixed("ISO C++20 Standard (/std:c++20)"));
            break;
        case 1:
            row("Game", "The exe F5 loads the DLL into, by name (game.exe). It has to be running.", [&] {
                ImGui::SetNextItemWidth(-Px(70));
                ImGui::InputTextWithHint("##v", "game.exe", &m_pages.target);
                ImGui::SameLine();
                if (ImGui::Button("Pick...", ImVec2(-FLT_MIN, 0))) m_openPickGame = true;
            });
            row("Load Method", "How F5 loads the DLL: the same injector x90 uses.", fixed("x90 injector (Auto)"));
            row("Output", "What the DLL prints (Print, printf) shows in Output > Game.", fixed("<DLL>.log, beside the loaded copy"));
            break;
        case 2:
            row("Additional Include Directories", "More folders to look for #include files in, ';'-separated. Relative to the project folder.",
                text(m_pages.includeDirs, "include;C:\\sdk\\include"));
            row("Warning Level", "How many warnings the compiler gives.", [&] {
                int w = m_pages.warnings ? 1 : 0;
                const char* items[] = { "Turn Off All Warnings (/W0)", "Level3 (/W3)" };
                if (ImGui::Combo("##v", &w, items, 2)) m_pages.warnings = w == 1;
            });
            row("Optimization", "", fixed("Favor small code (/O1)"));
            break;
        case 3:
            row("Preprocessor Definitions", "Defined for every file, ';'-separated (NAME or NAME=value).", text(m_pages.defines, "MY_FLAG;LEVEL=2"));
            row("Always defined", "x90 defines these itself.", fixed("MEMHOOK_NO_IMPL; MEMHOOK_CHANNEL=0"));
            break;
        case 4:
            row("Runtime Library", "Multi-threaded (/MT) works in any game. Multi-threaded DLL (/MD) is far smaller (about 40 KB instead of 175 KB) "
                                   "but only loads in games that ship the VC++ runtime (vcruntime140.dll).", [&] {
                int r = m_pages.smallDll ? 1 : 0;
                const char* items[] = { "Multi-threaded (/MT)", "Multi-threaded DLL (/MD)" };
                if (ImGui::Combo("##v", &r, items, 2)) m_pages.smallDll = r == 1;
            });
            row("Enable C++ Exceptions", "", fixed("Yes (/EHsc)"));
            break;
        case 5:
            row("Additional Library Directories", "Folders to look for .lib files in, ';'-separated. Relative to the project folder.",
                text(m_pages.libDirs, "lib"));
            break;
        case 6:
            row("Additional Dependencies", "Libraries to link, ';'-separated (d3d11.lib). #pragma comment(lib, ...) in code works too.",
                text(m_pages.libs, "d3d11.lib;dxgi.lib"));
            row("Always linked", "", fixed("user32 gdi32 advapi32 shell32 ole32 oleaut32 uuid winmm ws2_32 psapi shlwapi version"));
            break;
        case 7:
            row("Menu Key", "The key that shows and hides the in-game menu, when the code uses Checkbox, SliderInt, ...", [&] {
                if (m_captureMenuKey)
                {
                    ImGui::Button("Press a key...  (Esc cancels)", ImVec2(-FLT_MIN, 0));
                    for (int key = ImGuiKey_NamedKey_BEGIN; key < ImGuiKey_NamedKey_END; ++key)
                    {
                        const ImGuiKey imguiKey = (ImGuiKey)key;
                        if (!ImGui::IsKeyPressed(imguiKey, false)) continue;
                        if (imguiKey == ImGuiKey_Escape) m_captureMenuKey = false;
                        else if (imguiKey >= ImGuiKey_A && imguiKey <= ImGuiKey_Z) { m_pages.menuKey = 'A' + (imguiKey - ImGuiKey_A); m_captureMenuKey = false; }
                        else if (imguiKey >= ImGuiKey_0 && imguiKey <= ImGuiKey_9) { m_pages.menuKey = '0' + (imguiKey - ImGuiKey_0); m_captureMenuKey = false; }
                        else if (imguiKey >= ImGuiKey_F1 && imguiKey <= ImGuiKey_F12) { m_pages.menuKey = VK_F1 + (imguiKey - ImGuiKey_F1); m_captureMenuKey = false; }
                        else
                        {
                            const int map[] = { VK_INSERT, VK_HOME, VK_END, VK_DELETE, VK_PRIOR, VK_NEXT, VK_PAUSE, VK_SCROLL };
                            const ImGuiKey keys[] = { ImGuiKey_Insert, ImGuiKey_Home, ImGuiKey_End, ImGuiKey_Delete,
                                ImGuiKey_PageUp, ImGuiKey_PageDown, ImGuiKey_Pause, ImGuiKey_ScrollLock };
                            for (int i = 0; i < (int)(sizeof(keys) / sizeof(keys[0])); ++i)
                                if (imguiKey == keys[i]) { m_pages.menuKey = map[i]; m_captureMenuKey = false; break; }
                        }
                        break;
                    }
                }
                else
                {
                    ImGui::SetNextItemWidth(Px(145));
                    if (ImGui::Button((std::string(App::MenuKeyName(m_pages.menuKey)) + "##v").c_str(), ImVec2(Px(145), 0)))
                        m_captureMenuKey = true;
                }
            });
            break;
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();
    // Description of the property under the mouse.
    ImGui::BeginChild("##desc", ImVec2(0, Px(60)), ImGuiChildFlags_Borders);
    if (!desc.empty())
    {
        const size_t nl = desc.find('\n');
        if (Glass::GetFonts().bold) ImGui::PushFont(Glass::GetFonts().bold);
        ImGui::TextUnformatted(desc.substr(0, nl).c_str());
        if (Glass::GetFonts().bold) ImGui::PopFont();
        ImGui::TextWrapped("%s", desc.substr(nl + 1).c_str());
    }
    ImGui::EndChild();
    const float bw = Px(90);
    ImGui::SetCursorPosX(ImGui::GetWindowWidth() - bw * 3 - Px(24));
    auto apply = [&] {
        m_pages.name = Trim(m_pages.name);
        if (m_pages.name.empty()) m_pages.name = Stem(m_pages.file);
        m_pages.target = Trim(m_pages.target);
        const int oldKey = m_proj.menuKey;
        m_proj = m_pages;
        SaveProject();
        if (m_proj.menuKey != oldKey && Exists(OutDll()) && !CppHook::SetDllMenuKey(OutDll(), m_proj.menuKey))
            Log("The built DLL is in use: the new menu key goes in with the next build.");
    };
    if (Glass::AccentButton("OK", ImVec2(bw, 0))) { apply(); ImGui::CloseCurrentPopup(); }
    ImGui::SameLine();
    if (ImGui::Button("Cancel", ImVec2(bw, 0)) || ImGui::IsKeyPressed(ImGuiKey_Escape)) ImGui::CloseCurrentPopup();
    ImGui::SameLine();
    if (ImGui::Button("Apply", ImVec2(bw, 0))) apply();
    ImGui::EndPopup();
}

// ---------------------------------------------------------------------------------- Add New Item

void MasterApp::DrawAddNewItem()
{
    if (m_openAddNew && m_haveProject)
    {
        m_openAddNew = false;
        m_newTemplate = 0;
        m_popupError.clear();
        strncpy_s(m_locBuf, m_proj.dir.c_str(), _TRUNCATE);
        m_nameBuf[0] = 0;
        ImGui::OpenPopup("##addnew");
    }
    ImGui::SetNextWindowSize(ImVec2(Px(760), Px(480)), ImGuiCond_Appearing);
    ImGui::SetNextWindowPos(ImGui::GetMainViewport()->GetCenter(), ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    if (!ImGui::BeginPopupModal("##addnew", nullptr, ImGuiWindowFlags_NoTitleBar)) return;
    if (Glass::GetFonts().bold) ImGui::PushFont(Glass::GetFonts().bold);
    ImGui::Text("Add New Item - %s", m_proj.name.c_str());
    if (Glass::GetFonts().bold) ImGui::PopFont();
    if (!m_popupFilter.empty()) { ImGui::SameLine(); ImGui::TextDisabled("into %s", m_popupFilter.c_str()); }
    ImGui::Separator();
    // Unique default names, like Visual Studio's Source1.cpp.
    auto defaultName = [&](int t) {
        const std::string base = Stem(kTemplates[t].file), ext = Ext(kTemplates[t].file);
        std::string n = base + ext;
        for (int i = 1; Exists(std::string(m_locBuf) + "\\" + n) || FindItem(std::string(m_locBuf) + "\\" + n); i++) n = base + std::to_string(i) + ext;
        return n;
    };
    if (!m_nameBuf[0]) strncpy_s(m_nameBuf, defaultName(m_newTemplate).c_str(), _TRUNCATE);
    const float footer = ImGui::GetFrameHeightWithSpacing() * 3 + Px(20);
    ImGui::BeginChild("##templates", ImVec2(ImGui::GetContentRegionAvail().x * 0.62f, -footer), ImGuiChildFlags_Borders);
    for (int i = 0; i < (int)std::size(kTemplates); i++)
    {
        ImGui::PushID(i);
        const ImVec2 c = ImGui::GetCursorScreenPos();
        const float rh = ImGui::GetTextLineHeight() + Px(14);
        if (ImGui::Selectable("##t", m_newTemplate == i, ImGuiSelectableFlags_AllowDoubleClick, ImVec2(0, rh)))
        {
            // The name follows the template unless the user typed their own.
            const bool typed = std::string(m_nameBuf) != defaultName(m_newTemplate);
            m_newTemplate = i;
            if (!typed) strncpy_s(m_nameBuf, defaultName(i).c_str(), _TRUNCATE);
        }
        ImDrawList* dl = ImGui::GetWindowDrawList();
        dl->AddText(ImVec2(c.x + Px(8), c.y + Px(7)), IconColor(kTemplates[i].icon), kTemplates[i].icon);
        dl->AddText(ImVec2(c.x + Px(36), c.y + Px(7)), ImGui::GetColorU32(ImGuiCol_Text), kTemplates[i].name);
        dl->AddText(ImVec2(c.x + ImGui::GetContentRegionAvail().x - Px(60), c.y + Px(7)), ImGui::GetColorU32(ImGuiCol_TextDisabled), "Visual C++");
        ImGui::PopID();
    }
    ImGui::EndChild();
    ImGui::SameLine();
    ImGui::BeginChild("##tdesc", ImVec2(0, -footer), ImGuiChildFlags_Borders);
    ImGui::TextDisabled("Type:  Visual C++");
    ImGui::Dummy(ImVec2(0, Px(4)));
    ImGui::TextWrapped("%s", kTemplates[m_newTemplate].desc);
    ImGui::EndChild();
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Name:");
    ImGui::SameLine(Px(90));
    ImGui::SetNextItemWidth(-FLT_MIN);
    if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
    const bool enter = ImGui::InputText("##iname", m_nameBuf, sizeof(m_nameBuf), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Location:");
    ImGui::SameLine(Px(90));
    ImGui::SetNextItemWidth(-Px(100));
    ImGui::InputText("##iloc", m_locBuf, sizeof(m_locBuf));
    ImGui::SameLine();
    if (ImGui::Button("Browse...", ImVec2(-FLT_MIN, 0)))
    {
        std::string d;
        if (PickFolder(m_hwnd, d)) strncpy_s(m_locBuf, d.c_str(), _TRUNCATE);
    }
    if (!m_popupError.empty()) ErrorText("%s", m_popupError.c_str());
    else ImGui::NewLine();
    ImGui::SetCursorPosX(ImGui::GetWindowWidth() - Px(90) * 2 - Px(20));
    if (Glass::AccentButton("Add", ImVec2(Px(90), 0)) || enter)
    {
        std::string name = Trim(m_nameBuf);
        if (!name.empty() && name.find('.') == std::string::npos) name += Ext(kTemplates[m_newTemplate].file);
        const std::string path = std::string(m_locBuf) + "\\" + name;
        if (name.empty() || name.find_first_of(":*?\"<>|") != std::string::npos) m_popupError = "That isn't a valid file name.";
        else if (Exists(path)) m_popupError = "A file named " + name + " already exists there.";
        else
        {
            SHCreateDirectoryExW(nullptr, W(Parent(path)).c_str(), nullptr);
            if (!WriteTextFile(W(path), Fill(kTemplates[m_newTemplate].body, m_proj.name, m_proj.target))) m_popupError = "Couldn't create it.";
            else
            {
                AddItem(path, !m_popupFilter.empty() ? m_popupFilter : DefaultFilter(path));
                Select(SelKind::File, path);
                OpenFile(path);
                m_popupFilter.clear();
                ImGui::CloseCurrentPopup();
            }
        }
    }
    ImGui::SameLine();
    if (ImGui::Button("Cancel", ImVec2(Px(90), 0)) || ImGui::IsKeyPressed(ImGuiKey_Escape)) { m_popupFilter.clear(); ImGui::CloseCurrentPopup(); }
    ImGui::EndPopup();
}

// ---------------------------------------------------------------------------------- small dialogs

void MasterApp::DrawPopups()
{
    // --- New Project
    if (m_openNewProject)
    {
        m_openNewProject = false;
        m_nameBuf[0] = 0;
        m_targetBuf[0] = 0;
        m_popupError.clear();
        wchar_t* docs = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Documents, 0, nullptr, &docs)))
        {
            const std::string d = U(docs) + "\\x90 projects";
            strncpy_s(m_locBuf, d.c_str(), _TRUNCATE);
        }
        CoTaskMemFree(docs);
        ImGui::OpenPopup("##newproj");
    }
    ImGui::SetNextWindowSize(ImVec2(Px(560), 0));
    ImGui::SetNextWindowPos(ImGui::GetMainViewport()->GetCenter(), ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    if (ImGui::BeginPopupModal("##newproj", nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoTitleBar))
    {
        if (Glass::GetFonts().title) ImGui::PushFont(Glass::GetFonts().title);
        ImGui::TextUnformatted("Configure your new project");
        if (Glass::GetFonts().title) ImGui::PopFont();
        ImGui::TextDisabled("x90 script DLL    C++    Windows    Game");
        ImGui::Dummy(ImVec2(0, Px(6)));
        ImGui::TextUnformatted("Project name");
        if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::InputTextWithHint("##pname", "MyTrainer", m_nameBuf, sizeof(m_nameBuf));
        ImGui::TextUnformatted("Location");
        ImGui::SetNextItemWidth(-Px(100));
        ImGui::InputText("##ploc", m_locBuf, sizeof(m_locBuf));
        ImGui::SameLine();
        if (ImGui::Button("Browse...", ImVec2(-FLT_MIN, 0)))
        {
            std::string d;
            if (PickFolder(m_hwnd, d)) strncpy_s(m_locBuf, d.c_str(), _TRUNCATE);
        }
        ImGui::TextUnformatted("Game (exe name; can be set later)");
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::InputTextWithHint("##ptarget", "game.exe", m_targetBuf, sizeof(m_targetBuf));
        ImGui::TextDisabled("Project will be created in \"%s\\%s\\\"", m_locBuf, m_nameBuf[0] ? m_nameBuf : "...");
        if (!m_popupError.empty()) ErrorText("%s", m_popupError.c_str());
        ImGui::Separator();
        ImGui::SetCursorPosX(ImGui::GetWindowWidth() - Px(90) * 2 - Px(20));
        if (Glass::AccentButton("Create", ImVec2(Px(90), 0)) || (ImGui::IsKeyPressed(ImGuiKey_Enter) && m_nameBuf[0]))
        {
            SHCreateDirectoryExW(nullptr, W(m_locBuf).c_str(), nullptr);
            if (CreateProject(m_locBuf, m_nameBuf, m_targetBuf, m_popupError)) ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (ImGui::Button("Cancel", ImVec2(Px(90), 0)) || ImGui::IsKeyPressed(ImGuiKey_Escape)) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }

    // --- New Filter
    if (m_openNewFilter)
    {
        m_openNewFilter = false;
        strncpy_s(m_nameBuf, "NewFilter1", _TRUNCATE);
        m_popupError.clear();
        ImGui::OpenPopup("##newfilter");
    }
    if (ImGui::BeginPopupModal("##newfilter", nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoTitleBar))
    {
        ImGui::Text("New filter in %s", m_popupFilter.empty() ? m_proj.name.c_str() : m_popupFilter.c_str());
        if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
        ImGui::SetNextItemWidth(Px(320));
        const bool enter = ImGui::InputText("##fname", m_nameBuf, sizeof(m_nameBuf), ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_AutoSelectAll);
        if (!m_popupError.empty()) ErrorText("%s", m_popupError.c_str());
        if (Glass::AccentButton("OK") || enter)
        {
            const std::string leaf = Trim(m_nameBuf);
            const std::string full = m_popupFilter.empty() ? leaf : m_popupFilter + "\\" + leaf;
            bool exists = false;
            for (const std::string& f : m_proj.filters) exists |= !_stricmp(f.c_str(), full.c_str());
            if (leaf.empty() || leaf.find('\\') != std::string::npos) m_popupError = "Pick a name without '\\'.";
            else if (exists) m_popupError = "That filter already exists.";
            else
            {
                AddFilter(full);
                SortFiles();
                SaveProject();
                Select(SelKind::Filter, full);
                m_popupFilter.clear();
                ImGui::CloseCurrentPopup();
            }
        }
        ImGui::SameLine();
        if (ImGui::Button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape)) { m_popupFilter.clear(); ImGui::CloseCurrentPopup(); }
        ImGui::EndPopup();
    }

    // --- Remove (file: remove from the project or delete; filter: remove, its files move up)
    if (m_openRemove)
    {
        m_openRemove = false;
        ImGui::OpenPopup("##remove");
    }
    if (ImGui::BeginPopupModal("##remove", nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoTitleBar))
    {
        const bool isFilter = m_popupPath.rfind("filter:", 0) == 0;
        if (isFilter)
        {
            const std::string name = m_popupPath.substr(7);
            ImGui::Text("'%s' will be removed.", FilterLeaf(name).c_str());
            ImGui::TextDisabled("The files in it stay in the project, one level up. Nothing is deleted from disk.");
            if (Glass::AccentButton("OK")) { RemoveFilter(name); ImGui::CloseCurrentPopup(); }
        }
        else
        {
            ImGui::Text("Choose Remove to remove '%s' from %s.", FileName(m_popupPath).c_str(), m_proj.name.c_str());
            ImGui::Text("Choose Delete to move it to the Recycle Bin.");
            auto drop = [&] {
                m_proj.files.erase(std::remove_if(m_proj.files.begin(), m_proj.files.end(),
                                                  [&](const ProjFile& f) { return !_stricmp(f.path.c_str(), m_popupPath.c_str()); }),
                                   m_proj.files.end());
                SaveProject();
                if (m_selKind == SelKind::File && m_selId == m_popupPath) Select(SelKind::Project, "");
            };
            if (Glass::AccentButton("Remove")) { drop(); ImGui::CloseCurrentPopup(); }
            ImGui::SameLine();
            if (ImGui::Button("Delete"))
            {
                std::wstring from = W(m_popupPath);
                from.push_back(L'\0');
                SHFILEOPSTRUCTW op{};
                op.hwnd = (HWND)m_hwnd;
                op.wFunc = FO_DELETE;
                op.pFrom = from.c_str();
                op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT;
                if (!Exists(m_popupPath) || (SHFileOperationW(&op) == 0 && !op.fAnyOperationsAborted))
                {
                    for (size_t k = m_tabs.size(); k-- > 0;)
                        if (!_stricmp(m_tabs[k]->path.c_str(), m_popupPath.c_str())) CloseTab(k);
                    drop();
                }
                else Log("Couldn't delete " + m_popupPath);
                ImGui::CloseCurrentPopup();
            }
        }
        ImGui::SameLine();
        if (ImGui::Button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape)) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }

    // --- A solution with several C++ projects: which one
    if (m_openPickSln)
    {
        m_openPickSln = false;
        ImGui::OpenPopup("##picksln");
    }
    ImGui::SetNextWindowSize(ImVec2(Px(480), 0), ImGuiCond_Appearing);
    ImGui::SetNextWindowPos(ImGui::GetMainViewport()->GetCenter(), ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    if (ImGui::BeginPopupModal("##picksln", nullptr, ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_AlwaysAutoResize))
    {
        if (Glass::GetFonts().bold) ImGui::PushFont(Glass::GetFonts().bold);
        ImGui::Text("%s", FileName(m_slnPath).c_str());
        if (Glass::GetFonts().bold) ImGui::PopFont();
        ImGui::TextDisabled("The solution has %d C++ projects. Open which one? (It builds as the game's DLL.)", (int)m_slnChoices.size());
        ImGui::Spacing();
        std::string pick;
        for (const SlnChoice& c : m_slnChoices)
        {
            const ImVec2 at = ImGui::GetCursorScreenPos();
            if (ImGui::Selectable((std::string(IconPad()) + c.name + "###" + c.path).c_str(), false, 0, ImVec2(Px(440), 0))) pick = c.path;
            ImGui::GetWindowDrawList()->AddText(at, kIcoProject, ICON_PACKAGE);
            ImGui::SetItemTooltip("%s", c.path.c_str());
        }
        ImGui::Spacing();
        if (ImGui::Button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape)) ImGui::CloseCurrentPopup();
        if (!pick.empty())
        {
            ImGui::CloseCurrentPopup();
            ImportVcxproj(pick, m_slnPath);
        }
        ImGui::EndPopup();
    }

    // --- Choose game
    if (m_openPickGame)
    {
        m_openPickGame = false;
        m_procList = Process::Enumerate();
        std::sort(m_procList.begin(), m_procList.end(), [](const ProcessInfo& a, const ProcessInfo& b) {
            if (a.title.empty() != b.title.empty()) return !a.title.empty();
            return _stricmp(a.name.c_str(), b.name.c_str()) < 0;
        });
        m_quickBuf[0] = 0;
        ImGui::OpenPopup("##pickgame");
    }
    ImGui::SetNextWindowSize(ImVec2(Px(520), Px(460)), ImGuiCond_Appearing);
    ImGui::SetNextWindowPos(ImGui::GetMainViewport()->GetCenter(), ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    if (ImGui::BeginPopupModal("##pickgame", nullptr, ImGuiWindowFlags_NoTitleBar))
    {
        if (Glass::GetFonts().bold) ImGui::PushFont(Glass::GetFonts().bold);
        ImGui::TextUnformatted("Choose the game");
        if (Glass::GetFonts().bold) ImGui::PopFont();
        ImGui::TextDisabled("F5 loads the DLL into it. Running 64-bit programs with a window come first.");
        if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::InputTextWithHint("##pf", ICON_SEARCH "  Filter", m_quickBuf, sizeof(m_quickBuf));
        ImGui::BeginChild("##pl", ImVec2(0, -ImGui::GetFrameHeightWithSpacing()), ImGuiChildFlags_Borders);
        const std::string q = Lower(m_quickBuf);
        for (const ProcessInfo& pi : m_procList)
        {
            if (!pi.is64 || !pi.accessible) continue;
            const std::string label = pi.name + (pi.title.empty() ? "" : "  -  " + pi.title);
            if (!q.empty() && Lower(label).find(q) == std::string::npos) continue;
            ImGui::PushID((int)pi.pid);
            if (ImGui::Selectable(label.c_str()))
            {
                m_proj.target = pi.name;
                m_pages.target = pi.name;
                SaveProject();
                Log("Game: " + pi.name);
                ImGui::CloseCurrentPopup();
            }
            ImGui::PopID();
        }
        ImGui::EndChild();
        if (ImGui::Button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape)) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }

    // --- Go To File (Ctrl+, / Ctrl+P)
    if (m_openQuickOpen && m_haveProject)
    {
        m_openQuickOpen = false;
        m_quickBuf[0] = 0;
        m_quickSel = 0;
        ImGui::OpenPopup("##quick");
    }
    ImGui::SetNextWindowPos(ImVec2(ImGui::GetMainViewport()->GetCenter().x, ImGui::GetMainViewport()->Pos.y + Px(90)), ImGuiCond_Always, ImVec2(0.5f, 0));
    if (ImGui::BeginPopup("##quick"))
    {
        if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
        ImGui::SetNextItemWidth(Px(520));
        ImGui::InputTextWithHint("##q", "Go to file", m_quickBuf, sizeof(m_quickBuf));
        const std::string q = Lower(m_quickBuf);
        std::vector<std::string> list;
        for (const std::string& f : ProjectFiles(false))
            if (Lower(Rel(f)).find(q) != std::string::npos) list.push_back(f);
        if (ImGui::IsKeyPressed(ImGuiKey_DownArrow)) m_quickSel++;
        if (ImGui::IsKeyPressed(ImGuiKey_UpArrow)) m_quickSel--;
        m_quickSel = list.empty() ? 0 : std::clamp(m_quickSel, 0, (int)list.size() - 1);
        for (size_t i = 0; i < list.size() && i < 30; i++)
        {
            const ImVec2 at = ImGui::GetCursorScreenPos();
            if (ImGui::Selectable((std::string(IconPad()) + FileName(list[i]) + "###" + list[i]).c_str(), (int)i == m_quickSel)) { OpenFile(list[i]); ImGui::CloseCurrentPopup(); }
            ImGui::GetWindowDrawList()->AddText(at, FileColorOf(list[i]), FileIconOf(list[i]));
            ImGui::SameLine(Px(260));
            ImGui::TextDisabled("%s", Rel(list[i]).c_str());
        }
        if (ImGui::IsKeyPressed(ImGuiKey_Enter) && !list.empty()) { OpenFile(list[m_quickSel]); ImGui::CloseCurrentPopup(); }
        if (ImGui::IsKeyPressed(ImGuiKey_Escape)) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }

    // --- Closing an edited document
    if (m_closing >= 0 && m_closing < (int)m_tabs.size() && !ImGui::IsPopupOpen("##unsaved")) ImGui::OpenPopup("##unsaved");
    if (ImGui::BeginPopupModal("##unsaved", nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoTitleBar))
    {
        if (m_closing < 0 || m_closing >= (int)m_tabs.size()) ImGui::CloseCurrentPopup();
        else
        {
            ImGui::Text("Save changes to %s?", FileName(m_tabs[m_closing]->path).c_str());
            switch (Glass::UnsavedButtons())
            {
            case Glass::UnsavedChoice::Save:
                if (SaveTab(*m_tabs[m_closing])) CloseTab(m_closing);
                m_closing = -1;
                break;
            case Glass::UnsavedChoice::Discard: CloseTab(m_closing); m_closing = -1; break;
            case Glass::UnsavedChoice::Cancel: m_closing = -1; break;
            default: break;
            }
        }
        ImGui::EndPopup();
    }

    // --- Quitting with edits
    if (m_quitAsked) { m_quitAsked = false; ImGui::OpenPopup("##quit"); }
    if (ImGui::BeginPopupModal("##quit", nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoTitleBar))
    {
        ImGui::TextUnformatted("Save changes to the following items?");
        for (const auto& t : m_tabs)
            if (t->Dirty()) ImGui::BulletText("%s", Rel(t->path).c_str());
        switch (Glass::UnsavedButtons("Save", "Don't Save"))
        {
        case Glass::UnsavedChoice::Save:
            if (SaveAll()) { SaveSession(); m_quit = true; }
            break;
        case Glass::UnsavedChoice::Discard: SaveSession(); m_quit = true; break;
        default: break;
        }
        ImGui::EndPopup();
    }
}
