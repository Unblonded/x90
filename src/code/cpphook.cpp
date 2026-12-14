#include "code/cpphook.h"
#include "code/detour.h"
#include "code/embedded.h"
#include "code/toolchain.h"
#include "core/paths.h"
#include "core/strutil.h"

#include <windows.h>
#include <shlobj.h>

#include <cctype>
#include <cstdio>
#include <algorithm>
#include <fstream>
#include <mutex>
#include <thread>

using namespace cpphookipc;

namespace
{
constexpr int kTimedOut = -2;

// Runs an exe with its output captured, no console window. `env` is a VAR=VAL\0...\0 block (or empty
// to inherit), `cwd` the working directory (or empty). Returns the exit code with the combined
// stdout+stderr in `out`, or kTimedOut if it was still running after `timeoutMs`: then it and every
// process it started (cl runs link.exe, vcvars runs cmd and more) are stopped together, through a job.
int RunExe(const std::string& exe, const std::string& args, const std::string& cwd,
           const std::string& env, std::string& out, DWORD timeoutMs)
{
    out.clear();
    SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) { out = "CreatePipe failed."; return -1; }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    // Closing the job kills whatever is still in it.
    HANDLE job = CreateJobObjectA(nullptr, nullptr);
    if (job)
    {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li{};
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof(li));
    }

    std::string cmd = "\"" + exe + "\" " + args;
    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessA(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW | CREATE_SUSPENDED,
                             env.empty() ? nullptr : (LPVOID)env.data(),
                             cwd.empty() ? nullptr : cwd.c_str(), &si, &pi);
    CloseHandle(wr);
    if (!ok)
    {
        CloseHandle(rd);
        if (job) CloseHandle(job);
        out = "CreateProcess failed (" + std::to_string(GetLastError()) + ").";
        return -1;
    }
    if (job && !AssignProcessToJobObject(job, pi.hProcess)) { CloseHandle(job); job = nullptr; }
    ResumeThread(pi.hThread);

    // Read without blocking, so the time limit holds even while the tool prints nothing.
    const ULONGLONG start = GetTickCount64();
    bool timedOut = false;
    char buf[4096];
    for (;;)
    {
        DWORD avail = 0, n = 0;
        if (!PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr)) break; // every writer has closed it
        if (avail)
        {
            if (!ReadFile(rd, buf, sizeof(buf), &n, nullptr) || !n) break;
            out.append(buf, n);
            continue;
        }
        if (GetTickCount64() - start >= timeoutMs)
        {
            timedOut = true;
            break;
        }
        Sleep(15);
    }
    if (timedOut)
    {
        if (job) TerminateJobObject(job, 1);
        else TerminateProcess(pi.hProcess, 1);
    }
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, timedOut ? 5000 : INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    if (job) CloseHandle(job);
    return timedOut ? kTimedOut : (int)code;
}

std::string Seconds(DWORD ms) { return std::to_string(ms / 1000) + " seconds"; }

// Time limits: the compiler on a big script with big headers takes several seconds; minutes means stuck.
constexpr DWORD kCompileMs = 180000, kCheckMs = 60000, kVcvarsMs = 120000, kVswhereMs = 30000;

std::string EnvVar(const char* name)
{
    char* v = nullptr;
    size_t len = 0;
    if (_dupenv_s(&v, &len, name) == 0 && v) { std::string s(v); free(v); return s; }
    return {};
}

bool WriteFile(const std::string& path, const std::string& text) { return WriteTextFile(path, text); }
} // namespace

// Compiler detection runs vswhere, which takes a moment: it happens on a background thread (shared by
// every CppHook), so asking Available() from the UI never stalls a frame.
namespace
{
std::mutex g_compilerMutex;
std::string g_vcvars;                 // found vcvars64.bat
bool g_searching = false;
bool g_searched = false;              // at least one search finished
unsigned long long g_lastSearch = 0;  // when the last failed search finished (re-check after 5 s)

std::string SearchVcvars()
{
    std::string pf = EnvVar("ProgramFiles(x86)");
    if (pf.empty()) pf = EnvVar("ProgramFiles");
    std::string vswhere = pf + "\\Microsoft Visual Studio\\Installer\\vswhere.exe";
    if (GetFileAttributesA(vswhere.c_str()) == INVALID_FILE_ATTRIBUTES) return {};
    std::string install;
    RunExe(vswhere, "-latest -prerelease -products * "
                    "-requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 "
                    "-property installationPath", "", "", install, kVswhereMs);
    while (!install.empty() && (install.back() == '\r' || install.back() == '\n' || install.back() == ' '))
        install.pop_back();
    if (install.empty()) return {};
    std::string path = install + "\\VC\\Auxiliary\\Build\\vcvars64.bat";
    return GetFileAttributesA(path.c_str()) == INVALID_FILE_ATTRIBUTES ? std::string() : path;
}

void FinishSearch(const std::string& path)
{
    std::lock_guard<std::mutex> lock(g_compilerMutex);
    g_vcvars = path;
    g_searching = false;
    g_searched = true;
    g_lastSearch = GetTickCount64();
}
} // namespace

void CppHook::WarmUp()
{
    std::lock_guard<std::mutex> lock(g_compilerMutex);
    if (!g_vcvars.empty() || g_searching) return;
    if (g_searched && GetTickCount64() - g_lastSearch < 5000) return;
    g_searching = true;
    std::thread([] { FinishSearch(SearchVcvars()); }).detach();
}

namespace
{
std::string ReadFirstLine(const std::string& path)
{
    std::string s;
    if (!ReadTextFile(path, s)) return {};
    const size_t e = s.find_first_of("\r\n");
    if (e != std::string::npos) s.resize(e);
    while (!s.empty() && s.back() == ' ') s.pop_back();
    return s;
}

// Highest-numbered subfolder of `dir` (version folders like 10.0.22621.0 / 14.40.33807).
std::string HighestVersionDir(const std::string& dir, const char* mustHave)
{
    std::string best;
    std::vector<int> bestKey;
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA((dir + "\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return {};
    do
    {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !isdigit((unsigned char)fd.cFileName[0])) continue;
        if (mustHave && GetFileAttributesA((dir + "\\" + fd.cFileName + "\\" + mustHave).c_str()) == INVALID_FILE_ATTRIBUTES) continue;
        std::vector<int> key;
        for (const char* p = fd.cFileName; *p;)
        {
            key.push_back(atoi(p));
            while (*p && *p != '.') p++;
            if (*p) p++;
        }
        if (best.empty() || key > bestKey) { best = fd.cFileName; bestKey = key; }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return best;
}

std::string FindSystemIncludeDirs(const std::string& vcvars)
{
    std::vector<std::string> dirs;
    // ...\VC\Auxiliary\Build\vcvars64.bat  ->  ...\VC\Tools\MSVC\<default version>\include
    const size_t aux = vcvars.rfind("\\Auxiliary\\Build\\");
    if (aux != std::string::npos)
    {
        const std::string vc = vcvars.substr(0, aux);
        std::string ver = ReadFirstLine(vc + "\\Auxiliary\\Build\\Microsoft.VCToolsVersion.default.txt");
        if (ver.empty()) ver = HighestVersionDir(vc + "\\Tools\\MSVC", "include");
        if (!ver.empty()) dirs.push_back(vc + "\\Tools\\MSVC\\" + ver + "\\include");
    }
    // Windows SDK: HKLM\SOFTWARE\Microsoft\Windows Kits\Installed Roots\KitsRoot10 + Include\<highest>
    char root[MAX_PATH] = {};
    DWORD size = sizeof(root);
    if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows Kits\\Installed Roots", "KitsRoot10",
                     RRF_RT_REG_SZ | RRF_SUBKEY_WOW6432KEY, nullptr, root, &size) != ERROR_SUCCESS)
    {
        size = sizeof(root);
        if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows Kits\\Installed Roots", "KitsRoot10",
                         RRF_RT_REG_SZ, nullptr, root, &size) != ERROR_SUCCESS)
            root[0] = 0;
    }
    if (root[0])
    {
        std::string inc = root;
        while (!inc.empty() && inc.back() == '\\') inc.pop_back();
        inc += "\\Include";
        const std::string ver = HighestVersionDir(inc, "um\\windows.h");
        if (!ver.empty())
            for (const char* sub : { "ucrt", "um", "shared", "winrt" }) dirs.push_back(inc + "\\" + ver + "\\" + sub);
    }
    std::string out;
    for (const std::string& d : dirs)
        if (GetFileAttributesA(d.c_str()) != INVALID_FILE_ATTRIBUTES) out += (out.empty() ? "" : ";") + d;
    return out;
}
} // namespace

std::string CppHook::SystemIncludeDirs()
{
    static std::mutex m;
    static std::string cached, cachedFor;
    std::string vc;
    {
        std::lock_guard<std::mutex> lock(g_compilerMutex);
        vc = g_vcvars;
    }
    if (vc.empty())
    {
        WarmUp();
        return toolchain::IncludeDirs(); // the built-in compiler's, if it's set up
    }
    std::lock_guard<std::mutex> lock(m);
    if (cachedFor != vc)
    {
        cached = FindSystemIncludeDirs(vc);
        cachedFor = vc;
    }
    return cached;
}

bool CppHook::Searching()
{
    std::lock_guard<std::mutex> lock(g_compilerMutex);
    return g_searching && !g_searched;
}

bool CppHook::FindCompiler(std::string& vcvars, bool wait) const
{
    {
        std::lock_guard<std::mutex> lock(g_compilerMutex);
        if (!g_vcvars.empty()) { vcvars = g_vcvars; return true; }
    }
    if (wait)
    {
        // Worker threads only: search now (or wait for the search already running).
        bool running;
        { std::lock_guard<std::mutex> lock(g_compilerMutex); running = g_searching; if (!running) g_searching = true; }
        if (running)
            while ([] { std::lock_guard<std::mutex> l(g_compilerMutex); return g_searching; }()) Sleep(20);
        else FinishSearch(SearchVcvars());
        std::lock_guard<std::mutex> lock(g_compilerMutex);
        vcvars = g_vcvars;
        return !vcvars.empty();
    }
    WarmUp(); // not found (yet): look again in the background
    return false;
}

bool CppHook::Available(std::string& whyNot) const
{
    std::string vc;
    if (FindCompiler(vc) || toolchain::Ready()) return true;
    if (Searching()) whyNot = "Looking for the Visual C++ compiler...";
    else
        whyNot = std::string(kNoCompiler) + " yet. x90 can set up its own: a one-time download of about " +
                 std::to_string(toolchain::kDownloadMB) + " MB. Or install the free Visual Studio Build Tools "
                 "(\"Desktop development with C++\").";
    return false;
}

bool CppHook::EnsureEnv(std::string& error) const
{
    if (!m_envBlock.empty() && !m_clPath.empty()) return true;

    std::string vcvars;
    if (!FindCompiler(vcvars, true))
    {
        // No Visual C++: the built-in clang-cl, with Microsoft's runtime and SDK from the one-time download.
        if (!toolchain::Ready())
        {
            error = std::string(kNoCompiler) + " yet: set up the built-in one (or install Visual Studio Build Tools).";
            return false;
        }
        std::string cl, env, msvc;
        if (!toolchain::Prepare(cl, env, msvc, error)) return false;
        // Tell clang which Visual C++ the runtime's headers are from (14.52.x -> _MSC_VER 1952), print
        // messages without the source excerpt (the editor marks the line), and keep the warnings cl's /W3
        // gives: clang's -Wall adds unused-function / -constant ones, and memhook.h's volatile counters.
        const size_t dot = msvc.find('.');
        const int minor = dot == std::string::npos ? 50 : atoi(msvc.c_str() + dot + 1);
        m_clangFlags = "-fms-compatibility-version=19." + std::to_string(minor) +
                       " /clang:-fno-caret-diagnostics -Wno-deprecated-volatile -Wno-unused-const-variable"
                       " -Wno-unused-function -Wno-unused-private-field ";
        m_clPath = cl;
        m_envBlock.swap(env);
        return true;
    }
    m_clangFlags.clear();

    // Run vcvars once and capture the resulting environment, so later builds skip it entirely.
    char comspec[MAX_PATH]; if (!GetEnvironmentVariableA("ComSpec", comspec, MAX_PATH)) strcpy_s(comspec, "cmd.exe");
    std::string out;
    if (RunExe(comspec, "/c \"\"" + vcvars + "\" >nul 2>&1 && set\"", "", "", out, kVcvarsMs) == kTimedOut)
    {
        error = "Setting up the Visual C++ compiler (vcvars64.bat) didn't finish within " + Seconds(kVcvarsMs) +
                " and was stopped. Try again; if it keeps happening, repair the Build Tools install.";
        return false;
    }

    std::string block;
    std::string path;
    size_t start = 0;
    while (start < out.size())
    {
        size_t nl = out.find('\n', start);
        std::string line = out.substr(start, nl == std::string::npos ? std::string::npos : nl - start);
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        if (line.find('=') != std::string::npos)
        {
            block.append(line);
            block.push_back('\0');
            if (_strnicmp(line.c_str(), "PATH=", 5) == 0) path = line.substr(5);
        }
        if (nl == std::string::npos) break;
        start = nl + 1;
    }
    block.push_back('\0'); // terminating double-null
    if (path.empty()) { error = "vcvars did not produce a PATH (is the C++ workload installed?)."; return false; }

    // Find cl.exe on the toolchain PATH.
    size_t p = 0;
    while (p < path.size())
    {
        size_t semi = path.find(';', p);
        std::string dir = path.substr(p, semi == std::string::npos ? std::string::npos : semi - p);
        if (!dir.empty())
        {
            std::string cand = dir + (dir.back() == '\\' ? "" : "\\") + "cl.exe";
            if (GetFileAttributesA(cand.c_str()) != INVALID_FILE_ATTRIBUTES) { m_clPath = cand; break; }
        }
        if (semi == std::string::npos) break;
        p = semi + 1;
    }
    if (m_clPath.empty()) { error = "cl.exe was not found on the toolchain PATH."; return false; }

    m_envBlock.swap(block);
    return true;
}


bool CppHook::Attach(const Process& proc, std::string& error)
{
    if (m_block && m_pid == proc.Pid()) return true;
    Detach();
    m_pid = proc.Pid();

    m_process = OpenForInjection(m_pid, error);
    if (!m_process) { Detach(); return false; }

    wchar_t name[64];
    MappingName(m_pid, m_channel, name, 64);
    bool created = false;
    void* mapping = nullptr;
    m_block = (Block*)MapSharedBlock(name, sizeof(Block), mapping, created, error);
    m_mapping = mapping;
    if (!m_block) { Detach(); return false; }
    if (created || m_block->magic != kMagic || m_block->version != kVersion)
    {
        memset(m_block, 0, sizeof(Block));
        m_block->magic = kMagic;
        m_block->version = kVersion;
    }

    UseBuildDir();
    return true;
}

void CppHook::Release()
{
    if (m_thread.joinable()) m_thread.join();
    m_busy = false;
    if (m_block) UnmapViewOfFile(m_block);
    if (m_mapping) CloseHandle(m_mapping);
    if (m_process) CloseHandle(m_process);
    m_block = nullptr;
    m_mapping = nullptr;
    m_process = nullptr;
    m_pid = 0;
}

bool CppHook::LiveInGame(DWORD pid, uint32_t channel)
{
    wchar_t name[64];
    MappingName(pid, channel, name, 64);
    HANDLE h = OpenFileMappingW(FILE_MAP_READ, FALSE, name);
    if (!h) return false;
    bool live = false;
    if (auto* b = (const cpphookipc::Block*)MapViewOfFile(h, FILE_MAP_READ, 0, 0, sizeof(cpphookipc::Block)))
    {
        live = b->magic == kMagic && b->version == kVersion && b->ready && b->loadGen > 0 && !b->stop;
        UnmapViewOfFile(b);
    }
    CloseHandle(h);
    return live;
}

void CppHook::Detach()
{
    if (m_thread.joinable()) m_thread.join();
    m_busy = false;
    {
        std::lock_guard<std::mutex> lock(m_resultMutex);
        m_haveResult = false;
    }
    if (m_block) { m_block->stop = 1; UnmapViewOfFile(m_block); m_block = nullptr; }
    if (m_mapping) { CloseHandle(m_mapping); m_mapping = nullptr; }
    if (m_process) { CloseHandle(m_process); m_process = nullptr; }
    m_pid = 0;
}

namespace
{
std::mutex g_optionsMutex;
CppHook::BuildOptions g_options;

// "a; b ;c" -> {"a","b","c"}, without quotes or trailing slashes (a trailing \ would escape the quote).
std::vector<std::string> SplitList(const std::string& s, bool spacesToo)
{
    std::vector<std::string> out;
    std::string cur;
    auto flush = [&] {
        size_t a = cur.find_first_not_of(" \t\"");
        size_t b = cur.find_last_not_of(" \t\"\\/");
        if (a != std::string::npos && b != std::string::npos && b >= a) out.push_back(cur.substr(a, b - a + 1));
        cur.clear();
    };
    for (char c : s)
    {
        if (c == ';' || c == '\n' || c == '\r' || (spacesToo && c == ' ')) flush();
        else cur += c;
    }
    flush();
    return out;
}

std::string Narrow(const std::wstring& w)
{
    int n = WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n > 0 ? n : 0, '\0');
    if (n > 0) WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

// cl output -> something readable: drop the echoed file name and linker chatter, and turn
// "user_7.cpp(12): error C2065: ..." into "line 12: error C2065: ...".
std::string TidyLog(const std::string& raw)
{
    std::string out;
    size_t start = 0;
    while (start < raw.size())
    {
        size_t nl = raw.find('\n', start);
        std::string line = raw.substr(start, nl == std::string::npos ? std::string::npos : nl - start);
        start = nl == std::string::npos ? raw.size() : nl + 1;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (line.empty()) continue;
        if (line.rfind("user_", 0) == 0 && line.find(".cpp") != std::string::npos && line.find('(') == std::string::npos)
            continue; // cl echoes the source file name
        if (line.find("Creating library") != std::string::npos) continue;
        // clang's extras: "In file included from user_7.cpp:3:", "2 warnings generated."
        if (line.rfind("In file included from ", 0) == 0) continue;
        if (line.size() > 11 && line.compare(line.size() - 11, 11, " generated.") == 0 &&
            (line.find(" warning") != std::string::npos || line.find(" error") != std::string::npos))
            continue;
        if (line.rfind("user_", 0) == 0)
        {
            size_t open = line.find(".cpp(");
            size_t close = open == std::string::npos ? std::string::npos : line.find("):", open);
            if (close != std::string::npos)
            {
                std::string pos = line.substr(open + 5, close - open - 5); // "12" or "12,5"
                size_t comma = pos.find(',');
                line = "line " + pos.substr(0, comma) + ":" + line.substr(close + 2);
            }
        }
        out += line + "\n";
    }
    return out;
}
} // namespace

int CppHook::FirstErrorLine(const std::string& log)
{
    size_t p = 0;
    while ((p = log.find("line ", p)) != std::string::npos)
    {
        if (p == 0 || log[p - 1] == '\n')
        {
            int n = atoi(log.c_str() + p + 5);
            size_t eol = log.find('\n', p);
            std::string l = log.substr(p, eol == std::string::npos ? std::string::npos : eol - p);
            if (n > 0 && l.find("error") != std::string::npos) return n;
        }
        p += 5;
    }
    return 0;
}

namespace
{
// `s` as a C string literal's contents (every byte that isn't plain printable ASCII as an octal escape,
// which never runs into the next character the way \x can).
std::string CLiteral(const std::string& s)
{
    std::string out;
    for (unsigned char c : s)
    {
        if (c == '"' || c == '\\') { out += '\\'; out += (char)c; }
        else if (c >= 32 && c < 127 && c != '?') out += (char)c; // '?' too: no trigraphs
        else { char b[8]; snprintf(b, sizeof(b), "\\%03o", c); out += b; }
    }
    return out;
}
} // namespace

bool CppHook::DescribeSite(const Process& proc, const Site& s, SiteRecipe& out, std::string& why)
{
    ModuleInfo m;
    std::vector<StolenFixup> fixes;
    bool falls = true;
    why.clear();
    if (s.original.empty() || s.original.size() > 255) why = "x90 didn't record its original bytes";
    else if (!proc.ModuleFromAddress(s.address, m) || m.name.empty())
        why = "it isn't inside a module (code made at runtime moves every time the game starts)";
    else if (!DescribeStolen(s.original, fixes, falls, why)) {}
    if (!why.empty()) return false;
    const size_t len = s.original.size();
    out.expr = s.expr;
    out.module = m.name;
    out.rva = s.address - m.base;
    out.moduleSize = m.size;
    out.original = s.original;
    out.firstLen = s.skipTo > s.trampoline && s.skipTo < s.trampoline + len ? (uint32_t)(s.skipTo - s.trampoline) : (uint32_t)len;
    out.flags = s.flags;
    return true;
}

std::string CppHook::SitesHeader(const std::vector<SiteRecipe>& recipes, std::string& notes)
{
    std::string head = "#pragma once\n// Generated by x90 for this build: where each HOOK goes, so the DLL can hook by itself\n"
                       "// when it's loaded without x90. Don't edit; it's rewritten on every build.\n"
                       "namespace memhook::alone\n{\n";
    std::string list;
    int count = 0;
    for (size_t i = 0; i < recipes.size(); i++)
    {
        const SiteRecipe& r = recipes[i];
        std::vector<StolenFixup> fixes;
        bool falls = true;
        std::string err;
        if (r.original.empty() || r.original.size() > 255) err = "its original bytes weren't recorded";
        else if (DescribeStolen(r.original, fixes, falls, err))
            for (const StolenFixup& f : fixes)
            {
                // A field pointing outside this module wouldn't follow it to a new load address.
                const int64_t to = (int64_t)r.rva + f.target;
                if (to < 0 || (uint64_t)to >= r.moduleSize) { err = "its code refers outside " + r.module; break; }
            }
        if (!err.empty())
        {
            notes += "[HOOK(\"" + r.expr + "\") only works with x90 attached, not in the DLL on its own: " + err + ".]\n";
            continue;
        }
        const size_t len = r.original.size();
        const std::string id = std::to_string(i);
        std::string bytes;
        for (uint8_t b : r.original) { char t[8]; snprintf(t, sizeof(t), "0x%02X,", b); bytes += t; }
        head += "inline const unsigned char kOrig" + id + "[] = { " + bytes + " };\n";
        std::string fixName = "nullptr";
        if (!fixes.empty())
        {
            head += "inline const Fix kFix" + id + "[] = { ";
            for (const StolenFixup& f : fixes)
                head += "{ " + std::to_string(f.field) + "u, " + std::to_string(f.next) + "u, " + std::to_string(f.target) + "ll }, ";
            head += "};\n";
            fixName = "kFix" + id;
        }
        char rva[32];
        snprintf(rva, sizeof(rva), "0x%llXull", (unsigned long long)r.rva);
        const uint32_t first = r.firstLen && r.firstLen < len ? r.firstLen : (uint32_t)len;
        list += "    { \"" + CLiteral(r.expr) + "\", \"" + CLiteral(r.module) + "\", " + rva + ", " + std::to_string(len) + ", " +
                std::to_string(first) + ", " + (falls ? "1" : "0") + ", " + std::to_string(r.flags) + "u, kOrig" + id + ", " +
                fixName + ", " + std::to_string(fixes.size()) + "u },\n";
        count++;
    }
    if (!count) return head + "} // namespace memhook::alone\n";
    return head + "inline const Recipe kRecipeList[] = {\n" + list + "};\n#define MEMHOOK_ALONE_SITES 1\n"
                  "inline const Recipe* const kRecipes = kRecipeList;\ninline const unsigned kRecipeCount = " +
           std::to_string(count) + ";\n} // namespace memhook::alone\n";
}

std::string CppHook::StandaloneSites(const Process& proc, const std::vector<Site>& sites, std::string& notes)
{
    notes.clear();
    std::vector<SiteRecipe> recipes;
    for (const Site& s : sites)
    {
        SiteRecipe r;
        std::string why;
        if (DescribeSite(proc, s, r, why)) recipes.push_back(std::move(r));
        else notes += "[HOOK(\"" + s.expr + "\") only works with x90 attached, not in the DLL on its own: " + why + ".]\n";
    }
    return SitesHeader(recipes, notes);
}

namespace
{
// Whether the code declares Script GUI controls (memhook.h: Checkbox, SliderInt, ... ).
bool UsesScriptGui(const std::string& src)
{
    static const char* const kFns[] = { "Checkbox(", "SliderInt(", "SliderFloat(", "Button(", "Text(", "Separator(",
                                        "Header(", "InputInt(", "InputFloat(", "Combo(", "ColorEdit(" };
    for (const char* f : kFns)
        for (size_t at = src.find(f); at != std::string::npos; at = src.find(f, at + 1))
            if (!at || !(isalnum((unsigned char)src[at - 1]) || src[at - 1] == '_')) return true;
    return false;
}

// A .res file holding the in-game menu agent as RCDATA 900, still packed (memhook.h unpacks it). Written
// directly (both link.exe and lld-link take .res files), so no resource compiler is needed.
bool WriteMenuRes(const std::string& path)
{
    const uint8_t* agent = nullptr;
    size_t size = 0;
    if (!ResourceRaw(106 /*res/app.rc: overlay_agent.dll*/, agent, size)) return false;
    std::string res;
    auto u16 = [&](uint16_t v) { res.append((const char*)&v, 2); };
    auto u32 = [&](uint32_t v) { res.append((const char*)&v, 4); };
    auto entry = [&](uint32_t dataSize, uint16_t type, uint16_t name, uint16_t flags, uint16_t lang) {
        u32(dataSize); u32(32);           // data size, header size
        u16(0xFFFF); u16(type);           // type by number
        u16(0xFFFF); u16(name);           // name by number
        u32(0); u16(flags); u16(lang);    // data version, memory flags, language
        u32(0); u32(0);                   // version, characteristics
    };
    entry(0, 0, 0, 0, 0);                 // the empty entry every .res starts with
    entry((uint32_t)size, 10 /*RT_RCDATA*/, 900, 0x30, 0);
    res.append((const char*)agent, size);
    while (res.size() % 4) res.push_back(0);
    return WriteFile(path, res);
}
} // namespace

bool CppHook::UsesScriptGui(const std::string& source) { return ::UsesScriptGui(source); }

bool CppHook::SetDllMenuKey(const std::string& dll, int vk)
{
    if (vk <= 0 || vk >= 255) return false;
    HANDLE f = CreateFileA(dll.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    bool ok = false;
    LARGE_INTEGER len{};
    if (GetFileSizeEx(f, &len) && len.QuadPart > 16 && len.QuadPart < (256ll << 20))
    {
        std::vector<uint8_t> b((size_t)len.QuadPart);
        DWORD got = 0;
        if (ReadFile(f, b.data(), (DWORD)b.size(), &got, nullptr) && got == b.size())
        {
            static const uint8_t kMark[8] = { 'X', '9', '0', 'M', 'K', 'E', 'Y', '!' }; // memhook.h g_menuCfg
            for (size_t i = 0; i + 12 <= b.size() && !ok; i += 4)
                if (!memcmp(&b[i], kMark, 8))
                {
                    const uint32_t v = (uint32_t)vk;
                    LARGE_INTEGER at{};
                    at.QuadPart = (LONGLONG)(i + 8);
                    DWORD wrote = 0;
                    ok = SetFilePointerEx(f, at, nullptr, FILE_BEGIN) && ::WriteFile(f, &v, 4, &wrote, nullptr) && wrote == 4;
                }
        }
    }
    CloseHandle(f);
    return ok;
}

std::string CppHook::BuildsRoot() { return Narrow(DataDir()) + "\\builds"; }

void CppHook::UseBuildDir()
{
    // The name as a folder / file name: no \ / : * ? " < > | or control characters, no trailing dots or
    // spaces, not too long. Unnamed: "script <channel>".
    std::wstring w;
    if (!m_name.empty())
    {
        w.resize(MultiByteToWideChar(CP_UTF8, 0, m_name.c_str(), (int)m_name.size(), nullptr, 0));
        if (!w.empty()) MultiByteToWideChar(CP_UTF8, 0, m_name.c_str(), (int)m_name.size(), w.data(), (int)w.size());
    }
    for (wchar_t& c : w)
        if (c < 32 || wcschr(L"\\/:*?\"<>|", c)) c = L'_';
    if (w.size() > 60) w.resize(60);
    while (!w.empty() && (w.back() == L' ' || w.back() == L'.')) w.pop_back();
    while (!w.empty() && w.front() == L' ') w.erase(w.begin());
    if (w.empty()) w = L"script " + std::to_wstring(m_channel);
    const std::string root = BuildsRoot();
    CreateDirectoryW((DataDir() + L"\\builds").c_str(), nullptr);
    m_buildDir = root + "\\" + Narrow(w);
    CreateDirectoryW((DataDir() + L"\\builds\\" + w).c_str(), nullptr);
}

std::string CppHook::DllPath() const
{
    std::lock_guard<std::mutex> lock(m_dllMutex);
    return m_dllPath;
}

void CppHook::SetBuildOptions(const BuildOptions& o)
{
    std::lock_guard<std::mutex> lock(g_optionsMutex);
    g_options = o;
}

CppHook::BuildOptions CppHook::GetBuildOptions()
{
    std::lock_guard<std::mutex> lock(g_optionsMutex);
    return g_options;
}

bool CppHook::Compile(const std::string& source, std::string& dllPath, std::string& log, const std::string& sitesHeader)
{
    if (!EnsureEnv(log)) return false;

    // Fresh headers + source for this build, so the build folder always matches the running tool.
    WriteFile(m_buildDir + "\\cpphook_ipc.h", ResourceText(104 /*res/app.rc*/));
    WriteFile(m_buildDir + "\\memhook.h", ResourceText(105 /*res/app.rc*/));
    WriteFile(m_buildDir + "\\overlay_ipc.h", ResourceText(108 /*res/app.rc*/));
    // Always rewritten: a build without HOOKs must not pick up an older build's sites.
    WriteFile(m_buildDir + "\\memhook_sites.h", sitesHeader.empty() ? std::string("#pragma once\n") : sitesHeader);

    int n = ++m_build;
    // A DLL from an earlier x90 session can still be loaded in the target, so locked: skip its name.
    for (std::string old; GetFileAttributesA((old = m_buildDir + "\\user_" + std::to_string(n) + ".dll").c_str()) !=
                              INVALID_FILE_ATTRIBUTES && !DeleteFileA(old.c_str());)
        n = ++m_build;
    std::string stem = m_buildDir + "\\user_" + std::to_string(n);
    std::string cpp = "user_" + std::to_string(n) + ".cpp";
    std::string dll = "user_" + std::to_string(n) + ".dll";
    if (!WriteFile(m_buildDir + "\\" + cpp, source)) { log = "Could not write the source file."; return false; }

    // cl.exe directly with the cached toolchain environment: no cmd, no window, no vcvars re-run.
    // /MT links the CRT statically, so the DLL loads in any target without the VC++ runtime DLLs. The
    // "small DLL" setting uses /MD instead: far smaller, but the game must have vcruntime140.dll.
    // Your own headers and libraries: %APPDATA%\x90\include and \lib, plus the folders in Settings.
    // #pragma comment(lib, "foo.lib") in the code works too.
    const BuildOptions opt = GetBuildOptions();
    std::string incs, libPaths;
    const std::string data = Narrow(DataDir());
    for (const std::string& d : SplitList(data + "\\include;" + opt.includeDirs, false)) incs += " /I\"" + d + "\"";
    for (const std::string& d : SplitList(data + "\\lib;" + opt.libDirs, false)) libPaths += " /LIBPATH:\"" + d + "\"";
    std::string libs = " user32.lib gdi32.lib advapi32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib winmm.lib"
                       " ws2_32.lib psapi.lib shlwapi.lib version.lib";
    for (std::string l : SplitList(opt.libs, true))
    {
        if (l.size() < 4 || _stricmp(l.c_str() + l.size() - 4, ".lib") != 0) l += ".lib";
        libs += " \"" + l + "\"";
    }
    std::string args = (m_clangFlags.empty() ? std::string() : "-fuse-ld=lld " + m_clangFlags) + "/nologo /LD /std:c++20 /EHsc /O1 " + std::string(opt.smallDll ? "/MD " : "/MT ") + std::string(opt.warnings ? "/W3" : "/W0") + " /I." + incs + " /DMEMHOOK_CHANNEL=" +
                       std::to_string(m_channel) + " \"" + cpp + "\" "
                       "/Fe:\"" + dll + "\" /Fo:\"user_" + std::to_string(n) + ".obj\" "
                       "/link /INCREMENTAL:NO" + libPaths + libs;
    // memhook.h's entry point starts the C runtime (and so your globals' constructors) under its crash
    // guard. Only with memhook.h: without it the symbol doesn't exist (and the DLL couldn't run anyway).
    if (source.find("memhook.h") != std::string::npos) args += " /ENTRY:memhook_Entry";
    // Code with Checkbox / Slider / ... carries x90's in-game menu, so it has one when another tool loads it.
    if (source.find("memhook.h") != std::string::npos && UsesScriptGui(source) && WriteMenuRes(m_buildDir + "\\menu.res"))
        args += " menu.res";
    std::string raw;
    const bool timedOut = RunExe(m_clPath, args, m_buildDir, m_envBlock, raw, kCompileMs) == kTimedOut;
    log = TidyLog(raw);
    if (timedOut)
    {
        for (const char* ext : { ".obj", ".exp", ".lib", ".dll" }) DeleteFileA((stem + ext).c_str());
        log += "The compiler didn't finish within " + Seconds(kCompileMs) + " and was stopped. Something may be "
               "holding it up (a file another program has locked, antivirus scanning the build folder); try again.\n";
        return false;
    }

    for (const char* ext : { ".obj", ".exp", ".lib" }) DeleteFileA((stem + ext).c_str());
    dllPath = m_buildDir + "\\" + dll;
    if (GetFileAttributesA(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES)
    {
        if (log.find("LNK2019") != std::string::npos || log.find("LNK2001") != std::string::npos ||
            log.find("undefined symbol") != std::string::npos)
            log += "\nAn unresolved external means a library is missing: add it in Settings > Scripts, or write\n"
                   "#pragma comment(lib, \"name.lib\") in the code (put your .lib files in %APPDATA%\\x90\\lib).\n";
        else if (log.find("C1083") != std::string::npos || log.find("' file not found") != std::string::npos)
            log += "\nA header wasn't found: put it in %APPDATA%\\x90\\include, or add its folder in Settings > Scripts.\n";
        if (log.empty()) log = "The compiler produced no DLL.";
        return false;
    }
    if (!m_standaloneNotes.empty()) log += m_standaloneNotes;
    // Compile (F7) only checks the code: it has no HOOK sites (they come from attaching), so it must not
    // replace <name>.dll, which would then load without its HOOKs.
    if (m_checkOnly) return true;
    // Keep the last good build as <name>.dll beside it, to use outside x90 (user_N.dll files come and go).
    const std::string stable = m_buildDir + "\\" + m_buildDir.substr(m_buildDir.find_last_of('\\') + 1) + ".dll";
    if (CopyFileA(dllPath.c_str(), stable.c_str(), FALSE))
    {
        SetDllMenuKey(stable, opt.menuKey);
        std::lock_guard<std::mutex> lock(m_dllMutex);
        m_dllPath = stable;
    }
    else
        log += "[couldn't update " + stable + ": it's in use (loaded somewhere?), so it still holds an older build]\n";
    return true;
}

bool CppHook::CheckSyntax(const std::string& source, std::string& output, std::string& file, const std::string& extraIncludes)
{
    if (!EnsureEnv(output)) return false;
    if (m_buildDir.empty())
    {
        // The editor's live error check: a scratch folder per x90 and editor, under builds\.check.
        CreateDirectoryA(BuildsRoot().c_str(), nullptr);
        CreateDirectoryA((BuildsRoot() + "\\.check").c_str(), nullptr);
        m_buildDir = BuildsRoot() + "\\.check\\" + std::to_string(GetCurrentProcessId()) + "_" + std::to_string(m_channel);
        CreateDirectoryA(m_buildDir.c_str(), nullptr);
    }
    // This x90's headers (the folder is per process, so writing them once is enough).
    if (GetFileAttributesA((m_buildDir + "\\memhook.h").c_str()) == INVALID_FILE_ATTRIBUTES)
    {
        WriteFile(m_buildDir + "\\cpphook_ipc.h", ResourceText(104 /*res/app.rc*/));
        WriteFile(m_buildDir + "\\memhook.h", ResourceText(105 /*res/app.rc*/));
        WriteFile(m_buildDir + "\\overlay_ipc.h", ResourceText(108 /*res/app.rc*/));
    }
    file = "check.cpp";
    if (!WriteFile(m_buildDir + "\\" + file, source)) { output = "Could not write the source file."; return false; }
    const BuildOptions opt = GetBuildOptions();
    std::string incs;
    for (const std::string& d : SplitList(Narrow(DataDir()) + "\\include;" + opt.includeDirs, false)) incs += " /I\"" + d + "\"";
    for (const std::string& d : SplitList(extraIncludes, false)) incs += " /I\"" + d + "\"";
    const std::string args = m_clangFlags + "/nologo /Zs /std:c++20 /EHsc " + std::string(opt.warnings ? "/W3" : "/W0") + " /I." + incs +
                             " /DMEMHOOK_CHANNEL=" + std::to_string(m_channel) + " \"" + file + "\"";
    output.clear();
    return RunExe(m_clPath, args, m_buildDir, m_envBlock, output, kCheckMs) != kTimedOut; // stuck: no diagnostics this time
}

bool CppHook::BuildProject(const ProjectBuild& pb, std::string& log)
{
    log.clear();
    if (!EnsureEnv(log)) return false;
    // Intermediates in pb.objDir; x90's headers and the generated files in pb.objDir\gen.
    const std::string gen = pb.objDir + "\\gen";
    SHCreateDirectoryExA(nullptr, gen.c_str(), nullptr);
    WriteFile(gen + "\\cpphook_ipc.h", ResourceText(104 /*res/app.rc*/));
    WriteFile(gen + "\\memhook.h", ResourceText(105 /*res/app.rc*/));
    WriteFile(gen + "\\overlay_ipc.h", ResourceText(108 /*res/app.rc*/));
    WriteFile(gen + "\\memhook_sites.h", pb.sitesHeader.empty() ? std::string("#pragma once\n") : pb.sitesHeader);
    // Every project file is built with MEMHOOK_NO_IMPL; this one file gives the DLL its entry point once.
    WriteFile(gen + "\\x90_main.cpp", "// Generated by x90 master: memhook.h's entry point and library, once per DLL.\n"
                                     "#undef MEMHOOK_NO_IMPL\n#include \"memhook.h\"\n");

    const BuildOptions& opt = pb.opt;
    std::string incs = " /I\"" + gen + "\" /I\"" + pb.dir + "\"";
    std::string libPaths;
    const std::string data = Narrow(DataDir());
    for (const std::string& d : SplitList(pb.includeDirs, false))
        incs += " /I\"" + (d.find(':') == std::string::npos && d.rfind("\\\\", 0) != 0 ? pb.dir + "\\" + d : d) + "\"";
    for (const std::string& d : SplitList(data + "\\include;" + opt.includeDirs, false)) incs += " /I\"" + d + "\"";
    for (const std::string& d : SplitList(pb.libDirs, false))
        libPaths += " /LIBPATH:\"" + (d.find(':') == std::string::npos && d.rfind("\\\\", 0) != 0 ? pb.dir + "\\" + d : d) + "\"";
    for (const std::string& d : SplitList(data + "\\lib;" + opt.libDirs, false)) libPaths += " /LIBPATH:\"" + d + "\"";
    std::string libs = " user32.lib gdi32.lib advapi32.lib shell32.lib ole32.lib oleaut32.lib uuid.lib winmm.lib"
                       " ws2_32.lib psapi.lib shlwapi.lib version.lib";
    for (std::string l : SplitList(opt.libs + ";" + pb.libs, true))
    {
        if (l.size() < 4 || _stricmp(l.c_str() + l.size() - 4, ".lib") != 0) l += ".lib";
        libs += " \"" + l + "\"";
    }
    std::string defs = " /DMEMHOOK_NO_IMPL /DMEMHOOK_CHANNEL=0";
    for (const std::string& d : SplitList(pb.defines, true)) defs += " /D\"" + d + "\"";
    std::string files = " \"" + gen + "\\x90_main.cpp\"";
    for (const std::string& f : pb.sources)
        files += " \"" + (f.find(':') == std::string::npos && f.rfind("\\\\", 0) != 0 ? pb.dir + "\\" + f : f) + "\"";

    const std::string objs = pb.objDir + "\\obj/"; // not "\\\"": a backslash before the closing quote escapes it
    CreateDirectoryA((pb.objDir + "\\obj").c_str(), nullptr);
    std::string dllTmp = pb.objDir + "\\out.dll";
    DeleteFileA(dllTmp.c_str());
    std::string args = (m_clangFlags.empty() ? std::string("/MP ") : "-fuse-ld=lld " + m_clangFlags) + "/nologo /LD /std:c++20 /EHsc /O1 " +
                       std::string(opt.smallDll ? "/MD " : "/MT ") + (opt.warnings ? "/W3" : "/W0") + incs + defs + files +
                       " /Fo\"" + objs + "\" /Fe:\"" + dllTmp + "\" /link /INCREMENTAL:NO /ENTRY:memhook_Entry" + libPaths + libs;
    if (pb.usesGui && WriteMenuRes(pb.objDir + "\\menu.res")) args += " \"" + pb.objDir + "\\menu.res\"";

    std::string raw;
    const bool timedOut = RunExe(m_clPath, args, pb.objDir, m_envBlock, raw, kCompileMs) == kTimedOut;
    // Keep the compiler's file(line): messages as they are (the IDE jumps to them); drop the chatter.
    for (size_t start = 0; start < raw.size();)
    {
        size_t nl = raw.find('\n', start);
        std::string line = raw.substr(start, nl == std::string::npos ? std::string::npos : nl - start);
        start = nl == std::string::npos ? raw.size() : nl + 1;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (line.empty() || line.find("Creating library") != std::string::npos) continue;
        if (line.find('(') == std::string::npos && line.find(':') == std::string::npos &&
            (line.size() > 4 && (!_stricmp(line.c_str() + line.size() - 4, ".cpp") || !_stricmp(line.c_str() + line.size() - 2, ".c"))))
            continue; // cl echoes each file name
        if (line.rfind("In file included from ", 0) == 0) continue;
        log += line + "\n";
    }
    if (timedOut)
    {
        log += "The compiler didn't finish within " + Seconds(kCompileMs) + " and was stopped.\n";
        return false;
    }
    if (GetFileAttributesA(dllTmp.c_str()) == INVALID_FILE_ATTRIBUTES)
    {
        if (log.find("LNK2019") != std::string::npos || log.find("LNK2001") != std::string::npos ||
            log.find("undefined symbol") != std::string::npos)
            log += "\nAn unresolved external means a library is missing: add it in Project > Settings > Libraries, or write\n"
                   "#pragma comment(lib, \"name.lib\") in the code.\n";
        if (log.empty()) log = "The compiler produced no DLL.\n";
        return false;
    }
    if (!CopyFileA(dllTmp.c_str(), pb.outDll.c_str(), FALSE))
    {
        log += "Built, but couldn't write " + pb.outDll + ": it's in use (loaded in a game?). Unload it and build again.\n";
        return false;
    }
    SetDllMenuKey(pb.outDll, opt.menuKey);
    return true;
}

namespace
{
uint32_t g_lintChannel = 0x7100; // CheckSyntax scratch folders, one per linter
}

CppLinter::CppLinter() : m_hook(g_lintChannel++) {}

CppLinter::~CppLinter()
{
    if (m_thread.joinable()) m_thread.join();
    // Its scratch folder in builds\.check.
    const std::string dir = m_hook.BuildDir();
    if (!dir.empty() && dir.find("\\.check\\") != std::string::npos)
    {
        for (const char* f : { "\\check.cpp", "\\memhook.h", "\\cpphook_ipc.h" }) DeleteFileA((dir + f).c_str());
        RemoveDirectoryA(dir.c_str());
    }
}

void CppLinter::Update(const std::string& source, unsigned idleMs)
{
    const unsigned long long now = GetTickCount64();
    if (source != m_pending)
    {
        m_pending = source;
        m_changedAt = now;
    }
    if (m_busy || m_pending == m_checked || now - m_changedAt < idleMs) return;
    if (m_thread.joinable()) m_thread.join();
    m_checked = m_pending;
    m_busy = true;
    std::string extra;
    {
        std::lock_guard<std::mutex> l(m_lock);
        extra = m_extraIncludes;
    }
    m_thread = std::thread([this, src = m_checked, extra] {
        std::string out, file;
        std::vector<Diag> d;
        if (m_hook.CheckSyntax(src, out, file, extra))
        {
            d = ParseOutput(out, file);
            std::lock_guard<std::mutex> l(m_lock);
            m_diags.swap(d);
        }
        // else the compiler couldn't run or got stuck: keep the last results rather than show "no errors"
        m_busy = false;
    });
}

std::vector<CppLinter::Diag> CppLinter::Diags() const
{
    std::lock_guard<std::mutex> l(m_lock);
    return m_diags;
}

std::vector<CppLinter::Diag> CppLinter::ParseOutput(const std::string& output, const std::string& file)
{
    std::vector<Diag> out;
    size_t start = 0;
    while (start < output.size() && out.size() < 60)
    {
        size_t nl = output.find('\n', start);
        std::string line = output.substr(start, nl == std::string::npos ? std::string::npos : nl - start);
        start = nl == std::string::npos ? output.size() : nl + 1;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        // cl:    path(12): error C2065: ...   path(12,5): warning C4244: ...   path(3): fatal error C1083: ...
        // clang: path(12,5): error: use of undeclared identifier 'hp'
        size_t kind = std::string::npos, kindLen = 0;
        bool error = true;
        for (const char* k : { "): fatal error", "): error", "): warning" })
        {
            const size_t at = line.find(k);
            const size_t len = strlen(k);
            if (at != std::string::npos && at + len < line.size() && (line[at + len] == ' ' || line[at + len] == ':'))
            {
                kind = at;
                kindLen = len;
                error = strstr(k, "warning") == nullptr;
                break;
            }
        }
        if (kind == std::string::npos) continue;
        const size_t open = line.rfind('(', kind);
        if (open == std::string::npos) continue;
        const std::string path = line.substr(0, open);
        const int at = atoi(line.c_str() + open + 1);
        size_t from = kind + kindLen;
        while (from < line.size() && (line[from] == ':' || line[from] == ' ')) from++;
        std::string text = line.substr(from);
        const size_t slash = path.find_last_of("\\/");
        const std::string base = slash == std::string::npos ? path : path.substr(slash + 1);
        Diag d;
        d.error = error;
        if (_stricmp(base.c_str(), file.c_str()) == 0) d.line = at > 0 ? at : 1;
        else
        {
            if (!error) continue; // a header's own warnings aren't the code's problem
            d.line = 1;
            text = "in " + base + "(" + std::to_string(at) + "): " + text;
        }
        d.text = text;
        bool dup = false;
        for (const Diag& o : out) dup |= o.line == d.line && o.text == d.text;
        if (!dup) out.push_back(std::move(d));
    }
    return out;
}

bool CppHook::ParseHooks(const std::string& src, std::vector<HookDecl>& out, std::string& error)
{
    out.clear();
    auto ident = [](char c) { return isalnum((unsigned char)c) || c == '_'; };
    auto fail = [&](int line, const std::string& what) {
        error = "line " + std::to_string(line) + ": " + what;
        return false;
    };
    int line = 1;
    size_t i = 0;
    const size_t n = src.size();
    while (i < n)
    {
        const char c = src[i];
        if (c == '\n') { line++; i++; continue; }
        if (c == '/' && i + 1 < n && src[i + 1] == '/') { while (i < n && src[i] != '\n') i++; continue; }
        if (c == '/' && i + 1 < n && src[i + 1] == '*')
        {
            for (i += 2; i < n && !(src[i] == '*' && i + 1 < n && src[i + 1] == '/'); i++)
                if (src[i] == '\n') line++;
            i += 2;
            continue;
        }
        if (c == '"' || c == '\'')
        {
            for (i++; i < n && src[i] != c && src[i] != '\n'; i++)
                if (src[i] == '\\') i++;
            i++;
            continue;
        }
        if (!ident(c)) { i++; continue; }
        const size_t start = i;
        while (i < n && ident(src[i])) i++;
        if (src.compare(start, i - start, "HOOK") != 0) continue;

        const int at = line;
        size_t p = i;
        while (p < n && (src[p] == ' ' || src[p] == '\t')) p++;
        if (p >= n || src[p] != '(') continue; // the word on its own, not a HOOK(...)
        p++;
        while (p < n && (src[p] == ' ' || src[p] == '\t')) p++;
        const char* usage = "write the address in quotes: HOOK(\"game.exe+1A2B30\") { ... }";
        if (p >= n || src[p] != '"') return fail(at, usage);
        // The literal's value, as the compiler sees it (only \" and \\ escapes make sense in an address).
        std::string expr;
        bool closed = false;
        for (p++; p < n && src[p] != '\n'; p++)
        {
            if (src[p] == '"') { closed = true; break; }
            if (src[p] == '\\')
            {
                if (p + 1 >= n || (src[p + 1] != '"' && src[p + 1] != '\\')) return fail(at, usage);
                p++;
            }
            expr += src[p];
        }
        if (!closed) return fail(at, usage);
        p++;
        while (p < n && (src[p] == ' ' || src[p] == '\t')) p++;
        if (p >= n || src[p] != ')') return fail(at, usage);
        if (expr.find_first_not_of(" \t") == std::string::npos) return fail(at, "HOOK(\"\") needs an address");
        if (expr.size() >= cpphookipc::kExprMax)
            return fail(at, "the HOOK address is longer than " + std::to_string(cpphookipc::kExprMax - 1) + " characters");
        for (const HookDecl& d : out)
            if (d.expr == expr) return fail(at, "HOOK(\"" + expr + "\") is already on line " + std::to_string(d.line));
        if (out.size() >= cpphookipc::kMaxSites)
            return fail(at, "at most " + std::to_string(cpphookipc::kMaxSites) + " HOOKs per script");
        out.push_back({ std::move(expr), at });
        i = p + 1;
    }
    return true;
}

bool CppHook::StartApply(const Process& proc, const std::vector<Site>& sites, const std::string& source,
                         std::string& error)
{
    if (m_busy) { error = "A build is already running."; return false; }
    if (sites.size() > cpphookipc::kMaxSites) { error = "Too many HOOKs."; return false; }
    if (!Attach(proc, error)) return false;
    UseBuildDir(); // the name may have changed since attaching
    if (m_thread.joinable()) m_thread.join();
    {
        std::lock_guard<std::mutex> lock(m_resultMutex);
        m_haveResult = false;
    }
    m_checkOnly = false;
    m_busy = true;
    m_stage = "Compiling";
    std::string header = StandaloneSites(proc, sites, m_standaloneNotes); // read by the worker once it built
    m_thread = std::thread(&CppHook::ApplyWorker, this, sites, source, std::move(header));
    return true;
}

bool CppHook::StartCompile(const std::string& source, std::string& error)
{
    if (m_busy) { error = "A build is already running."; return false; }
    UseBuildDir();
    if (m_thread.joinable()) m_thread.join();
    {
        std::lock_guard<std::mutex> lock(m_resultMutex);
        m_haveResult = false;
    }
    m_checkOnly = true;
    m_busy = true;
    m_stage = "Compiling";
    m_standaloneNotes.clear();
    m_thread = std::thread(&CppHook::ApplyWorker, this, std::vector<Site>{}, source, std::string());
    return true;
}

void CppHook::ApplyWorker(std::vector<Site> sites, std::string source, std::string sitesHeader)
{
    std::string log;
    std::vector<uint64_t> thunks;
    bool ok = false;
    auto finish = [&]() {
        std::lock_guard<std::mutex> lock(m_resultMutex);
        m_resultOk = ok;
        m_resultLog = log;
        m_resultThunks = thunks;
        m_haveResult = true;
        m_busy = false;
        m_stage = "";
    };

    std::string dll;
    if (!Compile(source, dll, log, sitesHeader))
    {
        if (source.find("OnCall") != std::string::npos && source.find("Regs") != std::string::npos)
            log += "\nOnCall(int site, Regs* r) was replaced by HOOK(\"address\") { ... }: put the address in the\n"
                   "code and use `ctx` instead of `r` - e.g.  HOOK(\"game.exe+1A2B30\") { Mem<int>(ctx.rax) -= 20; ctx.Skip(); }\n"
                   "Press New to see a fresh example.\n";
        finish();
        return;
    }
    if (m_checkOnly)
    {
        DeleteFileA(dll.c_str()); // only wanted to know it compiles
        ok = true;
        finish();
        return;
    }

    // Publish the sites before the DLL arms itself.
    const uint32_t n = (uint32_t)std::min<size_t>(sites.size(), cpphookipc::kMaxSites);
    for (uint32_t i = 0; i < cpphookipc::kMaxSites; i++)
    {
        cpphookipc::Site& s = m_block->sites[i];
        memset(&s, 0, sizeof(s));
        if (i >= n) continue;
        strncpy_s(s.expr, sites[i].expr.c_str(), _TRUNCATE);
        s.address = sites[i].address;
        s.trampoline = sites[i].trampoline;
        s.skipTo = sites[i].skipTo;
        s.flags = sites[i].flags;
        s.cave = sites[i].cave;
        if (sites[i].original.size() <= sizeof(s.original))
        {
            s.originalLen = (uint8_t)sites[i].original.size();
            memcpy(s.original, sites[i].original.data(), sites[i].original.size());
        }
    }
    m_block->siteCount = n;

    m_stage = "Injecting";
    uint32_t oldGen = m_block->loadGen;
    m_block->ready = 0;
    m_block->stop = 0;
    std::string err;
    m_block->invite = 1; // this load is ours: the DLL joins this block instead of hooking by itself
    if (!InjectDll(m_process, std::wstring(dll.begin(), dll.end()), 10000, err)) { m_block->invite = 0; log += err; finish(); return; }

    for (int i = 0; i < 400 && m_block->loadGen == oldGen; i++) Sleep(10);
    m_block->invite = 0;
    if (m_block->loadGen == oldGen)
    {
        log += "The injected DLL did not start inside the target.";
        finish();
        return;
    }
    // The DLL publishes its thunks before it bumps loadGen, so they can be used from here on; `ready`
    // follows once it has reported any HOOK it couldn't match.
    for (int i = 0; i < 300 && !m_block->ready; i++) Sleep(10);
    thunks.assign(n, 0);
    for (uint32_t i = 0; i < n; i++) thunks[i] = m_block->thunks[i];
    for (uint32_t i = 0; i < n; i++)
        if (!thunks[i])
            log += "[HOOK(\"" + sites[i].expr + "\") isn't active in this build, so the game runs its own code there: "
                   "it isn't in the compiled code (inside #if 0, or a macro?), or the script couldn't set it up.]\n";
    if (!m_block->ready)
        log += "[The script loaded but didn't finish starting within 3 seconds (something in it may be stuck), so "
               "Run (F6) and switching it on/off won't work until you rebuild. Its HOOKs are active.]\n";
    ok = true;
    finish();
}

bool CppHook::FinishApply(bool& ok, std::string& log, std::vector<uint64_t>& thunks)
{
    std::lock_guard<std::mutex> lock(m_resultMutex);
    if (!m_haveResult) return false;
    m_haveResult = false;
    ok = m_resultOk;
    log.swap(m_resultLog);
    thunks.swap(m_resultThunks);
    return true;
}

bool CppHook::StartRun(const std::string& args, std::string& error)
{
    if (!m_block || !m_block->ready) { error = "No build is loaded yet: Compile & Apply first (F5)."; return false; }
    if (Running()) { error = "The last Run is still going (main hasn't returned yet)."; return false; }
    strncpy_s(m_block->args, args.c_str(), _TRUNCATE);
    m_block->runGen = m_block->runGen + 1;
    return true;
}

std::vector<CppHook::WatchValue> CppHook::Watches() const
{
    std::vector<WatchValue> out;
    if (!m_block) return out;
    const uint32_t n = std::min<uint32_t>((uint32_t)m_block->watchCount, cpphookipc::kMaxWatches);
    for (uint32_t i = 0; i < n; i++)
    {
        const cpphookipc::Watch& w = m_block->watches[i];
        WatchValue v;
        v.name.assign(w.name, strnlen(w.name, sizeof(w.name)));
        v.type = w.type;
        v.bits = w.bits;
        v.updates = w.updates;
        char buf[64] = "";
        switch (v.type)
        {
        case 1: snprintf(buf, sizeof(buf), "%lld", (long long)v.bits); break;
        case 2: snprintf(buf, sizeof(buf), "%llu", (unsigned long long)v.bits); break;
        case 3: { double d; memcpy(&d, &v.bits, 8); snprintf(buf, sizeof(buf), "%.6g", d); break; }
        case 4: snprintf(buf, sizeof(buf), "%s", v.bits ? "true" : "false"); break;
        case 5: snprintf(buf, sizeof(buf), "%llX", (unsigned long long)v.bits); break;
        default: snprintf(buf, sizeof(buf), "-"); break;
        }
        v.text = buf;
        if (!v.name.empty()) out.push_back(std::move(v));
    }
    return out;
}

void CppHook::DrainOutput(std::string& out)
{
    if (!m_block || !m_block->logLen) return;
    if (InterlockedCompareExchange(&m_block->logLock, 1, 0) != 0) return; // busy: next frame
    uint32_t n = m_block->logLen;
    if (n > cpphookipc::kLogMax) n = cpphookipc::kLogMax;
    out.append(m_block->log, m_block->log + n);
    m_block->logLen = 0;
    uint32_t dropped = m_block->logDropped;
    m_block->logDropped = 0;
    InterlockedExchange(&m_block->logLock, 0);
    if (dropped) out += "[" + std::to_string(dropped) + " bytes of output dropped: printing faster than the window reads]\n";
}
