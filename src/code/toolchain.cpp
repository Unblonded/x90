// The built-in C++ compiler: unpacking the bundled LLVM, and the one-time download of Microsoft's C++
// runtime and Windows SDK. See toolchain.h.
#include "code/toolchain.h"
#include "core/paths.h"

#include <netcpp/http.hpp>

#include <windows.h>
#include <bcrypt.h>
#include <compressapi.h>
#include <msi.h>
#include <msiquery.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <mutex>
#include <thread>
#include <vector>

#pragma comment(lib, "cabinet.lib")
#pragma comment(lib, "msi.lib")
#pragma comment(lib, "bcrypt.lib")

namespace toolchain
{
namespace
{

// Visual Studio's package feed: the channel names the current manifest of every package.
const char* const kChannels[] = { "https://aka.ms/vs/18/stable/channel", "https://aka.ms/vs/17/release/channel" };

// The Windows SDK installers with what a 64-bit build needs (the rest of the SDK is tools, other CPUs,
// and .NET / Store app parts). Each installer's files are in .cab files named in its Media table.
const char* const kSdkMsis[] = {
    "Windows SDK Desktop Headers x86-x86_en-us.msi", // most of um (not x86-only, despite the name)
    "Windows SDK Desktop Headers x64-x86_en-us.msi",
    "Windows SDK Desktop Libs x64-x86_en-us.msi",
    "Windows SDK for Windows Store Apps Headers-x86_en-us.msi",
    "Windows SDK for Windows Store Apps Headers OnecoreUap-x86_en-us.msi", // shared (winapifamily.h, ...)
    "Windows SDK OnecoreUap Headers x64-x86_en-us.msi",
    "Windows SDK for Windows Store Apps Libs-x86_en-us.msi",
    "Universal CRT Headers Libraries and Sources-x86_en-us.msi",
};

// ------------------------------------------------------------------------------------- small helpers
std::wstring Widen(const std::string& s)
{
    std::wstring w(MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0), L'\0');
    if (!w.empty()) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), w.data(), (int)w.size());
    return w;
}

std::string Ansi(const std::wstring& w)
{
    std::string s(WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr), '\0');
    if (!s.empty()) WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), s.data(), (int)s.size(), nullptr, nullptr);
    return s;
}

bool Exists(const std::wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }

bool MakeDirs(const std::wstring& path)
{
    if (path.empty() || Exists(path)) return true;
    const size_t slash = path.find_last_of(L"\\/");
    if (slash != std::wstring::npos && slash > 2 && !MakeDirs(path.substr(0, slash))) return false;
    return CreateDirectoryW(path.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS;
}

// Deletes a folder and everything in it (read-only files too). Missing is fine.
void RemoveTree(const std::wstring& dir)
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE)
    {
        do
        {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            const std::wstring p = dir + L"\\" + fd.cFileName;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
                RemoveTree(p);
            else
            {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL);
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) RemoveDirectoryW(p.c_str());
                else DeleteFileW(p.c_str());
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    SetFileAttributesW(dir.c_str(), FILE_ATTRIBUTE_NORMAL);
    RemoveDirectoryW(dir.c_str());
}

// Deletes files with this extension under `dir`, recursively.
void RemoveFilesNamed(const std::wstring& dir, const wchar_t* ext)
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    const size_t el = wcslen(ext);
    do
    {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        const std::wstring p = dir + L"\\" + fd.cFileName;
        const size_t n = wcslen(fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) RemoveFilesNamed(p, ext);
        else if (n > el && !_wcsicmp(fd.cFileName + n - el, ext)) DeleteFileW(p.c_str());
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

bool MoveDir(const std::wstring& from, const std::wstring& to)
{
    const size_t slash = to.find_last_of(L'\\');
    if (slash != std::wstring::npos) MakeDirs(to.substr(0, slash));
    return MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_WRITE_THROUGH) != 0;
}

bool ReadAll(const std::wstring& path, std::string& out)
{
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    out.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    return true;
}

bool WriteAll(const std::wstring& path, const void* data, size_t n)
{
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write((const char*)data, (std::streamsize)n);
    return (bool)f;
}

// Highest-numbered subfolder (14.52.37025, 10.0.28000.0), "" if none.
std::wstring HighestVersion(const std::wstring& dir)
{
    std::wstring best;
    std::vector<int> bestKey;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return {};
    do
    {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !iswdigit(fd.cFileName[0])) continue;
        std::vector<int> key;
        for (const wchar_t* p = fd.cFileName; *p;)
        {
            key.push_back(_wtoi(p));
            while (*p && *p != L'.') p++;
            if (*p) p++;
        }
        if (best.empty() || key > bestKey) { best = fd.cFileName; bestKey = key; }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return best;
}

// Runs a program without a window and waits for it. Its exit code, or -1 if it couldn't start / -2 if
// it was stopped after `timeoutMs`.
int Run(const std::wstring& exe, const std::wstring& args, DWORD timeoutMs)
{
    std::wstring cmd = L"\"" + exe + L"\" " + args;
    STARTUPINFOW si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return -1;
    CloseHandle(pi.hThread);
    if (WaitForSingleObject(pi.hProcess, timeoutMs) == WAIT_TIMEOUT)
    {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess);
        return -2;
    }
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    return (int)code;
}

std::wstring SystemExe(const wchar_t* name)
{
    wchar_t dir[MAX_PATH];
    UINT n = GetSystemDirectoryW(dir, MAX_PATH);
    return std::wstring(dir, n) + L"\\" + name;
}

// ---------------------------------------------------------------------------------------------- SHA-256
class Sha256
{
public:
    Sha256()
    {
        if (BCryptOpenAlgorithmProvider(&m_alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0)
            BCryptCreateHash(m_alg, &m_hash, nullptr, 0, nullptr, 0, 0);
    }
    ~Sha256()
    {
        if (m_hash) BCryptDestroyHash(m_hash);
        if (m_alg) BCryptCloseAlgorithmProvider(m_alg, 0);
    }
    void Add(const void* p, size_t n)
    {
        if (m_hash) BCryptHashData(m_hash, (PUCHAR)p, (ULONG)n, 0);
    }
    std::string Hex()
    {
        unsigned char d[32] = {};
        if (m_hash) BCryptFinishHash(m_hash, d, 32, 0);
        static const char* x = "0123456789abcdef";
        std::string s;
        for (unsigned char c : d) { s += x[c >> 4]; s += x[c & 15]; }
        return s;
    }

private:
    BCRYPT_ALG_HANDLE m_alg = nullptr;
    BCRYPT_HASH_HANDLE m_hash = nullptr;
};

// ------------------------------------------------------------------------------------------------ JSON
// Just enough JSON for Visual Studio's manifests. The package manifest is ~30 MB with ~20000 packages:
// they're read one at a time and only the few wanted are kept.
struct JVal
{
    enum Type { Null, Bool, Num, Str, Arr, Obj } type = Null;
    std::string s;
    std::vector<std::string> keys;
    std::vector<JVal> items;
    double n = 0;
    const JVal* Get(const char* key) const
    {
        for (size_t i = 0; i < keys.size(); i++)
            if (keys[i] == key) return &items[i];
        return nullptr;
    }
    std::string Text(const char* key) const
    {
        const JVal* v = Get(key);
        return v && v->type == Str ? v->s : std::string();
    }
};

class JReader
{
public:
    explicit JReader(const std::string& t) : p(t.data()), end(t.data() + t.size())
    {
        if (end - p >= 3 && (unsigned char)p[0] == 0xEF && (unsigned char)p[1] == 0xBB && (unsigned char)p[2] == 0xBF) p += 3;
    }
    const char* p;
    const char* end;

    void Ws() { while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) p++; }
    bool Eat(char c) { Ws(); if (p < end && *p == c) { p++; return true; } return false; }
    bool Peek(char c) { Ws(); return p < end && *p == c; }

    bool String(std::string* o)
    {
        Ws();
        if (p >= end || *p != '"') return false;
        p++;
        while (p < end && *p != '"')
        {
            if (*p != '\\') { if (o) *o += *p; p++; continue; }
            if (++p >= end) return false;
            const char c = *p++;
            if (c == 'u')
            {
                if (end - p < 4) return false;
                unsigned cp = 0;
                for (int i = 0; i < 4; i++)
                {
                    const char h = *p++;
                    cp = cp * 16 + (h >= '0' && h <= '9' ? h - '0' : (h | 32) - 'a' + 10);
                }
                if (o)
                {
                    if (cp < 0x80) *o += (char)cp;
                    else if (cp < 0x800) { *o += (char)(0xC0 | cp >> 6); *o += (char)(0x80 | (cp & 63)); }
                    else { *o += (char)(0xE0 | cp >> 12); *o += (char)(0x80 | (cp >> 6 & 63)); *o += (char)(0x80 | (cp & 63)); }
                }
            }
            else if (o) *o += c == 'n' ? '\n' : c == 't' ? '\t' : c == 'r' ? '\r' : c == 'b' ? '\b' : c == 'f' ? '\f' : c;
        }
        if (p >= end) return false;
        p++;
        return true;
    }

    // Reads a value into `v`, or skips it when `v` is null.
    bool Value(JVal* v, int depth = 0)
    {
        Ws();
        if (p >= end || depth > 64) return false;
        if (*p == '{')
        {
            p++;
            if (v) v->type = JVal::Obj;
            if (Eat('}')) return true;
            for (;;)
            {
                std::string k;
                if (!String(v ? &k : nullptr) || !Eat(':')) return false;
                if (v)
                {
                    v->keys.push_back(std::move(k));
                    v->items.emplace_back();
                }
                if (!Value(v ? &v->items.back() : nullptr, depth + 1)) return false;
                if (Eat(',')) continue;
                return Eat('}');
            }
        }
        if (*p == '[')
        {
            p++;
            if (v) v->type = JVal::Arr;
            if (Eat(']')) return true;
            for (;;)
            {
                if (v) v->items.emplace_back();
                if (!Value(v ? &v->items.back() : nullptr, depth + 1)) return false;
                if (Eat(',')) continue;
                return Eat(']');
            }
        }
        if (*p == '"')
        {
            if (v) v->type = JVal::Str;
            return String(v ? &v->s : nullptr);
        }
        const char* start = p;
        while (p < end && (isalnum((unsigned char)*p) || *p == '-' || *p == '+' || *p == '.')) p++;
        if (p == start) return false;
        if (v)
        {
            const std::string word(start, p);
            if (word == "true" || word == "false") { v->type = JVal::Bool; v->n = word == "true"; }
            else if (word == "null") v->type = JVal::Null;
            else { v->type = JVal::Num; v->n = atof(word.c_str()); }
        }
        return true;
    }
};

bool ParseJson(const std::string& text, JVal& out)
{
    JReader r(text);
    return r.Value(&out);
}

// The manifest's "packages" array, keeping those `want(id)` says yes to.
template <class Want>
bool ReadPackages(const std::string& text, Want want, std::vector<JVal>& out)
{
    JReader r(text);
    if (!r.Eat('{')) return false;
    for (;;)
    {
        std::string key;
        if (!r.String(&key) || !r.Eat(':')) return false;
        if (key != "packages")
        {
            if (!r.Value(nullptr)) return false;
        }
        else
        {
            if (!r.Eat('[')) return false;
            if (!r.Eat(']'))
                for (;;)
                {
                    JVal pkg;
                    if (!r.Value(&pkg)) return false;
                    if (pkg.type == JVal::Obj && want(pkg.Text("id"))) out.push_back(std::move(pkg));
                    if (r.Eat(',')) continue;
                    if (!r.Eat(']')) return false;
                    break;
                }
        }
        if (r.Eat(',')) continue;
        return r.Eat('}');
    }
}

// ---------------------------------------------------------------------------------------------- state
std::mutex g_mutex;
Status g_status;
std::atomic<bool> g_cancel{ false };
std::atomic<uint64_t> g_done{ 0 };
std::thread g_thread;
std::atomic<ULONGLONG> g_readyAt{ 0 }; // when Ready() last looked (0: look again now)

void SetStage(const std::string& stage, uint64_t total = 0)
{
    std::lock_guard<std::mutex> l(g_mutex);
    g_status.stage = stage;
    g_status.total = total;
    g_done = 0;
}

struct Cancelled {};
void CheckCancel()
{
    if (g_cancel) throw Cancelled{};
}

std::wstring MsDir() { return Root() + L"\\ms"; }           // the C++ runtime + Windows SDK
std::wstring WorkDir() { return Root() + L"\\download"; }   // the setup's scratch space
std::wstring ReadyFile() { return MsDir() + L"\\ready.txt"; }

// ready.txt: "msvc=14.52.37025\nsdk=10.0.28000.0\n"
bool ReadReady(std::string& msvc, std::string& sdk)
{
    std::string t;
    if (!ReadAll(ReadyFile(), t)) return false;
    msvc.clear();
    sdk.clear();
    size_t s = 0;
    while (s < t.size())
    {
        size_t e = t.find('\n', s);
        if (e == std::string::npos) e = t.size();
        std::string line = t.substr(s, e - s);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (line.rfind("msvc=", 0) == 0) msvc = line.substr(5);
        if (line.rfind("sdk=", 0) == 0) sdk = line.substr(4);
        s = e + 1;
    }
    return !msvc.empty() && !sdk.empty();
}

// ----------------------------------------------------------------------------------------- the LLVM pack
// clang-cl + lld-link + clang's headers, packed by tools/pack_llvm.py and published as an asset of the
// toolchain-llvm-<version> release on x90's GitHub (so x90.exe itself stays small). Checked against this
// SHA-256 before it's used: a new pack means new values here.
constexpr const char* kLlvmVersion = "23.1.7";
constexpr const char* kLlvmPackUrl = "https://github.com/Unblonded/x90/releases/download/toolchain-llvm-23.1.7/llvm.pack";
constexpr const char* kLlvmPackSha256 = "f03d3bbeef1df1c17fa4a92bba1ff577f6ed7f1c6bb48916433203843afd0a0c";
constexpr uint64_t kLlvmPackSize = 64109334;

std::wstring LlvmDir() { return Root() + L"\\llvm-" + Widen(kLlvmVersion); }
bool LlvmReady() { return Exists(LlvmDir() + L"\\bin\\clang-cl.exe") && Exists(LlvmDir() + L"\\complete"); }

// Unpacks a downloaded pack into LlvmDir() (older versions' folders are removed).
bool UnpackLlvm(const std::string& pack, std::string& error)
{
    const std::wstring dir = LlvmDir();
    const unsigned char* p = (const unsigned char*)pack.data();
    const unsigned char* end = p + pack.size();
    uint32_t vl = 0;
    if (pack.size() < 16 || memcmp(p, "X90LLVM1", 8) != 0 || (memcpy(&vl, p + 8, 4), 12 + (size_t)vl + 4 > pack.size()))
    {
        error = "The compiler download is damaged.";
        return false;
    }
    p += 12 + vl;

    MakeDirs(Root());
    const std::wstring tmp = dir + L".unpacking";
    RemoveTree(tmp);
    DECOMPRESSOR_HANDLE dec = nullptr;
    if (!CreateDecompressor(COMPRESS_ALGORITHM_LZMS, nullptr, &dec))
    {
        error = "Windows' decompressor (cabinet.dll) isn't available.";
        return false;
    }
    uint32_t count;
    memcpy(&count, p, 4);
    p += 4;
    std::vector<unsigned char> buf;
    bool ok = true;
    for (uint32_t i = 0; i < count && ok; i++)
    {
        uint16_t nl;
        uint64_t raw, packed;
        if (end - p < 2) { ok = false; break; }
        memcpy(&nl, p, 2);
        p += 2;
        if ((size_t)(end - p) < (size_t)nl + 16) { ok = false; break; }
        std::string rel((const char*)p, nl);
        p += nl;
        memcpy(&raw, p, 8);
        memcpy(&packed, p + 8, 8);
        p += 16;
        if ((uint64_t)(end - p) < packed || rel.find("..") != std::string::npos) { ok = false; break; }
        buf.resize((size_t)raw);
        SIZE_T got = 0;
        if (raw && (!Decompress(dec, p, (SIZE_T)packed, buf.data(), (SIZE_T)raw, &got) || got != raw)) { ok = false; break; }
        p += packed;
        std::replace(rel.begin(), rel.end(), '/', '\\');
        const std::wstring out = tmp + L"\\" + Widen(rel);
        MakeDirs(out.substr(0, out.find_last_of(L'\\')));
        if (!WriteAll(out, buf.data(), buf.size()))
        {
            error = "Couldn't write the compiler to " + Ansi(tmp) + " (disk full, or antivirus?).";
            CloseDecompressor(dec);
            RemoveTree(tmp);
            return false;
        }
    }
    CloseDecompressor(dec);
    if (!ok)
    {
        error = "The compiler download is damaged.";
        RemoveTree(tmp);
        return false;
    }
    WriteAll(tmp + L"\\complete", "", 0);
    RemoveTree(dir);
    if (!MoveDir(tmp, dir))
    {
        error = "Couldn't move the compiler into " + Ansi(dir) + ".";
        RemoveTree(tmp);
        return false;
    }
    // Older versions' folders.
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((Root() + L"\\llvm-*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE)
    {
        std::vector<std::wstring> old;
        const std::wstring mine = dir.substr(dir.find_last_of(L'\\') + 1);
        do
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && _wcsicmp(fd.cFileName, mine.c_str()) != 0)
                old.push_back(Root() + L"\\" + fd.cFileName);
        while (FindNextFileW(h, &fd));
        FindClose(h);
        for (const std::wstring& o : old) RemoveTree(o);
    }
    return true;
}

// ------------------------------------------------------------------------------------------- download
struct Payload
{
    std::string url, sha256, name; // name: the file name to save it as
    uint64_t size = 0;
};

netcpp::http::Client::Ptr Http()
{
    return netcpp::http::client()
        ->user_agent("x90-toolchain/1")
        ->connect_timeout(std::chrono::seconds(15))
        ->follow_redirects(true);
}

// A small file into memory (the manifests).
std::string GetText(const std::string& url)
{
    std::string body;
    netcpp::http::Options o;
    o.on_data = [&](const char* d, size_t n) {
        body.append(d, n);
        return !g_cancel.load();
    };
    const auto res = Http()->timeout(std::chrono::minutes(5))->get(url, {}, o);
    CheckCancel();
    if (res.status != 200) throw std::runtime_error("HTTP " + std::to_string(res.status) + " from " + url);
    return body;
}

// A payload to `dir`\name, checked against its SHA-256 (already there and matching: kept).
void Fetch(const Payload& pl, const std::wstring& dir)
{
    const std::wstring path = dir + L"\\" + Widen(pl.name);
    if (Exists(path))
    {
        std::string have;
        Sha256 h;
        if (ReadAll(path, have)) h.Add(have.data(), have.size());
        if (h.Hex() == pl.sha256) { g_done += pl.size; return; }
        DeleteFileW(path.c_str());
    }
    std::string lastError;
    for (int attempt = 0; attempt < 3; attempt++)
    {
        CheckCancel();
        uint64_t got = 0;
        Sha256 hash;
        bool writeFailed = false;
        {
            std::ofstream f(path + L".part", std::ios::binary | std::ios::trunc);
            if (!f) throw std::runtime_error("couldn't write to " + Ansi(dir));
            netcpp::http::Options o;
            o.on_data = [&](const char* d, size_t n) {
                f.write(d, (std::streamsize)n);
                if (!f) { writeFailed = true; return false; }
                hash.Add(d, n);
                got += n;
                g_done += n;
                return !g_cancel.load();
            };
            try
            {
                const auto res = Http()->timeout(std::chrono::minutes(20))->get(pl.url, {}, o);
                if (res.status != 200) lastError = "HTTP " + std::to_string(res.status);
            }
            catch (const netcpp::Error& e)
            {
                lastError = e.what();
            }
        }
        CheckCancel();
        if (writeFailed) throw std::runtime_error("couldn't write to " + Ansi(dir) + " (disk full?)");
        if (lastError.empty())
        {
            if (hash.Hex() == pl.sha256)
            {
                DeleteFileW(path.c_str());
                if (MoveFileW((path + L".part").c_str(), path.c_str())) return;
                lastError = "couldn't save " + pl.name;
            }
            else lastError = pl.name + " didn't match its checksum";
        }
        DeleteFileW((path + L".part").c_str());
        g_done -= std::min<uint64_t>(g_done.load(), got);
        Sleep(1000 * (attempt + 1));
    }
    throw std::runtime_error("downloading " + pl.name + " failed: " + lastError);
}

// Downloads `list` to `dir`, four at a time.
void FetchAll(const std::vector<Payload>& list, const std::wstring& dir)
{
    std::atomic<size_t> next{ 0 };
    std::mutex errMutex;
    std::string firstError;
    bool cancelled = false;
    auto worker = [&] {
        for (;;)
        {
            const size_t i = next++;
            if (i >= list.size()) return;
            try
            {
                Fetch(list[i], dir);
            }
            catch (const Cancelled&)
            {
                std::lock_guard<std::mutex> l(errMutex);
                cancelled = true;
                return;
            }
            catch (const std::exception& e)
            {
                std::lock_guard<std::mutex> l(errMutex);
                if (firstError.empty()) firstError = e.what();
                g_cancel = true; // stop the others
                return;
            }
        }
    };
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; t++) threads.emplace_back(worker);
    for (std::thread& t : threads) t.join();
    if (!firstError.empty()) throw std::runtime_error(firstError);
    if (cancelled) throw Cancelled{};
}

Payload ToPayload(const JVal& p, const std::string& name)
{
    Payload out;
    out.url = p.Text("url");
    out.sha256 = p.Text("sha256");
    std::transform(out.sha256.begin(), out.sha256.end(), out.sha256.begin(), [](char c) { return (char)tolower((unsigned char)c); });
    out.name = name;
    if (const JVal* s = p.Get("size")) out.size = (uint64_t)s->n;
    return out;
}

// The external .cab files an .msi installs from (its Media table).
std::vector<std::string> MsiCabs(const std::wstring& msi)
{
    std::vector<std::string> cabs;
    MSIHANDLE db = 0, view = 0, rec = 0;
    if (MsiOpenDatabaseW(msi.c_str(), MSIDBOPEN_READONLY, &db) != ERROR_SUCCESS) return cabs;
    if (MsiDatabaseOpenViewW(db, L"SELECT `Cabinet` FROM `Media`", &view) == ERROR_SUCCESS && MsiViewExecute(view, 0) == ERROR_SUCCESS)
    {
        while (MsiViewFetch(view, &rec) == ERROR_SUCCESS)
        {
            wchar_t name[MAX_PATH];
            DWORD n = MAX_PATH;
            if (MsiRecordGetStringW(rec, 1, name, &n) == ERROR_SUCCESS && n && name[0] != L'#') // '#': inside the .msi
                cabs.push_back(Ansi(name));
            MsiCloseHandle(rec);
        }
        MsiViewClose(view);
    }
    if (view) MsiCloseHandle(view);
    MsiCloseHandle(db);
    return cabs;
}

void Setup()
{
    const std::wstring work = WorkDir();
    const std::wstring dl = work + L"\\files";
    MakeDirs(dl);

    // 1. The compiler itself (clang-cl + lld-link), from x90's GitHub release.
    if (!LlvmReady())
    {
        Payload pack;
        pack.url = kLlvmPackUrl;
        pack.sha256 = kLlvmPackSha256;
        pack.name = std::string("llvm-") + kLlvmVersion + ".pack";
        pack.size = kLlvmPackSize;
        SetStage("Downloading the compiler", pack.size);
        FetchAll({ pack }, dl);
        SetStage("Unpacking the compiler");
        std::string data, err;
        if (!ReadAll(dl + L"\\" + Widen(pack.name), data)) throw std::runtime_error("couldn't read the compiler download");
        if (!UnpackLlvm(data, err)) throw std::runtime_error(err);
        DeleteFileW((dl + L"\\" + Widen(pack.name)).c_str());
        CheckCancel();
    }
    // Microsoft's part already there (only the compiler was new): done.
    {
        std::string msvc, sdk;
        if (ReadReady(msvc, sdk))
        {
            RemoveTree(work);
            return;
        }
    }

    // 2. Which packages: the manifest of the current Visual Studio release.
    SetStage("Reading Microsoft's package list");
    std::string manifestUrl, lastError;
    for (const char* ch : kChannels)
    {
        try
        {
            JVal channel;
            if (!ParseJson(GetText(ch), channel)) { lastError = "the channel manifest is damaged"; continue; }
            if (const JVal* items = channel.Get("channelItems"))
                for (const JVal& it : items->items)
                    if (it.Text("type") == "Manifest")
                        if (const JVal* pl = it.Get("payloads"))
                            if (!pl->items.empty()) manifestUrl = pl->items[0].Text("url");
            if (!manifestUrl.empty()) break;
            lastError = "the channel names no package manifest";
        }
        catch (const Cancelled&) { throw; }
        catch (const std::exception& e) { lastError = e.what(); }
    }
    if (manifestUrl.empty()) throw std::runtime_error("Microsoft's package list couldn't be read: " + lastError);
    const std::string manifest = GetText(manifestUrl);
    CheckCancel();

    std::vector<JVal> pkgs;
    auto isWanted = [](const std::string& id) {
        return id == "Microsoft.VisualCpp.CRT.Headers" || (id.rfind("Microsoft.VC.", 0) == 0 && id.find(".CRT.") != std::string::npos) ||
               id.rfind("Win11SDK_10.0.", 0) == 0;
    };
    if (!ReadPackages(manifest, isWanted, pkgs)) throw std::runtime_error("Microsoft's package list is damaged");
    auto find = [&](const std::string& id) -> const JVal* {
        const JVal* best = nullptr;
        for (const JVal& p : pkgs)
            if (_stricmp(p.Text("id").c_str(), id.c_str()) == 0)
            {
                const std::string lang = p.Text("language");
                if (lang.empty() || _stricmp(lang.c_str(), "en-US") == 0 || _stricmp(lang.c_str(), "neutral") == 0) return &p;
                if (!best) best = &p;
            }
        return best;
    };

    // The C++ runtime the Build Tools install by default: Microsoft.VisualCpp.CRT.Headers depends on
    // Microsoft.VC.<version>.CRT.Headers.base.
    std::string vcTag;
    if (const JVal* h = find("Microsoft.VisualCpp.CRT.Headers"))
        if (const JVal* deps = h->Get("dependencies"))
            for (const std::string& k : deps->keys)
                if (k.rfind("Microsoft.VC.", 0) == 0 && k.size() > 30 && k.compare(k.size() - 17, 17, ".CRT.Headers.base") == 0)
                    vcTag = k.substr(13, k.size() - 13 - 17);
    if (vcTag.empty()) throw std::runtime_error("the C++ runtime isn't in Microsoft's package list");
    std::vector<Payload> vsix;
    for (const char* part : { ".CRT.Headers.base", ".CRT.x64.Desktop.base", ".CRT.x64.Store.base" }) // Store: oldnames.lib, msvcrt.lib
    {
        const JVal* p = find("Microsoft.VC." + vcTag + part);
        const JVal* pl = p ? p->Get("payloads") : nullptr;
        if (!pl || pl->items.empty()) throw std::runtime_error("Microsoft.VC." + vcTag + part + " isn't in Microsoft's package list");
        vsix.push_back(ToPayload(pl->items[0], "Microsoft.VC." + vcTag + part + ".vsix"));
    }

    // The newest Windows 11 SDK.
    const JVal* sdk = nullptr;
    int sdkBuild = 0;
    for (const JVal& p : pkgs)
    {
        const std::string id = p.Text("id");
        if (id.rfind("Win11SDK_10.0.", 0) != 0) continue;
        const int b = atoi(id.c_str() + 14);
        if (b > sdkBuild && p.Get("payloads")) { sdkBuild = b; sdk = &p; }
    }
    if (!sdk) throw std::runtime_error("the Windows SDK isn't in Microsoft's package list");
    std::vector<Payload> msis;
    auto sdkPayload = [&](const std::string& file) -> const JVal* {
        for (const JVal& x : sdk->Get("payloads")->items)
        {
            const std::string fn = x.Text("fileName");
            const size_t slash = fn.find_last_of("\\/");
            if (_stricmp((slash == std::string::npos ? fn : fn.substr(slash + 1)).c_str(), file.c_str()) == 0) return &x;
        }
        return nullptr;
    };
    for (const char* m : kSdkMsis)
    {
        const JVal* x = sdkPayload(m);
        if (!x) throw std::runtime_error(std::string(m) + " isn't in the Windows SDK package");
        msis.push_back(ToPayload(*x, m));
    }

    // 3. Download: the C++ runtime and the SDK installers, then the .cab files those installers name.
    uint64_t total = 0;
    for (const Payload& p : vsix) total += p.size;
    for (const Payload& p : msis) total += p.size;
    SetStage("Downloading the C++ runtime and Windows SDK", total + 210ull * 1024 * 1024 /* the .cabs, about */);
    std::vector<Payload> first = vsix;
    first.insert(first.end(), msis.begin(), msis.end());
    FetchAll(first, dl);
    std::vector<Payload> cabs;
    for (const Payload& m : msis)
        for (const std::string& c : MsiCabs(dl + L"\\" + Widen(m.name)))
        {
            bool dup = false;
            for (const Payload& o : cabs) dup |= _stricmp(o.name.c_str(), c.c_str()) == 0;
            if (dup) continue;
            const JVal* x = sdkPayload(c);
            if (!x) throw std::runtime_error(c + " (named by " + m.name + ") isn't in the Windows SDK package");
            cabs.push_back(ToPayload(*x, c));
        }
    if (cabs.empty()) throw std::runtime_error("couldn't read the Windows SDK installers");
    {
        uint64_t all = 0;
        for (const Payload& p : first) all += p.size;
        for (const Payload& p : cabs) all += p.size;
        std::lock_guard<std::mutex> l(g_mutex);
        g_status.total = all;
    }
    FetchAll(cabs, dl);

    // 4. Extract: the .vsix files are zips (Windows' own tar.exe reads them); the SDK installers are
    // unpacked with an administrative install (msiexec /a: copies the files out, installs nothing).
    SetStage("Extracting the C++ runtime");
    const std::wstring out = work + L"\\ms";
    const std::wstring vcx = work + L"\\vc";
    RemoveTree(out);
    RemoveTree(vcx);
    MakeDirs(vcx);
    const std::wstring tar = SystemExe(L"tar.exe");
    if (!Exists(tar)) throw std::runtime_error("Windows' tar.exe is missing (Windows 10 1803 or newer is needed)");
    for (const Payload& p : vsix)
    {
        CheckCancel();
        const int rc = Run(tar, L"-xf \"" + dl + L"\\" + Widen(p.name) + L"\" -C \"" + vcx + L"\"", 10 * 60 * 1000);
        if (rc != 0) throw std::runtime_error("extracting " + p.name + " failed (tar " + std::to_string(rc) + ")");
    }
    const std::wstring msvcRoot = vcx + L"\\Contents\\VC\\Tools\\MSVC";
    const std::wstring msvcVer = HighestVersion(msvcRoot);
    if (msvcVer.empty()) throw std::runtime_error("the C++ runtime package had no MSVC folder");
    const std::wstring msvc = msvcRoot + L"\\" + msvcVer;
    for (const wchar_t* sub : { L"store", L"uwp", L"enclave", L"onecore" }) RemoveTree(msvc + L"\\lib\\x64\\" + sub);
    RemoveFilesNamed(msvc + L"\\lib", L".pdb");
    if (!MoveDir(msvc + L"\\include", out + L"\\msvc\\include") || !MoveDir(msvc + L"\\lib\\x64", out + L"\\msvc\\lib\\x64"))
        throw std::runtime_error("couldn't arrange the C++ runtime's files");
    RemoveTree(vcx);

    SetStage("Extracting the Windows SDK");
    const std::wstring sdkx = work + L"\\sdk";
    RemoveTree(sdkx);
    MakeDirs(sdkx);
    const std::wstring msiexec = SystemExe(L"msiexec.exe");
    for (const Payload& m : msis)
    {
        CheckCancel();
        int rc = -1;
        for (int attempt = 0; attempt < 10; attempt++)
        {
            rc = Run(msiexec, L"/a \"" + dl + L"\\" + Widen(m.name) + L"\" /quiet /qn TARGETDIR=\"" + sdkx + L"\"", 10 * 60 * 1000);
            if (rc != 1618) break; // another installation is running: wait for it
            Sleep(3000);
        }
        if (rc != 0 && rc != 3010)
            throw std::runtime_error("extracting " + m.name + " failed (msiexec " + std::to_string(rc) +
                                     (rc == 1618 ? ": another installation kept running" : "") + ")");
    }
    const std::wstring kits = sdkx + L"\\Windows Kits\\10";
    const std::wstring sdkVer = HighestVersion(kits + L"\\Include");
    if (sdkVer.empty()) throw std::runtime_error("the Windows SDK installers produced no headers");
    for (const wchar_t* sub : { L"ucrt", L"um", L"shared", L"winrt" })
        if (!MoveDir(kits + L"\\Include\\" + sdkVer + L"\\" + sub, out + L"\\sdk\\include\\" + sub))
            throw std::runtime_error("the Windows SDK is missing its " + Ansi(sub) + " headers");
    for (const wchar_t* sub : { L"ucrt", L"um" })
        if (!MoveDir(kits + L"\\Lib\\" + sdkVer + L"\\" + sub + L"\\x64", out + L"\\sdk\\lib\\" + sub + L"\\x64"))
            throw std::runtime_error("the Windows SDK is missing its " + Ansi(sub) + " libraries");
    RemoveTree(sdkx);

    // 5. In place, all at once: ready.txt marks it complete.
    SetStage("Finishing");
    const std::string ready = "msvc=" + Ansi(msvcVer) + "\nsdk=" + Ansi(sdkVer) + "\n";
    WriteAll(out + L"\\ready.txt", ready.data(), ready.size());
    RemoveTree(MsDir());
    if (!MoveDir(out, MsDir())) throw std::runtime_error("couldn't move the files into " + Ansi(MsDir()));
    RemoveTree(work);
}
} // namespace

// ------------------------------------------------------------------------------------------ public API
std::wstring Root()
{
    // With everything else x90 keeps (%APPDATA%\x90): the unpacked compiler, the downloads while they
    // run (download\), and Microsoft's extracted files (ms\).
    static const std::wstring root = DataDir() + L"\\toolchain";
    return root;
}

std::string LlvmVersion() { return kLlvmVersion; }

bool Ready()
{
    // Checked at most every 2 s: the UI asks every frame.
    static std::atomic<bool> ready{ false };
    const ULONGLONG now = GetTickCount64();
    const ULONGLONG at = g_readyAt.load();
    if (at == 0 || now - at > 2000)
    {
        ready = LlvmReady() && Exists(ReadyFile());
        g_readyAt = now;
    }
    return ready;
}

Status GetStatus()
{
    std::lock_guard<std::mutex> l(g_mutex);
    Status s = g_status;
    s.done = std::min(g_done.load(), s.total ? s.total : g_done.load());
    return s;
}

void StartSetup()
{
    std::lock_guard<std::mutex> l(g_mutex);
    if (g_status.working) return;
    if (g_thread.joinable()) g_thread.join();
    g_status = Status{};
    g_status.working = true;
    g_status.stage = "Starting";
    g_cancel = false;
    g_done = 0;
    g_thread = std::thread([] {
        std::string error;
        try
        {
            Setup();
        }
        catch (const Cancelled&)
        {
            error = "Cancelled.";
        }
        catch (const netcpp::Error& e)
        {
            error = std::string("No connection to the download server: ") + e.what();
        }
        catch (const std::exception& e)
        {
            error = e.what();
        }
        std::lock_guard<std::mutex> lock(g_mutex);
        g_status.working = false;
        g_status.failed = !error.empty();
        g_status.error = error;
        g_status.stage = error.empty() ? "Done" : "";
        g_status.total = 0;
        g_readyAt = 0;
    });
    g_thread.detach(); // x90 may close mid-download: the files so far are kept and checked next time
}

void Cancel() { g_cancel = true; }

bool Prepare(std::string& clangCl, std::string& envBlock, std::string& msvcVersion, std::string& error)
{
    std::string msvc, sdk;
    if (!ReadReady(msvc, sdk) || !LlvmReady()) { error = "The built-in compiler isn't set up yet."; return false; }

    const std::wstring ms = MsDir();
    clangCl = Ansi(LlvmDir() + L"\\bin\\clang-cl.exe");
    msvcVersion = msvc;
    const std::string inc = IncludeDirs();
    const std::string lib = Ansi(ms + L"\\msvc\\lib\\x64;" + ms + L"\\sdk\\lib\\ucrt\\x64;" + ms + L"\\sdk\\lib\\um\\x64");
    const std::string path = Ansi(LlvmDir() + L"\\bin");

    // This process's environment with the compiler's INCLUDE / LIB / PATH in place of any there.
    std::vector<std::string> vars;
    if (wchar_t* wenv = GetEnvironmentStringsW())
    {
        std::vector<std::string> all;
        for (const wchar_t* w = wenv; *w; w += wcslen(w) + 1) all.push_back(Ansi(w));
        FreeEnvironmentStringsW(wenv);
        for (const std::string& s : all)
        {
            const char* p = s.c_str();
            if (*p == '=') { vars.push_back(p); continue; } // =C:=C:\... drive entries
            if (!_strnicmp(p, "INCLUDE=", 8) || !_strnicmp(p, "LIB=", 4) || !_strnicmp(p, "LIBPATH=", 8) ||
                !_strnicmp(p, "EXTERNAL_INCLUDE=", 17) || !_strnicmp(p, "CL=", 3) || !_strnicmp(p, "_CL_=", 5) ||
                !_strnicmp(p, "LINK=", 5) || !_strnicmp(p, "_LINK_=", 7))
                continue;
            if (!_strnicmp(p, "PATH=", 5)) { vars.push_back("PATH=" + path + ";" + (p + 5)); continue; }
            vars.push_back(p);
        }
    }
    vars.push_back("INCLUDE=" + inc);
    vars.push_back("LIB=" + lib);
    std::sort(vars.begin(), vars.end(), [](const std::string& a, const std::string& b) { return _stricmp(a.c_str(), b.c_str()) < 0; });
    envBlock.clear();
    for (const std::string& v : vars) { envBlock += v; envBlock.push_back('\0'); }
    envBlock.push_back('\0');
    return true;
}

std::string IncludeDirs()
{
    if (!Ready()) return {};
    const std::wstring ms = MsDir();
    std::wstring s = ms + L"\\msvc\\include";
    for (const wchar_t* sub : { L"ucrt", L"um", L"shared", L"winrt" }) s += L";" + ms + L"\\sdk\\include\\" + sub;
    return Ansi(s);
}
} // namespace toolchain
