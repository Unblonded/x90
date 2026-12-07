// Downloads the full docs from the x90 site and keeps a copy in %APPDATA%\x90\docs. See onlinedocs.h.
#include "code/onlinedocs.h"
#include "code/hookdocs.h"
#include "code/opcodes.h"
#include "core/paths.h"

#include <windows.h>
#include <shellapi.h>
#include <netcpp/http.hpp>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <thread>

#pragma comment(lib, "shell32.lib")

namespace
{
constexpr int kFormat = 1;                       // manifest "format" this build understands
const wchar_t* kFiles[] = { L"hooks.json", L"opcodes.json" };
constexpr size_t kMaxFile = 48u << 20;           // refuse anything absurd

// ------------------------------------------------------------------------------------- JSON
struct JVal
{
    enum Type { Null, Bool, Num, Str, Arr, Obj } type = Null;
    bool b = false;
    double n = 0;
    std::string s;
    std::vector<JVal> items;          // array items, or object values
    std::vector<std::string> keys;    // object keys (same order as items)

    const JVal& operator[](const char* k) const
    {
        static const JVal none;
        if (type == Obj)
            for (size_t i = 0; i < keys.size(); i++)
                if (keys[i] == k) return items[i];
        return none;
    }
    std::string str() const
    {
        if (type == Str) return s;
        if (type == Num) return std::to_string((long long)n);
        return {};
    }
    int num() const { return type == Num ? (int)n : 0; }
    const std::vector<JVal>& arr() const
    {
        static const std::vector<JVal> none;
        return type == Arr ? items : none;
    }
};

class JParser
{
public:
    JParser(const std::string& text) : p(text.data()), end(text.data() + text.size()) {}
    bool Parse(JVal& out)
    {
        Ws();
        if (!Value(out, 0)) return false;
        Ws();
        return p == end;
    }

private:
    const char* p;
    const char* end;

    void Ws()
    {
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) p++;
    }
    bool Lit(const char* w)
    {
        const size_t n = strlen(w);
        if ((size_t)(end - p) < n || memcmp(p, w, n)) return false;
        p += n;
        return true;
    }
    static void Utf8(std::string& o, unsigned cp)
    {
        if (cp < 0x80) o += (char)cp;
        else if (cp < 0x800) { o += (char)(0xC0 | (cp >> 6)); o += (char)(0x80 | (cp & 0x3F)); }
        else if (cp < 0x10000) { o += (char)(0xE0 | (cp >> 12)); o += (char)(0x80 | ((cp >> 6) & 0x3F)); o += (char)(0x80 | (cp & 0x3F)); }
        else
        {
            o += (char)(0xF0 | (cp >> 18)); o += (char)(0x80 | ((cp >> 12) & 0x3F));
            o += (char)(0x80 | ((cp >> 6) & 0x3F)); o += (char)(0x80 | (cp & 0x3F));
        }
    }
    bool Hex4(unsigned& v)
    {
        if (end - p < 4) return false;
        v = 0;
        for (int i = 0; i < 4; i++)
        {
            const char c = *p++;
            v <<= 4;
            if (c >= '0' && c <= '9') v |= c - '0';
            else if (c >= 'a' && c <= 'f') v |= c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v |= c - 'A' + 10;
            else return false;
        }
        return true;
    }
    bool String(std::string& o)
    {
        if (p >= end || *p != '"') return false;
        p++;
        while (p < end && *p != '"')
        {
            if ((unsigned char)*p < 0x20) return false;
            if (*p != '\\') { o += *p++; continue; }
            if (++p >= end) return false;
            switch (*p++)
            {
            case '"': o += '"'; break;
            case '\\': o += '\\'; break;
            case '/': o += '/'; break;
            case 'b': o += '\b'; break;
            case 'f': o += '\f'; break;
            case 'n': o += '\n'; break;
            case 'r': o += '\r'; break;
            case 't': o += '\t'; break;
            case 'u':
            {
                unsigned cp;
                if (!Hex4(cp)) return false;
                if (cp >= 0xD800 && cp < 0xDC00 && end - p >= 6 && p[0] == '\\' && p[1] == 'u')
                {
                    p += 2;
                    unsigned lo;
                    if (!Hex4(lo) || lo < 0xDC00 || lo > 0xDFFF) return false;
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                }
                Utf8(o, cp);
                break;
            }
            default: return false;
            }
        }
        if (p >= end) return false;
        p++;
        return true;
    }
    bool Value(JVal& v, int depth)
    {
        if (depth > 64 || p >= end) return false;
        switch (*p)
        {
        case '{':
        {
            v.type = JVal::Obj;
            p++;
            Ws();
            if (p < end && *p == '}') { p++; return true; }
            for (;;)
            {
                Ws();
                std::string k;
                if (!String(k)) return false;
                Ws();
                if (p >= end || *p++ != ':') return false;
                Ws();
                v.keys.push_back(std::move(k));
                v.items.emplace_back();
                if (!Value(v.items.back(), depth + 1)) return false;
                Ws();
                if (p < end && *p == ',') { p++; continue; }
                if (p < end && *p == '}') { p++; return true; }
                return false;
            }
        }
        case '[':
        {
            v.type = JVal::Arr;
            p++;
            Ws();
            if (p < end && *p == ']') { p++; return true; }
            for (;;)
            {
                Ws();
                v.items.emplace_back();
                if (!Value(v.items.back(), depth + 1)) return false;
                Ws();
                if (p < end && *p == ',') { p++; continue; }
                if (p < end && *p == ']') { p++; return true; }
                return false;
            }
        }
        case '"': v.type = JVal::Str; return String(v.s);
        case 't': v.type = JVal::Bool; v.b = true; return Lit("true");
        case 'f': v.type = JVal::Bool; return Lit("false");
        case 'n': return Lit("null");
        default:
        {
            char* stop = nullptr;
            const std::string num(p, std::min<size_t>(end - p, 40));
            v.n = strtod(num.c_str(), &stop);
            if (stop == num.c_str()) return false;
            v.type = JVal::Num;
            p += stop - num.c_str();
            return true;
        }
        }
    }
};

bool ParseJson(const std::string& text, JVal& out)
{
    JParser parser(text);
    return parser.Parse(out);
}

// ------------------------------------------------------------------------------------- files, HTTP
std::wstring CacheDir()
{
    const std::wstring d = DataDir() + L"\\docs";
    CreateDirectoryW(d.c_str(), nullptr);
    return d;
}

bool ReadFileAll(const std::wstring& path, std::string& out)
{
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    out = ss.str();
    return true;
}

bool WriteFileAtomic(const std::wstring& path, const std::string& data)
{
    const std::wstring tmp = path + L".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) return false;
        f.write(data.data(), (std::streamsize)data.size());
        if (!f) return false;
    }
    return MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING) != 0;
}

// The site's address: kSite, or X90_DOCS_URL (e.g. http://localhost:8790/ to try docs before publishing).
std::wstring SiteW()
{
    wchar_t buf[512];
    const DWORD n = GetEnvironmentVariableW(L"X90_DOCS_URL", buf, 512);
    std::wstring s;
    if (n && n < 512) s.assign(buf, n);
    else
        for (const char* p = OnlineDocs::kSite; *p; p++) s += (wchar_t)*p;
    if (s.back() != L'/') s += L'/';
    return s;
}

bool HttpGet(const std::wstring& file, std::string& out, std::string& err)
{
    const std::wstring wurl = SiteW() + L"data/" + file;
    std::string url(WideCharToMultiByte(CP_UTF8, 0, wurl.c_str(), (int)wurl.size(), nullptr, 0, nullptr, nullptr), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wurl.c_str(), (int)wurl.size(), url.data(), (int)url.size(), nullptr, nullptr);

    out.clear();
    bool tooLarge = false;
    netcpp::http::Options opt;
    opt.headers.set("Cache-Control", "no-cache");
    opt.on_data = [&](const char* data, size_t n) {
        if (out.size() + n > kMaxFile) { tooLarge = true; return false; }
        out.append(data, n);
        return true;
    };
    try
    {
        auto api = netcpp::http::client()->user_agent("x90-docs/1")->connect_timeout(std::chrono::seconds(6))->timeout(std::chrono::seconds(60));
        const netcpp::http::Response res = api->get(url, {}, opt);
        if (res.status != 200)
        {
            err = "the site answered HTTP " + std::to_string(res.status);
            return false;
        }
        return true;
    }
    catch (const netcpp::Error& e)
    {
        switch (e.kind())
        {
        case netcpp::ErrorKind::InvalidArgument: err = "the docs address is not valid"; break;
        case netcpp::ErrorKind::Aborted: err = tooLarge ? "the file is too large" : "the download was cut off"; break;
        case netcpp::ErrorKind::Timeout: err = "the site took too long to answer"; break;
        case netcpp::ErrorKind::Tls: err = std::string("a secure connection failed: ") + e.what(); break;
        default: err = "no internet connection (or the site is unreachable)"; break;
        }
        return false;
    }
    catch (const std::exception& e)
    {
        err = e.what();
        return false;
    }
}

// ------------------------------------------------------------------------------------- JSON -> docs
struct DocSet
{
    std::vector<HookDoc> hooks;
    std::vector<std::string> hookCats;
    std::vector<OpcodeRef> ops;
    std::vector<std::string> opCats;
    int version = 0;
    std::string built;
    bool fromCache = false;
};

std::vector<DocSection> Sections(const JVal& v)
{
    std::vector<DocSection> out;
    for (const JVal& s : v.arr()) out.push_back({ s["title"].str(), s["body"].str() });
    return out;
}

std::vector<DocLink> Links(const JVal& v)
{
    std::vector<DocLink> out;
    for (const JVal& s : v.arr()) out.push_back({ s["kind"].str(), s["id"].str(), s["title"].str() });
    return out;
}

std::vector<std::string> Categories(const JVal& v)
{
    std::vector<std::string> out;
    for (const JVal& c : v.arr()) out.push_back(c["name"].str());
    return out;
}

std::string FormFlags(const JVal& f)
{
    std::string out;
    auto part = [&](const char* key, const char* verb) {
        const std::string v = f[key].str();
        if (v.empty()) return;
        if (!out.empty()) out += "; ";
        out += std::string(verb) + " " + v;
    };
    part("tested", "reads");
    part("modified", "writes");
    part("set0", "clears");
    part("set1", "sets");
    part("undefined", "undefined");
    return out;
}

bool BuildSet(const JVal& hooks, const JVal& ops, DocSet& out)
{
    if (hooks["entries"].arr().empty() || ops["entries"].arr().empty()) return false;
    out.hookCats = Categories(hooks["categories"]);
    out.opCats = Categories(ops["categories"]);
    for (const JVal& e : hooks["entries"].arr())
    {
        HookDoc d;
        d.title = e["title"].str();
        d.category = e["category"].str();
        d.keywords = e["keywords"].str();
        d.syntax = e["syntax"].str();
        d.summary = e["summary"].str();
        d.details = e["details"].str();
        d.example = e["example"].str();
        d.notes = e["notes"].str();
        d.id = e["id"].str();
        d.sections = Sections(e["sections"]);
        d.see = Links(e["see"]);
        d.markdown = true;
        if (!d.title.empty()) out.hooks.push_back(std::move(d));
    }
    for (const JVal& e : ops["entries"].arr())
    {
        OpcodeRef o;
        o.mnemonic = e["mnemonic"].str();
        o.aliases = e["aliases"].str();
        // Zydis' spellings (jz for je, cmovnz ...) are search words too.
        for (const JVal& z : e["zydis"].arr())
        {
            const std::string w = z.str();
            if (w.empty() || w == o.mnemonic || (" " + o.aliases + " ").find(" " + w + " ") != std::string::npos) continue;
            if (o.mnemonic.find(w) != std::string::npos) continue;
            o.aliases += (o.aliases.empty() ? "" : " ") + w;
        }
        o.category = e["category"].str();
        o.encodings = e["encodings"].str();
        o.summary = e["summary"].str();
        o.details = e["details"].str();
        o.flags = e["flags"].str();
        o.example = e["example"].str();
        o.exampleBytes = e["exampleBytes"].str();
        o.exampleLayout = e["exampleLayout"].str();
        o.tip = e["tip"].str();
        o.pseudo = e["pseudo"].str();
        o.id = e["id"].str();
        o.sections = Sections(e["sections"]);
        o.see = Links(e["see"]);
        const JVal& fx = e["flagEffects"];
        o.flagsRead = fx["tested"].str();
        o.flagsWritten = fx["modified"].str();
        o.flagsCleared = fx["set0"].str();
        o.flagsSet = fx["set1"].str();
        o.flagsUndefined = fx["undefined"].str();
        for (const JVal& f : e["forms"].arr())
        {
            OpcodeForm form;
            form.operands = f["operands"].str();
            form.text = f["asm"].str();
            form.bytes = f["bytes"].str();
            form.layout = f["layout"].str();
            form.ext = f["ext"].str();
            if (form.ext.empty()) form.ext = f["isa"].str();
            form.length = f["length"].num();
            form.flags = FormFlags(f);
            o.forms.push_back(std::move(form));
        }
        o.markdown = true;
        if (!o.mnemonic.empty()) out.ops.push_back(std::move(o));
    }
    return !out.hooks.empty() && !out.ops.empty();
}

// Parses the three files; false when any is missing or malformed.
bool LoadSet(const std::string& manifest, const std::string& hooksText, const std::string& opsText, DocSet& out, std::string& err)
{
    JVal m, h, o;
    if (!ParseJson(manifest, m) || m.type != JVal::Obj) { err = "the manifest is damaged"; return false; }
    if (m["format"].num() > kFormat) { err = "these docs need a newer x90"; return false; }
    if (!ParseJson(hooksText, h) || !ParseJson(opsText, o)) { err = "a docs file is damaged"; return false; }
    if (!BuildSet(h, o, out)) { err = "a docs file is empty"; return false; }
    out.version = m["version"].num();
    out.built = m["built"].str();
    return true;
}

// ------------------------------------------------------------------------------------- shared state
std::mutex g_lock;
std::unique_ptr<DocSet> g_pending;     // ready to swap in on the UI thread
std::unique_ptr<DocSet> g_active;      // in use (owned here; HookDocs() points into it)
std::atomic<bool> g_busy{ false };
bool g_started = false;
OnlineDocs::State g_state = OnlineDocs::State::Idle;
std::string g_status = "Built-in docs";
int g_activeVersion = 0;

void SetStatus(OnlineDocs::State s, const std::string& text)
{
    std::lock_guard<std::mutex> l(g_lock);
    g_state = s;
    g_status = text;
}

void Worker(bool force)
{
    const std::wstring dir = CacheDir();
    std::string cm, ch, co, err;
    int cachedVersion = 0;
    bool haveCache = false;

    // 1. The copy from last time, straight away (only if nothing is in use yet).
    if (ReadFileAll(dir + L"\\manifest.json", cm) && ReadFileAll(dir + L"\\hooks.json", ch) && ReadFileAll(dir + L"\\opcodes.json", co))
    {
        auto set = std::make_unique<DocSet>();
        if (LoadSet(cm, ch, co, *set, err))
        {
            haveCache = true;
            cachedVersion = set->version;
            set->fromCache = true;
            std::lock_guard<std::mutex> l(g_lock);
            if (g_activeVersion != cachedVersion)
            {
                g_pending = std::move(set);
                g_state = OnlineDocs::State::Ready;
                g_status = "Full docs v" + std::to_string(cachedVersion) + " (saved copy), checking for updates...";
            }
        }
    }
    if (!haveCache) SetStatus(OnlineDocs::State::Working, "Downloading the full docs...");
    (void)force;

    // 2. The site: is there a newer version?
    std::string manifest;
    const std::wstring mpath = L"manifest.json?t=" + std::to_wstring(GetTickCount64());
    if (!HttpGet(mpath, manifest, err))
    {
        if (haveCache) SetStatus(OnlineDocs::State::Ready, "Full docs v" + std::to_string(cachedVersion) + " (saved copy; update check failed: " + err + ")");
        else SetStatus(OnlineDocs::State::Offline, "Built-in docs only: " + err + ". The full docs download when you're online.");
        g_busy = false;
        return;
    }
    JVal m;
    if (!ParseJson(manifest, m) || m.type != JVal::Obj)
    {
        SetStatus(haveCache ? OnlineDocs::State::Ready : OnlineDocs::State::Offline, "The docs site sent a damaged manifest.");
        g_busy = false;
        return;
    }
    const int remote = m["version"].num();
    if (m["format"].num() > kFormat)
    {
        SetStatus(haveCache ? OnlineDocs::State::Ready : OnlineDocs::State::Offline,
                  "Newer docs (v" + std::to_string(remote) + ") need a newer x90." +
                  (haveCache ? " Using the saved copy v" + std::to_string(cachedVersion) + "." : ""));
        g_busy = false;
        return;
    }
    if (haveCache && remote == cachedVersion)
    {
        SetStatus(OnlineDocs::State::Ready, "Full docs v" + std::to_string(remote) + " (up to date, built " + m["built"].str() + ")");
        g_busy = false;
        return;
    }

    // 3. Download, check, then keep.
    SetStatus(OnlineDocs::State::Working, haveCache ? "Downloading docs v" + std::to_string(remote) + "..." : "Downloading the full docs...");
    std::string files[2];
    for (int i = 0; i < 2; i++)
        if (!HttpGet(kFiles[i], files[i], err))
        {
            SetStatus(haveCache ? OnlineDocs::State::Ready : OnlineDocs::State::Offline, "Download failed: " + err + ".");
            g_busy = false;
            return;
        }
    auto set = std::make_unique<DocSet>();
    if (!LoadSet(manifest, files[0], files[1], *set, err))
    {
        SetStatus(haveCache ? OnlineDocs::State::Ready : OnlineDocs::State::Offline, "The downloaded docs were rejected: " + err + ".");
        g_busy = false;
        return;
    }
    WriteFileAtomic(dir + L"\\hooks.json", files[0]);
    WriteFileAtomic(dir + L"\\opcodes.json", files[1]);
    WriteFileAtomic(dir + L"\\manifest.json", manifest); // last: it marks the set as complete
    {
        std::lock_guard<std::mutex> l(g_lock);
        g_status = "Full docs v" + std::to_string(set->version) + " (downloaded, built " + set->built + ")";
        g_state = OnlineDocs::State::Ready;
        g_pending = std::move(set);
    }
    g_busy = false;
}
} // namespace

namespace OnlineDocs
{
void Start(bool force)
{
    if (g_started && !force) return;
    bool expected = false;
    if (!g_busy.compare_exchange_strong(expected, true)) return;
    g_started = true;
    std::thread(Worker, force).detach();
}

bool Poll()
{
    std::lock_guard<std::mutex> l(g_lock);
    if (!g_pending) return false;
    g_active = std::move(g_pending);
    g_activeVersion = g_active->version;
    g_onlineHookDocs = &g_active->hooks;
    g_onlineHookCategories = &g_active->hookCats;
    g_onlineOpcodes = &g_active->ops;
    g_onlineOpcodeCategories = &g_active->opCats;
    return true;
}

State GetState()
{
    std::lock_guard<std::mutex> l(g_lock);
    return g_state;
}

std::string Status()
{
    std::lock_guard<std::mutex> l(g_lock);
    return g_status;
}

int Version()
{
    std::lock_guard<std::mutex> l(g_lock);
    return g_activeVersion;
}

void OpenInBrowser(const std::string& route)
{
    const std::string r = route.empty() ? "" : "#/" + route;
    const int n = MultiByteToWideChar(CP_UTF8, 0, r.c_str(), (int)r.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, r.c_str(), (int)r.size(), w.data(), n);
    const std::wstring url = SiteW() + w;
    ShellExecuteW(nullptr, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}
}
