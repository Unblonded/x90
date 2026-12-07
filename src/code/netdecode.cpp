#include "code/netdecode.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <utility>

namespace netdecode
{
namespace
{
const size_t kMaxLines = 20000;

using Lines = std::vector<Line>;

// Builds lines span by span; neighbouring spans of one role merge.
struct Out
{
    Lines& lines;
    Line cur;
    size_t chars = 0;

    void Add(Role r, const std::string& t)
    {
        if (t.empty()) return;
        chars += t.size();
        if (!cur.spans.empty() && cur.spans.back().role == r) cur.spans.back().text += t;
        else cur.spans.push_back({ r, t });
    }
    void End()
    {
        lines.push_back(std::move(cur));
        cur = Line();
    }
    void Flush()
    {
        if (!cur.spans.empty()) End();
    }
    void Blank()
    {
        Flush();
        if (!lines.empty() && !lines.back().spans.empty()) End();
    }
    bool Full() const { return lines.size() >= kMaxLines; }
};

std::string Lower(std::string s)
{
    for (char& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

std::string Trim(const std::string& s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r')) b--;
    return s.substr(a, b - a);
}

std::string Pad(const std::string& s, size_t w)
{
    const size_t n = CodePoints(s);
    return n >= w ? s : s + std::string(w - n, ' ');
}

std::string SizeText(size_t n)
{
    char b[32];
    if (n < 10000) snprintf(b, sizeof(b), "%zu B", n);
    else if (n < 10000000) snprintf(b, sizeof(b), "%.1f KB", n / 1024.0);
    else snprintf(b, sizeof(b), "%.1f MB", n / 1048576.0);
    return b;
}

// Length of the valid UTF-8 sequence at p (n bytes left), 0 if there is none.
size_t Utf8Len(const unsigned char* p, size_t n)
{
    const unsigned c = p[0];
    if (c < 0x80) return 1;
    const size_t k = (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 0;
    if (!k || k > n || (k == 2 && c < 0xC2)) return 0;
    for (size_t i = 1; i < k; i++)
        if ((p[i] & 0xC0) != 0x80) return 0;
    return k;
}

// Length of the printable character at s[i] (a UTF-8 sequence counts as one), 0 if it is not one.
size_t PrintableAt(const std::string& s, size_t i)
{
    const unsigned char c = (unsigned char)s[i];
    if (c < 0x80) return (c >= 32 && c < 127) ? 1 : 0;
    return Utf8Len((const unsigned char*)s.data() + i, s.size() - i);
}

// `s` with every control byte and broken UTF-8 byte turned into '.', tabs into spaces.
std::string Clean(const std::string& s)
{
    std::string o;
    o.reserve(s.size());
    for (size_t i = 0; i < s.size();)
    {
        if (s[i] == '\t')
        {
            o += "  ";
            i++;
            continue;
        }
        const size_t k = PrintableAt(s, i);
        if (k)
        {
            o.append(s, i, k);
            i += k;
        }
        else
        {
            o += '.';
            i++;
        }
    }
    return o;
}

// Share of `s` that reads as text (printable, UTF-8, tab, CR, LF).
double TextRatio(const std::string& s)
{
    if (s.empty()) return 0;
    size_t good = 0;
    for (size_t i = 0; i < s.size();)
    {
        const char c = s[i];
        if (c == '\r' || c == '\n' || c == '\t')
        {
            good++;
            i++;
            continue;
        }
        const size_t k = PrintableAt(s, i);
        if (k)
        {
            good += k;
            i += k;
        }
        else i++;
    }
    return (double)good / s.size();
}

std::string UrlDecode(const std::string& s)
{
    std::string o;
    for (size_t i = 0; i < s.size(); i++)
    {
        if (s[i] == '+') o += ' ';
        else if (s[i] == '%' && i + 2 < s.size() && isxdigit((unsigned char)s[i + 1]) && isxdigit((unsigned char)s[i + 2]))
        {
            o += (char)strtol(s.substr(i + 1, 2).c_str(), nullptr, 16);
            i += 2;
        }
        else o += s[i];
    }
    return Clean(o);
}

bool IsSpace(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

// ---- JSON: pretty (one value per line, indented) or compact (one line). Works on cut-off input.
bool Json(const std::string& s, Lines& lines, bool compact, size_t maxChars = (size_t)-1)
{
    Lines tmp;
    Out o{ tmp };
    const size_t n = s.size();
    size_t i = 0;
    while (i < n && IsSpace(s[i])) i++;
    if (i >= n || (s[i] != '{' && s[i] != '[')) return false;
    int depth = 0, values = 0;
    auto nl = [&](int d) {
        if (compact) return;
        o.End();
        o.cur.indent = d * 2 + 2;
        if (d) o.Add(Role::Plain, std::string((size_t)d * 2, ' '));
    };
    while (i < n)
    {
        if (o.Full() || o.chars > maxChars) break;
        const char c = s[i];
        if (IsSpace(c))
        {
            i++;
            continue;
        }
        if (depth == 0 && values)
        {
            // Another value after the first one closed: newline-separated JSON.
            if (c != '{' && c != '[') return false;
            if (compact) o.Add(Role::Dim, "  ");
            else
            {
                o.End();
                o.End();
            }
        }
        if (c == '{' || c == '[')
        {
            const char close = c == '{' ? '}' : ']';
            size_t j = i + 1;
            while (j < n && IsSpace(s[j])) j++;
            if (depth == 0) values++;
            if (j < n && s[j] == close)
            {
                o.Add(Role::Punct, std::string{ c, close });
                i = j + 1;
                continue;
            }
            o.Add(Role::Punct, std::string(1, c));
            depth++;
            nl(depth);
            i++;
            continue;
        }
        if (c == '}' || c == ']')
        {
            if (--depth < 0) return false;
            nl(depth);
            o.Add(Role::Punct, std::string(1, c));
            i++;
            continue;
        }
        if (depth == 0) return false;
        if (c == ',')
        {
            o.Add(Role::Punct, compact ? ", " : ",");
            i++;
            nl(depth);
            continue;
        }
        if (c == ':')
        {
            o.Add(Role::Punct, ": ");
            i++;
            continue;
        }
        if (c == '"')
        {
            size_t j = i + 1;
            while (j < n && s[j] != '"')
            {
                if (s[j] == '\\') j++;
                j++;
            }
            j = std::min(j + 1, n);
            size_t k = j;
            while (k < n && IsSpace(s[k])) k++;
            o.Add(k < n && s[k] == ':' ? Role::Key : Role::Str, Clean(s.substr(i, j - i)));
            i = j;
            continue;
        }
        if (c == '-' || isdigit((unsigned char)c))
        {
            size_t j = i;
            while (j < n && s[j] && strchr("0123456789+-.eE", s[j])) j++;
            o.Add(Role::Num, s.substr(i, j - i));
            i = j;
            continue;
        }
        if (c == 't' || c == 'f' || c == 'n')
        {
            const char* w = c == 't' ? "true" : c == 'f' ? "false" : "null";
            const size_t m = std::min(strlen(w), n - i);
            if (s.compare(i, m, w, m) != 0) return false;
            o.Add(Role::Kw, s.substr(i, m));
            i += m;
            continue;
        }
        return false;
    }
    if (o.chars > maxChars) o.Add(Role::Dim, " ...");
    o.Flush();
    lines.insert(lines.end(), std::make_move_iterator(tmp.begin()), std::make_move_iterator(tmp.end()));
    return true;
}

// ---- markup: tags, attribute names and values coloured; the text between left as it is.
void MarkupLine(Out& o, const std::string& line)
{
    size_t i = 0;
    const size_t n = line.size();
    while (i < n)
    {
        if (line[i] != '<')
        {
            const size_t j = line.find('<', i);
            o.Add(Role::Plain, line.substr(i, (j == std::string::npos ? n : j) - i));
            i = j == std::string::npos ? n : j;
            continue;
        }
        // <tag attr="v" ...>
        size_t j = i + 1;
        o.Add(Role::Punct, "<");
        if (j < n && (line[j] == '/' || line[j] == '!' || line[j] == '?')) o.Add(Role::Punct, std::string(1, line[j++]));
        size_t k = j;
        while (k < n && !IsSpace(line[k]) && line[k] != '>' && line[k] != '/') k++;
        o.Add(Role::Key, line.substr(j, k - j));
        i = k;
        while (i < n && line[i] != '>')
        {
            const char c = line[i];
            if (c == '"' || c == '\'')
            {
                size_t e = line.find(c, i + 1);
                e = e == std::string::npos ? n : e + 1;
                o.Add(Role::Str, line.substr(i, e - i));
                i = e;
            }
            else if (c == '=' || c == '/')
            {
                o.Add(Role::Punct, std::string(1, c));
                i++;
            }
            else
            {
                size_t e = i;
                while (e < n && line[e] != '=' && line[e] != '>' && line[e] != '"' && line[e] != '\'' && line[e] != '/') e++;
                if (e == i) e++;
                o.Add(Role::Accent, line.substr(i, e - i));
                i = e;
            }
        }
        if (i < n)
        {
            o.Add(Role::Punct, ">");
            i++;
        }
    }
}

// Markup on long lines (minified): re-lay it out a tag per line, indented by nesting; an element
// holding only short text stays on one line. Returns the new text.
std::string Reflow(const std::string& s)
{
    struct Tok
    {
        bool tag;
        std::string t;
    };
    std::vector<Tok> toks;
    for (size_t i = 0; i < s.size();)
    {
        if (s[i] == '<')
        {
            size_t e = s.find('>', i);
            e = e == std::string::npos ? s.size() : e + 1;
            toks.push_back({ true, s.substr(i, e - i) });
            i = e;
            // Script and style bodies are kept as they are, up to their closing tag.
            const std::string name = Lower(toks.back().t.substr(1, 6));
            if (name.compare(0, 6, "script") == 0 || name.compare(0, 5, "style") == 0)
            {
                const size_t c = Lower(s).find(name.compare(0, 6, "script") == 0 ? "</script" : "</style", i);
                const size_t end = c == std::string::npos ? s.size() : c;
                if (end > i) toks.push_back({ false, s.substr(i, end - i) });
                i = end;
            }
        }
        else
        {
            size_t e = s.find('<', i);
            if (e == std::string::npos) e = s.size();
            const std::string t = Trim(s.substr(i, e - i));
            std::string flat;
            for (char c : t) flat += (c == '\r' || c == '\n') ? ' ' : c;
            if (!Trim(flat).empty()) toks.push_back({ false, Trim(flat) });
            i = e;
        }
    }
    static const char* voids[] = { "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr" };
    auto nameOf = [](const std::string& tag) {
        size_t a = 1;
        if (a < tag.size() && tag[a] == '/') a++;
        size_t b = a;
        while (b < tag.size() && (isalnum((unsigned char)tag[b]) || tag[b] == '-' || tag[b] == ':')) b++;
        return Lower(tag.substr(a, b - a));
    };
    auto opens = [&](const std::string& tag) {
        if (tag.size() < 3 || tag[1] == '/' || tag[1] == '!' || tag[1] == '?' || tag[tag.size() - 2] == '/') return false;
        const std::string n = nameOf(tag);
        for (const char* v : voids)
            if (n == v) return false;
        return true;
    };
    std::string out;
    int depth = 0;
    auto line = [&](const std::string& t) {
        out.append((size_t)std::max(0, depth) * 2, ' ');
        out += t;
        out += '\n';
    };
    for (size_t i = 0; i < toks.size(); i++)
    {
        const Tok& k = toks[i];
        if (!k.tag)
        {
            line(k.t);
            continue;
        }
        if (k.t.size() > 1 && k.t[1] == '/')
        {
            depth--;
            line(k.t);
            continue;
        }
        // <a>short text</a> on one line.
        if (opens(k.t) && i + 2 < toks.size() && !toks[i + 1].tag && toks[i + 1].t.size() <= 80 && toks[i + 2].tag &&
            toks[i + 2].t.size() > 1 && toks[i + 2].t[1] == '/' && nameOf(toks[i + 2].t) == nameOf(k.t))
        {
            line(k.t + toks[i + 1].t + toks[i + 2].t);
            i += 2;
            continue;
        }
        line(k.t);
        if (opens(k.t)) depth++;
    }
    return out;
}

// ---- text: its own lines; control bytes shown as dim dots.
void Text(Out& o, const std::string& src)
{
    const bool markup = [&] {
        size_t i = 0;
        while (i < src.size() && IsSpace(src[i])) i++;
        return i < src.size() && src[i] == '<';
    }();
    bool longLines = false;
    for (size_t at = 0, e; markup && at < src.size() && !longLines; at = e + 1)
    {
        e = src.find('\n', at);
        if (e == std::string::npos) e = src.size();
        longLines = e - at > 160;
    }
    const std::string s = longLines ? Reflow(src) : src;
    size_t at = 0;
    while (at <= s.size() && !o.Full())
    {
        size_t e = s.find('\n', at);
        if (e == std::string::npos) e = s.size();
        std::string line = s.substr(at, e - at);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (at == s.size() && line.empty()) break;
        size_t lead = 0;
        while (lead < line.size() && line[lead] == ' ') lead++;
        o.cur.indent = (int)std::min<size_t>(lead + 2, 40);
        if (markup) MarkupLine(o, Clean(line));
        else
            for (size_t i = 0; i < line.size();)
            {
                if (line[i] == '\t')
                {
                    o.Add(Role::Plain, "  ");
                    i++;
                    continue;
                }
                const size_t k = PrintableAt(line, i);
                if (k)
                {
                    o.Add(Role::Plain, line.substr(i, k));
                    i += k;
                }
                else
                {
                    o.Add(Role::Dim, ".");
                    i++;
                }
            }
        o.End();
        at = e + 1;
    }
}

// ---- binary: runs of text (4+ characters) as quoted strings, the bytes between them as hex.
void Binary(Out& o, const std::string& s)
{
    const size_t n = s.size();
    const int ow = n > 0xFFFF ? 8 : 4;
    auto runAt = [&](size_t i) {
        size_t j = i, chars = 0;
        while (j < n)
        {
            const size_t k = PrintableAt(s, j);
            if (!k) break;
            j += k;
            chars++;
        }
        return chars >= 4 ? j : i;
    };
    static const char* hx = "0123456789ABCDEF";
    size_t i = 0;
    while (i < n && !o.Full())
    {
        char off[16];
        snprintf(off, sizeof(off), "%0*zX  ", ow, i);
        o.cur.indent = ow + 3;
        o.Add(Role::Dim, off);
        const size_t r = runAt(i);
        if (r > i)
        {
            o.Add(Role::Punct, "\"");
            o.Add(Role::Str, s.substr(i, r - i));
            o.Add(Role::Punct, "\"");
            o.End();
            i = r;
            continue;
        }
        size_t k = i;
        while (k < n && k - i < 16 && (k == i || runAt(k) == k))
        {
            const unsigned char c = (unsigned char)s[k];
            if (k > i) o.Add(Role::Hex, " ");
            o.Add(c ? Role::Hex : Role::Dim, std::string{ hx[c >> 4], hx[c & 15] });
            k++;
        }
        // Hex and zero bytes alternate roles; keep the line's spans few by merging the spaces in.
        o.End();
        i = k;
    }
}

// ---- HTTP
struct Http
{
    bool request = false;
    std::string method, target, version, code, reason;
    std::vector<std::pair<std::string, std::string>> headers;
    bool headersDone = false;
    std::string body;

    std::string Header(const char* name) const
    {
        for (auto& h : headers)
            if (Lower(h.first) == name) return h.second;
        return {};
    }
};

bool ParseHttp(const std::string& d, Http& h)
{
    static const char* methods[] = { "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE " };
    bool req = false;
    for (const char* m : methods)
        if (d.compare(0, strlen(m), m) == 0) req = true;
    if (!req && d.compare(0, 7, "HTTP/1.") != 0) return false;
    size_t at = d.find('\n');
    const std::string first = Trim(d.substr(0, at));
    const size_t a = first.find(' ');
    const size_t b = a == std::string::npos ? std::string::npos : first.find(' ', a + 1);
    if (a == std::string::npos) return false;
    h.request = req;
    if (req)
    {
        h.method = first.substr(0, a);
        h.target = first.substr(a + 1, b == std::string::npos ? std::string::npos : b - a - 1);
        if (b != std::string::npos) h.version = first.substr(b + 1);
        if (!h.version.empty() && h.version.compare(0, 5, "HTTP/") != 0) return false;
    }
    else
    {
        h.version = first.substr(0, a);
        h.code = first.substr(a + 1, b == std::string::npos ? std::string::npos : b - a - 1);
        if (b != std::string::npos) h.reason = first.substr(b + 1);
        if (h.code.size() != 3 || !isdigit((unsigned char)h.code[0])) return false;
    }
    while (at != std::string::npos)
    {
        const size_t s = at + 1;
        at = d.find('\n', s);
        std::string line = d.substr(s, at == std::string::npos ? std::string::npos : at - s);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty())
        {
            if (at == std::string::npos) break; // cut off right after a header
            h.headersDone = true;
            h.body = d.substr(at + 1);
            break;
        }
        const size_t c = line.find(':');
        if (c == std::string::npos) h.headers.push_back({ Clean(line), "" });
        else h.headers.push_back({ Clean(line.substr(0, c)), Clean(Trim(line.substr(c + 1))) });
    }
    return true;
}

// Chunked transfer encoding undone, as far as the bytes go.
std::string Dechunk(const std::string& b)
{
    std::string o;
    size_t at = 0;
    while (at < b.size())
    {
        const size_t e = b.find('\n', at);
        if (e == std::string::npos) break;
        const size_t len = strtoul(b.substr(at, e - at).c_str(), nullptr, 16);
        if (!len) break;
        o += b.substr(e + 1, len);
        at = e + 1 + len;
        while (at < b.size() && (b[at] == '\r' || b[at] == '\n')) at++;
    }
    return o;
}

Role StatusRole(const std::string& code)
{
    switch (code.empty() ? '0' : code[0])
    {
    case '2': return Role::Ok;
    case '3': return Role::Redirect;
    case '4': return Role::Warn;
    case '5': return Role::Bad;
    default: return Role::Dim;
    }
}

void Target(Out& o, const std::string& target)
{
    const size_t q = target.find('?');
    o.Add(Role::Path, Clean(target.substr(0, q)));
    if (q == std::string::npos) return;
    o.Add(Role::Punct, "?");
    size_t at = q + 1;
    while (at <= target.size())
    {
        size_t e = target.find('&', at);
        if (e == std::string::npos) e = target.size();
        const std::string kv = target.substr(at, e - at);
        const size_t eq = kv.find('=');
        o.Add(Role::Key, Clean(kv.substr(0, eq)));
        if (eq != std::string::npos)
        {
            o.Add(Role::Punct, "=");
            o.Add(Role::Str, Clean(kv.substr(eq + 1)));
        }
        if (e < target.size()) o.Add(Role::Punct, "&");
        at = e + 1;
    }
}

// key = value lines of a query string or form body, decoded.
void Pairs(Out& o, const std::string& s)
{
    std::vector<std::pair<std::string, std::string>> kv;
    size_t at = 0, w = 0;
    while (at <= s.size())
    {
        size_t e = s.find('&', at);
        if (e == std::string::npos) e = s.size();
        const std::string p = s.substr(at, e - at);
        if (!p.empty())
        {
            const size_t eq = p.find('=');
            kv.push_back({ UrlDecode(p.substr(0, eq)), eq == std::string::npos ? "" : UrlDecode(p.substr(eq + 1)) });
            w = std::max(w, CodePoints(kv.back().first));
        }
        at = e + 1;
    }
    w = std::min<size_t>(w, 24);
    for (auto& p : kv)
    {
        o.cur.indent = (int)w + 3;
        o.Add(Role::Key, Pad(p.first, w));
        o.Add(Role::Punct, " = ");
        o.Add(Role::Str, p.second);
        o.End();
    }
}

void Body(Out& o, const std::string& b, const std::string& ctype)
{
    const std::string ct = Lower(ctype);
    if (b.empty())
    {
        o.Add(Role::Dim, "(no body in this packet)");
        o.End();
        return;
    }
    if (ct.find("x-www-form-urlencoded") != std::string::npos)
    {
        Pairs(o, b);
        return;
    }
    o.Flush();
    if ((ct.find("json") != std::string::npos || ct.empty() || ct.find("text") != std::string::npos) && Json(b, o.lines, false)) return;
    if (TextRatio(b) >= 0.9) Text(o, b);
    else Binary(o, b);
}

void HttpLines(Out& o, const Http& h)
{
    // Request / status line, then headers, query and body as sections.
    if (h.request)
    {
        o.Add(Role::Method, h.method);
        o.Add(Role::Plain, " ");
        Target(o, h.target);
        if (!h.version.empty()) o.Add(Role::Dim, "  " + h.version);
    }
    else
    {
        o.Add(Role::Dim, h.version + "  ");
        o.Add(StatusRole(h.code), h.code + (h.reason.empty() ? "" : " " + Clean(h.reason)));
    }
    o.End();

    if (!h.headers.empty())
    {
        o.Blank();
        o.Add(Role::Heading, "HEADERS");
        o.Add(Role::Dim, "  " + std::to_string(h.headers.size()));
        o.End();
        size_t w = 0;
        for (auto& kv : h.headers) w = std::max(w, CodePoints(kv.first));
        w = std::min<size_t>(w, 26);
        for (auto& kv : h.headers)
        {
            o.cur.indent = (int)w + 2;
            o.Add(Role::Key, Pad(kv.first, w));
            o.Add(Role::Plain, "  ");
            o.Add(Role::Plain, kv.second);
            o.End();
        }
    }
    const size_t q = h.target.find('?');
    if (h.request && q != std::string::npos && q + 1 < h.target.size())
    {
        o.Blank();
        o.Add(Role::Heading, "QUERY");
        o.End();
        Pairs(o, h.target.substr(q + 1));
    }
    if (!h.headersDone)
    {
        o.Blank();
        o.Add(Role::Dim, "(headers continue in the next packet)");
        o.End();
        return;
    }
    if (h.body.empty() && h.request) return;

    std::string body = h.body;
    const bool chunked = Lower(h.Header("transfer-encoding")).find("chunked") != std::string::npos;
    if (chunked) body = Dechunk(body);
    const std::string ctype = h.Header("content-type"), enc = Lower(h.Header("content-encoding"));
    o.Blank();
    o.Add(Role::Heading, "BODY");
    std::string sub = "  " + SizeText(body.size());
    if (!ctype.empty()) sub += "  \xC2\xB7  " + ctype.substr(0, ctype.find(';'));
    if (chunked) sub += "  \xC2\xB7  chunked";
    o.Add(Role::Dim, sub);
    o.End();
    if (!enc.empty() && enc != "identity")
    {
        o.Add(Role::Warn, "Compressed (" + enc + "): shown as the bytes on the wire.");
        o.End();
        if (!body.empty()) Binary(o, body);
        return;
    }
    Body(o, body, ctype);
}

// ---- WebSocket frames
struct WsFrame
{
    int op;
    bool fin, masked;
    size_t hdr, len, have;
    uint8_t key[4];
};

std::string WsPayload(const std::string& d, size_t at, const WsFrame& f)
{
    std::string s = d.substr(at + f.hdr, f.have);
    if (f.masked)
        for (size_t i = 0; i < s.size(); i++) s[i] ^= f.key[i & 3];
    return s;
}

bool ParseWs(const std::string& d, std::vector<WsFrame>& fs)
{
    const unsigned char* p = (const unsigned char*)d.data();
    const size_t n = d.size();
    size_t at = 0;
    while (at < n)
    {
        if (n - at < 2) return false;
        WsFrame f{};
        const unsigned b0 = p[at], b1 = p[at + 1];
        if (b0 & 0x70) return false; // reserved bits (also set by compression, which we can't read)
        f.op = b0 & 15;
        f.fin = (b0 & 0x80) != 0;
        if (!(f.op <= 2 || (f.op >= 8 && f.op <= 10))) return false;
        f.masked = (b1 & 0x80) != 0;
        uint64_t len = b1 & 127;
        f.hdr = 2;
        if (len == 126)
        {
            if (n - at < 4) return false;
            len = (p[at + 2] << 8) | p[at + 3];
            f.hdr = 4;
            if (len < 126) return false;
        }
        else if (len == 127)
        {
            if (n - at < 10) return false;
            len = 0;
            for (int i = 0; i < 8; i++) len = (len << 8) | p[at + 2 + i];
            f.hdr = 10;
            if (len < 65536 || len > (1ull << 31)) return false;
        }
        if (f.op >= 8 && (len > 125 || !f.fin)) return false;
        if (f.masked)
        {
            if (n - at < f.hdr + 4) return false;
            memcpy(f.key, p + at + f.hdr, 4);
            f.hdr += 4;
        }
        f.len = (size_t)len;
        f.have = std::min<size_t>(f.len, n - at - f.hdr);
        fs.push_back(f);
        if (f.have < f.len)
        {
            // The frame goes on past this packet: believe it only for a text frame that reads as text.
            if (f.op != 1 || f.have < 8 || TextRatio(WsPayload(d, at, f)) < 0.85) return false;
            break;
        }
        at += f.hdr + f.len;
    }
    return !fs.empty() && (fs.size() > 1 || fs[0].len > 0 || fs[0].op >= 8);
}

const char* WsOp(int op)
{
    switch (op)
    {
    case 0: return "continuation";
    case 1: return "text";
    case 2: return "binary";
    case 8: return "close";
    case 9: return "ping";
    case 10: return "pong";
    default: return "?";
    }
}

bool Ws(const std::string& d, Out& o)
{
    std::vector<WsFrame> fs;
    if (!ParseWs(d, fs)) return false;
    size_t at = 0;
    for (auto& f : fs)
    {
        if (o.Full()) break;
        const std::string pl = WsPayload(d, at, f);
        o.Blank();
        o.Add(Role::Heading, "WEBSOCKET");
        std::string sub = std::string("  ") + WsOp(f.op) + "  \xC2\xB7  " + SizeText(f.len);
        if (f.masked) sub += "  \xC2\xB7  masked";
        if (!f.fin) sub += "  \xC2\xB7  continues";
        if (f.have < f.len) sub += "  \xC2\xB7  " + SizeText(f.have) + " in this packet";
        o.Add(Role::Dim, sub);
        o.End();
        if (f.op == 8)
        {
            if (pl.size() >= 2)
            {
                o.Add(Role::Key, "Code  ");
                o.Add(Role::Num, std::to_string(((unsigned char)pl[0] << 8) | (unsigned char)pl[1]));
                if (pl.size() > 2)
                {
                    o.Add(Role::Plain, "  ");
                    o.Add(Role::Str, Clean(pl.substr(2)));
                }
                o.End();
            }
        }
        else if (!pl.empty())
        {
            o.Flush();
            if (!Json(pl, o.lines, false))
            {
                if (TextRatio(pl) >= 0.9) Text(o, pl);
                else Binary(o, pl);
            }
        }
        at += f.hdr + f.len;
    }
    return true;
}

// ---- bounded big-endian reader
struct Rd
{
    const unsigned char* p;
    size_t n, at = 0;
    bool ok = true;
    unsigned U8()
    {
        if (at + 1 > n) return ok = false, 0;
        return p[at++];
    }
    unsigned U16()
    {
        if (at + 2 > n) return ok = false, 0;
        at += 2;
        return (p[at - 2] << 8) | p[at - 1];
    }
    unsigned U24()
    {
        const unsigned a = U8();
        return (a << 16) | U16();
    }
    uint32_t U32()
    {
        const uint32_t a = U16();
        return (a << 16) | U16();
    }
    void Skip(size_t k)
    {
        if (at + k > n) ok = false, at = n;
        else at += k;
    }
};

// ---- TLS records on the wire (encrypted traffic, not the plaintext from the program's TLS calls)
const char* TlsVersion(unsigned v)
{
    switch (v)
    {
    case 0x0300: return "SSL 3.0";
    case 0x0301: return "TLS 1.0";
    case 0x0302: return "TLS 1.1";
    case 0x0303: return "TLS 1.2";
    case 0x0304: return "TLS 1.3";
    default: return "TLS ?";
    }
}

const char* HandshakeName(unsigned t)
{
    switch (t)
    {
    case 1: return "ClientHello";
    case 2: return "ServerHello";
    case 4: return "NewSessionTicket";
    case 8: return "EncryptedExtensions";
    case 11: return "Certificate";
    case 12: return "ServerKeyExchange";
    case 13: return "CertificateRequest";
    case 14: return "ServerHelloDone";
    case 15: return "CertificateVerify";
    case 16: return "ClientKeyExchange";
    case 20: return "Finished";
    default: return "Handshake";
    }
}

struct Hello
{
    std::string name, sni, alpn, version;
};

// The interesting bits of a ClientHello / ServerHello (body = the handshake message).
Hello ParseHello(const std::string& body)
{
    Hello h;
    Rd r{ (const unsigned char*)body.data(), body.size() };
    const unsigned type = r.U8();
    r.U24();
    h.name = HandshakeName(type);
    if (type != 1 && type != 2) return h;
    unsigned ver = r.U16();
    r.Skip(32);
    r.Skip(r.U8());
    if (type == 1)
    {
        r.Skip(r.U16());
        r.Skip(r.U8());
    }
    else
    {
        r.U16();
        r.U8();
    }
    if (!r.ok) return h;
    const size_t extLen = r.U16();
    const size_t extEnd = std::min(r.n, r.at + extLen);
    while (r.ok && r.at + 4 <= extEnd)
    {
        const unsigned et = r.U16(), el = r.U16();
        Rd e{ r.p + r.at, std::min<size_t>(el, extEnd - r.at) };
        r.Skip(el);
        if (et == 0 && type == 1)
        {
            e.U16();
            if (e.U8() == 0)
            {
                const unsigned l = e.U16();
                if (e.ok && e.at + l <= e.n) h.sni = Clean(std::string((const char*)e.p + e.at, l));
            }
        }
        else if (et == 16)
        {
            const size_t end = std::min<size_t>(e.n, 2 + (size_t)e.U16());
            while (e.ok && e.at < end)
            {
                const unsigned l = e.U8();
                if (e.at + l > e.n) break;
                if (!h.alpn.empty()) h.alpn += ", ";
                h.alpn += Clean(std::string((const char*)e.p + e.at, l));
                e.Skip(l);
            }
        }
        else if (et == 43)
        {
            // supported_versions: the client lists them, the server picks one.
            if (type == 2) ver = e.U16();
            else
            {
                const unsigned l = e.U8();
                unsigned best = 0;
                for (unsigned i = 0; i + 2 <= l && e.ok; i += 2)
                {
                    const unsigned v = e.U16();
                    if ((v & 0x0F0F) == 0x0A0A) continue; // GREASE
                    best = std::max(best, v);
                }
                if (best) ver = best;
            }
        }
    }
    h.version = TlsVersion(ver);
    return h;
}

bool TlsRecordAt(const std::string& d, size_t at)
{
    if (d.size() - at < 5) return false;
    const unsigned char t = (unsigned char)d[at];
    return t >= 20 && t <= 23 && d[at + 1] == 3 && (unsigned char)d[at + 2] <= 4;
}

const char* RecordName(unsigned t)
{
    switch (t)
    {
    case 20: return "ChangeCipherSpec";
    case 21: return "Alert";
    case 22: return "Handshake";
    default: return "Application data";
    }
}

bool Tls(const std::string& d, Out& o)
{
    if (!TlsRecordAt(d, 0)) return false;
    size_t at = 0;
    bool noted = false;
    while (at < d.size() && TlsRecordAt(d, at) && !o.Full())
    {
        const unsigned t = (unsigned char)d[at];
        const size_t len = ((unsigned char)d[at + 3] << 8) | (unsigned char)d[at + 4];
        const std::string body = d.substr(at + 5, len);
        o.Blank();
        o.Add(Role::Heading, "TLS");
        o.Add(Role::Dim, std::string("  ") + RecordName(t) + "  \xC2\xB7  " + SizeText(len));
        if (body.size() < len) o.Add(Role::Dim, body.empty() ? "  \xC2\xB7  header only, the record follows in the next packet"
                                                              : "  \xC2\xB7  " + SizeText(body.size()) + " in this packet");
        o.End();
        auto field = [&](const char* k, Role r, const std::string& v) {
            o.cur.indent = 14;
            o.Add(Role::Key, Pad(k, 12));
            o.Add(r, v);
            o.End();
        };
        if (t == 22 && body.size() >= 4)
        {
            const unsigned ht = (unsigned char)body[0];
            const Hello h = ParseHello(body);
            if (ht > 20 || ht == 0) field("Message", Role::Dim, "encrypted");
            else
            {
                field("Message", Role::Accent, h.name);
                if (!h.version.empty()) field("Version", Role::Plain, h.version);
                if (!h.sni.empty()) field("Server name", Role::Str, h.sni);
                if (!h.alpn.empty()) field("Protocols", Role::Plain, h.alpn);
            }
        }
        else if (t == 21 && len == 2)
            field("Alert", (unsigned char)body[0] == 2 ? Role::Bad : Role::Warn,
                  std::string((unsigned char)body[0] == 2 ? "fatal " : "warning ") + std::to_string((unsigned char)body[1]));
        else if (t == 23 && !noted)
        {
            o.Add(Role::Dim, "Encrypted. Its plaintext shows on the program's TLS calls when it uses Windows' own TLS (Schannel).");
            o.End();
            noted = true;
        }
        at += 5 + len;
    }
    return true;
}

// ---- DNS
std::string DnsName(Rd r, size_t at, int depth = 0)
{
    std::string name;
    r.at = at;
    for (int guard = 0; guard < 64 && r.ok; guard++)
    {
        const unsigned l = r.U8();
        if (!l) break;
        if ((l & 0xC0) == 0xC0)
        {
            const unsigned ptr = ((l & 0x3F) << 8) | r.U8();
            if (depth > 8 || ptr >= r.n) break;
            const std::string rest = DnsName(r, ptr, depth + 1);
            if (!name.empty() && !rest.empty()) name += '.';
            return name + rest;
        }
        if (r.at + l > r.n) break;
        if (!name.empty()) name += '.';
        name += Clean(std::string((const char*)r.p + r.at, l));
        r.at += l;
    }
    return name;
}

size_t DnsSkipName(Rd& r)
{
    for (int guard = 0; guard < 128 && r.ok; guard++)
    {
        const unsigned l = r.U8();
        if (!l) break;
        if ((l & 0xC0) == 0xC0)
        {
            r.U8();
            break;
        }
        r.Skip(l);
    }
    return r.at;
}

const char* DnsType(unsigned t)
{
    switch (t)
    {
    case 1: return "A";
    case 2: return "NS";
    case 5: return "CNAME";
    case 6: return "SOA";
    case 12: return "PTR";
    case 15: return "MX";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    case 65: return "HTTPS";
    case 255: return "ANY";
    default: return nullptr;
    }
}

std::string DnsTypeText(unsigned t)
{
    const char* n = DnsType(t);
    return n ? n : "TYPE" + std::to_string(t);
}

struct DnsMsg
{
    unsigned id = 0, flags = 0;
    std::vector<std::pair<std::string, unsigned>> questions;
    struct Answer
    {
        std::string name, type, value;
        uint32_t ttl;
    };
    std::vector<Answer> answers;
};

bool ParseDns(const std::string& d, DnsMsg& m)
{
    Rd r{ (const unsigned char*)d.data(), d.size() };
    m.id = r.U16();
    m.flags = r.U16();
    const unsigned qd = r.U16(), an = r.U16(), ns = r.U16(), ar = r.U16();
    if (!r.ok || ((m.flags >> 11) & 15) != 0 || qd == 0 || qd > 8 || an > 200 || ns > 200 || ar > 200) return false;
    for (unsigned i = 0; i < qd && r.ok; i++)
    {
        const size_t at = r.at;
        DnsSkipName(r);
        const unsigned t = r.U16();
        r.U16();
        if (r.ok) m.questions.push_back({ DnsName(r, at), t });
    }
    if (!r.ok) return false;
    for (unsigned i = 0; i < an + ns + ar && r.ok; i++)
    {
        const size_t at = r.at;
        DnsSkipName(r);
        const unsigned t = r.U16();
        r.U16();
        const uint32_t ttl = r.U32();
        const unsigned len = r.U16();
        if (!r.ok || r.at + len > r.n) break;
        const unsigned char* v = r.p + r.at;
        std::string val;
        char buf[64];
        if (t == 1 && len == 4) snprintf(buf, sizeof(buf), "%u.%u.%u.%u", v[0], v[1], v[2], v[3]), val = buf;
        else if (t == 28 && len == 16)
        {
            for (int k = 0; k < 8; k++)
            {
                snprintf(buf, sizeof(buf), "%s%x", k ? ":" : "", (v[k * 2] << 8) | v[k * 2 + 1]);
                val += buf;
            }
        }
        else if (t == 5 || t == 2 || t == 12) val = DnsName(r, r.at);
        else if (t == 15 && len > 2) val = std::to_string((v[0] << 8) | v[1]) + " " + DnsName(r, r.at + 2);
        else if (t == 16)
        {
            for (size_t k = 0; k < len;)
            {
                const size_t l = v[k];
                if (!val.empty()) val += ' ';
                val += "\"" + Clean(std::string((const char*)v + k + 1, std::min<size_t>(l, len - k - 1))) + "\"";
                k += 1 + l;
            }
        }
        else val = std::to_string(len) + " bytes";
        if (t != 41) m.answers.push_back({ DnsName(r, at), DnsTypeText(t), val, ttl }); // 41: OPT, not a record
        r.Skip(len);
    }
    return true;
}

const char* RcodeName(unsigned rc)
{
    static const char* n[] = { "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED" };
    return rc < 6 ? n[rc] : "ERROR";
}

void DnsLines(Out& o, const DnsMsg& m)
{
    const bool resp = (m.flags & 0x8000) != 0;
    const unsigned rc = m.flags & 15;
    char id[32];
    snprintf(id, sizeof(id), "  id %04X", m.id);
    o.Add(Role::Heading, resp ? "DNS ANSWER" : "DNS QUESTION");
    o.Add(Role::Dim, id);
    if (resp)
    {
        o.Add(Role::Plain, "  ");
        o.Add(rc == 0 ? Role::Ok : rc == 3 ? Role::Warn : Role::Bad, RcodeName(rc));
    }
    o.End();
    for (auto& q : m.questions)
    {
        o.Add(Role::Accent, Pad(DnsTypeText(q.second), 6));
        o.Add(Role::Key, q.first);
        o.End();
    }
    if (m.answers.empty()) return;
    o.Blank();
    o.Add(Role::Heading, "RECORDS");
    o.Add(Role::Dim, "  " + std::to_string(m.answers.size()));
    o.End();
    for (auto& a : m.answers)
    {
        o.cur.indent = 8;
        o.Add(Role::Accent, Pad(a.type, 6));
        o.Add(Role::Key, a.name);
        o.Add(Role::Punct, "  =  ");
        o.Add(Role::Str, a.value);
        o.Add(Role::Dim, "  ttl " + std::to_string(a.ttl));
        o.End();
    }
}

bool IsTlsPort(const Hint& h)
{
    switch (h.port)
    {
    case 443: case 8443: case 465: case 563: case 636: case 853: case 989: case 990: case 993: case 995: case 5061: case 5223:
        return true;
    default: return false;
    }
}

bool LooksEncrypted(const std::string& d, const Hint& h)
{
    return !h.plaintext && !h.udp && IsTlsPort(h) && d.size() >= 16 && TextRatio(d) < 0.9;
}

bool IsDnsPort(const Hint& h)
{
    return h.port == 53 || h.port == 5353 || h.port == 5355;
}

// ---- summary helpers
void FirstTextLine(Out& o, const std::string& s, size_t max)
{
    // The text, lines joined with a dim mark, control bytes left out.
    size_t at = 0, lines = 0;
    while (at < s.size() && o.chars < max)
    {
        size_t e = s.find('\n', at);
        if (e == std::string::npos) e = s.size();
        const std::string line = Clean(Trim(s.substr(at, e - at)));
        if (!line.empty())
        {
            if (lines++) o.Add(Role::Dim, "  \xC2\xB7  ");
            o.Add(Role::Plain, line);
        }
        at = e + 1;
    }
}

void StringsSummary(Out& o, const std::string& s, size_t max)
{
    int found = 0;
    for (size_t i = 0; i < s.size() && o.chars < max;)
    {
        size_t j = i, chars = 0;
        while (j < s.size())
        {
            const size_t k = PrintableAt(s, j);
            if (!k) break;
            j += k;
            chars++;
        }
        if (chars >= 4)
        {
            if (found++) o.Add(Role::Dim, "  \xC2\xB7  ");
            o.Add(Role::Str, s.substr(i, j - i));
            i = j;
        }
        else i = j + 1;
    }
    if (found) return;
    static const char* hx = "0123456789ABCDEF";
    for (size_t i = 0; i < s.size() && i < 32; i++)
    {
        const unsigned char c = (unsigned char)s[i];
        o.Add(Role::Hex, std::string(i ? " " : "") + hx[c >> 4] + hx[c & 15]);
    }
}

void PayloadSummary(Out& o, const std::string& pl, size_t max)
{
    Lines tmp;
    if (Json(pl, tmp, true, max) && !tmp.empty())
        for (auto& sp : tmp[0].spans) o.Add(sp.role, sp.text);
    else if (TextRatio(pl) >= 0.9) FirstTextLine(o, pl, max);
    else StringsSummary(o, pl, max);
}
} // namespace

size_t CodePoints(const std::string& s)
{
    size_t n = 0;
    for (unsigned char c : s) n += (c & 0xC0) != 0x80;
    return n;
}

size_t ByteOffset(const std::string& s, size_t n)
{
    size_t i = 0;
    while (i < s.size() && n)
    {
        i++;
        while (i < s.size() && ((unsigned char)s[i] & 0xC0) == 0x80) i++;
        n--;
    }
    return i;
}

Decoded Decode(const std::string& d, const Hint& hint)
{
    Decoded r;
    r.forceDecrypted = hint.forceDecrypted;
    Out o{ r.lines };
    if (hint.forceDecrypted)
    {
        o.Add(Role::Heading, "DECRYPTED");
        o.Add(Role::Dim, "  plaintext from the program's own OpenSSL, before encryption / after decryption");
        o.End();
        o.Blank();
    }
    Http h;
    DnsMsg dns;
    if (d.empty()) r.kind = "Empty";
    else if (ParseHttp(d, h))
    {
        r.kind = h.request ? "HTTP request" : "HTTP response";
        HttpLines(o, h);
    }
    else if (!hint.plaintext && !hint.udp && Tls(d, o)) r.kind = "TLS";
    else if (hint.udp && IsDnsPort(hint) && ParseDns(d, dns))
    {
        r.kind = "DNS";
        DnsLines(o, dns);
    }
    else if (!hint.udp && !LooksEncrypted(d, hint) && Ws(d, o)) r.kind = "WebSocket";
    else if (Json(d, r.lines, false)) r.kind = "JSON";
    else if (LooksEncrypted(d, hint))
    {
        r.kind = "Encrypted";
        o.Add(Role::Heading, "ENCRYPTED");
        o.Add(Role::Dim, "  " + SizeText(d.size()) + "  \xC2\xB7  the rest of a TLS record");
        o.End();
        o.Add(Role::Dim, "Its plaintext shows on the program's TLS calls when it uses Windows' own TLS (Schannel).");
        o.End();
        o.Blank();
        Binary(o, d);
    }
    else if (TextRatio(d) >= 0.9)
    {
        r.kind = "Text";
        Text(o, d);
    }
    else
    {
        r.kind = "Binary";
        Binary(o, d);
    }
    o.Flush();
    // No blank first line.
    while (!r.lines.empty() && r.lines.front().spans.empty()) r.lines.erase(r.lines.begin());
    return r;
}

std::vector<Span> Summary(const std::string& data, const Hint& hint, size_t maxChars)
{
    const std::string d = data.substr(0, 8192);
    Lines lines;
    Out o{ lines };
    Http h;
    DnsMsg dns;
    std::vector<WsFrame> ws;
    if (d.empty()) {}
    else if (ParseHttp(d, h))
    {
        if (h.request)
        {
            o.Add(Role::Method, h.method);
            o.Add(Role::Plain, " ");
            Target(o, h.target);
            const std::string host = h.Header("host");
            if (!host.empty()) o.Add(Role::Dim, "   " + host);
        }
        else
        {
            o.Add(StatusRole(h.code), h.code + (h.reason.empty() ? "" : " " + Clean(h.reason)));
            const std::string ct = h.Header("content-type");
            if (!ct.empty()) o.Add(Role::Dim, "   " + ct.substr(0, ct.find(';')));
        }
        if (!h.body.empty() && h.Header("content-encoding").empty())
        {
            o.Add(Role::Plain, "   ");
            const bool chunked = Lower(h.Header("transfer-encoding")).find("chunked") != std::string::npos;
            PayloadSummary(o, chunked ? Dechunk(h.body) : h.body, maxChars);
        }
    }
    else if (!hint.plaintext && !hint.udp && TlsRecordAt(d, 0))
    {
        const unsigned t = (unsigned char)d[0];
        o.Add(Role::Accent, "TLS ");
        if (t == 22 && d.size() > 5 && (unsigned char)d[5] <= 20 && (unsigned char)d[5])
        {
            const Hello hl = ParseHello(d.substr(5));
            o.Add(Role::Plain, hl.name);
            if (!hl.sni.empty())
            {
                o.Add(Role::Plain, "  ");
                o.Add(Role::Str, hl.sni);
            }
        }
        else o.Add(Role::Dim, std::string(RecordName(t)) + (t == 23 ? " (encrypted)" : ""));
    }
    else if (hint.udp && IsDnsPort(hint) && ParseDns(d, dns))
    {
        o.Add(Role::Accent, "DNS ");
        const bool resp = (dns.flags & 0x8000) != 0;
        if (!dns.questions.empty())
        {
            o.Add(Role::Plain, DnsTypeText(dns.questions[0].second) + " ");
            o.Add(Role::Key, dns.questions[0].first);
        }
        if (resp)
        {
            if ((dns.flags & 15) != 0) o.Add(Role::Warn, std::string("  ") + RcodeName(dns.flags & 15));
            int shown = 0;
            for (auto& a : dns.answers)
                if (a.type == "A" || a.type == "AAAA")
                {
                    o.Add(Role::Punct, shown++ ? ", " : "  =  ");
                    o.Add(Role::Str, a.value);
                }
        }
    }
    else if (!hint.udp && !LooksEncrypted(d, hint) && ParseWs(d, ws))
    {
        o.Add(Role::Accent, std::string("WS ") + WsOp(ws[0].op) + " ");
        if (ws.size() > 1) o.Add(Role::Dim, "\xC3\x97" + std::to_string(ws.size()) + " ");
        PayloadSummary(o, WsPayload(d, 0, ws[0]), maxChars);
    }
    else if (LooksEncrypted(d, hint)) o.Add(Role::Dim, "encrypted (TLS)");
    else PayloadSummary(o, d, maxChars);
    o.Flush();

    std::vector<Span> out;
    size_t left = maxChars;
    if (lines.empty()) return out;
    for (auto& sp : lines[0].spans)
    {
        const size_t n = CodePoints(sp.text);
        if (n <= left)
        {
            out.push_back(sp);
            left -= n;
            continue;
        }
        out.push_back({ sp.role, sp.text.substr(0, ByteOffset(sp.text, left)) });
        out.push_back({ Role::Dim, "..." });
        break;
    }
    return out;
}

std::string PlainText(const Decoded& d)
{
    std::string s;
    for (auto& l : d.lines)
    {
        for (auto& sp : l.spans) s += sp.text;
        s += "\r\n";
    }
    return s;
}
} // namespace netdecode
