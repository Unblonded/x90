// Packets window: the packet sniffer. net_agent.dll (NetSniffer, src/code/netsniff.cpp) records what the
// attached program sends and receives through Winsock, and the plaintext of its Schannel TLS traffic;
// this lists it, filters it, shows a packet in hex, and can send one again from x90 (netcpp).
#include "app/app.h"
#include "app/app_ui.h"
#include "ui/ui.h"
#include "imgui_internal.h"
#include "code/netdecode.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <unordered_map>

using namespace netipc;

namespace
{
// Direction colours: warm for what the program sends, cool for what it receives, green for TLS.
const ImVec4 kColSend(0.93f, 0.68f, 0.56f, 1.0f);
const ImVec4 kColRecv(0.60f, 0.76f, 0.94f, 1.0f);
const ImVec4 kColTls = kColOk;

ImVec4 Alpha(ImVec4 c, float a)
{
    c.w = a;
    return c;
}

std::string Lower(std::string s)
{
    for (char& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

std::string Printable(const std::string& d, size_t max)
{
    std::string out;
    out.reserve(std::min(d.size(), max));
    for (size_t i = 0; i < d.size() && i < max; i++)
    {
        const unsigned char c = (unsigned char)d[i];
        out += (c >= 32 && c < 127) ? (char)c : '.';
    }
    return out;
}

std::string HexLine(const std::string& d)
{
    static const char* x = "0123456789ABCDEF";
    std::string out;
    out.reserve(d.size() * 3);
    for (size_t i = 0; i < d.size(); i++)
    {
        if (i) out += ' ';
        out += x[(unsigned char)d[i] >> 4];
        out += x[(unsigned char)d[i] & 15];
    }
    return out;
}

std::string SizeText(uint64_t n)
{
    char buf[32];
    if (n < 10000) snprintf(buf, sizeof(buf), "%llu B", (unsigned long long)n);
    else if (n < 10000000) snprintf(buf, sizeof(buf), "%.1f KB", n / 1024.0);
    else if (n < 10000000000ull) snprintf(buf, sizeof(buf), "%.1f MB", n / 1048576.0);
    else snprintf(buf, sizeof(buf), "%.2f GB", n / 1073741824.0);
    return buf;
}

std::string RateText(float bytesPerSec)
{
    return SizeText((uint64_t)bytesPerSec) + "/s";
}

std::string Thousands(uint64_t n)
{
    std::string s = std::to_string(n);
    for (int i = (int)s.size() - 3; i > 0; i -= 3) s.insert((size_t)i, ",");
    return s;
}

// The HTTP Host header in `d` ("example.com", port dropped), "" if none.
std::string HttpHost(const std::string& d)
{
    const std::string head = Lower(d.substr(0, 8192));
    size_t at = head.find("\r\nhost:");
    if (at == std::string::npos) return {};
    at += 7;
    while (at < head.size() && head[at] == ' ') at++;
    size_t end = at;
    while (end < head.size() && head[end] != '\r' && head[end] != '\n' && head[end] != ':' && head[end] != ' ') end++;
    return d.substr(at, end - at);
}

// A small rounded tag in `col` (tinted fill, coloured text) on the current line; it takes the
// text's height so it sits in table rows without making them taller.
void Pill(const char* text, const ImVec4& col)
{
    const ImVec2 ts = ImGui::CalcTextSize(text);
    const float padX = Px(6), padY = Px(1.5f);
    const ImVec2 p = ImGui::GetCursorScreenPos();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(ImVec2(p.x, p.y - padY), ImVec2(p.x + ts.x + padX * 2, p.y + ts.y + padY), ImGui::GetColorU32(Alpha(col, 0.13f)),
                      ts.y);
    dl->AddText(ImVec2(p.x + padX, p.y), ImGui::GetColorU32(col), text);
    ImGui::Dummy(ImVec2(ts.x + padX * 2, ts.y));
}

// A panel-like card behind a group of widgets: BeginCard / EndCard around them.
void BeginCard(const char* id, float height)
{
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(1, 1, 1, 0.035f));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(1, 1, 1, 0.07f));
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, Px(8));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(Px(12), Px(8)));
    ImGui::BeginChild(id, ImVec2(-FLT_MIN, height), ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding,
                      ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
}

void EndCard()
{
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(2);
}

// A stat tile: small caption, big value, a dimmer line under it. `spark` (n values, oldest first)
// draws a throughput line along the bottom.
void StatTile(const char* id, float width, float height, const char* caption, const std::string& value, const ImVec4& valueCol,
              const std::string& sub, const float* sparkA = nullptr, const float* sparkB = nullptr, int n = 0, int start = 0)
{
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(1, 1, 1, 0.035f));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(1, 1, 1, 0.07f));
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, Px(8));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(Px(12), Px(7)));
    ImGui::BeginChild(id, ImVec2(width, height), ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding,
                      ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 wp = ImGui::GetWindowPos(), ws = ImGui::GetWindowSize();
    bool any = false;
    for (int i = 0; i < n && sparkA; i++) any |= sparkA[i] > 0.f || (sparkB && sparkB[i] > 0.f);
    if (n > 1 && sparkA && any)
    {
        // Both series share one scale, so sent and received compare at a glance.
        float top = 1.f;
        for (int i = 0; i < n; i++) top = std::max({ top, sparkA[i], sparkB ? sparkB[i] : 0.f });
        const float x0 = wp.x + ws.x * 0.42f, x1 = wp.x + ws.x - Px(8), y1 = wp.y + ws.y - Px(8), h = ws.y * 0.55f;
        auto line = [&](const float* v, const ImVec4& c) {
            ImVec2 pts[64];
            const int m = std::min(n, 64);
            for (int i = 0; i < m; i++)
            {
                const float val = v[(start + i) % n];
                pts[i] = ImVec2(x0 + (x1 - x0) * i / (m - 1), y1 - h * (val / top));
            }
            // Soft fill under the line, then the line itself.
            for (int i = 0; i + 1 < m; i++)
                dl->AddQuadFilled(pts[i], pts[i + 1], ImVec2(pts[i + 1].x, y1), ImVec2(pts[i].x, y1), ImGui::GetColorU32(Alpha(c, 0.07f)));
            dl->AddPolyline(pts, m, ImGui::GetColorU32(Alpha(c, 0.85f)), ImDrawFlags_None, Px(1.5f));
        };
        if (sparkB) line(sparkB, kColRecv);
        line(sparkA, kColSend);
    }
    ImGui::TextDisabled("%s", caption);
    ImFont* big = Glass::GetFonts().title;
    if (big) ImGui::PushFont(big);
    ImGui::TextColored(valueCol, "%s", value.c_str());
    if (big) ImGui::PopFont();
    if (!sub.empty()) ImGui::TextDisabled("%s", sub.c_str());
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(2);
}

// Hex dump: offset, 16 bytes, their characters. Zero bytes are dimmed and printable ones brightened,
// so text and structure stand out; hovering a byte lights it in both columns.
void HexDump(const char* id, const std::string& d, float height, ImFont* mono)
{
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0, 0, 0, 0.18f));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(1, 1, 1, 0.06f));
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, Px(6));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(Px(10), Px(6)));
    const bool open = ImGui::BeginChild(id, ImVec2(-FLT_MIN, height), ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding);
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(2);
    if (!open)
    {
        ImGui::EndChild();
        return;
    }
    if (d.empty())
    {
        ImGui::TextDisabled("No bytes.");
        ImGui::EndChild();
        return;
    }
    if (mono) ImGui::PushFont(mono);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float cw = ImGui::CalcTextSize("0").x, lh = ImGui::GetTextLineHeightWithSpacing();
    const float hexX = cw * 10, asciiX = hexX + cw * (16 * 3 + 2);
    const ImU32 colOff = ImGui::GetColorU32(ImGuiCol_TextDisabled);
    const ImU32 colZero = ImGui::GetColorU32(Alpha(ImGui::GetStyleColorVec4(ImGuiCol_Text), 0.28f));
    const ImU32 colByte = ImGui::GetColorU32(Alpha(ImGui::GetStyleColorVec4(ImGuiCol_Text), 0.72f));
    const ImU32 colText = ImGui::GetColorU32(ImGuiCol_Text);
    const ImU32 colHot = ImGui::GetColorU32(ImVec4(1, 1, 1, 0.14f));
    static const char* hx = "0123456789ABCDEF";

    // The byte under the mouse, from last frame's layout (same rows this frame).
    const ImVec2 mouse = ImGui::GetIO().MousePos;
    const bool hoverWin = ImGui::IsWindowHovered();
    int64_t hot = -1;

    ImGuiListClipper clip;
    clip.Begin((int)((d.size() + 15) / 16), lh);
    while (clip.Step())
        for (int row = clip.DisplayStart; row < clip.DisplayEnd; row++)
        {
            const ImVec2 p = ImGui::GetCursorScreenPos();
            const size_t at = (size_t)row * 16;
            char off[16];
            snprintf(off, sizeof(off), "%08zX", at);
            dl->AddText(p, colOff, off);
            for (size_t i = 0; i < 16 && at + i < d.size(); i++)
            {
                const unsigned char c = (unsigned char)d[at + i];
                const float bx = p.x + hexX + cw * (i * 3 + (i >= 8 ? 1 : 0));
                const float ax = p.x + asciiX + cw * i;
                if (hoverWin && mouse.y >= p.y && mouse.y < p.y + lh &&
                    ((mouse.x >= bx - cw * 0.5f && mouse.x < bx + cw * 2.5f) || (mouse.x >= ax && mouse.x < ax + cw)))
                    hot = (int64_t)(at + i);
                if (hot == (int64_t)(at + i))
                {
                    dl->AddRectFilled(ImVec2(bx - cw * 0.3f, p.y), ImVec2(bx + cw * 2.3f, p.y + lh - Px(2)), colHot, Px(3));
                    dl->AddRectFilled(ImVec2(ax, p.y), ImVec2(ax + cw, p.y + lh - Px(2)), colHot, Px(2));
                }
                const bool printable = c >= 32 && c < 127;
                const ImU32 col = c == 0 ? colZero : printable ? colText : colByte;
                const char pair[3] = { hx[c >> 4], hx[c & 15], 0 };
                dl->AddText(ImVec2(bx, p.y), col, pair);
                const char ch[2] = { printable ? (char)c : '.', 0 };
                dl->AddText(ImVec2(ax, p.y), printable ? colText : colZero, ch);
            }
            ImGui::Dummy(ImVec2(asciiX + cw * 16, lh));
        }
    if (mono) ImGui::PopFont();
    if (hot >= 0)
    {
        const unsigned char c = (unsigned char)d[(size_t)hot];
        if (c >= 32 && c < 127) ImGui::SetTooltip("Offset %lld (0x%llX)\n0x%02X = %u = '%c'", (long long)hot, (unsigned long long)hot, c, c, (char)c);
        else ImGui::SetTooltip("Offset %lld (0x%llX)\n0x%02X = %u", (long long)hot, (unsigned long long)hot, c, c);
    }
    ImGui::EndChild();
}

// ---- decoded view (netdecode): coloured spans, wrapped to the width

ImVec4 RoleColor(netdecode::Role r)
{
    using R = netdecode::Role;
    const ImVec4 text = ImGui::GetStyleColorVec4(ImGuiCol_Text);
    switch (r)
    {
    case R::Dim: return Alpha(text, 0.40f);
    case R::Punct: return Alpha(text, 0.45f);
    case R::Key: return ImVec4(0.60f, 0.74f, 1.00f, 1.0f);
    case R::Str: return ImVec4(0.66f, 0.86f, 0.60f, 1.0f);
    case R::Num: return ImVec4(0.96f, 0.74f, 0.50f, 1.0f);
    case R::Kw: return ImVec4(0.86f, 0.62f, 0.94f, 1.0f);
    case R::Method: return ImVec4(0.45f, 0.86f, 0.92f, 1.0f);
    case R::Path: return text;
    case R::Ok: return ImVec4(0.56f, 0.86f, 0.62f, 1.0f);
    case R::Redirect: return ImVec4(0.56f, 0.80f, 0.96f, 1.0f);
    case R::Warn: return ImVec4(0.96f, 0.78f, 0.44f, 1.0f);
    case R::Bad: return ImVec4(0.96f, 0.54f, 0.54f, 1.0f);
    case R::Heading: return Alpha(kColAccent, 0.95f);
    case R::Hex: return Alpha(text, 0.58f);
    case R::Accent: return ImVec4(0.80f, 0.70f, 1.00f, 1.0f);
    default: return Alpha(text, 0.92f);
    }
}

// Methods and status codes get a tinted tag behind them.
bool IsTag(netdecode::Role r)
{
    using R = netdecode::Role;
    return r == R::Method || r == R::Ok || r == R::Redirect || r == R::Warn || r == R::Bad;
}

// Draws spans from `pos` (one line, no wrapping); returns the x it ended at. Stops past `maxX`.
float DrawSpans(ImDrawList* dl, ImVec2 pos, const std::vector<netdecode::Span>& spans, float maxX, bool tags)
{
    const float h = ImGui::GetTextLineHeight();
    for (const auto& sp : spans)
    {
        if (pos.x > maxX) break;
        const float w = ImGui::CalcTextSize(sp.text.c_str(), sp.text.c_str() + sp.text.size()).x;
        const ImVec4 c = RoleColor(sp.role);
        if (tags && IsTag(sp.role))
        {
            const float pad = Px(4);
            dl->AddRectFilled(ImVec2(pos.x - pad, pos.y - Px(1)), ImVec2(pos.x + w + pad, pos.y + h + Px(1)), ImGui::GetColorU32(Alpha(c, 0.15f)),
                              Px(4));
        }
        dl->AddText(pos, ImGui::GetColorU32(c), sp.text.c_str(), sp.text.c_str() + sp.text.size());
        pos.x += w;
    }
    return pos.x;
}

struct DecodeCache
{
    uint64_t key = ~0ull;
    netdecode::Decoded dec;
    int cols = -1;
    struct Row
    {
        std::vector<netdecode::Span> spans;
        bool heading = false;
        bool cont = false; // continues the line above
    };
    std::vector<Row> rows;

    void Set(uint64_t k, const std::string& data, const netdecode::Hint& hint)
    {
        if (k == key) return;
        key = k;
        dec = netdecode::Decode(data, hint);
        cols = -1;
    }

    // Splits each line into rows of `n` columns; continuations start at the line's indent.
    void Wrap(int n)
    {
        if (n == cols) return;
        cols = n;
        rows.clear();
        for (const auto& line : dec.lines)
        {
            Row row;
            row.heading = !line.spans.empty() && line.spans[0].role == netdecode::Role::Heading;
            const int ind = std::min(line.indent, n / 2);
            int col = 0;
            for (const auto& sp : line.spans)
            {
                std::string t = sp.text;
                while (!t.empty())
                {
                    const int room = n - col;
                    const size_t cp = netdecode::CodePoints(t);
                    if ((int)cp <= room)
                    {
                        row.spans.push_back({ sp.role, t });
                        col += (int)cp;
                        break;
                    }
                    size_t off = room > 0 ? netdecode::ByteOffset(t, (size_t)room) : 0;
                    // Break after a space when there is one in the back half.
                    if (off > 1)
                    {
                        const size_t s = t.rfind(' ', off - 1);
                        if (s != std::string::npos && s + 1 > off / 2) off = s + 1;
                    }
                    if (off) row.spans.push_back({ sp.role, t.substr(0, off) });
                    rows.push_back(std::move(row));
                    row = Row();
                    row.cont = true;
                    if (ind) row.spans.push_back({ netdecode::Role::Plain, std::string((size_t)ind, ' ') });
                    col = ind;
                    t.erase(0, off);
                }
            }
            rows.push_back(std::move(row));
        }
    }
};

// The decoded packet in a dark well, wrapped to its width, with a row clipper for big bodies.
void DecodedView(const char* id, DecodeCache& cache, float height, ImFont* mono)
{
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0, 0, 0, 0.18f));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(1, 1, 1, 0.06f));
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, Px(6));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(Px(14), Px(10)));
    const bool open = ImGui::BeginChild(id, ImVec2(-FLT_MIN, height), ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding,
                                        ImGuiWindowFlags_AlwaysVerticalScrollbar);
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(2);
    if (!open)
    {
        ImGui::EndChild();
        return;
    }
    if (cache.dec.lines.empty())
    {
        ImGui::TextDisabled("No bytes.");
        ImGui::EndChild();
        return;
    }
    if (mono) ImGui::PushFont(mono);
    const float cw = ImGui::CalcTextSize("0").x;
    const float lh = std::floor(ImGui::GetTextLineHeight() * 1.32f);
    const float avail = ImGui::GetContentRegionAvail().x;
    cache.Wrap(std::max(16, (int)(avail / cw)));
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float maxX = ImGui::GetWindowPos().x + ImGui::GetWindowSize().x;
    const ImU32 rule = ImGui::GetColorU32(ImVec4(1, 1, 1, 0.07f));
    const ImU32 contMark = ImGui::GetColorU32(Alpha(kColAccent, 0.35f));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));
    ImGuiListClipper clip;
    clip.Begin((int)cache.rows.size(), lh);
    while (clip.Step())
        for (int r = clip.DisplayStart; r < clip.DisplayEnd; r++)
        {
            const auto& row = cache.rows[(size_t)r];
            const ImVec2 p = ImGui::GetCursorScreenPos();
            const float y = p.y + (lh - ImGui::GetTextLineHeight()) * 0.5f;
            const float end = DrawSpans(dl, ImVec2(p.x, y), row.spans, maxX, !row.cont);
            if (row.heading)
            {
                const float my = std::floor(p.y + lh * 0.5f) + 0.5f;
                dl->AddLine(ImVec2(end + cw, my), ImVec2(p.x + avail, my), rule, 1.0f);
            }
            if (row.cont) dl->AddRectFilled(ImVec2(p.x - Px(8), p.y + Px(2)), ImVec2(p.x - Px(6), p.y + lh - Px(2)), contMark, Px(1));
            ImGui::Dummy(ImVec2(avail, lh));
        }
    ImGui::PopStyleVar();
    if (mono) ImGui::PopFont();
    ImGui::EndChild();
}

netdecode::Hint HintFor(const NetPacket& p)
{
    netdecode::Hint h;
    h.port = p.remote.port;
    h.udp = (p.flags & kFlagUdp) != 0;
    h.plaintext = (p.flags & kFlagTls) != 0;
    h.forceDecrypted = (p.flags & kFlagForceDecrypted) != 0;
    return h;
}

// Summaries for the packet list, by packet id.
std::unordered_map<uint64_t, std::vector<netdecode::Span>> g_summaries;
DecodeCache g_selDecode, g_replyDecode;

// A row of the packet table's "direction" column: arrow pill, coloured by direction.
void DirectionPill(const NetPacket& p)
{
    if (p.kind == kConnect) Pill(ICON_LINK " open", ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
    else if (p.kind == kClose) Pill(ICON_STOP " close", ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
    else if (p.kind == kSend) Pill(ICON_ARROW_UP " out", kColSend);
    else Pill(ICON_ARROW_DOWN " in", kColRecv);
}
} // namespace

// Every frame: follow the agent, push the settings, pick up new packets.
void App::TickPackets()
{
    // Throughput samples for the header's sparkline, every half second.
    const uint64_t now = GetTickCount64();
    if (now - m_netRateTick >= 500)
    {
        const NetSniffer::Totals& t = m_net.GetTotals();
        const float secs = m_netRateTick ? (now - m_netRateTick) / 1000.f : 0.5f;
        // After a Clear the totals start again: a drop is not negative traffic.
        const uint64_t ds = t.sent >= m_netRateLastSent ? t.sent - m_netRateLastSent : 0;
        const uint64_t dr = t.recvd >= m_netRateLastRecv ? t.recvd - m_netRateLastRecv : 0;
        m_netRateSent[m_netRateAt] = m_netRateTick ? ds / secs : 0.f;
        m_netRateRecv[m_netRateAt] = m_netRateTick ? dr / secs : 0.f;
        m_netRateAt = (m_netRateAt + 1) % 60;
        m_netRateLastSent = t.sent;
        m_netRateLastRecv = t.recvd;
        m_netRateTick = now;
    }

    if (!m_net.Block()) return;
    // The program it runs in is no longer the one attached: let it go (stop recording there).
    if (!m_proc.IsOpen() || m_proc.Pid() != m_net.Pid())
    {
        m_net.Stop();
        m_net.Detach();
        return;
    }
    const NetSniffer::State st = m_net.Poll();
    if (st == NetSniffer::State::Off)
    {
        if (!m_net.Error().empty()) Log("Packets: " + m_net.Error());
        return;
    }
    Block* b = m_net.Block();
    if (!b || st == NetSniffer::State::Stopping) return;
    b->capture = m_netPaused ? 0u : 1u;
    b->tls = m_netTls ? 1u : 0u;
    b->raw = m_netRaw ? 1u : 0u;
    b->snap = (uint32_t)std::clamp(m_netSnapKb, 1, 4096) * 1024u;
}

// Does packet `p` pass the filter box, the direction and the event switch?
bool App::NetMatches(const NetPacket& p, const std::vector<std::string>& words)
{
    if (m_netDir == 1 && p.kind != kSend) return false;
    if (m_netDir == 2 && p.kind != kRecv) return false;
    if (!m_netEvents && (p.kind == kConnect || p.kind == kClose)) return false;
    if (m_netOnlyTls && !(p.flags & kFlagTls)) return false;
    if (words.empty()) return true;
    const std::string where = Lower(netfmt::Endpoint(p.remote) + " " + netfmt::Endpoint(p.local) + " " +
                                    m_netNames.Get(netfmt::Ip(p.remote)) + " " + ApiName(p.api));
    std::string body; // only built when a word isn't in the addresses
    for (const std::string& w : words)
    {
        if (where.find(w) != std::string::npos) continue;
        if (body.empty() && !p.data.empty()) body = Lower(Printable(p.data, p.data.size()));
        if (body.find(w) == std::string::npos) return false;
    }
    return true;
}

void App::DrawPackets()
{
    if (!Glass::BeginPanel(kWinPackets, &m_showPackets, ImVec2(Px(1040), Px(760)),
                           ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) return;
    if (EndIfNoProcess(ICON_LINK, "Attach to a 64-bit program to see what it sends and receives over the network.")) return;
    if (!m_proc.Is64())
    {
        Glass::EmptyState(ICON_LINK, "64-bit only", "The packet sniffer hooks 64-bit programs.", nullptr);
        ImGui::End();
        return;
    }

    const NetSniffer::State st = m_net.GetState();
    const bool live = m_net.Block() && m_net.Pid() == m_proc.Pid() &&
                      (st == NetSniffer::State::On || st == NetSniffer::State::Starting);
    const auto& ps = m_net.Packets();
    const Block* blk = live ? m_net.Block() : nullptr;
    ImFont* bold = Glass::GetFonts().bold;
    const ImGuiStyle& style = ImGui::GetStyle();
    bool startNow = false;

    // ---- header: status on the left, the capture controls on the right
    BeginCard("##nethead", ImGui::GetFrameHeight() + Px(16));
    {
        // Status dot: breathes while capturing, steady when paused, hollow when off.
        const ImVec2 p = ImGui::GetCursorScreenPos();
        const float r = Px(4.5f), cy = p.y + ImGui::GetFrameHeight() * 0.5f;
        ImDrawList* dl = ImGui::GetWindowDrawList();
        ImVec4 dot = ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled);
        const char* title = "Not capturing";
        std::string sub = "Start loads a small DLL into " + m_proc.Name() + " that hooks its Winsock calls and its TLS (Schannel, OpenSSL).";
        if (st == NetSniffer::State::Stopping) title = "Unhooking...", sub.clear();
        else if (st == NetSniffer::State::Starting) dot = Glass::kAccentHi, title = "Loading into the program...", sub.clear();
        else if (blk && m_netPaused) dot = kColChanged, title = "Paused", sub = "Hooks stay in place; nothing is recorded.";
        else if (blk)
        {
            dot = kColOk;
            title = "Capturing";
            sub = m_proc.Name() + "  " + std::string(blk->status);
        }
        if (blk && !m_netPaused && st == NetSniffer::State::On)
        {
            const float t = (float)ImGui::GetTime();
            const float pulse = 0.5f + 0.5f * std::sin(t * 3.2f);
            dl->AddCircleFilled(ImVec2(p.x + r * 2, cy), r * (1.6f + pulse * 0.9f), ImGui::GetColorU32(Alpha(dot, 0.18f * (1 - pulse * 0.6f))));
        }
        if (blk || st != NetSniffer::State::Off) dl->AddCircleFilled(ImVec2(p.x + r * 2, cy), r, ImGui::GetColorU32(dot));
        else dl->AddCircle(ImVec2(p.x + r * 2, cy), r, ImGui::GetColorU32(dot), 0, Px(1.5f));
        // Right-aligned buttons, laid out from their widths.
        auto bw = [&](const char* s) { return ImGui::CalcTextSize(s, nullptr, true).x + style.FramePadding.x * 2; };
        const char* kStart = ICON_PLAY "  Start capture";
        const char* kStop = ICON_STOP "  Stop";
        const char* kPause = m_netPaused ? ICON_PLAY "  Resume" : ICON_PAUSE "  Pause";
        const char* kClear = ICON_DELETE "  Clear";
        const char* kOpts = ICON_SETTINGS "##netopts";
        float w = bw(kClear) + bw(kOpts) + style.ItemSpacing.x * 2;
        w += live ? bw(kStop) + bw(kPause) + style.ItemSpacing.x : bw(kStart) + Px(4);
        const float buttonsX = ImGui::GetContentRegionMax().x - w;

        ImGui::Dummy(ImVec2(r * 4 + Px(4), ImGui::GetFrameHeight()));
        ImGui::SameLine();
        ImGui::AlignTextToFramePadding();
        if (bold) ImGui::PushFont(bold);
        ImGui::TextUnformatted(title);
        if (bold) ImGui::PopFont();
        float afterX = ImGui::GetItemRectMax().x - ImGui::GetWindowPos().x + style.ItemSpacing.x;
        if (!sub.empty())
        {
            // The subtitle gives way to the buttons: cut with "..." when the window is narrow.
            ImGui::SameLine(0, Px(10));
            const ImVec2 ts = ImGui::CalcTextSize(sub.c_str());
            // The cursor is at the row's top: centre the text on the row like the title and buttons.
            ImVec2 sp = ImGui::GetCursorScreenPos();
            sp.y = std::floor(cy - ts.y * 0.5f);
            const float maxX = ImGui::GetWindowPos().x + buttonsX - Px(12);
            ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
            ImGui::RenderTextEllipsis(ImGui::GetWindowDrawList(), sp, ImVec2(maxX, sp.y + ts.y), maxX, maxX, sub.c_str(), nullptr, &ts);
            ImGui::PopStyleColor();
            ImGui::Dummy(ImVec2(std::max(0.f, std::min(ts.x, maxX - sp.x)), ts.y));
            afterX = ImGui::GetItemRectMax().x - ImGui::GetWindowPos().x + style.ItemSpacing.x;
        }
        ImGui::SameLine(std::max(afterX, buttonsX));
        if (!live)
        {
            ImGui::BeginDisabled(st == NetSniffer::State::Stopping);
            if (Glass::AccentButton(kStart)) startNow = true;
            ImGui::EndDisabled();
        }
        else
        {
            if (ImGui::Button(kPause)) m_netPaused = !m_netPaused;
            ImGui::SameLine();
            if (ImGui::Button(kStop)) m_net.Stop();
        }
        ImGui::SameLine();
        ImGui::BeginDisabled(ps.empty());
        if (ImGui::Button(kClear))
        {
            m_net.Clear();
            m_netSel = 0;
        }
        ImGui::EndDisabled();
        ImGui::SameLine();
        if (ImGui::Button(kOpts)) ImGui::OpenPopup("##netoptspop");
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("Capture options");
        if (ImGui::BeginPopup("##netoptspop"))
        {
            ImGui::SeparatorText("Record");
            ImGui::Checkbox("TLS plaintext", &m_netTls);
            ImGui::SameLine();
            ImGui::TextDisabled("(?)");
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("Schannel's EncryptMessage / DecryptMessage: HTTPS and other TLS traffic before it is\n"
                                  "encrypted and after it is decrypted. Programs with their own TLS (OpenSSL, BoringSSL)\n"
                                  "only show up as encrypted socket data.");
            ImGui::Checkbox("Socket data", &m_netRaw);
            ImGui::SameLine();
            ImGui::TextDisabled("(?)");
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("The bytes as they go through Winsock (TLS traffic stays encrypted here).");
            ImGui::SeparatorText("Limit");
            ImGui::SetNextItemWidth(Px(120));
            ImGui::SliderInt("KB kept per packet", &m_netSnapKb, 1, 4096, "%d KB", ImGuiSliderFlags_Logarithmic | ImGuiSliderFlags_AlwaysClamp);
            ImGui::TextDisabled("Longer packets are cut; their full size is still shown.");
            ImGui::EndPopup();
        }
    }
    EndCard();

    if (startNow)
    {
        std::string err;
        if (m_net.Start(m_proc.Pid(), err)) Log("Packets: capturing " + m_proc.Name());
        else Log("Packets: " + err);
    }

    // ---- stat tiles
    {
        const NetSniffer::Totals& t = m_net.GetTotals();
        const float gap = style.ItemSpacing.x;
        const float tileW = (ImGui::GetContentRegionAvail().x - gap * 3) / 4;
        ImFont* titleFont = Glass::GetFonts().title;
        const float tileH = Px(14) + ImGui::GetTextLineHeight() * 2 + (titleFont ? Glass::FontPx(titleFont) : ImGui::GetFontSize()) +
                            style.ItemSpacing.y * 2 + Px(2);
        float avgRate = 0.f;
        for (int i = 0; i < 60; i++) avgRate += (m_netRateSent[i] + m_netRateRecv[i]) / 60.f;
        std::string kept = Thousands(ps.size()) + " kept";
        if (m_net.Evicted()) kept += ", " + Thousands(m_net.Evicted()) + " dropped";
        StatTile("##t1", tileW, tileH, "PACKETS", Thousands(t.sends + t.recvs), ImGui::GetStyleColorVec4(ImGuiCol_Text), kept);
        ImGui::SameLine(0, gap);
        StatTile("##t2", tileW, tileH, ICON_ARROW_UP " SENT", SizeText(t.sent), kColSend, Thousands(t.sends) + " packets");
        ImGui::SameLine(0, gap);
        StatTile("##t3", tileW, tileH, ICON_ARROW_DOWN " RECEIVED", SizeText(t.recvd), kColRecv, Thousands(t.recvs) + " packets");
        ImGui::SameLine(0, gap);
        std::string lost = blk && blk->dropped ? "  " + Thousands(blk->dropped) + " lost" : std::string();
        StatTile("##t4", tileW, tileH, "AVERAGE, LAST 30 S", RateText(avgRate), ImGui::GetStyleColorVec4(ImGuiCol_Text),
                 Thousands(t.connects) + " connections" + lost, m_netRateSent, m_netRateRecv, 60, m_netRateAt);
    }

    // ---- filter bar
    {
        const float segW = ImGui::CalcTextSize("All").x + ImGui::CalcTextSize("Sent").x + ImGui::CalcTextSize("Received").x +
                           style.FramePadding.x * 6;
        const float togW = ImGui::CalcTextSize(ICON_LOCK " TLS").x + ImGui::CalcTextSize(ICON_LINK " Events").x +
                           ImGui::CalcTextSize(ICON_ARROW_DOWN " Follow").x + style.FramePadding.x * 6 + style.ItemSpacing.x * 2;
        ImGui::SetNextItemWidth(std::max(Px(160), ImGui::GetContentRegionAvail().x - segW - togW - style.ItemSpacing.x * 3 - Px(8)));
        ImGui::InputTextWithHint("##netfilter", ICON_SEARCH "  Filter by host, address, port, function or text", m_netFilter,
                                 sizeof(m_netFilter));
        ImGui::SameLine(0, style.ItemSpacing.x + Px(4));
        if (Glass::SegmentedButton("All", m_netDir == 0)) m_netDir = 0;
        ImGui::SameLine(0, 0);
        if (Glass::SegmentedButton("Sent", m_netDir == 1)) m_netDir = 1;
        ImGui::SameLine(0, 0);
        if (Glass::SegmentedButton("Received", m_netDir == 2)) m_netDir = 2;
        ImGui::SameLine(0, style.ItemSpacing.x + Px(4));
        if (Glass::SegmentedButton(ICON_LOCK " TLS", m_netOnlyTls)) m_netOnlyTls = !m_netOnlyTls;
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("Only TLS plaintext");
        ImGui::SameLine();
        if (Glass::SegmentedButton(ICON_LINK " Events", m_netEvents)) m_netEvents = !m_netEvents;
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("Show connects and closes");
        ImGui::SameLine();
        if (Glass::SegmentedButton(ICON_ARROW_DOWN " Follow", m_netFollow)) m_netFollow = !m_netFollow;
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("Keep the newest packet in view");
    }

    // ---- the filtered list (indices into the deque), rebuilt when the filter changes, extended as packets come
    std::vector<std::string> words;
    {
        std::string f = Lower(m_netFilter);
        size_t i = 0;
        while (i < f.size())
        {
            while (i < f.size() && f[i] == ' ') i++;
            size_t j = i;
            while (j < f.size() && f[j] != ' ') j++;
            if (j > i) words.push_back(f.substr(i, j - i));
            i = j;
        }
    }
    const std::string key = std::string(m_netFilter) + "|" + std::to_string(m_netDir) + std::to_string(m_netEvents) +
                            std::to_string(m_netOnlyTls);
    const uint64_t firstId = ps.empty() ? 0 : ps.front().id;
    if (key != m_netViewKey || firstId != m_netViewFirst || m_netViewDone > ps.size())
    {
        m_netView.clear();
        m_netViewDone = 0;
        m_netViewKey = key;
        m_netViewFirst = firstId;
    }
    const size_t before = m_netView.size();
    for (; m_netViewDone < ps.size(); m_netViewDone++)
        if (NetMatches(ps[m_netViewDone], words)) m_netView.push_back((uint32_t)m_netViewDone);
    const bool grew = m_netView.size() > before;

    const NetPacket* sel = nullptr;
    if (m_netSel)
        for (auto it = ps.rbegin(); it != ps.rend(); ++it)
            if (it->id == m_netSel) { sel = &*it; break; }

    // ---- table (top), splitter, the selected packet (bottom)
    const float splitH = Px(9);
    const float avail = ImGui::GetContentRegionAvail().y;
    float detailH = sel ? std::clamp(Px(m_netDetailH), Px(140), std::max(Px(140), avail - Px(140))) : 0.f;
    const float listH = std::max(Px(100), avail - (sel ? detailH + splitH + style.ItemSpacing.y * 2 : 0.f));

    if (ps.empty())
    {
        ImGui::BeginChild("##netempty", ImVec2(-FLT_MIN, listH));
        if (live)
            Glass::EmptyState(ICON_GLOBE, "Listening", ("Waiting for " + m_proc.Name() + " to send or receive something.").c_str());
        else if (Glass::EmptyState(ICON_GLOBE, "No packets yet",
                                   "Start capture to see what the program sends and receives: socket data, and HTTPS and other "
                                   "TLS traffic as plaintext.",
                                   st == NetSniffer::State::Off ? ICON_PLAY "  Start capture" : nullptr))
        {
            std::string err;
            if (m_net.Start(m_proc.Pid(), err)) Log("Packets: capturing " + m_proc.Name());
            else Log("Packets: " + err);
        }
        ImGui::EndChild();
        ImGui::End();
        return;
    }

    const ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable |
                               ImGuiTableFlags_SizingFixedFit | ImGuiTableFlags_PadOuterX | ImGuiTableFlags_BordersOuter;
    ImGui::PushStyleVar(ImGuiStyleVar_CellPadding, ImVec2(Px(8), Px(5)));
    ImGui::PushStyleColor(ImGuiCol_TableRowBgAlt, ImVec4(1, 1, 1, 0.018f));
    ImGui::PushStyleColor(ImGuiCol_TableBorderStrong, ImVec4(1, 1, 1, 0.07f));
    if (ImGui::BeginTable("##packets", 7, tf, ImVec2(-FLT_MIN, listH)))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Time", ImGuiTableColumnFlags_WidthFixed, Px(92));
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, Px(58));
        ImGui::TableSetupColumn("Remote", ImGuiTableColumnFlags_WidthFixed, Px(236));
        ImGui::TableSetupColumn("Proto", ImGuiTableColumnFlags_WidthFixed, Px(52));
        ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, Px(64));
        ImGui::TableSetupColumn("Function", ImGuiTableColumnFlags_WidthFixed, Px(122));
        ImGui::TableSetupColumn("Data", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();
        ImGuiListClipper clip;
        clip.Begin((int)m_netView.size());
        while (clip.Step())
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; r++)
            {
                const NetPacket& p = ps[m_netView[r]];
                const bool event = p.kind == kConnect || p.kind == kClose;
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::PushID((int)(p.id & 0x7FFFFFFF));
                // Select on press: while packets arrive the row can move before the button comes up.
                ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
                ImGui::Selectable(netfmt::Time(p.time).c_str(), m_netSel == p.id, ImGuiSelectableFlags_SpanAllColumns);
                ImGui::PopStyleColor();
                if (ImGui::IsItemHovered() && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) m_netSel = p.id;
                ImGui::PopID();

                ImGui::TableNextColumn();
                DirectionPill(p);

                ImGui::TableNextColumn();
                const std::string ep = netfmt::Endpoint(p.remote);
                const std::string host = m_netNames.Get(netfmt::Ip(p.remote));
                if (event) ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
                if (host.empty()) ImGui::TextUnformatted(ep.c_str());
                else
                {
                    ImGui::TextUnformatted(host.c_str());
                    ImGui::SameLine(0, Px(6));
                    ImGui::TextDisabled("%s", ep.c_str());
                }
                if (event) ImGui::PopStyleColor();

                ImGui::TableNextColumn();
                if (p.flags & kFlagForceDecrypted) Pill(ICON_LOCK " Dec", kColTls);
                else if (p.flags & kFlagTls) Pill(ICON_LOCK " TLS", kColTls);
                else ImGui::TextDisabled("%s", (p.flags & kFlagUdp) ? "UDP" : "TCP");

                ImGui::TableNextColumn();
                if (!event)
                {
                    char sz[32];
                    snprintf(sz, sizeof(sz), "%s%s", Thousands(p.full).c_str(), (p.flags & kFlagTruncated) ? "+" : "");
                    const float tw = ImGui::CalcTextSize(sz).x;
                    ImGui::SetCursorPosX(ImGui::GetCursorPosX() + ImGui::GetContentRegionAvail().x - tw);
                    ImGui::TextUnformatted(sz);
                }

                ImGui::TableNextColumn();
                ImGui::TextDisabled("%s", ApiName(p.api));

                ImGui::TableNextColumn();
                if (!event)
                {
                    if (g_summaries.size() > 50000) g_summaries.clear();
                    auto it = g_summaries.find(p.id);
                    if (it == g_summaries.end()) it = g_summaries.emplace(p.id, netdecode::Summary(p.data, HintFor(p))).first;
                    if (m_mono) ImGui::PushFont(m_mono);
                    const ImVec2 at = ImGui::GetCursorScreenPos();
                    const float w = ImGui::GetContentRegionAvail().x;
                    DrawSpans(ImGui::GetWindowDrawList(), at, it->second, at.x + w, false);
                    ImGui::Dummy(ImVec2(w, ImGui::GetTextLineHeight()));
                    if (m_mono) ImGui::PopFont();
                }
            }
        if (m_netFollow && grew && ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - Px(40)) ImGui::SetScrollHereY(1.0f);
        ImGui::EndTable();
    }
    ImGui::PopStyleColor(2);
    ImGui::PopStyleVar();

    if (!sel)
    {
        ImGui::End();
        return;
    }

    // ---- splitter: drag to give the table or the packet more room
    {
        const ImVec2 p = ImGui::GetCursorScreenPos();
        const float w = ImGui::GetContentRegionAvail().x;
        ImGui::InvisibleButton("##netsplit", ImVec2(w, splitH));
        const bool hot = ImGui::IsItemHovered() || ImGui::IsItemActive();
        if (hot) ImGui::SetMouseCursor(ImGuiMouseCursor_ResizeNS);
        if (ImGui::IsItemActive()) m_netDetailH = std::max(140.f, m_netDetailH - ImGui::GetIO().MouseDelta.y * 16.f / ImGui::GetFontSize());
        const float cx = p.x + w * 0.5f, cy = p.y + splitH * 0.5f;
        ImGui::GetWindowDrawList()->AddLine(ImVec2(cx - Px(22), cy), ImVec2(cx + Px(22), cy),
                                            ImGui::GetColorU32(ImVec4(1, 1, 1, hot ? 0.45f : 0.16f)), Px(3));
    }

    // ---- selected packet
    ImGui::BeginChild("##netdetail", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
    {
        const bool event = sel->kind == kConnect || sel->kind == kClose;
        const ImVec4 dirCol = sel->kind == kSend ? kColSend : sel->kind == kRecv ? kColRecv : ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled);
        const std::string remote = netfmt::Endpoint(sel->remote);
        const std::string host = m_netNames.Get(netfmt::Ip(sel->remote));
        const char* verb = sel->kind == kSend ? "Sent to" : sel->kind == kRecv ? "Received from" : sel->kind == kConnect ? "Connected to" : "Closed";
        ImFont* title = Glass::GetFonts().title;
        ImGui::TextColored(dirCol, "%s", sel->kind == kSend ? ICON_ARROW_UP : sel->kind == kRecv ? ICON_ARROW_DOWN : ICON_LINK);
        ImGui::SameLine(0, Px(8));
        if (title) ImGui::PushFont(title);
        ImGui::Text("%s %s", verb, host.empty() ? remote.c_str() : host.c_str());
        if (title) ImGui::PopFont();
        // Details as tags on one line.
        ImGui::Dummy(ImVec2(0, Px(1)));
        const ImVec4 neutral = ImGui::GetStyleColorVec4(ImGuiCol_Text);
        if (!host.empty()) { Pill(remote.c_str(), neutral); ImGui::SameLine(); }
        if (!event)
        {
            Pill((Thousands(sel->full) + " bytes" + ((sel->flags & kFlagTruncated) ? ", " + Thousands(sel->data.size()) + " kept" : "")).c_str(),
                 neutral);
            ImGui::SameLine();
        }
        if (!event)
        {
            g_selDecode.Set(sel->id, sel->data, HintFor(*sel));
            Pill(g_selDecode.dec.kind.c_str(), kColAccent);
            ImGui::SameLine();
        }
        Pill(ApiName(sel->api), neutral);
        ImGui::SameLine();
        if (sel->flags & kFlagForceDecrypted) { Pill(ICON_LOCK " Decrypted", kColTls); ImGui::SameLine(); }
        else if (sel->flags & kFlagTls) { Pill(ICON_LOCK " TLS plaintext", kColTls); ImGui::SameLine(); }
        else if (sel->flags & kFlagUdp) { Pill("UDP", neutral); ImGui::SameLine(); }
        ImGui::TextDisabled(" local %s  thread %u  %s", netfmt::Endpoint(sel->local).c_str(), sel->tid, netfmt::Time(sel->time).c_str());
        if (sel->flags & kFlagGuessed)
        {
            ImGui::SameLine();
            ImGui::TextDisabled("(?)");
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("The socket is a guess: the one this thread last used.");
        }
    }
    ImGui::Dummy(ImVec2(0, Px(2)));

    if (ImGui::BeginTabBar("##pkt"))
    {
        if (ImGui::BeginTabItem(ICON_TEXT "  Decoded"))
        {
            g_selDecode.Set(sel->id, sel->data, HintFor(*sel));
            const float h = std::max(Px(60), ImGui::GetContentRegionAvail().y - ImGui::GetFrameHeightWithSpacing());
            DecodedView("##dec", g_selDecode, h, m_mono);
            if (ImGui::Button(ICON_COPY "  Copy")) ImGui::SetClipboardText(netdecode::PlainText(g_selDecode.dec).c_str());
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem(ICON_GRID "  Hex"))
        {
            const float h = std::max(Px(60), ImGui::GetContentRegionAvail().y - ImGui::GetFrameHeightWithSpacing());
            HexDump("##hex", sel->data, h, m_mono);
            if (ImGui::Button(ICON_COPY "  Copy hex")) ImGui::SetClipboardText(HexLine(sel->data).c_str());
            ImGui::SameLine();
            if (ImGui::Button(ICON_COPY "  Copy text")) ImGui::SetClipboardText(Printable(sel->data, sel->data.size()).c_str());
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem(ICON_FORWARD "  Resend"))
        {
            // Defaults for this packet, once.
            if (m_netResendFor != sel->id)
            {
                m_netResendFor = sel->id;
                m_netProto = (sel->flags & kFlagUdp) ? 2 : (sel->flags & kFlagTls) ? 1 : 0;
                // The name to connect to: HTTP's Host header (this packet, else another on the same socket),
                // which TLS servers also need to pick a certificate; else the reverse DNS name; else the IP.
                std::string host = HttpHost(sel->data);
                for (auto it = ps.rbegin(); host.empty() && it != ps.rend(); ++it)
                    if (it->socket == sel->socket && sel->socket && it->kind == kSend) host = HttpHost(it->data);
                if (host.empty()) host = m_netNames.Get(netfmt::Ip(sel->remote));
                if (host.empty()) host = netfmt::Ip(sel->remote);
                snprintf(m_netHost, sizeof(m_netHost), "%s", host.c_str());
                m_netPort = sel->remote.port;
            }
            ImGui::TextDisabled("Sends these %s bytes again from x90 on a new connection of its own, and shows the reply.",
                                Thousands(sel->data.size()).c_str());
            // Protocol switch, then where to, then Send.
            if (Glass::SegmentedButton("TCP", m_netProto == 0)) m_netProto = 0;
            ImGui::SameLine(0, 0);
            if (Glass::SegmentedButton(ICON_LOCK " TLS", m_netProto == 1)) m_netProto = 1;
            ImGui::SameLine(0, 0);
            if (Glass::SegmentedButton("UDP", m_netProto == 2)) m_netProto = 2;
            ImGui::SameLine(0, style.ItemSpacing.x + Px(4));
            ImGui::SetNextItemWidth(Px(240));
            ImGui::InputTextWithHint("##host", "host or IP", m_netHost, sizeof(m_netHost));
            ImGui::SameLine(0, Px(4));
            ImGui::TextDisabled(":");
            ImGui::SameLine(0, Px(4));
            ImGui::SetNextItemWidth(Px(64));
            ImGui::InputInt("##port", &m_netPort, 0, 0);
            m_netPort = std::clamp(m_netPort, 0, 65535);
            if (m_netProto == 1)
            {
                ImGui::SameLine();
                ImGui::Checkbox("Check certificate", &m_netVerify);
            }
            ImGui::SameLine();
            ImGui::BeginDisabled(m_netResend.Busy() || !m_netHost[0] || !m_netPort || sel->data.empty());
            if (Glass::AccentButton(m_netResend.Busy() ? ICON_REFRESH "  Sending..." : ICON_FORWARD "  Send"))
                m_netResend.Start((Resender::Proto)m_netProto, m_netHost, (uint16_t)m_netPort, sel->data, m_netVerify);
            ImGui::EndDisabled();
            std::string status, reply;
            m_netResend.Result(status, reply);
            if (!status.empty())
            {
                ImGui::Dummy(ImVec2(0, Px(2)));
                if (!reply.empty()) Pill((ICON_ARROW_DOWN " " + Thousands(reply.size()) + " bytes back").c_str(), kColRecv);
                else Pill(m_netResend.Busy() ? ICON_REFRESH " working" : ICON_INFO " no reply", ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
                ImGui::SameLine();
                ImGui::TextWrapped("%s", status.c_str());
            }
            if (!reply.empty())
            {
                netdecode::Hint rh;
                rh.port = (uint16_t)m_netPort;
                rh.udp = m_netProto == 2;
                rh.plaintext = m_netProto == 1;
                g_replyDecode.Set(std::hash<std::string>()(reply) ^ ((uint64_t)m_netProto << 62), reply, rh);
                DecodedView("##reply", g_replyDecode, std::max(Px(60), ImGui::GetContentRegionAvail().y), m_mono);
            }
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    ImGui::EndChild();
    ImGui::End();
}
