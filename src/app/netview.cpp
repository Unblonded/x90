// Packets window: the packet sniffer. net_agent.dll (NetSniffer, src/code/netsniff.cpp) records what the
// attached program sends and receives through Winsock, and the plaintext of its Schannel TLS traffic;
// this lists it, filters it, shows a packet in hex, and can send one again from x90 (netcpp).
#include "app/app.h"
#include "app/app_ui.h"
#include "ui/ui.h"

#include <algorithm>
#include <cctype>
#include <cstdio>

using namespace netipc;

namespace
{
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
    else snprintf(buf, sizeof(buf), "%.1f MB", n / 1048576.0);
    return buf;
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

// Hex dump: offset, 16 bytes, their characters.
void HexDump(const char* id, const std::string& d, float height, ImFont* mono)
{
    if (!ImGui::BeginChild(id, ImVec2(-FLT_MIN, height), ImGuiChildFlags_Borders)) { ImGui::EndChild(); return; }
    if (mono) ImGui::PushFont(mono);
    ImGuiListClipper clip;
    clip.Begin((int)((d.size() + 15) / 16));
    char line[128];
    while (clip.Step())
        for (int row = clip.DisplayStart; row < clip.DisplayEnd; row++)
        {
            const size_t at = (size_t)row * 16;
            int n = snprintf(line, sizeof(line), "%08zX  ", at);
            for (size_t i = 0; i < 16; i++)
            {
                if (at + i < d.size()) n += snprintf(line + n, sizeof(line) - n, "%02X ", (unsigned char)d[at + i]);
                else n += snprintf(line + n, sizeof(line) - n, "   ");
                if (i == 7) line[n++] = ' ';
            }
            line[n++] = ' ';
            for (size_t i = 0; i < 16 && at + i < d.size(); i++)
            {
                const unsigned char c = (unsigned char)d[at + i];
                line[n++] = (c >= 32 && c < 127) ? (char)c : '.';
            }
            line[n] = 0;
            ImGui::TextUnformatted(line);
        }
    if (mono) ImGui::PopFont();
    ImGui::EndChild();
}
} // namespace

// Every frame: follow the agent, push the settings, pick up new packets.
void App::TickPackets()
{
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
    if (!Glass::BeginPanel(kWinPackets, &m_showPackets, ImVec2(Px(980), Px(680)))) return;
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

    // ---- toolbar
    if (!live)
    {
        ImGui::BeginDisabled(st == NetSniffer::State::Stopping);
        if (Glass::AccentButton(ICON_PLAY "  Start capture"))
        {
            std::string err;
            if (m_net.Start(m_proc.Pid(), err)) Log("Packets: capturing " + m_proc.Name());
            else Log("Packets: " + err);
        }
        ImGui::EndDisabled();
    }
    else
    {
        if (ImGui::Button(ICON_STOP "  Stop")) m_net.Stop();
        ImGui::SameLine();
        if (ImGui::Button(m_netPaused ? ICON_PLAY "  Resume" : ICON_PAUSE "  Pause")) m_netPaused = !m_netPaused;
    }
    ImGui::SameLine();
    if (ImGui::Button(ICON_DELETE "  Clear"))
    {
        m_net.Clear();
        m_netSel = 0;
    }
    ImGui::SameLine();
    ImGui::Checkbox("TLS plaintext", &m_netTls);
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("Schannel's EncryptMessage / DecryptMessage: HTTPS and other TLS traffic before it is\n"
                          "encrypted and after it is decrypted. Programs with their own TLS (OpenSSL, BoringSSL)\n"
                          "only show up as encrypted socket data.");
    ImGui::SameLine();
    ImGui::Checkbox("Socket data", &m_netRaw);
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("The bytes as they go through Winsock (TLS traffic stays encrypted here).");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(Px(70));
    ImGui::InputInt("KB max##snap", &m_netSnapKb, 0, 0);
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Most bytes kept per packet; longer ones are cut (their full size is still shown).");

    // ---- filter row
    ImGui::SetNextItemWidth(Px(300));
    ImGui::InputTextWithHint("##netfilter", ICON_FILTER "  Filter: address, host, port, function or text", m_netFilter,
                             sizeof(m_netFilter));
    ImGui::SameLine();
    ImGui::SetNextItemWidth(Px(110));
    const char* dirs[] = { "All", "Sent", "Received" };
    ImGui::Combo("##netdir", &m_netDir, dirs, 3);
    ImGui::SameLine();
    ImGui::Checkbox("Only TLS", &m_netOnlyTls);
    ImGui::SameLine();
    ImGui::Checkbox("Connects / closes", &m_netEvents);
    ImGui::SameLine();
    ImGui::Checkbox("Follow", &m_netFollow);

    // ---- status
    const auto& ps = m_net.Packets();
    if (const Block* b = (live ? m_net.Block() : nullptr))
    {
        if (st == NetSniffer::State::Starting) ImGui::TextColored(Glass::kAccentHi, ICON_REFRESH "  Loading into the program...");
        else ImGui::TextColored(kColOk, ICON_SHIELD_FILL "  Hooked %s", b->status);
        if (b->dropped)
        {
            ImGui::SameLine();
            ImGui::TextColored(kColChanged, "  %u lost (x90 fell behind)", b->dropped);
        }
    }
    else if (st == NetSniffer::State::Stopping) ImGui::TextDisabled(ICON_REFRESH "  Unhooking...");
    else ImGui::TextDisabled("Not capturing. Start hooks the program's Winsock and Schannel calls (a small DLL is loaded into it).");
    ImGui::SameLine();
    uint64_t sent = 0, recvd = 0;
    for (const NetPacket& p : ps) (p.kind == kSend ? sent : recvd) += p.full;
    ImGui::TextDisabled("   %zu packets  " ICON_FORWARD " %s  " ICON_BACK " %s%s", ps.size(), SizeText(sent).c_str(),
                        SizeText(recvd).c_str(), m_net.Evicted() ? "  (oldest dropped to save memory)" : "");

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

    // ---- table (top) and the selected packet (bottom)
    const float detailH = Px(260);
    const float listH = std::max(Px(120), ImGui::GetContentRegionAvail().y - detailH - ImGui::GetStyle().ItemSpacing.y);
    const ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable |
                               ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_SizingFixedFit;
    const NetPacket* sel = nullptr;
    if (ImGui::BeginTable("##packets", 7, tf, ImVec2(-FLT_MIN, listH)))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Time", ImGuiTableColumnFlags_WidthFixed, Px(96));
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, Px(46));
        ImGui::TableSetupColumn("Remote", ImGuiTableColumnFlags_WidthFixed, Px(260));
        ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, Px(70));
        ImGui::TableSetupColumn("Function", ImGuiTableColumnFlags_WidthFixed, Px(110));
        ImGui::TableSetupColumn("Socket", ImGuiTableColumnFlags_WidthFixed, Px(60));
        ImGui::TableSetupColumn("Data", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();
        if (m_mono) ImGui::PushFont(m_mono);
        ImGuiListClipper clip;
        clip.Begin((int)m_netView.size());
        while (clip.Step())
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; r++)
            {
                const NetPacket& p = ps[m_netView[r]];
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::PushID((int)(p.id & 0x7FFFFFFF));
                const std::string t = netfmt::Time(p.time);
                // Select on press: while packets arrive the row can move before the button comes up.
                ImGui::Selectable(t.c_str(), m_netSel == p.id, ImGuiSelectableFlags_SpanAllColumns);
                if (ImGui::IsItemHovered() && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) m_netSel = p.id;
                ImGui::PopID();
                const bool event = p.kind == kConnect || p.kind == kClose;
                if (event) ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
                ImGui::TableNextColumn();
                const char* dir = p.kind == kSend ? ICON_FORWARD : p.kind == kRecv ? ICON_BACK : p.kind == kConnect ? ICON_LINK : ICON_STOP;
                if (p.flags & kFlagTls) ImGui::TextColored(kColOk, "%s TLS", dir);
                else ImGui::Text("%s%s", dir, (p.flags & kFlagUdp) ? " UDP" : "");
                ImGui::TableNextColumn();
                const std::string ep = netfmt::Endpoint(p.remote);
                const std::string host = m_netNames.Get(netfmt::Ip(p.remote));
                if (host.empty()) ImGui::TextUnformatted(ep.c_str());
                else ImGui::Text("%s  %s", host.c_str(), ep.c_str());
                ImGui::TableNextColumn();
                if (!event) ImGui::Text("%u%s", p.full, (p.flags & kFlagTruncated) ? "+" : "");
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(ApiName(p.api));
                ImGui::TableNextColumn();
                if (p.socket) ImGui::Text("%llX", (unsigned long long)p.socket);
                ImGui::TableNextColumn();
                if (event) ImGui::TextUnformatted(p.kind == kConnect ? "connect" : "close");
                else ImGui::TextUnformatted(Printable(p.data, 160).c_str());
                if (event) ImGui::PopStyleColor();
            }
        if (m_mono) ImGui::PopFont();
        if (m_netFollow && grew && ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - Px(40)) ImGui::SetScrollHereY(1.0f);
        ImGui::EndTable();
    }
    if (m_netSel)
        for (auto it = ps.rbegin(); it != ps.rend(); ++it)
            if (it->id == m_netSel) { sel = &*it; break; }

    if (!sel)
    {
        if (ps.empty() && live) ImGui::TextDisabled("Waiting for the program to send or receive something...");
        else if (!ps.empty()) ImGui::TextDisabled("Select a packet to see its bytes.");
        ImGui::End();
        return;
    }

    // ---- selected packet
    const std::string remote = netfmt::Endpoint(sel->remote);
    ImGui::Text("%s  %s  %u bytes%s  via %s", sel->kind == kSend ? "Sent to" : sel->kind == kRecv ? "Received from" : "Socket",
                remote.c_str(), sel->full, (sel->flags & kFlagTruncated) ? " (cut)" : "", ApiName(sel->api));
    ImGui::SameLine();
    ImGui::TextDisabled("  local %s, thread %u%s%s", netfmt::Endpoint(sel->local).c_str(), sel->tid,
                        (sel->flags & kFlagTls) ? ", TLS plaintext" : "",
                        (sel->flags & kFlagGuessed) ? " (socket: the one this thread last used)" : "");

    if (ImGui::BeginTabBar("##pkt"))
    {
        if (ImGui::BeginTabItem("Hex"))
        {
            HexDump("##hex", sel->data, ImGui::GetContentRegionAvail().y - ImGui::GetFrameHeightWithSpacing(), m_mono);
            if (ImGui::Button(ICON_COPY "  Copy hex")) ImGui::SetClipboardText(HexLine(sel->data).c_str());
            ImGui::SameLine();
            if (ImGui::Button(ICON_COPY "  Copy text")) ImGui::SetClipboardText(Printable(sel->data, sel->data.size()).c_str());
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Text"))
        {
            if (m_mono) ImGui::PushFont(m_mono);
            if (ImGui::BeginChild("##txt", ImVec2(-FLT_MIN, -FLT_MIN), ImGuiChildFlags_Borders, ImGuiWindowFlags_HorizontalScrollbar))
            {
                // Lines as sent: keep the line breaks, dot out the other control bytes.
                std::string t;
                for (char c : sel->data)
                    t += (c == '\n' || ((unsigned char)c >= 32 && (unsigned char)c < 127)) ? c : (c == '\r' ? '\0' : '.');
                t.erase(std::remove(t.begin(), t.end(), '\0'), t.end());
                ImGui::TextUnformatted(t.c_str(), t.c_str() + t.size());
            }
            ImGui::EndChild();
            if (m_mono) ImGui::PopFont();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Resend"))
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
            ImGui::TextWrapped("Sends this packet's bytes again from x90, on a new connection of its own (not the "
                               "program's), and shows what comes back. TLS sends the plaintext over a new TLS session.");
            const char* protos[] = { "TCP", "TLS", "UDP" };
            ImGui::SetNextItemWidth(Px(80));
            ImGui::Combo("##proto", &m_netProto, protos, 3);
            ImGui::SameLine();
            ImGui::SetNextItemWidth(Px(260));
            ImGui::InputTextWithHint("##host", "host or IP", m_netHost, sizeof(m_netHost));
            ImGui::SameLine();
            ImGui::SetNextItemWidth(Px(80));
            ImGui::InputInt("##port", &m_netPort, 0, 0);
            m_netPort = std::clamp(m_netPort, 0, 65535);
            if (m_netProto == 1)
            {
                ImGui::SameLine();
                ImGui::Checkbox("Check certificate", &m_netVerify);
            }
            ImGui::SameLine();
            ImGui::BeginDisabled(m_netResend.Busy() || !m_netHost[0] || !m_netPort || sel->data.empty());
            if (Glass::AccentButton(ICON_FORWARD "  Send"))
                m_netResend.Start((Resender::Proto)m_netProto, m_netHost, (uint16_t)m_netPort, sel->data, m_netVerify);
            ImGui::EndDisabled();
            std::string status, reply;
            m_netResend.Result(status, reply);
            if (!status.empty()) ImGui::TextWrapped("%s", status.c_str());
            if (!reply.empty()) HexDump("##reply", reply, ImGui::GetContentRegionAvail().y, m_mono);
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    ImGui::End();
}
