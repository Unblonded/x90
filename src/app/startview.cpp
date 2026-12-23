// The start screen: what x90 shows until a process is attached. Running programs as cards (the ones
// used before come first), and shortcuts to what works without a game. It takes the place of the docked
// panels, whose layout is kept.
#include "app/app.h"
#include "app/app_ui.h"
#include "ui/ui.h"
#include "imgui_internal.h"

#include <algorithm>
#include <chrono>
#include <cstring>

#include <shellapi.h>

// Every window flag the menus can switch: opening any of them leaves the start screen.
uint64_t App::OpenPanelBits() const
{
    const bool on[] = { m_showScanner, m_showResults, m_showHex, m_showWatch, m_showRegions, m_showModules, m_showLog,
                        m_showDecompile, m_showTable, m_showCppHook, m_showScriptGui, m_showStructs, m_showGraph, m_showSpeed,
                        m_showOverlay, m_showPackets, m_showUnity, m_showStrings, m_showCodeFilter, m_showHotkeys,
                        m_showPtrScan, m_showAob, m_showSymbols, m_showInjected, m_showBreak };
    uint64_t bits = 0;
    for (size_t i = 0; i < std::size(on); i++) bits |= (uint64_t)on[i] << i;
    return bits;
}

void App::ShowStart()
{
    m_start = true;
    m_startAge = 0.f;
    m_startPanels = OpenPanelBits();
    m_startPoll = 0;
    m_startFocus = true;
}

// The project IDE: this same exe, in a window of its own.
void App::OpenMaster()
{
    wchar_t self[MAX_PATH * 2];
    const DWORD n = GetModuleFileNameW(nullptr, self, (DWORD)std::size(self));
    ShellExecuteW(nullptr, L"open", std::wstring(self, n).c_str(), L"--master", nullptr, SW_SHOWNORMAL);
}

// Programs with a window, and any used before (a console game has no window of its own), in the order shown.
void App::PollStartList()
{
    if (m_startJob.valid() && m_startJob.wait_for(std::chrono::seconds(0)) == std::future_status::ready)
    {
        m_startList = m_startJob.get();
        m_startListed = true;
        // Part of Windows, each with a window title of its own. "All processes" still has them.
        static const char* const kShell[] = { "explorer.exe", "ApplicationFrameHost.exe", "TextInputHost.exe", "ShellExperienceHost.exe",
                                              "SearchHost.exe", "StartMenuExperienceHost.exe", "SystemSettings.exe" };
        const DWORD self = GetCurrentProcessId();
        std::erase_if(m_startList, [&](const ProcessInfo& p) {
            if (!p.accessible || p.pid == self) return true;
            if (RecentRank(p.name) != INT_MAX) return false;
            if (p.title.empty()) return true;
            for (const char* s : kShell)
                if (_stricmp(p.name.c_str(), s) == 0) return true;
            return false;
        });
        std::sort(m_startList.begin(), m_startList.end(), [&](const ProcessInfo& a, const ProcessInfo& b) {
            const int ra = RecentRank(a.name), rb = RecentRank(b.name);
            if (ra != rb) return ra < rb;
            const int c = _stricmp(a.name.c_str(), b.name.c_str());
            return c ? c < 0 : a.pid < b.pid;
        });
    }
    // Listed on another thread: asking every process for its path takes a few milliseconds.
    const uint64_t now = GetTickCount64();
    if (!m_startJob.valid() && (!m_startPoll || now - m_startPoll > 1500))
    {
        m_startPoll = now;
        m_startJob = std::async(std::launch::async, [] { return Process::Enumerate(); });
    }
}

int App::RecentRank(const std::string& name) const
{
    for (size_t i = 0; i < m_recentProcs.size(); i++)
        if (_stricmp(m_recentProcs[i].c_str(), name.c_str()) == 0) return (int)i;
    return INT_MAX;
}

void App::RememberProcess(const std::string& name)
{
    std::erase_if(m_recentProcs, [&](const std::string& s) { return _stricmp(s.c_str(), name.c_str()) == 0; });
    m_recentProcs.insert(m_recentProcs.begin(), name);
    if (m_recentProcs.size() > 8) m_recentProcs.resize(8);
}

void App::DrawStart()
{
    PollStartList();
    m_startAge += ImMin(ImGui::GetIO().DeltaTime, 1.f / 30.f);

    ImGui::BeginChild("##startbody", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_NoBackground);
    const ImGuiStyle& style = ImGui::GetStyle();
    const ImVec2 avail = ImGui::GetContentRegionAvail();
    const float W = IM_TRUNC(ImMin(avail.x - Px(40), Px(940))), x0 = IM_TRUNC((avail.x - W) * 0.5f), gap = IM_ROUND(Px(10));
    float y = IM_TRUNC(ImMax(Px(24), avail.y * 0.14f));
    if (W < Px(160)) { ImGui::EndChild(); return; }
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImFont* bold = Glass::GetFonts().bold ? Glass::GetFonts().bold : ImGui::GetFont();
    ImFont* title = Glass::GetFonts().title ? Glass::GetFonts().title : bold;
    auto col = [](const ImVec4& c, float a) { return ImGui::GetColorU32(ImVec4(c.x, c.y, c.z, c.w * a)); };
    auto fadeIn = [&](float delay) { ImGui::PushStyleVar(ImGuiStyleVar_Alpha, style.Alpha * Glass::Reveal(m_startAge, delay, 0.25f)); };

    // Header: the mark, what to do, and the way past this screen.
    const float logo = IM_ROUND(Px(46));
    ImGui::SetCursorPos(ImVec2(x0, y));
    Glass::AsmLogo(dl, ImGui::GetCursorScreenPos(), logo, m_mono);
    fadeIn(0.f);
    const float tx = x0 + logo + Px(16), lineH = ImGui::GetTextLineHeight();
    ImGui::PushFont(title);
    const float titleH = ImGui::GetTextLineHeight();
    ImGui::SetCursorPos(ImVec2(tx, y + IM_ROUND((logo - titleH - lineH - Px(2)) * 0.5f)));
    const float subY = ImGui::GetCursorPosY() + titleH + Px(2);
    ImGui::TextUnformatted("Pick a game");
    ImGui::PopFont();
    ImGui::SetCursorPos(ImVec2(tx, subY));
    if (m_reattachName.empty()) ImGui::TextDisabled("Click a running program to attach to it");
    else ImGui::TextDisabled("Waiting for %s to start, or pick another program", m_reattachName.c_str());
    const char* skip = "Show the panels  " ICON_FORWARD;
    const float skipW = ImGui::CalcTextSize(skip).x + style.FramePadding.x * 2;
    if (W > logo + skipW + Px(360))
    {
        ImGui::SetCursorPos(ImVec2(x0 + W - skipW, y + (logo - ImGui::GetFrameHeight()) * 0.5f));
        if (ImGui::Button(skip)) m_start = false;
        ImGui::SetItemTooltip("Scanner, Memory View and the rest, without a game.\nView > Start screen brings this back.");
    }
    ImGui::PopStyleVar();
    y += logo + Px(22);

    // Search. Enter attaches to the first card.
    fadeIn(0.04f);
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(Px(12), Px(8)));
    const char* all = ICON_LIST "  All processes";
    const float allW = ImGui::CalcTextSize(all).x + Px(24);
    ImGui::SetCursorPos(ImVec2(x0, y));
    ImGui::SetNextItemWidth(W - allW - gap);
    if (m_startFocus) ImGui::SetKeyboardFocusHere();
    m_startFocus = false;
    const bool enter = ImGui::InputTextWithHint("##startfilter", ICON_SEARCH "  Search by name or window title", m_startFilter,
                                                sizeof(m_startFilter), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine(0, gap);
    if (ImGui::Button(all, ImVec2(allW, 0))) m_openPicker = true;
    ImGui::SetItemTooltip("Every process, with or without a window (Ctrl+O)");
    y += ImGui::GetFrameHeight() + Px(20);
    ImGui::PopStyleVar(2);

    std::vector<const ProcessInfo*> shown;
    for (const ProcessInfo& p : m_startList)
        if (!m_startFilter[0] || ImStristr(p.name.c_str(), nullptr, m_startFilter, nullptr) ||
            ImStristr(p.title.c_str(), nullptr, m_startFilter, nullptr))
            shown.push_back(&p);

    auto section = [&](const char* text, const char* extra, float delay) {
        fadeIn(delay);
        ImGui::SetCursorPos(ImVec2(x0, y));
        ImGui::PushFont(bold);
        ImGui::TextUnformatted(text);
        ImGui::PopFont();
        if (extra && *extra)
        {
            ImGui::SameLine(0, Px(8));
            ImGui::TextDisabled("%s", extra);
        }
        ImGui::PopStyleVar();
        y += lineH + Px(9);
    };

    // One card: a hit area, then its surface. `order` staggers how they come in. Returns true when clicked;
    // `box` is where to draw, and the style alpha is left at the card's until ImGui::PopStyleVar().
    struct CardBox
    {
        ImVec2 a, b;
        float lit = 0.f;
    };
    auto card = [&](const char* id, ImVec2 pos, ImVec2 size, int order, CardBox& box) {
        ImGui::SetCursorPos(pos);
        const bool pressed = ImGui::InvisibleButton(id, size, ImGuiButtonFlags_EnableNav);
        const bool over = ImGui::IsItemHovered(), held = ImGui::IsItemActive();
        const float in = Glass::Reveal(m_startAge, 0.07f + 0.022f * (float)order, 0.26f);
        box.a = ImGui::GetItemRectMin();
        box.a.y += IM_ROUND((1.f - in) * Px(12));
        box.b = ImVec2(box.a.x + size.x, box.a.y + size.y);
        box.lit = Glass::Fade(ImGui::GetItemID(), over, over ? 24.f : 12.f);
        ImGui::PushStyleVar(ImGuiStyleVar_Alpha, style.Alpha * in);
        const float r = Px(9);
        ImVec4 fill = style.Colors[ImGuiCol_WindowBg];
        fill.w = 1.f;
        dl->AddRectFilled(box.a, box.b, col(fill, 1.f), r);
        if (box.lit > 0.f) dl->AddRectFilled(box.a, box.b, col(Glass::kAccent, (held ? 0.17f : 0.10f) * box.lit), r);
        dl->AddRect(box.a, box.b, col(ImVec4(1, 1, 1, 1), 0.075f * (1.f - box.lit)), r);
        if (box.lit > 0.f) dl->AddRect(box.a, box.b, col(Glass::kAccent, 0.62f * box.lit), r);
        return pressed;
    };
    auto text = [&](ImFont* font, ImVec2 p, float right, ImU32 c, const char* s) { // one line, cut with "..." at `right`
        if (right <= p.x) return;
        ImGui::PushFont(font);
        ImGui::PushStyleColor(ImGuiCol_Text, c);
        ImGui::RenderTextEllipsis(dl, p, ImVec2(right, p.y + ImGui::GetTextLineHeight()), right, right, s, nullptr, nullptr);
        ImGui::PopStyleColor();
        ImGui::PopFont();
    };

    // Running programs.
    char count[64] = "";
    if (m_startListed) snprintf(count, sizeof(count), "%zu", shown.size());
    section("Running now", count, 0.06f);
    const int cols = ImClamp((int)((W + gap) / (Px(270) + gap)), 1, 3), maxCards = cols * 5;
    // Columns on whole pixels that together end exactly at the right edge.
    auto column = [&](int i, int of, float& x) {
        const float step = (W + gap) / (float)of;
        x = x0 + IM_ROUND(step * (float)i);
        return x0 + IM_ROUND(step * (float)(i + 1)) - gap - x;
    };
    const float cardH = IM_ROUND(Px(56));
    DWORD chosen = enter && !shown.empty() ? shown[0]->pid : 0;
    const int n = ImMin((int)shown.size(), maxCards);
    int loaded = 0; // a few new icons a frame, so the screen comes up without a stall
    for (int i = 0; i < n; i++)
    {
        const ProcessInfo& p = *shown[i];
        ImGui::PushID((int)p.pid);
        CardBox c;
        float x;
        const float w = column(i % cols, cols, x);
        if (card("##app", ImVec2(x, y + (float)(i / cols) * (cardH + gap)), ImVec2(w, cardH), i, c))
            chosen = p.pid;
        const float midY = (c.a.y + c.b.y) * 0.5f, iconS = IM_ROUND(Px(30)), ix = c.a.x + Px(14), iy = IM_ROUND(midY - iconS * 0.5f);
        ImTextureID icon = 0;
        if (HasProcIcon(p.path, true) || loaded++ < 2) icon = ProcIcon(p.path, true);
        if (icon) dl->AddImage(icon, ImVec2(ix, iy), ImVec2(ix + iconS, iy + iconS), ImVec2(0, 0), ImVec2(1, 1), col(ImVec4(1, 1, 1, 1), 1.f));
        else
        {
            dl->AddRectFilled(ImVec2(ix, iy), ImVec2(ix + iconS, iy + iconS), col(ImVec4(1, 1, 1, 1), 0.05f), Px(7));
            const ImVec2 is = ImGui::CalcTextSize(ICON_MONITOR);
            dl->AddText(ImVec2(ix + (iconS - is.x) * 0.5f, midY - is.y * 0.5f), ImGui::GetColorU32(ImGuiCol_TextDisabled), ICON_MONITOR);
        }

        // On the right, what it is; under the mouse, what a click does.
        const bool recent = RecentRank(p.name) != INT_MAX;
        const char *tag = recent ? "Recent" : p.is64 ? "x64" : "x86", *act = "Attach  " ICON_FORWARD;
        const float tagW = ImGui::CalcTextSize(tag).x, actW = ImGui::CalcTextSize(act).x, right = c.b.x - Px(14), ty = IM_ROUND(midY - lineH * 0.5f);
        dl->AddText(ImVec2(right - tagW, ty), recent ? col(Glass::kAccentHi, 1.f - c.lit) : ImGui::GetColorU32(ImGuiCol_TextDisabled, 1.f - c.lit), tag);
        if (c.lit > 0.f) dl->AddText(ImVec2(IM_ROUND(right - actW - (1.f - c.lit) * Px(8)), ty), col(Glass::kAccentHi, c.lit), act);
        const float tl = ix + iconS + Px(12), tr = right - ImLerp(tagW, actW, c.lit) - Px(10);
        text(bold, ImVec2(tl, IM_ROUND(midY - lineH - Px(1))), tr, ImGui::GetColorU32(ImGuiCol_Text), p.name.c_str());
        text(ImGui::GetFont(), ImVec2(tl, IM_ROUND(midY + Px(1))), tr, ImGui::GetColorU32(ImGuiCol_TextDisabled),
             p.title.empty() ? ("PID " + std::to_string(p.pid)).c_str() : p.title.c_str());
        ImGui::PopStyleVar();
        ImGui::PopID();
    }
    y += (float)((n + cols - 1) / cols) * (cardH + gap);
    if (n == 0)
    {
        ImGui::SetCursorPos(ImVec2(x0, y));
        if (m_startListed) ImGui::TextDisabled(m_startFilter[0] ? "No running program matches. All processes also lists those without a window."
                                                                : "No programs with a window are running.");
        y += lineH + gap;
    }
    else if ((int)shown.size() > n)
    {
        ImGui::SetCursorPos(ImVec2(x0, y));
        ImGui::TextDisabled("%d more: search above, or open All processes", (int)shown.size() - n);
        y += lineH + gap;
    }
    y += Px(14);

    // What works without a game.
    section("Without a game", "", 0.12f);
    struct Tile
    {
        const char *icon, *name, *tip;
        std::function<void()> open;
    };
    const Tile tiles[] = {
        { ICON_PIN, "Open a table", "Load a saved cheat table (.x90t)", [this] { TableRequestOpen(); } },
        { ICON_PACKAGE, "x90 master", "The project editor, in a window of its own", [this] { OpenMaster(); } },
        // These two fit on top of this screen.
        { ICON_HELP, "Scripting guide", "How to write hooks in C++, with examples", [this] { OpenWindow(m_showHookGuide, kWinHookGuide); m_start = true; } },
        { ICON_CALC, "Calculator", "Hex and decimal calculator", [this] { OpenWindow(m_showCalc, kWinCalc); m_start = true; } },
        { ICON_SETTINGS, "Settings", "Accent colour, zoom, scanner and more (Ctrl+,)", [this] { m_showSettings = true; } },
    };
    const int nTiles = (int)std::size(tiles), tileCols = ImClamp((int)((W + gap) / (Px(150) + gap)), 1, nTiles);
    const float tileH = IM_ROUND(Px(42));
    for (int i = 0; i < nTiles; i++)
    {
        CardBox c;
        float x;
        const float w = column(i % tileCols, tileCols, x);
        const bool pressed = card(tiles[i].name, ImVec2(x, y + (float)(i / tileCols) * (tileH + gap)), ImVec2(w, tileH), n + i, c);
        ImGui::SetItemTooltip("%s", tiles[i].tip);
        const float ty = IM_ROUND((c.a.y + c.b.y - lineH) * 0.5f);
        dl->AddText(ImVec2(c.a.x + Px(14), ty), ImGui::GetColorU32(ImGuiCol_Text), tiles[i].icon);
        text(ImGui::GetFont(), ImVec2(c.a.x + Px(42), ty), c.b.x - Px(10), ImGui::GetColorU32(ImGuiCol_Text), tiles[i].name);
        ImGui::PopStyleVar();
        if (pressed) tiles[i].open();
    }
    y += (float)((nTiles + tileCols - 1) / tileCols) * (tileH + gap);
    ImGui::SetCursorPos(ImVec2(x0, y));
    ImGui::Dummy(ImVec2(1, Px(12)));
    ImGui::EndChild();

    if (chosen) Attach(chosen);
}
