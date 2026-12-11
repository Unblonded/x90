// FPS overlay window and Script GUI window. Both are served by overlay_agent.dll in the game: the FPS
// panel, and the in-game menu showing the C++ scripts' widgets. The agent stays while either is wanted.
#include "app/app.h"
#include "app/app_ui.h"
#include "code/scriptgui_draw.h"
#include "ui/ui.h"

#include <algorithm>
#include <cstdio>

using namespace overlayipc;

namespace
{
struct MenuKey { const char* name; int vk; };
const MenuKey kMenuKeys[] = {
    { "Insert", 0x2D }, { "Home", 0x24 }, { "End", 0x23 }, { "Delete", 0x2E }, { "Page Up", 0x21 },
    { "Page Down", 0x22 }, { "F1", 0x70 }, { "F2", 0x71 }, { "F3", 0x72 }, { "F4", 0x73 }, { "F5", 0x74 },
    { "F6", 0x75 }, { "F7", 0x76 }, { "F8", 0x77 }, { "F9", 0x78 }, { "F10", 0x79 }, { "F11", 0x7A },
    { "F12", 0x7B }, { "Pause", 0x13 }, { "Scroll Lock", 0x91 },
};
} // namespace

const char* App::MenuKeyName(int vk)
{
    for (const MenuKey& k : kMenuKeys)
        if (k.vk == vk) return k.name;
    return "?";
}

bool App::MenuKeyCombo(const char* id, int& vk)
{
    bool changed = false;
    if (ImGui::BeginCombo(id, MenuKeyName(vk)))
    {
        for (const MenuKey& k : kMenuKeys)
            if (ImGui::Selectable(k.name, k.vk == vk) && k.vk != vk) { vk = k.vk; changed = true; }
        ImGui::EndCombo();
    }
    return changed;
}

std::vector<App::ScriptSource> App::ScriptSources()
{
    std::vector<ScriptSource> out;
    for (int t = 0; t < (int)m_cppTabs.size(); t++)
    {
        CppHook* h = (t == m_cppCur) ? m_cpp.get() : m_cppTabs[t].hook.get();
        if (h && h->Loaded() && h->SharedBlock())
            out.push_back({ m_cppTabs[t].name.empty() ? "Scripts" : m_cppTabs[t].name, h->Channel(), h->SharedBlock() });
    }
    ForEachEntry(m_table.entries, [&](CtEntry& e, int) {
        if (e.kind == CtKind::Cpp && e.cpp && e.cpp->Loaded() && e.cpp->SharedBlock())
            out.push_back({ e.name, e.cpp->Channel(), e.cpp->SharedBlock() });
    });
    return out;
}

// Copies the windows' settings into the agent's block (it reads them on every refresh).
void App::PushOverlaySettings()
{
    Block* b = m_overlay.Block();
    if (!b) return;
    b->show = (uint32_t)m_ovlShow;
    b->corner = (uint32_t)m_ovlCorner;
    b->scale = m_ovlScalePct / 100.0f;
    b->opacity = (uint32_t)m_ovlOpacity;
    b->onlyFocused = m_ovlOnlyFocused ? 1u : 0u;
    b->visible = (m_ovlStats && !m_ovlHidden) ? 1u : 0u;
    b->menu = m_ovlMenu ? 1u : 0u;
    b->menuKey = (uint32_t)m_ovlMenuKey;

    // The scripts the menu shows. Only scripts loaded into this same game.
    uint32_t n = 0;
    if (m_ovlMenu && m_proc.IsOpen() && m_proc.Pid() == m_overlay.Pid())
        for (const ScriptSource& src : ScriptSources())
        {
            if (n >= kMaxMenuSources) break;
            MenuSource& m = b->sources[n++];
            m.channel = src.channel;
            strncpy_s(m.name, src.name.c_str(), _TRUNCATE);
        }
    b->sourceCount = n;
}

void App::TickOverlay()
{
    if (!m_overlay.Block())
    {
        m_ovlStats = m_ovlMenu = false;
        return;
    }
    if (m_overlay.Poll() == OverlayHost::State::Off)
    {
        m_ovlStats = m_ovlMenu = false;
        return;
    }
    PushOverlaySettings();
}

bool App::StartOverlayAgent()
{
    if (m_overlay.Block() && m_overlay.Pid() == m_proc.Pid() &&
        (m_overlay.GetState() == OverlayHost::State::On || m_overlay.GetState() == OverlayHost::State::Starting))
        return true;
    if (m_overlay.Block() && m_overlay.GetState() == OverlayHost::State::Stopping)
    {
        Log("Overlay: still being removed from the game, try again in a moment");
        return false;
    }
    std::string err;
    if (!m_overlay.Start(m_proc.Pid(), err))
    {
        Log("Overlay: " + err);
        return false;
    }
    if (m_overlay.Reconnected())
    {
        // Still running from an earlier x90 session: carry on with what it was showing.
        m_ovlStats = m_overlay.Block()->visible != 0;
        m_ovlMenu = m_overlay.Block()->menu != 0;
        Log("Overlay: reconnected to the one already in the game");
    }
    else Log("Overlay: loading into the game");
    return true;
}

// -------------------------------------------------------------------------------------
// Script GUI: renders the widgets that C++ scripts declare through memhook.h's Checkbox(),
// SliderInt(), Button(), etc., here and (optionally) in a menu inside the game.
// -------------------------------------------------------------------------------------
void App::DrawScriptGui()
{
    if (!Glass::BeginPanel(kWinScriptGui, &m_showScriptGui, ImVec2(Px(380), Px(500)))) return;

    // In the game.
    if (m_proc.IsOpen() && m_proc.Is64())
    {
        const OverlayHost::State st = m_overlay.GetState();
        const bool here = m_overlay.Block() && m_overlay.Pid() == m_proc.Pid();
        Block* b = here ? m_overlay.Block() : nullptr;
        if (!m_ovlMenu || !b)
        {
            if (Glass::AccentButton(ICON_PLAY "  Show in the game") && StartOverlayAgent())
            {
                m_ovlMenu = true;
                if (m_overlay.Block()) m_overlay.Block()->menuOpen = 1;
                PushOverlaySettings();
            }
            ImGui::SetItemTooltip("Loads a small DLL that shows these controls in a menu over the game.");
        }
        else if (st == OverlayHost::State::Starting || st == OverlayHost::State::Stopping)
        {
            ImGui::BeginDisabled();
            ImGui::Button(st == OverlayHost::State::Starting ? "Starting..." : "Removing...");
            ImGui::EndDisabled();
        }
        else
        {
            const bool open = b->menuOpen != 0;
            if (ImGui::Button(open ? ICON_EYE "  Hide in game" : ICON_EYE "  Open in game")) b->menuOpen = open ? 0 : 1;
            ImGui::SameLine();
            if (ImGui::Button(ICON_STOP "  Remove"))
            {
                m_ovlMenu = false;
                b->menuOpen = 0;
                if (!m_ovlStats) m_overlay.Stop(); // nothing else needs the DLL
            }
            ImGui::SetItemTooltip("Takes the menu out of the game.");
        }
        ImGui::SameLine();
        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("key");
        ImGui::SameLine();
        ImGui::SetNextItemWidth(Px(110));
        MenuKeyCombo("##menukey", m_ovlMenuKey);
        ImGui::SetItemTooltip("Shows and hides the menu while the game is in front.");
        if (b && m_ovlMenu && b->menuError)
            ImGui::TextColored(kColErr, "The menu couldn't start in the game (no Direct3D 11 device).");
        else if (b && m_ovlMenu && st == OverlayHost::State::On)
        {
            ImGui::TextDisabled("%s in the game shows or hides it.", MenuKeyName(m_ovlMenuKey));
            ImGui::TextDisabled("You can close x90: the scripts and this menu keep running in the game.");
            ImGui::SetItemTooltip("Attaching again later picks them back up. File > Detach takes them out.");
        }
        if (!m_overlay.Error().empty() && !b) ImGui::TextColored(kColErr, "%s", m_overlay.Error().c_str());
        ImGui::Separator();
    }

    std::vector<ScriptSource> sources = ScriptSources();
    sources.erase(std::remove_if(sources.begin(), sources.end(),
                                 [](const ScriptSource& s) { return scriptgui::WidgetCount(s.blk) == 0; }),
                  sources.end());
    if (sources.empty())
    {
        ImGui::TextDisabled("No script has declared any GUI widgets yet.");
        ImGui::Spacing();
        ImGui::TextWrapped("Use Checkbox(), SliderInt(), SliderFloat(), Button(), Combo(), etc. in a C++ script "
                           "to add controls here. They appear as soon as the script is compiled and loaded.");
        ImGui::End();
        return;
    }
    for (size_t si = 0; si < sources.size(); si++)
    {
        if (sources.size() > 1)
        {
            if (si > 0) ImGui::Spacing();
            ImGui::SeparatorText(sources[si].name.c_str());
        }
        scriptgui::DrawWidgets(sources[si].blk, (int)(si * cpphookipc::kMaxGui));
    }
    ImGui::End();
}

void App::DrawOverlay()
{
    if (!Glass::BeginPanel(kWinOverlay, &m_showOverlay, ImVec2(Px(440), Px(560)))) return;

    if (EndIfNoProcess(ICON_PULSE, "Attach to a game to show its FPS, frame times, CPU, GPU and RAM over it.")) return;
    if (!m_proc.Is64())
    {
        Glass::EmptyState(ICON_PULSE, "64-bit only", "The overlay's DLL is 64-bit.", nullptr);
        ImGui::End();
        return;
    }

    const OverlayHost::State st = m_overlay.Poll();
    const bool here = m_overlay.Pid() == m_proc.Pid();
    Block* b = here && m_ovlStats ? m_overlay.Block() : nullptr; // the agent may be in only for the menu

    // Live readout.
    ImGui::PushFont(Glass::GetFonts().title ? Glass::GetFonts().title : ImGui::GetFont());
    if (b && st == OverlayHost::State::On && b->fps > 0) ImGui::Text("%.0f FPS", b->fps);
    else ImGui::TextDisabled(st == OverlayHost::State::Starting ? "Starting..." : "- FPS");
    ImGui::PopFont();
    if (b && st == OverlayHost::State::On)
    {
        if (b->fps > 0)
            ImGui::TextDisabled("%.1f ms a frame, 1%% low %.0f FPS, %ux%u", b->frameMs, b->low1, b->width, b->height);
        else ImGui::TextDisabled("No frames seen yet.");
    }
    else ImGui::TextDisabled("Frames per second, measured inside the game.");
    ImGui::Spacing();

    // Start / stop.
    if (!b || st == OverlayHost::State::Off)
    {
        if (Glass::AccentButton(ICON_PLAY "  Show overlay in the game") && StartOverlayAgent())
        {
            m_ovlStats = true;
            m_ovlHidden = false;
            PushOverlaySettings();
        }
        ImGui::SameLine();
        ImGui::TextDisabled("loads a small DLL");
    }
    else if (st == OverlayHost::State::Stopping)
    {
        ImGui::BeginDisabled();
        ImGui::Button(ICON_STOP "  Removing...");
        ImGui::EndDisabled();
    }
    else
    {
        if (ImGui::Button(ICON_STOP "  Remove overlay"))
        {
            m_ovlStats = false;
            if (!m_ovlMenu) m_overlay.Stop(); // the in-game script menu still uses the DLL otherwise
        }
        ImGui::SameLine();
        if (ImGui::Button(m_ovlHidden ? ICON_EYE "  Show" : ICON_EYE "  Hide")) m_ovlHidden = !m_ovlHidden;
        ImGui::SetItemTooltip("Hides the panel in the game; the counting keeps going.");
    }
    if (!m_overlay.Error().empty()) ImGui::TextColored(kColErr, "%s", m_overlay.Error().c_str());

    // What the agent hooked and saw.
    if (b && st == OverlayHost::State::On)
    {
        ImGui::Spacing();
        ImGui::TextDisabled("%s", b->status);
        const uint32_t seen = b->apis;
        if (seen)
            ImGui::TextColored(kColOk, ICON_SHIELD_FILL "  Frames from %s%s%s, %llu so far", seen & kApiDxgi ? "DirectX" : "",
                               (seen & kApiDxgi) && (seen & kApiOpenGl) ? " and " : "", seen & kApiOpenGl ? "OpenGL" : "",
                               (unsigned long long)b->frames);
        else
            ImGui::TextWrapped(ICON_INFO "  No frames counted yet. Direct3D 10/11/12 and OpenGL are counted; "
                               "Vulkan and Direct3D 9 aren't, and a program that only redraws when something "
                               "changes shows few frames.");
    }

    // What it shows.
    ImGui::SeparatorText("Show");
    struct Item { const char* label; uint32_t bit; };
    const Item items[] = {
        { "FPS", kShowFps }, { "Frame time", kShowFrameTime }, { "1% low FPS", kShowLows },
        { "Frame time graph", kShowGraph }, { "CPU", kShowCpu }, { "GPU", kShowGpu },
        { "RAM", kShowRam }, { "API and resolution", kShowApi }, { "Clock", kShowClock },
    };
    bool changed = false;
    if (ImGui::BeginTable("##ovlshow", 3))
    {
        for (const Item& it : items)
        {
            ImGui::TableNextColumn();
            bool on = (m_ovlShow & it.bit) != 0;
            if (ImGui::Checkbox(it.label, &on))
            {
                m_ovlShow = on ? (m_ovlShow | (int)it.bit) : (m_ovlShow & ~(int)it.bit);
                changed = true;
            }
        }
        ImGui::EndTable();
    }

    ImGui::SeparatorText("Look");
    const float labelW = Px(110);
    const char* corners[] = { "Top left", "Top right", "Bottom left", "Bottom right" };
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Corner");
    ImGui::SameLine(labelW);
    ImGui::SetNextItemWidth(-FLT_MIN);
    changed |= ImGui::Combo("##corner", &m_ovlCorner, corners, 4);
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Size");
    ImGui::SameLine(labelW);
    ImGui::SetNextItemWidth(-FLT_MIN);
    changed |= ImGui::SliderInt("##size", &m_ovlScalePct, 50, 300, "%d%%");
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Background");
    ImGui::SameLine(labelW);
    ImGui::SetNextItemWidth(-FLT_MIN);
    int pct = (m_ovlOpacity * 100 + 127) / 255;
    if (ImGui::SliderInt("##bg", &pct, 0, 100, "%d%% opaque"))
    {
        m_ovlOpacity = pct * 255 / 100;
        changed = true;
    }
    changed |= ImGui::Checkbox("Only while the game is in front", &m_ovlOnlyFocused);
    ImGui::SetItemTooltip("Hides the panel when you switch to another program.");
    (void)changed; // TickOverlay pushes the settings every frame

    ImGui::Spacing();
    ImGui::TextWrapped("The panel is drawn in its own see-through window on top of the game, so clicks go "
                       "through it. It can't show over exclusive fullscreen: use borderless or windowed.");
    ImGui::End();
}
