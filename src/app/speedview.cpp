// Speedhack window: install the clock hooks and set the target's speed.
#include "app/app.h"
#include "app/app_ui.h"
#include "ui/ui.h"

#include <cmath>

bool App::SetGameSpeed(double speed)
{
    if (!m_proc.IsOpen()) return false;
    std::string err;
    if (!m_speed.Installed())
    {
        if (!m_speed.Install(m_proc, m_detours, err)) { Log("Speedhack: " + err); return false; }
        Log("Speedhack installed");
    }
    if (!m_speed.SetSpeed(m_proc, speed, err)) { Log("Speedhack: " + err); return false; }
    m_speedUi = (float)speed;
    return true;
}

void App::DrawSpeedhack()
{
    if (!Glass::BeginPanel(kWinSpeed, &m_showSpeed, ImVec2(Px(460), Px(360)))) return;

    if (EndIfNoProcess(ICON_FORWARD, "Attach to a 64-bit process to change how fast its clock runs.")) return;
    if (!m_proc.Is64())
    {
        Glass::EmptyState(ICON_FORWARD, "64-bit only", "The speedhack hooks 64-bit clock functions.", nullptr);
        ImGui::End();
        return;
    }

    // Its detours were removed from the Detours tab: start over on the next change.
    if (m_speed.Installed())
    {
        bool any = false;
        for (const auto& h : m_speed.Hooks()) any |= h.entry && m_detours.Find(h.entry);
        if (!any) { m_speed.Reset(); m_speedUi = 1.0f; }
    }

    // Big readout of the current speed.
    ImGui::PushFont(Glass::GetFonts().title ? Glass::GetFonts().title : ImGui::GetFont());
    if (m_speed.Installed()) ImGui::Text("%.2fx", m_speed.Speed());
    else ImGui::TextDisabled("1.00x (off)");
    ImGui::PopFont();
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
    ImGui::TextWrapped("The game's timers (QueryPerformanceCounter, GetTickCount, timeGetTime) run at this rate.");
    ImGui::PopStyleColor();
    ImGui::Spacing();

    ImGui::SetNextItemWidth(-FLT_MIN);
    if (ImGui::SliderFloat("##speed", &m_speedUi, 0.1f, 10.0f, "%.2fx", ImGuiSliderFlags_Logarithmic))
        SetGameSpeed(m_speedUi);
    const float presets[] = { 0.1f, 0.25f, 0.5f, 1.0f, 2.0f, 3.0f, 5.0f, 10.0f };
    for (int i = 0; i < 8; i++)
    {
        if (i) ImGui::SameLine();
        char label[16];
        snprintf(label, sizeof(label), "%gx", presets[i]);
        bool active = m_speed.Installed() && std::fabs(m_speed.Speed() - presets[i]) < 1e-6;
        if (active ? Glass::AccentButton(label) : ImGui::Button(label)) SetGameSpeed(presets[i]);
    }
    ImGui::SetNextItemWidth(Px(120));
    if (ImGui::InputFloat("##exact", &m_speedUi, 0, 0, "%.3fx", ImGuiInputTextFlags_EnterReturnsTrue) && m_speedUi > 0)
        SetGameSpeed(m_speedUi);
    ImGui::SameLine();
    ImGui::TextDisabled("exact speed (Enter)");

    ImGui::Separator();
    if (!m_speed.Installed())
    {
        ImGui::TextWrapped("Nothing is hooked yet. Picking a speed hooks the clock functions in the target "
                           "(small stubs, no DLL), and they stay hooked until you detach; 1x then runs at normal speed.");
    }
    else
    {
        ImGui::TextDisabled("Hooked clocks");
        for (const auto& h : m_speed.Hooks())
        {
            if (h.entry) ImGui::TextColored(kColOk, ICON_SHIELD_FILL "  %s", h.name.c_str());
            else ImGui::TextDisabled(ICON_INFO "  %s - %s", h.name.c_str(), h.note.c_str());
        }
        ImGui::Spacing();
        ImGui::TextWrapped("Changes continue from the current time, so the game never sees its clock jump back. "
                           "Detaching unhooks the clocks; time then snaps back to real time.");
    }
    ImGui::End();
}
