// Global hotkeys: key combinations that work while the game has focus (x90 polls the keyboard, so
// the keys still reach the game). Each one freezes or sets an address-list value, toggles a code
// patch, switches the speedhack, or runs the C++ hook's OnRun. Saved to hotkeys.txt.
#include "app/app.h"
#include "app/app_ui.h"
#include "core/paths.h"
#include "ui/ui.h"
#include "misc/cpp/imgui_stdlib.h"

#include <windows.h>
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <sstream>

namespace
{
const std::wstring& HotkeyFile()
{
    static const std::wstring path = DataPath(L"hotkeys.txt", L"x90_hotkeys.txt");
    return path;
}

enum HotkeyAction { kFreeze, kSetValue, kPatch, kSpeed, kCppRun, kActionCount };
const char* const kActionNames[] = { "Toggle freeze", "Set value", "Toggle code patch", "Toggle speed", "Run C++ script (main)" };

bool Down(int vk) { return (GetAsyncKeyState(vk) & 0x8000) != 0; }

std::string DisplayKeyName(int vk)
{
    switch (vk)
    {
    case VK_LEFT: return "Left";
    case VK_RIGHT: return "Right";
    case VK_UP: return "Up";
    case VK_DOWN: return "Down";
    case VK_INSERT: return "Insert";
    case VK_DELETE: return "Delete";
    case VK_HOME: return "Home";
    case VK_END: return "End";
    case VK_PRIOR: return "Page Up";
    case VK_NEXT: return "Page Down";
    case VK_XBUTTON1: return "Mouse 4";
    case VK_XBUTTON2: return "Mouse 5";
    case VK_MBUTTON: return "Middle mouse";
    }
    if (vk >= VK_F1 && vk <= VK_F24) return "F" + std::to_string(vk - VK_F1 + 1);
    if (vk >= VK_NUMPAD0 && vk <= VK_NUMPAD9) return "Num " + std::to_string(vk - VK_NUMPAD0);
    wchar_t w[64];
    UINT sc = MapVirtualKeyW(vk, MAPVK_VK_TO_VSC);
    if (sc && GetKeyNameTextW((LONG)(sc << 16), w, 64) > 0) return WideToUtf8(w);
    char b[16];
    snprintf(b, sizeof(b), "Key 0x%02X", vk);
    return b;
}

std::string ComboText(const Hotkey& h)
{
    if (!h.vk) return "(none)";
    std::string s;
    if (h.ctrl) s += "Ctrl+";
    if (h.shift) s += "Shift+";
    if (h.alt) s += "Alt+";
    return s + DisplayKeyName(h.vk);
}

bool IsModifier(int vk)
{
    return vk == VK_SHIFT || vk == VK_CONTROL || vk == VK_MENU || vk == VK_LSHIFT || vk == VK_RSHIFT || vk == VK_LCONTROL ||
           vk == VK_RCONTROL || vk == VK_LMENU || vk == VK_RMENU || vk == VK_LWIN || vk == VK_RWIN;
}

// Keys a hotkey may use: everything but the modifiers, left/right mouse and Escape (cancels capture).
bool Bindable(int vk) { return vk > VK_RBUTTON && vk != VK_ESCAPE && vk != VK_CANCEL && !IsModifier(vk); }

std::string Field(std::istringstream& in)
{
    std::string f;
    std::getline(in, f, '\t');
    return f;
}
} // namespace

void App::SaveHotkeys()
{
    std::ofstream out(HotkeyFile(), std::ios::trunc);
    out << "# x90 hotkeys: vk ctrl shift alt action target value enabled (tab separated)\n";
    for (const auto& h : m_hotkeys)
        out << h.vk << '\t' << h.ctrl << '\t' << h.shift << '\t' << h.alt << '\t' << h.action << '\t' << h.target << '\t'
            << h.value << '\t' << h.enabled << '\n';
}

void App::PollHotkeys()
{
    if (!m_hotkeysLoaded)
    {
        m_hotkeysLoaded = true;
        std::ifstream in(HotkeyFile());
        std::string line;
        while (std::getline(in, line))
        {
            if (line.empty() || line[0] == '#') continue;
            std::istringstream ls(line);
            Hotkey h;
            h.vk = atoi(Field(ls).c_str());
            h.ctrl = Field(ls) == "1";
            h.shift = Field(ls) == "1";
            h.alt = Field(ls) == "1";
            h.action = std::clamp(atoi(Field(ls).c_str()), 0, (int)kActionCount - 1);
            h.target = Field(ls);
            h.value = Field(ls);
            h.enabled = Field(ls) != "0";
            h.down = true; // don't fire for a key that happens to be held at startup
            m_hotkeys.push_back(h);
        }
    }

    const bool ctrl = Down(VK_CONTROL), shift = Down(VK_SHIFT), alt = Down(VK_MENU);
    CtEntry* tableCapture = m_tableCapture ? FindEntry(m_table.entries, m_tableCapture) : nullptr;
    if ((m_hkCapture >= 0 && m_hkCapture < (int)m_hotkeys.size()) || tableCapture)
    {
        // Wait until everything is released, then take the next key pressed with its modifiers.
        bool any = false;
        for (int vk = VK_MBUTTON; vk <= 0xFE && !any; vk++) any = Bindable(vk) && Down(vk);
        if (Down(VK_ESCAPE)) { m_hkCapture = -1; m_tableCapture = 0; return; }
        if (!m_hkCaptureArmed) { m_hkCaptureArmed = !any; return; }
        for (int vk = VK_MBUTTON; vk <= 0xFE; vk++)
            if (Bindable(vk) && Down(vk))
            {
                if (tableCapture)
                {
                    CtHotkey& k = tableCapture->hotkey;
                    k.vk = vk;
                    k.ctrl = ctrl;
                    k.shift = shift;
                    k.alt = alt;
                    k.down = true;
                    m_tableCapture = 0;
                    m_table.dirty = true;
                    return;
                }
                Hotkey& h = m_hotkeys[m_hkCapture];
                h.vk = vk;
                h.ctrl = ctrl;
                h.shift = shift;
                h.alt = alt;
                h.down = true;
                m_hkCapture = -1;
                SaveHotkeys();
                return;
            }
        return;
    }
    m_hkCapture = -1;
    m_tableCapture = 0;

    // Typing in one of x90's own text boxes isn't a hotkey.
    const bool typingHere = GetForegroundWindow() == (HWND)m_hwnd && ImGui::GetIO().WantTextInput;
    for (auto& h : m_hotkeys)
    {
        const bool now = h.vk && Down(h.vk) && h.ctrl == ctrl && h.shift == shift && h.alt == alt;
        if (now && !h.down && h.enabled && !typingHere) RunHotkey(h);
        h.down = h.vk && Down(h.vk);
    }
    // Cheat-table entries carry their own hotkeys: each one toggles its entry.
    std::vector<int> toggle;
    ForEachEntry(m_table.entries, [&](CtEntry& e, int) {
        CtHotkey& k = e.hotkey;
        if (!k.vk || e.kind == CtKind::Group) return;
        const bool now = Down(k.vk) && k.ctrl == ctrl && k.shift == shift && k.alt == alt;
        if (now && !k.down && !typingHere) toggle.push_back(e.id);
        k.down = Down(k.vk);
    });
    for (int id : toggle)
        if (CtEntry* e = FindEntry(m_table.entries, id))
        {
            Log("Hotkey " + HotkeyText(e->hotkey) + ": " + e->name + (e->active ? " off" : " on"));
            TableSetActive(*e, !e->active);
        }
}

void App::RunHotkey(const Hotkey& h)
{
    const std::string keys = ComboText(h);
    if (!m_proc.IsOpen()) { Log("Hotkey " + keys + ": no process attached"); return; }
    switch (h.action)
    {
    case kFreeze:
    case kSetValue:
    {
        WatchEntry* w = nullptr;
        for (auto& e : m_watches)
            if (e.expression == h.target) { w = &e; break; }
        if (!w) { Log("Hotkey " + keys + ": " + h.target + " is not in the address list"); return; }
        w->resolved = EvaluateAddress(m_proc, w->expression, w->address, &w->error);
        if (h.action == kFreeze)
        {
            const bool on = !w->frozen;
            if (SetWatchFrozen(*w, on)) Log("Hotkey " + keys + ": " + (on ? "froze " : "unfroze ") + w->description);
            else Log("Hotkey " + keys + ": could not read " + w->expression);
        }
        else if (WriteWatch(*w, h.value))
            Log("Hotkey " + keys + ": " + w->description + " = " + h.value);
        else
            Log("Hotkey " + keys + ": could not write " + h.value + " to " + w->expression);
        break;
    }
    case kPatch:
    {
        const uint64_t a = strtoull(h.target.c_str(), nullptr, 16);
        const CodePatch* p = m_patchmgr.Find(a);
        if (!p) { Log("Hotkey " + keys + ": no code patch at " + h.target); return; }
        const bool on = !p->enabled;
        m_patchmgr.SetEnabled(m_proc, a, on);
        Log("Hotkey " + keys + ": patch at " + p->location + (on ? " on" : " off"));
        break;
    }
    case kSpeed:
    {
        double v = atof(h.value.c_str());
        if (v <= 0) v = 2.0;
        const double target = m_speed.Installed() && std::abs(m_speed.Speed() - v) < 1e-6 ? 1.0 : v;
        if (SetGameSpeed(target))
        {
            char b[64];
            snprintf(b, sizeof(b), ": speed %.2fx", target);
            Log("Hotkey " + keys + b);
        }
        break;
    }
    case kCppRun:
        Log("Hotkey " + keys + ": running main");
        CppRun();
        break;
    }
}

void App::DrawHotkeys()
{
    if (!Glass::BeginPanel(kWinHotkeys, &m_showHotkeys, ImVec2(Px(820), Px(380)))) return;

    ImGui::TextDisabled("Hotkeys work while the game has focus; the keys still reach the game. Saved in %%APPDATA%%\\x90.");
    if (ImGui::Button(ICON_ADD "  Add hotkey"))
    {
        Hotkey h;
        if (!m_watches.empty()) h.target = m_watches.front().expression;
        m_hotkeys.push_back(h);
        m_hkCapture = (int)m_hotkeys.size() - 1;
        m_hkCaptureArmed = false;
        SaveHotkeys();
    }
    if (m_hotkeys.empty())
    {
        Glass::EmptyState(ICON_FLASH, "No hotkeys",
                          "Bind a key to freeze or set an address-list value, toggle a code patch, switch the speedhack "
                          "or run your script's main.",
                          nullptr);
        ImGui::End();
        return;
    }

    bool changed = false;
    int remove = -1;
    const ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY;
    if (ImGui::BeginTable("##hotkeys", 6, tf))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("On", ImGuiTableColumnFlags_WidthFixed, Px(30));
        ImGui::TableSetupColumn("Keys", ImGuiTableColumnFlags_WidthFixed, Px(150));
        ImGui::TableSetupColumn("Action", ImGuiTableColumnFlags_WidthFixed, Px(160));
        ImGui::TableSetupColumn("Target", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthFixed, Px(110));
        ImGui::TableSetupColumn("##del", ImGuiTableColumnFlags_WidthFixed, Px(30));
        ImGui::TableHeadersRow();
        for (int i = 0; i < (int)m_hotkeys.size(); i++)
        {
            Hotkey& h = m_hotkeys[i];
            ImGui::PushID(i);
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            changed |= ImGui::Checkbox("##on", &h.enabled);

            ImGui::TableNextColumn();
            const bool capturing = m_hkCapture == i;
            std::string label = capturing ? "Press keys... (Esc)" : ComboText(h);
            if (capturing) ImGui::PushStyleColor(ImGuiCol_Text, kColAccent);
            if (ImGui::Button((label + "##keys").c_str(), ImVec2(-FLT_MIN, 0)))
            {
                m_hkCapture = capturing ? -1 : i;
                m_hkCaptureArmed = false;
            }
            if (capturing) ImGui::PopStyleColor();

            ImGui::TableNextColumn();
            ImGui::SetNextItemWidth(-FLT_MIN);
            if (ImGui::Combo("##act", &h.action, kActionNames, kActionCount))
            {
                h.target.clear();
                if ((h.action == kFreeze || h.action == kSetValue) && !m_watches.empty()) h.target = m_watches.front().expression;
                if (h.action == kPatch && !m_patchmgr.Empty())
                {
                    char b[32];
                    snprintf(b, sizeof(b), "%llX", (unsigned long long)m_patchmgr.All().front().address);
                    h.target = b;
                }
                if (h.action == kSpeed && h.value.empty()) h.value = "2";
                changed = true;
            }

            ImGui::TableNextColumn();
            ImGui::SetNextItemWidth(-FLT_MIN);
            if (h.action == kFreeze || h.action == kSetValue)
            {
                std::string shown = h.target.empty() ? "(pick an address-list entry)" : h.target;
                for (const auto& w : m_watches)
                    if (w.expression == h.target) { shown = w.description + "  (" + w.expression + ")"; break; }
                if (ImGui::BeginCombo("##tgt", shown.c_str()))
                {
                    if (m_watches.empty()) ImGui::TextDisabled("The address list is empty.");
                    for (int k = 0; k < (int)m_watches.size(); k++)
                    {
                        const auto& w = m_watches[k];
                        ImGui::PushID(k);
                        if (ImGui::Selectable((w.description + "  (" + w.expression + ")").c_str(), w.expression == h.target))
                        {
                            h.target = w.expression;
                            changed = true;
                        }
                        ImGui::PopID();
                    }
                    ImGui::EndCombo();
                }
            }
            else if (h.action == kPatch)
            {
                const uint64_t a = strtoull(h.target.c_str(), nullptr, 16);
                const CodePatch* cur = m_patchmgr.Find(a);
                std::string shown = cur ? cur->location + "  " + cur->label : h.target.empty() ? "(pick a code patch)" : h.target + " (gone)";
                if (ImGui::BeginCombo("##tgt", shown.c_str()))
                {
                    if (m_patchmgr.Empty()) ImGui::TextDisabled("No code patches. Make one in the Decompile window.");
                    for (const auto& p : m_patchmgr.All())
                    {
                        char b[32];
                        snprintf(b, sizeof(b), "%llX", (unsigned long long)p.address);
                        if (ImGui::Selectable((p.location + "  " + p.label + "##" + b).c_str(), p.address == a))
                        {
                            h.target = b;
                            changed = true;
                        }
                    }
                    ImGui::EndCombo();
                }
            }
            else if (h.action == kSpeed)
                ImGui::TextDisabled("between 1x and the speed set here");
            else
                ImGui::TextDisabled("the Scripts window's main, with its params");

            ImGui::TableNextColumn();
            if (h.action == kSetValue || h.action == kSpeed)
            {
                ImGui::SetNextItemWidth(-FLT_MIN);
                changed |= ImGui::InputTextWithHint("##val", h.action == kSpeed ? "2" : "value", &h.value);
            }

            ImGui::TableNextColumn();
            if (ImGui::SmallButton(ICON_DELETE)) remove = i;
            ImGui::SetItemTooltip("Remove this hotkey");
            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    if (remove >= 0)
    {
        m_hotkeys.erase(m_hotkeys.begin() + remove);
        if (m_hkCapture == remove) m_hkCapture = -1;
        else if (m_hkCapture > remove) m_hkCapture--;
        changed = true;
    }
    if (changed && !ImGui::IsAnyItemActive()) SaveHotkeys();
    else if (changed) m_hkSaveAt = ImGui::GetTime() + 0.5;
    if (m_hkSaveAt > 0 && ImGui::GetTime() > m_hkSaveAt && !ImGui::IsAnyItemActive()) { m_hkSaveAt = 0; SaveHotkeys(); }
    ImGui::End();
}
