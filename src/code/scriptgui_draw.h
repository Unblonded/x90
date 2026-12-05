#pragma once
// Draws a C++ script's Script GUI widgets (cpphook_ipc.h GuiWidget) as Dear ImGui controls and writes
// the user's changes straight back into the shared block. Used by x90's Script GUI window and by the
// in-game menu in overlay_agent.dll, so both look and behave the same.
#include "imgui.h"
#include "code/cpphook_ipc.h"

#include <intrin.h>
#include <cstring>

namespace scriptgui
{
// Number of widgets the block declares (0 if none or not a valid block).
inline uint32_t WidgetCount(const cpphookipc::Block* blk)
{
    if (!blk || blk->magic != cpphookipc::kMagic || blk->version != cpphookipc::kVersion) return 0;
    const uint32_t n = blk->guiCount;
    return n < cpphookipc::kMaxGui ? n : cpphookipc::kMaxGui;
}

// idBase keeps ImGui IDs apart when several scripts are drawn in one window.
inline void DrawWidgets(cpphookipc::Block* blk, int idBase)
{
    using namespace cpphookipc;
    const uint32_t count = WidgetCount(blk);
    for (uint32_t i = 0; i < count; i++)
    {
        GuiWidget& w = blk->gui[i];
        char label[sizeof(w.label) + 1];
        memcpy(label, w.label, sizeof(w.label));
        label[sizeof(w.label)] = 0; // the script owns the slot: never trust it to be terminated
        ImGui::PushID(idBase + (int)i);
        switch (w.type)
        {
        case kGuiCheckbox:
        {
            bool v = w.ival != 0;
            if (ImGui::Checkbox(label, &v)) w.ival = v ? 1 : 0;
            break;
        }
        case kGuiSliderInt:
            ImGui::SliderInt(label, &w.ival, w.imin, w.imax);
            break;
        case kGuiSliderFloat:
            ImGui::SliderFloat(label, &w.fval, w.fmin, w.fmax, "%.3f");
            break;
        case kGuiButton:
            if (ImGui::Button(label)) _InterlockedIncrement((volatile long*)&w.clicks); // x90 and the game may both click
            break;
        case kGuiText:
        {
            // Text() keys its slot by where it is in the code ("##text@12:5") and keeps the line in text[];
            // a script built before that used the label itself as the line.
            if (label[0] == '#' && label[1] == '#')
            {
                char line[sizeof(w.text) + 1];
                memcpy(line, w.text, sizeof(w.text));
                line[sizeof(w.text)] = 0;
                ImGui::TextWrapped("%s", line);
            }
            else ImGui::TextUnformatted(label);
            break;
        }
        case kGuiSeparator:
            ImGui::Separator();
            break;
        case kGuiInputInt:
            ImGui::InputInt(label, &w.ival);
            break;
        case kGuiInputFloat:
            ImGui::InputFloat(label, &w.fval, 0.0f, 0.0f, "%.3f");
            break;
        case kGuiCombo:
        {
            // Items are \0-separated and end in \0\0; make sure the copy does, whatever the slot holds.
            char items[sizeof(w.text) + 2];
            memcpy(items, w.text, sizeof(w.text));
            items[sizeof(w.text)] = items[sizeof(w.text) + 1] = 0;
            ImGui::Combo(label, &w.ival, items);
            break;
        }
        case kGuiColorEdit:
        {
            float col[3] = { w.fval, w.fval2, w.fval3 };
            if (ImGui::ColorEdit3(label, col)) { w.fval = col[0]; w.fval2 = col[1]; w.fval3 = col[2]; }
            break;
        }
        case kGuiHeader:
            ImGui::SeparatorText(label);
            break;
        default:
            break;
        }
        ImGui::PopID();
    }
}
} // namespace scriptgui
