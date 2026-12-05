// Symbols window: search every function / global the debug symbols know (PDBs and exports) by name,
// then jump there, set a breakpoint, or use the address anywhere else.
#include "app/app.h"

#include <windows.h>
#include "app/app_ui.h"
#include "ui/ui.h"
#include "imgui_internal.h"

#include <algorithm>
#include <chrono>

void App::OpenSymbols(const std::string& text)
{
    if (!text.empty()) snprintf(m_symText, sizeof(m_symText), "%s", text.c_str());
    m_symFocus = true;
    OpenWindow(m_showSymbols, kWinSymbols);
}

void App::DrawSymbols()
{
    if (!Glass::BeginPanel(kWinSymbols, &m_showSymbols, ImVec2(Px(760), Px(520)))) return;
    if (!m_proc.IsOpen())
    {
        ImGui::TextDisabled("Attach to a game first.");
        ImGui::End();
        return;
    }
    if (!m_proc.Symbols().Running())
    {
        ImGui::TextDisabled("Debug symbols are off (Settings > Debugger > Load debug symbols).");
        ImGui::End();
        return;
    }

    if (m_symPid != m_proc.Pid()) // another game (or a restart): search again
    {
        m_symPid = m_proc.Pid();
        m_symQuery.clear();
        m_symResults.clear();
        m_symModule = 0;
    }

    // --- Search row: text, module, code only ---
    const std::vector<std::string> mods = m_proc.Symbols().LoadedModules();
    if (m_symModule > (int)mods.size()) m_symModule = 0;
    if (m_symFocus)
    {
        ImGui::SetKeyboardFocusHere();
        m_symFocus = false;
    }
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x * 0.45f);
    bool changed = ImGui::InputTextWithHint("##symq", ICON_SEARCH "  name contains... (Health, Damage, Create*File)", m_symText, sizeof(m_symText));
    ImGui::SameLine();
    ImGui::SetNextItemWidth(Px(200));
    const char* modPreview = m_symModule == 0 ? "All modules" : mods[m_symModule - 1].c_str();
    if (ImGui::BeginCombo("##symmod", modPreview, ImGuiComboFlags_HeightLarge))
    {
        if (ImGui::Selectable("All modules", m_symModule == 0)) { m_symModule = 0; changed = true; }
        for (size_t i = 0; i < mods.size(); i++)
            if (ImGui::Selectable(mods[i].c_str(), m_symModule == (int)i + 1))
            {
                m_symModule = (int)i + 1;
                changed = true;
            }
        ImGui::EndCombo();
    }
    ImGui::SameLine();
    changed |= ImGui::Checkbox("Functions only", &m_symCodeOnly);
    ImGui::SameLine();
    ImGui::TextDisabled("%s", m_proc.Symbols().Status().c_str());

    // Search in the background a moment after typing stops (DbgHelp can take a while over big PDBs).
    const double now = ImGui::GetTime();
    if (changed) m_symChangedAt = now;
    const std::string module = m_symModule == 0 ? std::string() : mods[m_symModule - 1];
    const std::string query = module + "|" + m_symText;
    const bool busy = m_symFuture.valid() && m_symFuture.wait_for(std::chrono::seconds(0)) != std::future_status::ready;
    if (m_symFuture.valid() && !busy)
    {
        m_symResults = m_symFuture.get();
        m_symTruncated = m_symTruncNext;
    }
    if (!busy && query != m_symQuery && now - m_symChangedAt > 0.25)
    {
        m_symQuery = query;
        const std::string text = m_symText;
        if (text.empty() && module.empty()) m_symResults.clear();
        else
        {
            const SymbolTable* table = &m_proc.Symbols();
            bool* trunc = &m_symTruncNext;
            m_symFuture = std::async(std::launch::async, [table, module, text, trunc] {
                return table->Search(module, text, 5000, trunc);
            });
        }
    }

    std::vector<const SymbolTable::Found*> rows;
    rows.reserve(m_symResults.size());
    for (const auto& f : m_symResults)
        if (!m_symCodeOnly || f.code) rows.push_back(&f);
    if (m_symText[0] == 0 && module.empty())
    {
        ImGui::TextDisabled("Type part of a name, or pick a module to list everything in it.");
        ImGui::TextDisabled("Names come from each module's PDB (and Microsoft's, for Windows' DLLs) and from DLL exports.");
        ImGui::End();
        return;
    }
    if (busy) ImGui::TextDisabled("Searching...");
    else
        ImGui::TextDisabled("%zu result%s%s", rows.size(), rows.size() == 1 ? "" : "s",
                            m_symTruncated ? " (the first 5000 - type more to narrow it down)" : "");

    // --- Results ---
    ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV |
                         ImGuiTableFlags_Resizable | ImGuiTableFlags_Sortable;
    if (ImGui::BeginTable("##syms", 4, tf))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch | ImGuiTableColumnFlags_DefaultSort, 2.2f);
        ImGui::TableSetupColumn("Module", ImGuiTableColumnFlags_WidthStretch, 0.9f);
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthStretch, 1.1f);
        ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, Px(60));
        ImGui::TableHeadersRow();
        if (ImGuiTableSortSpecs* ss = ImGui::TableGetSortSpecs())
        {
            if (ss->SpecsCount > 0)
            {
                const ImGuiTableColumnSortSpecs& s = ss->Specs[0];
                const bool asc = s.SortDirection == ImGuiSortDirection_Ascending;
                std::stable_sort(rows.begin(), rows.end(), [&](const SymbolTable::Found* a, const SymbolTable::Found* b) {
                    int c = 0;
                    switch (s.ColumnIndex)
                    {
                    case 0: c = _stricmp(a->name.c_str(), b->name.c_str()); break;
                    case 1: c = _stricmp(a->module.c_str(), b->module.c_str()); break;
                    case 2: c = a->address < b->address ? -1 : a->address > b->address; break;
                    default: c = a->size < b->size ? -1 : a->size > b->size; break;
                    }
                    return asc ? c < 0 : c > 0;
                });
            }
        }
        ImGuiListClipper clip;
        clip.Begin((int)rows.size());
        while (clip.Step())
            for (int i = clip.DisplayStart; i < clip.DisplayEnd; i++)
            {
                const SymbolTable::Found& f = *rows[i];
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::PushID(i);
                const bool bp = f.code && m_bp.Attached() && m_bp.HasBreakpoint(f.address);
                if (ImGui::Selectable("##row", false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick) &&
                    ImGui::IsMouseDoubleClicked(0))
                {
                    if (f.code) ShowDisasm(f.address);
                    else BrowseMemory(f.address);
                }
                ImGui::SameLine(0, 0);
                if (bp) ImGui::TextColored(ImVec4(0.95f, 0.45f, 0.45f, 1.f), ICON_BREAKPOINT " ");
                if (bp) ImGui::SameLine(0, 0);
                if (f.code) ImGui::TextUnformatted(f.name.c_str());
                else ImGui::TextColored(ImVec4(0.55f, 0.75f, 0.95f, 1.f), "%s", f.name.c_str());
                if (ImGui::BeginPopupContextItem("##symctx"))
                {
                    ImGui::TextDisabled("%s!%s", f.module.c_str(), f.name.c_str());
                    ImGui::Separator();
                    if (f.code)
                    {
                        if (ImGui::MenuItem(ICON_CHIP "  Show in Memory View")) ShowDisasm(f.address);
                        DrawCodeTools(f.address, nullptr, f.address, false, false);
                    }
                    else
                    {
                        if (ImGui::MenuItem(ICON_ADD "  Add to address list")) AddWatch(f.address, ValueType::Int32);
                        DrawAddressTools(f.address, ValueType::Int32, 4, true);
                    }
                    ImGui::Separator();
                    if (ImGui::MenuItem(ICON_COPY "  Copy name")) ImGui::SetClipboardText((f.module + "!" + f.name).c_str());
                    if (ImGui::MenuItem(ICON_COPY "  Copy address")) ImGui::SetClipboardText(ToHex(f.address).c_str());
                    ImGui::EndPopup();
                }
                ImGui::PopID();
                ImGui::TableNextColumn();
                ImGui::TextDisabled("%s", f.module.c_str());
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(m_proc.Symbolize(f.address).c_str());
                ImGui::TableNextColumn();
                if (f.size) ImGui::TextDisabled("%u", f.size);
            }
        ImGui::EndTable();
    }
    ImGui::End();
}
