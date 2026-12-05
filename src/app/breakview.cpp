// Breakpoints window: code breakpoints that stop the game, stepping, and the stopped thread's
// registers, stack and (guessed) call stack. The debugger itself is code/breakdbg.
#include "app/app.h"

#include <windows.h>
#include "app/app_ui.h"
#include "code/disasm.h"
#include "ui/ui.h"
#include "imgui_internal.h"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <cstring>

namespace
{
// A return address: the bytes just before it are a call instruction that ends exactly there.
bool FollowsCall(Process& proc, uint64_t ret)
{
    uint8_t b[16];
    if (ret < 16 || proc.Read(ret - 16, b, sizeof(b)) != sizeof(b)) return false;
    ZydisDecoder dec = MakeDecoder(proc.Is64());
    static const int kLens[] = { 2, 3, 5, 6, 7 };
    for (int len : kLens)
    {
        ZydisDecodedInstruction ins;
        if (ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&dec, nullptr, b + 16 - len, len, &ins)) &&
            ins.length == len && ins.mnemonic == ZYDIS_MNEMONIC_CALL)
            return true;
    }
    return false;
}

const char* const kFlagNames[] = { "CF", "PF", "AF", "ZF", "SF", "TF", "IF", "DF", "OF" };
const int kFlagBits[] = { 0, 2, 4, 6, 7, 8, 9, 10, 11 };
} // namespace

std::string App::CodeName(uint64_t a)
{
    std::string name;
    uint64_t disp = 0;
    if (m_proc.Symbols().NameAt(a, name, &disp)) return disp ? name + "+" + ToHex(disp) : name;
    return m_proc.Symbolize(a);
}

void App::ToggleBreakpoint(uint64_t a)
{
    if (!m_proc.IsOpen()) return;
    if (m_bp.HasBreakpoint(a))
    {
        m_bp.RemoveBreakpoint(a);
        return;
    }
    std::string err;
    if (!m_bp.AddBreakpoint(m_proc.Pid(), m_proc.Is64(), a, err))
    {
        Log("Breakpoint: " + err);
        m_bpError = err;
    }
    else m_bpError.clear();
    if (!m_showBreak) OpenWindow(m_showBreak, kWinBreak);
}

void App::DebuggerKeys()
{
    if (!m_bp.Paused() || ImGui::GetIO().WantTextInput) return;
    if (!m_breakFocused && !m_hex.Focused()) return;
    if (ImGui::IsKeyPressed(ImGuiKey_F9, false)) m_bp.Continue();
    if (ImGui::IsKeyPressed(ImGuiKey_F7, false)) m_bp.StepInto();
    if (ImGui::IsKeyPressed(ImGuiKey_F8, false))
    {
        if (ImGui::GetIO().KeyShift) m_bp.StepOut();
        else m_bp.StepOver();
    }
}

void App::DrawBreakpoints()
{
    // Follow the stopped thread in the Memory View (every new stop, also with this window closed).
    const bool paused = m_bp.Paused();
    const BreakDebugger::Stop stop = paused ? m_bp.State() : BreakDebugger::Stop{};
    m_hex.debugIp = paused ? stop.regs.ip : 0;
    m_hex.debugging = m_bp.Attached();
    if (paused && m_bp.StopCount() != m_bpSeenStops)
    {
        m_bpSeenStops = m_bp.StopCount();
        if (!m_showHex) m_showHex = true;
        if (!m_hex.InstructionView()) *m_hex.DisasmSetting() = true;
        m_hex.FocusDisasm(stop.regs.ip);
        if (!m_showBreak) OpenWindow(m_showBreak, kWinBreak);
    }
    DebuggerKeys();
    m_breakFocused = false;
    if (!m_showBreak) return;
    if (!Glass::BeginPanel(kWinBreak, &m_showBreak, ImVec2(Px(820), Px(560)))) return;
    m_breakFocused = ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows);

    const bool is64 = m_proc.Is64();
    const std::vector<uint64_t> bps = m_bp.Breakpoints();

    // --- Status + controls ---
    if (!m_proc.IsOpen())
    {
        ImGui::TextDisabled("Attach to a game first.");
        ImGui::End();
        return;
    }
    if (paused)
    {
        ImGui::TextColored(ImVec4(0.95f, 0.80f, 0.35f, 1.f), ICON_PAUSE "  Stopped (%s) in thread %lu at %s", stop.reason.c_str(),
                           (unsigned long)stop.tid, CodeName(stop.regs.ip).c_str());
        ImGui::SameLine();
        ImGui::TextDisabled("- the whole game is frozen");
    }
    else if (m_bp.Attached())
        ImGui::TextDisabled(ICON_PLAY "  Running - %zu breakpoint%s set", bps.size(), bps.size() == 1 ? "" : "s");
    else
        ImGui::TextDisabled("No breakpoints. In the Memory View's instruction view, press F2 on an instruction (or right-click > Breakpoint).");
    if (!m_bpError.empty()) ErrorText("%s", m_bpError.c_str());
    else if (!m_bp.Error().empty() && !m_bp.Attached()) ErrorText("%s", m_bp.Error().c_str());

    ImGui::BeginDisabled(!paused);
    if (ImGui::Button(ICON_PLAY "  Continue")) m_bp.Continue();
    ImGui::SetItemTooltip("F9");
    ImGui::SameLine();
    if (ImGui::Button("Step into")) m_bp.StepInto();
    ImGui::SetItemTooltip("F7 - one instruction, into calls");
    ImGui::SameLine();
    if (ImGui::Button("Step over")) m_bp.StepOver();
    ImGui::SetItemTooltip("F8 - one instruction, a call runs to its return");
    ImGui::SameLine();
    if (ImGui::Button("Step out")) m_bp.StepOut();
    ImGui::SetItemTooltip("Shift+F8 - until this function returns to its caller");
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::BeginDisabled(!m_bp.Attached());
    if (ImGui::Button(ICON_DELETE "  Remove all")) m_bp.Detach();
    ImGui::SetItemTooltip("Removes every breakpoint and lets the game run on (x90 stops debugging it)");
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::TextDisabled("(keys work here and in the Memory View)");

    ImGui::Separator();
    const float avail = ImGui::GetContentRegionAvail().x;
    const float leftW = std::max(Px(250), avail * 0.36f);

    // --- Left: registers + breakpoint list ---
    ImGui::BeginChild("##bpleft", ImVec2(leftW, 0), ImGuiChildFlags_None);
    if (ImGui::BeginTabBar("##bpltabs"))
    {
        if (ImGui::BeginTabItem("Registers"))
        {
            if (!paused) ImGui::TextDisabled("Shown while the game is stopped.");
            else if (ImGui::BeginTable("##regs", 2, ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingFixedFit))
            {
                ImGui::TableSetupColumn("reg", ImGuiTableColumnFlags_WidthFixed, Px(44));
                ImGui::TableSetupColumn("value", ImGuiTableColumnFlags_WidthStretch);
                const int nGp = is64 ? 16 : 8;
                if (m_mono) ImGui::PushFont(m_mono);
                for (int i = 0; i <= nGp; i++)
                {
                    const int idx = i < nGp ? i : 16;
                    const uint64_t v = idx == 16 ? stop.regs.ip : stop.regs.gp[idx];
                    const char* name = idx == 16 ? (is64 ? "rip" : "eip") : TraceRegName(idx, is64);
                    ImGui::TableNextRow();
                    ImGui::TableNextColumn();
                    ImGui::TextDisabled("%s", name);
                    ImGui::TableNextColumn();
                    ImGui::PushID(idx);
                    if (m_bpEditReg == idx)
                    {
                        ImGui::SetNextItemWidth(-FLT_MIN);
                        if (m_bpEditFocus) ImGui::SetKeyboardFocusHere();
                        m_bpEditFocus = false;
                        bool done = ImGui::InputText("##e", m_bpEditBuf, sizeof(m_bpEditBuf),
                                                     ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_AutoSelectAll);
                        if (done)
                        {
                            uint64_t nv = 0;
                            if (EvaluateAddress(m_proc, m_bpEditBuf, nv)) m_bp.SetRegister(idx, nv);
                            m_bpEditReg = -1;
                        }
                        else if (ImGui::IsItemDeactivated()) m_bpEditReg = -1;
                    }
                    else
                    {
                        char txt[32];
                        snprintf(txt, sizeof(txt), is64 ? "%016llX" : "%08llX", (unsigned long long)v);
                        ImGui::Selectable(txt, false, ImGuiSelectableFlags_AllowDoubleClick);
                        if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(0))
                        {
                            m_bpEditReg = idx;
                            m_bpEditFocus = true;
                            snprintf(m_bpEditBuf, sizeof(m_bpEditBuf), "%llX", (unsigned long long)v);
                        }
                        if (ImGui::BeginPopupContextItem("##rctx"))
                        {
                            if (ImGui::MenuItem("Copy")) ImGui::SetClipboardText(ToHex(v).c_str());
                            if (ImGui::MenuItem("Show in Memory View")) { m_showHex = true; m_hex.GoTo(v); }
                            if (ImGui::MenuItem("Change...")) { m_bpEditReg = idx; m_bpEditFocus = true; snprintf(m_bpEditBuf, sizeof(m_bpEditBuf), "%llX", (unsigned long long)v); }
                            ImGui::EndPopup();
                        }
                        // What it points at, when that's code or a name.
                        std::string nm;
                        uint64_t disp = 0;
                        if (m_proc.Symbols().NameAt(v, nm, &disp))
                        {
                            ImGui::SameLine();
                            ImGui::TextColored(ImVec4(0.47f, 0.67f, 0.51f, 1.f), "%s%s", nm.c_str(), disp ? ("+" + ToHex(disp)).c_str() : "");
                        }
                    }
                    ImGui::PopID();
                }
                if (m_mono) ImGui::PopFont();
                ImGui::EndTable();
                // Flags, each one a toggle.
                ImGui::TextDisabled("flags %08llX", (unsigned long long)stop.regs.flags);
                for (int f = 0; f < 9; f++)
                {
                    if (f && f != 5) ImGui::SameLine(); // two rows: CF..SF, TF..OF
                    bool on = (stop.regs.flags >> kFlagBits[f]) & 1;
                    if (ImGui::Checkbox(kFlagNames[f], &on)) m_bp.SetRegister(17, stop.regs.flags ^ (1ull << kFlagBits[f]));
                }
                ImGui::TextDisabled("Double-click a register to change it.");
            }
            ImGui::EndTabItem();
        }
        char bpTab[48];
        snprintf(bpTab, sizeof(bpTab), "Breakpoints (%zu)###bplist", bps.size());
        if (ImGui::BeginTabItem(bpTab))
        {
            if (bps.empty()) ImGui::TextDisabled("None. F2 on an instruction in the Memory View sets one.");
            for (uint64_t a : bps)
            {
                ImGui::PushID((void*)(uintptr_t)a);
                if (ImGui::SmallButton(ICON_DELETE)) m_bp.RemoveBreakpoint(a);
                ImGui::SameLine();
                if (ImGui::Selectable(CodeName(a).c_str(), paused && stop.regs.ip == a))
                {
                    m_showHex = true;
                    *m_hex.DisasmSetting() = true;
                    m_hex.FocusDisasm(a);
                }
                ImGui::PopID();
            }
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    ImGui::EndChild();
    ImGui::SameLine();

    // --- Right: call stack + raw stack ---
    ImGui::BeginChild("##bpright", ImVec2(0, 0), ImGuiChildFlags_None);
    if (!paused)
    {
        ImGui::TextDisabled("The stack is shown while the game is stopped.");
        ImGui::EndChild();
        ImGui::End();
        return;
    }
    const uint64_t sp = stop.regs.gp[4];
    const int ptr = is64 ? 8 : 4;
    constexpr int kStackSlots = 512;
    std::vector<uint8_t> raw(kStackSlots * ptr);
    std::vector<uint8_t> valid;
    m_proc.Read(sp, raw.data(), raw.size(), &valid);
    const std::vector<ModuleInfo> mods = m_proc.Modules();
    auto inModule = [&](uint64_t v) {
        for (const ModuleInfo& m : mods)
            if (v >= m.base && v < m.base + m.size) return true;
        return false;
    };
    auto slot = [&](int i) -> uint64_t {
        uint64_t v = 0;
        memcpy(&v, raw.data() + i * ptr, ptr);
        return v;
    };

    if (ImGui::BeginTabBar("##bprtabs"))
    {
        if (ImGui::BeginTabItem("Call stack"))
        {
            ImGui::TextDisabled("Return addresses found on the stack (each one right after a call), innermost first.");
            if (ImGui::BeginTable("##calls", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV))
            {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, Px(26));
                ImGui::TableSetupColumn("Function", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Stack slot", ImGuiTableColumnFlags_WidthFixed, Px(110));
                ImGui::TableHeadersRow();
                int n = 0;
                auto row = [&](uint64_t at, const char* where) {
                    ImGui::TableNextRow();
                    ImGui::TableNextColumn();
                    ImGui::TextDisabled("%d", n);
                    ImGui::TableNextColumn();
                    ImGui::PushID(n);
                    if (ImGui::Selectable(CodeName(at).c_str(), false, ImGuiSelectableFlags_SpanAllColumns))
                    {
                        m_showHex = true;
                        *m_hex.DisasmSetting() = true;
                        m_hex.FocusDisasm(at);
                    }
                    ImGui::PopID();
                    ImGui::TableNextColumn();
                    ImGui::TextDisabled("%s", where);
                    n++;
                };
                row(stop.regs.ip, is64 ? "rip" : "eip");
                for (int i = 0; i < kStackSlots && n < 64; i++)
                {
                    if (i * ptr >= (int)valid.size() || !valid[i * ptr]) break;
                    const uint64_t v = slot(i);
                    if (!inModule(v) || !FollowsCall(m_proc, v)) continue;
                    char where[32];
                    snprintf(where, sizeof(where), "%s+%X", is64 ? "rsp" : "esp", i * ptr);
                    row(v, where);
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Stack"))
        {
            if (ImGui::BeginTable("##stack", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV))
            {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, Px(150));
                ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthFixed, Px(150));
                ImGui::TableSetupColumn("Points at", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableHeadersRow();
                if (m_mono) ImGui::PushFont(m_mono);
                ImGuiListClipper clip;
                clip.Begin(kStackSlots);
                while (clip.Step())
                    for (int i = clip.DisplayStart; i < clip.DisplayEnd; i++)
                    {
                        const bool ok = i * ptr < (int)valid.size() && valid[i * ptr];
                        const uint64_t v = ok ? slot(i) : 0;
                        ImGui::TableNextRow();
                        ImGui::TableNextColumn();
                        ImGui::PushID(i);
                        char a[48];
                        snprintf(a, sizeof(a), "%s+%-4X", is64 ? "rsp" : "esp", i * ptr);
                        if (ImGui::Selectable(a, false, ImGuiSelectableFlags_SpanAllColumns))
                        {
                            m_showHex = true;
                            m_hex.GoTo(sp + (uint64_t)i * ptr);
                        }
                        if (ImGui::BeginPopupContextItem("##sctx"))
                        {
                            if (ImGui::MenuItem("Copy value")) ImGui::SetClipboardText(ToHex(v).c_str());
                            if (ImGui::MenuItem("Copy address")) ImGui::SetClipboardText(ToHex(sp + (uint64_t)i * ptr).c_str());
                            if (ImGui::MenuItem("Show the value's address in Memory View")) { m_showHex = true; m_hex.GoTo(v); }
                            ImGui::EndPopup();
                        }
                        ImGui::PopID();
                        ImGui::TableNextColumn();
                        if (!ok) { ImGui::TextDisabled("??"); continue; }
                        ImGui::Text(is64 ? "%016llX" : "%08llX", (unsigned long long)v);
                        ImGui::TableNextColumn();
                        std::string nm;
                        uint64_t disp = 0;
                        if (m_proc.Symbols().NameAt(v, nm, &disp))
                            ImGui::TextColored(ImVec4(0.47f, 0.67f, 0.51f, 1.f), "%s%s", nm.c_str(), disp ? ("+" + ToHex(disp)).c_str() : "");
                        else if (inModule(v))
                            ImGui::TextDisabled("%s", m_proc.Symbolize(v).c_str());
                    }
                if (m_mono) ImGui::PopFont();
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    ImGui::EndChild();
    ImGui::End();
}
