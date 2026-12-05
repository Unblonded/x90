// Breakpoints window: breakpoints that stop the game (code and data), their conditions and logs,
// stepping, and the stopped thread's registers, stack and (guessed) call stack. The debugger itself
// is code/breakdbg.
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
const ImVec4 kColSym(0.47f, 0.67f, 0.51f, 1.f);
const ImVec4 kColStopped(0.95f, 0.80f, 0.35f, 1.f);

std::string BpKey(const BreakDebugger::Info& b)
{
    return (b.data ? "d" + std::to_string(b.slot) + ":" : "c:") + ToHex(b.address);
}

// Registers of a logged hit, for its tooltip.
void RegsTooltip(const TraceRegs& r)
{
    const int n = r.is64 ? 16 : 8;
    for (int i = 0; i < n; i++)
    {
        if (i % 2) ImGui::SameLine(ImGui::GetFontSize() * 13);
        ImGui::Text("%-4s %0*llX", TraceRegName(i, r.is64), r.is64 ? 16 : 8, (unsigned long long)r.gp[i]);
    }
    ImGui::Text("%-4s %0*llX", r.is64 ? "rip" : "eip", r.is64 ? 16 : 8, (unsigned long long)r.ip);
}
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

void App::AddDataBreak(uint64_t address, int size, bool write)
{
    if (!m_proc.IsOpen()) return;
    std::string err;
    if (m_bp.AddDataBreakpoint(m_proc.Pid(), m_proc.Is64(), address, size, write, err) < 0)
    {
        Log("Data breakpoint: " + err);
        m_bpError = err;
    }
    else m_bpError.clear();
    OpenWindow(m_showBreak, kWinBreak);
    m_bpTab = 1; // the breakpoint list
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

void App::DrawBreakpointList(const std::vector<BreakDebugger::Info>& bps, bool paused, uint64_t ip)
{
    if (bps.empty())
    {
        ImGui::TextDisabled("None yet.");
        ImGui::TextDisabled("Code: F2 on an instruction in the Memory View.");
        ImGui::TextDisabled("Data: right-click an address > Break when written / accessed.");
        return;
    }
    const BpExpr::Resolver resolve = [this](const std::string& n, uint64_t& out) { return EvaluateAddress(m_proc, n, out); };
    std::set<std::string> live;
    for (const BreakDebugger::Info& b : bps)
    {
        const std::string key = BpKey(b);
        live.insert(key);
        BpEdit& ed = m_bpEdits[key];
        if (!ed.init)
        {
            snprintf(ed.cond, sizeof(ed.cond), "%s", b.opt.condition.c_str());
            snprintf(ed.value, sizeof(ed.value), "%s", b.opt.logValue.c_str());
            ed.init = true;
        }
        ImGui::PushID(key.c_str());
        // Header line: remove, where, what kind, hits.
        if (ImGui::SmallButton(ICON_DELETE))
        {
            if (b.data) m_bp.RemoveDataBreakpoint(b.slot);
            else m_bp.RemoveBreakpoint(b.address);
        }
        ImGui::SetItemTooltip("Remove");
        ImGui::SameLine();
        const std::string where = CodeName(b.address);
        if (b.data)
            ImGui::TextColored(ImVec4(0.55f, 0.75f, 0.95f, 1.f), "%s %d byte%s", b.write ? "Write" : "Access", b.size, b.size == 1 ? "" : "s");
        else ImGui::TextColored(ImVec4(0.95f, 0.45f, 0.45f, 1.f), "Code");
        ImGui::SameLine();
        if (ImGui::Selectable(where.c_str(), !b.data && paused && ip == b.address, 0, ImVec2(ImGui::GetContentRegionAvail().x - Px(70), 0)))
        {
            m_showHex = true;
            if (b.data) m_hex.GoTo(b.address);
            else
            {
                *m_hex.DisasmSetting() = true;
                m_hex.FocusDisasm(b.address);
            }
        }
        ImGui::SameLine();
        ImGui::TextDisabled("%llu hit%s", (unsigned long long)b.hits, b.hits == 1 ? "" : "s");

        // Options: condition, stop or log, logged value.
        auto commit = [&](bool log) {
            BreakDebugger::Options o;
            o.condition = ed.cond;
            o.logValue = ed.value;
            o.log = log;
            std::string err;
            if (!m_bp.SetOptions(b.address, b.data ? b.slot : -1, o, resolve, err)) ed.error = err;
            else ed.error.clear();
        };
        ImGui::Indent(Px(26));
        const float w = ImGui::GetContentRegionAvail().x;
        ImGui::SetNextItemWidth(w * 0.55f);
        ImGui::InputTextWithHint("##cond", "condition, e.g. rcx == 5 (empty = always)", ed.cond, sizeof(ed.cond));
        if (ImGui::IsItemDeactivatedAfterEdit()) commit(b.opt.log);
        ImGui::SetItemTooltip("Counts a hit only when this is true. Registers (rax, ecx, ...), [address] reads memory,\n"
                              "dword[rbx+10], float[rcx+30] read typed values; == != < > && || and math.\n"
                              "Numbers are hex; #100 is decimal, 1.5 a float.");
        ImGui::SameLine();
        int action = b.opt.log ? 1 : 0;
        ImGui::SetNextItemWidth(Px(80));
        if (ImGui::Combo("##act", &action, "Stop\0Log\0")) commit(action == 1);
        ImGui::SetItemTooltip("Stop: freeze the game here.\nLog: write the hit to the Log tab and keep going.");
        if (b.opt.log)
        {
            ImGui::SetNextItemWidth(w * 0.55f);
            ImGui::InputTextWithHint("##val", "value to log, e.g. [rbx+10] (optional)", ed.value, sizeof(ed.value));
            if (ImGui::IsItemDeactivatedAfterEdit()) commit(true);
            ImGui::SetItemTooltip("Logged with each hit (the registers always are).");
        }
        if (!ed.error.empty()) ErrorText("%s", ed.error.c_str());
        ImGui::Unindent(Px(26));
        ImGui::Separator();
        ImGui::PopID();
    }
    for (auto it = m_bpEdits.begin(); it != m_bpEdits.end();)
        it = live.count(it->first) ? std::next(it) : m_bpEdits.erase(it);
}

void App::DrawBreakpointLog()
{
    const std::vector<BreakDebugger::LogEntry> log = m_bp.Log();
    const uint64_t total = m_bp.LogTotal();
    if (ImGui::SmallButton(ICON_DELETE "  Clear")) m_bp.ClearLog();
    ImGui::SetItemTooltip("Clears the log and every breakpoint's hit count");
    ImGui::SameLine();
    ImGui::Checkbox("Follow newest", &m_bpLogFollow);
    ImGui::SameLine();
    if (total > log.size())
        ImGui::TextDisabled("%llu hits (the last %zu kept)", (unsigned long long)total, log.size());
    else ImGui::TextDisabled("%llu hit%s", (unsigned long long)total, total == 1 ? "" : "s");
    if (log.empty())
    {
        ImGui::TextDisabled("Set a breakpoint's action to Log (Breakpoints tab): each hit shows up here");
        ImGui::TextDisabled("with its registers, and the game keeps running.");
        return;
    }
    const uint64_t t0 = log.front().time;
    if (!ImGui::BeginTable("##bplog", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV |
                                              ImGuiTableFlags_Resizable))
        return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, Px(56));
    ImGui::TableSetupColumn("Time", ImGuiTableColumnFlags_WidthFixed, Px(70));
    ImGui::TableSetupColumn("Thread", ImGuiTableColumnFlags_WidthFixed, Px(56));
    ImGui::TableSetupColumn("Instruction", ImGuiTableColumnFlags_WidthStretch, 1.4f);
    ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch, 1.0f);
    ImGui::TableHeadersRow();
    ImGuiListClipper clip;
    clip.Begin((int)log.size());
    while (clip.Step())
        for (int i = clip.DisplayStart; i < clip.DisplayEnd; i++)
        {
            const BreakDebugger::LogEntry& e = log[i];
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::PushID((int)(e.serial & 0x7FFFFFFF));
            char num[24];
            snprintf(num, sizeof(num), "%llu", (unsigned long long)e.serial);
            if (ImGui::Selectable(num, false, ImGuiSelectableFlags_SpanAllColumns))
            {
                m_showHex = true;
                *m_hex.DisasmSetting() = true;
                m_hex.FocusDisasm(e.insn);
            }
            if (ImGui::BeginItemTooltip())
            {
                if (e.data) ImGui::TextDisabled("%s touched by %s", CodeName(e.address).c_str(), CodeName(e.insn).c_str());
                else ImGui::TextDisabled("Breakpoint at %s", CodeName(e.address).c_str());
                RegsTooltip(e.regs);
                ImGui::TextDisabled("Click: show the instruction in the Memory View");
                ImGui::EndTooltip();
            }
            ImGui::PopID();
            ImGui::TableNextColumn();
            ImGui::TextDisabled("+%.3f s", (e.time - t0) / 1000.0);
            ImGui::TableNextColumn();
            ImGui::TextDisabled("%lu", (unsigned long)e.tid);
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(CodeName(e.insn).c_str());
            ImGui::TableNextColumn();
            if (e.hasValue)
            {
                if (e.valueOk) ImGui::TextUnformatted(e.value.Text().c_str());
                else ImGui::TextDisabled("(can't read)");
            }
        }
    if (m_bpLogFollow && total != m_bpLogSeen) ImGui::SetScrollHereY(1.0f);
    m_bpLogSeen = total;
    ImGui::EndTable();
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
        // A data breakpoint stops after the instruction: show the one that made the access.
        m_hex.FocusDisasm(stop.data && stop.accessBy ? stop.accessBy : stop.regs.ip);
        if (!m_showBreak) OpenWindow(m_showBreak, kWinBreak);
        m_bpTab = 0; // registers
    }
    DebuggerKeys();
    m_breakFocused = false;
    if (!m_showBreak) return;
    if (!Glass::BeginPanel(kWinBreak, &m_showBreak, ImVec2(Px(880), Px(580)))) return;
    m_breakFocused = ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows);

    const bool is64 = m_proc.Is64();
    const std::vector<BreakDebugger::Info> bps = m_bp.List();

    // --- Status + controls ---
    if (!m_proc.IsOpen())
    {
        ImGui::TextDisabled("Attach to a game first.");
        ImGui::End();
        return;
    }
    if (paused)
    {
        if (stop.data)
            ImGui::TextColored(kColStopped, ICON_PAUSE "  Stopped: %s was %s by %s (thread %lu)", CodeName(stop.dataAddress).c_str(),
                               stop.reason == "Written" ? "written" : "accessed", CodeName(stop.accessBy).c_str(), (unsigned long)stop.tid);
        else
            ImGui::TextColored(kColStopped, ICON_PAUSE "  Stopped (%s) in thread %lu at %s", stop.reason.c_str(), (unsigned long)stop.tid,
                               CodeName(stop.regs.ip).c_str());
        ImGui::SameLine();
        ImGui::TextDisabled("- the whole game is frozen");
    }
    else if (m_bp.Attached())
        ImGui::TextDisabled(ICON_PLAY "  Running - %zu breakpoint%s set", bps.size(), bps.size() == 1 ? "" : "s");
    else
        ImGui::TextDisabled("No breakpoints. F2 on an instruction in the Memory View, or right-click an address > Break when written.");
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
    const float leftW = std::max(Px(300), avail * 0.42f);

    // --- Left: registers + breakpoint list ---
    ImGui::BeginChild("##bpleft", ImVec2(leftW, 0), ImGuiChildFlags_None);
    if (ImGui::BeginTabBar("##bpltabs"))
    {
        if (ImGui::BeginTabItem("Registers", nullptr, m_bpTab == 0 ? ImGuiTabItemFlags_SetSelected : 0))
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
                            if (ImGui::MenuItem("Change..."))
                            {
                                m_bpEditReg = idx;
                                m_bpEditFocus = true;
                                snprintf(m_bpEditBuf, sizeof(m_bpEditBuf), "%llX", (unsigned long long)v);
                            }
                            ImGui::EndPopup();
                        }
                        std::string nm;
                        uint64_t disp = 0;
                        if (m_proc.Symbols().NameAt(v, nm, &disp))
                        {
                            ImGui::SameLine();
                            ImGui::TextColored(kColSym, "%s%s", nm.c_str(), disp ? ("+" + ToHex(disp)).c_str() : "");
                        }
                    }
                    ImGui::PopID();
                }
                if (m_mono) ImGui::PopFont();
                ImGui::EndTable();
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
        if (ImGui::BeginTabItem(bpTab, nullptr, m_bpTab == 1 ? ImGuiTabItemFlags_SetSelected : 0))
        {
            ImGui::BeginChild("##bplistscroll");
            DrawBreakpointList(bps, paused, stop.regs.ip);
            ImGui::EndChild();
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    ImGui::EndChild();
    ImGui::SameLine();

    // --- Right: call stack, stack, log ---
    ImGui::BeginChild("##bpright", ImVec2(0, 0), ImGuiChildFlags_None);
    const uint64_t sp = stop.regs.gp[4];
    const int ptr = is64 ? 8 : 4;
    constexpr int kStackSlots = 512;
    std::vector<uint8_t> raw, valid;
    std::vector<ModuleInfo> mods;
    if (paused)
    {
        raw.resize(kStackSlots * ptr);
        m_proc.Read(sp, raw.data(), raw.size(), &valid);
        mods = m_proc.Modules();
    }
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
            if (!paused) ImGui::TextDisabled("Shown while the game is stopped.");
            else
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
            }
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Stack"))
        {
            if (!paused) ImGui::TextDisabled("Shown while the game is stopped.");
            else if (ImGui::BeginTable("##stack", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV))
            {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, Px(110));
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
                            ImGui::TextColored(kColSym, "%s%s", nm.c_str(), disp ? ("+" + ToHex(disp)).c_str() : "");
                        else if (inModule(v))
                            ImGui::TextDisabled("%s", m_proc.Symbolize(v).c_str());
                    }
                if (m_mono) ImGui::PopFont();
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }
        char logTab[48];
        snprintf(logTab, sizeof(logTab), "Log (%llu)###bplog", (unsigned long long)m_bp.LogTotal());
        if (ImGui::BeginTabItem(logTab))
        {
            DrawBreakpointLog();
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    ImGui::EndChild();
    ImGui::End();
    m_bpTab = -1;
}
