// Cheat Table window: a tree of values and asm / C++ scripts for one game, switched on and off with
// checkboxes or hotkeys, saved as a shareable .x90t file (format in cheattable.h).
#include "app/app.h"
#include "core/strutil.h"
#include "app/app_ui.h"
#include "code/cpphook.h"
#include "code/toolchain.h"
#include "scan/aobscan.h"
#include "ui/ui.h"
#include "misc/cpp/imgui_stdlib.h"
#include "imgui_internal.h"

#include <windows.h>
#include <algorithm>
#include <cfloat>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <functional>
#include <optional>
#include <set>

namespace
{
const wchar_t* kTableFilter = L"x90 cheat table (*.x90t)\0*.x90t\0All files\0*.*\0";
const wchar_t* kOpenFilter = L"Tables (*.x90t, *.mtbl)\0*.x90t;*.mtbl\0x90 cheat table (*.x90t)\0*.x90t\0"
                             L"Old address table (*.mtbl)\0*.mtbl\0All files\0*.*\0";


const char* KindName(CtKind k)
{
    switch (k)
    {
    case CtKind::Group: return "Group";
    case CtKind::Value: return "Value";
    case CtKind::Asm: return "Asm script";
    default: return "C++ script";
    }
}

const char* kAsmTemplate =
    "// Runs when switched on. Switching off restores every byte written here and keeps the\n"
    "// allocated memory for next time, so no [DISABLE] section is needed.\n"
    "//\n"
    "// Tip: right-click an instruction in the Memory View and pick \"Detour script here\"\n"
    "// to get this filled in for that spot.\n"
    "//\n"
    "// Find the code (survives updates), then get memory near it:\n"
    "// aobscanmodule(INJECT, game.exe, 89 46 08 8B 45 ??)\n"
    "// alloc(newmem, 0x1000, INJECT)\n"
    "//\n"
    "// newmem:\n"
    "//   mov dword ptr [rsi+8], 999   // your code\n"
    "//   jmp return\n"
    "//\n"
    "// INJECT:\n"
    "//   jmp newmem\n"
    "//   nop 1                        // pad to the end of the instruction\n"
    "// return:\n";

const char* kCppTemplate =
    "#include \"memhook.h\"\n"
    "using namespace memhook;\n"
    "\n"
    "// Runs inside the game when this script is switched on / off.\n"
    "void OnEnable() {\n"
    "    Print(\"enabled\\n\");\n"
    "    // Mem<int>(Module(\"game.exe\") + 0x1234) = 999;\n"
    "}\n"
    "\n"
    "void OnDisable() {\n"
    "    Print(\"disabled\\n\");\n"
    "}\n"
    "\n"
    "// While the script is on, a HOOK runs every time the game reaches its address (just before it):\n"
    "// HOOK(\"game.exe+1A2B30\") {\n"
    "//     Mem<int>(ctx.rax) -= 20;   // change the value the instruction works on\n"
    "//     ctx.Skip();                // and don't run the instruction itself\n"
    "// }\n";

// The vector holding entry `id` and its index there.
bool Locate(std::vector<CtEntry>& v, int id, std::vector<CtEntry>*& parent, size_t& index)
{
    for (size_t i = 0; i < v.size(); i++)
    {
        if (v[i].id == id) { parent = &v; index = i; return true; }
        if (Locate(v[i].children, id, parent, index)) return true;
    }
    return false;
}

size_t EntrySize(const CtEntry& e)
{
    size_t s = ValueTypeSize(e.type);
    if (s) return s;
    int len = std::clamp(e.length, 1, 4096);
    return e.type == ValueType::WString ? (size_t)len * 2 : (size_t)len;
}

void Renumber(std::vector<CtEntry>& v, int& next)
{
    for (auto& e : v)
    {
        e.id = next++;
        Renumber(e.children, next);
    }
}
} // namespace

// ---------------------------------------------------------------------------------------- runtime

void App::TableFreeze()
{
    if (!m_proc.IsOpen()) return;
    ForEachEntry(m_table.entries, [&](CtEntry& e, int) {
        if (e.kind != CtKind::Value || !e.active || e.frozenBytes.empty()) return;
        uint64_t a = 0;
        if (EvaluateAddress(m_proc, e.address, a)) m_proc.Write(a, e.frozenBytes.data(), e.frozenBytes.size());
    });
}

void App::TableSetActive(CtEntry& e, bool on)
{
    if (e.kind == CtKind::Group || e.busy) return;
    if (!m_proc.IsOpen()) { e.status = "Attach to the game first."; return; }
    std::string err;
    switch (e.kind)
    {
    case CtKind::Value:
    {
        if (!on) { e.active = false; return; }
        uint64_t a = 0;
        std::vector<uint8_t> buf(EntrySize(e));
        if (!EvaluateAddress(m_proc, e.address, a, &err) || !m_proc.ReadExact(a, buf.data(), buf.size()))
        {
            e.status = err.empty() ? "Can't read the address." : err;
            return;
        }
        e.frozenBytes = buf;
        e.active = true;
        e.status.clear();
        return;
    }
    case CtKind::Asm:
        // Off the render thread: aobscan can take seconds. TablePoll picks up the result.
        TableStartAsmJob(e, on ? CtJob::On : CtJob::Off);
        e.status = on ? "Switching on..." : "Switching off...";
        return;
    case CtKind::Cpp:
    {
        if (!on)
        {
            if (!e.active) return;
            if (e.cpp && e.cpp->Loaded() && e.cpp->StartRun("@x90:disable", err)) e.busy = 2; // TablePoll finishes
            else
            {
                for (uint64_t h : e.hookEntries) m_detours.Remove(m_proc, h);
                e.hookEntries.clear();
                e.active = false;
            }
            return;
        }
        if (!e.cpp) e.cpp = std::make_shared<CppHook>((uint32_t)e.id);
        if (!e.cpp->Available(err)) { e.status = err; return; }
        if (!e.cpp->Attach(m_proc, err)) { e.status = err; return; }

        // Hook every HOOK("...") in the code. A rebuild is needed whenever there are hooks (their thunks
        // point into caves that were freed when the script was last switched off) or the code changed.
        std::vector<CppHook::Site> sites;
        if (!CppPrepareSites(e.script, "Cheat table", e.hookEntries, sites, err))
        {
            e.status = err;
            return;
        }
        // TablePoll pairs hookEntries[i] with the build's thunk i: keep exactly the sites, in order.
        for (uint64_t h : e.hookEntries)
            if (std::none_of(sites.begin(), sites.end(), [&](const CppHook::Site& s) { return s.address == h; }))
                m_detours.Remove(m_proc, h);
        e.hookEntries.clear();
        for (const auto& s : sites) e.hookEntries.push_back(s.address);
        if (sites.empty() && e.cpp->Loaded() && e.builtSource == e.script)
        {
            if (!e.cpp->StartRun("@x90:enable", err)) { e.status = err; return; }
            e.active = true;
            e.busy = 3;
            return;
        }
        e.cpp->SetName(e.name);
        if (!e.cpp->StartApply(m_proc, sites, e.script, err))
        {
            for (uint64_t h : e.hookEntries) m_detours.Remove(m_proc, h);
            e.hookEntries.clear();
            e.status = err;
            return;
        }
        e.busy = 1;
        e.status = "Building...";
        e.log += "[building]\n";
        return;
    }
    default: return;
    }
}

void App::TableStartAsmJob(CtEntry& e, int mode)
{
    auto job = std::make_shared<CtJob>();
    job->mode = (CtJob::Mode)mode;
    job->state = e.asmState;
    CtJob* j = job.get(); // the entry owns the job; ~CtJob joins, so the thread never outlives it
    const Process* proc = &m_proc;
    job->thread = std::thread([j, proc, script = e.script] {
        switch (j->mode)
        {
        case CtJob::On: j->ok = AsmEnable(*proc, script, j->state, j->err); break;
        case CtJob::Off: j->ok = AsmDisable(*proc, script, j->state, j->err); break;
        case CtJob::Check: j->ok = AsmCheck(*proc, script, j->listing, j->err); break;
        }
        j->done = true;
    });
    e.job = std::move(job);
    e.busy = 4;
}

void App::TableFinishAsmJob(CtEntry& e, bool wait)
{
    if (!e.job || (!wait && !e.job->done)) return;
    std::shared_ptr<CtJob> job = std::move(e.job);
    if (job->thread.joinable()) job->thread.join();
    e.busy = 0;
    if (job->mode == CtJob::Check)
    {
        m_tableListingFor = e.id;
        m_tableListing = job->ok ? job->listing : "error: " + job->err;
        e.status.clear();
        return;
    }
    e.asmState = std::move(job->state);
    const bool on = job->mode == CtJob::On;
    if (job->ok)
    {
        e.active = on;
        e.status.clear();
        Log(std::string("Table: ") + e.name + (on ? " on" : " off"));
    }
    else
    {
        e.status = job->err;
        Log("Table: " + e.name + ": " + job->err);
    }
}

void App::TablePoll()
{
    ForEachEntry(m_table.entries, [&](CtEntry& e, int) {
        if (e.job) TableFinishAsmJob(e, false);
        if (e.kind != CtKind::Cpp || !e.cpp) return;
        std::string err;
        if (e.busy == 1)
        {
            bool ok = false;
            std::string log;
            std::vector<uint64_t> thunks;
            if (e.cpp->FinishApply(ok, log, thunks))
            {
                if (!log.empty()) e.log += log;
                e.errorLine = ok ? 0 : CppHook::FirstErrorLine(log);
                if (ok)
                {
                    for (size_t i = 0; i < e.hookEntries.size(); i++)
                    {
                        const Detour* d = m_detours.Find(e.hookEntries[i]);
                        if (!d) continue;
                        const uint64_t t = i < thunks.size() ? thunks[i] : 0;
                        m_detours.SetHookTarget(m_proc, e.hookEntries[i], t ? t : d->trampoline);
                    }
                    e.builtSource = e.script;
                    if (!e.cpp->DllPath().empty()) e.log += "[DLL: " + e.cpp->DllPath() + "]\n";
                    if (e.cpp->StartRun("@x90:enable", err)) { e.busy = 3; e.active = true; e.status.clear(); }
                    else { e.busy = 0; e.status = err; }
                    Log("Table: " + e.name + " on");
                }
                else
                {
                    for (uint64_t h : e.hookEntries) m_detours.Remove(m_proc, h);
                    e.hookEntries.clear();
                    e.busy = 0;
                    e.status = "Build failed - see the output below.";
                    e.log += "[build failed]\n";
                    Log("Table: " + e.name + ": build failed");
                }
            }
        }
        else if (e.busy == 5)
        {
            bool ok = false;
            std::string log;
            std::vector<uint64_t> thunks;
            if (e.cpp->FinishApply(ok, log, thunks))
            {
                if (!log.empty()) e.log += log;
                e.errorLine = ok ? 0 : CppHook::FirstErrorLine(log);
                e.log += ok ? "[compiled OK, no errors - switch it on to apply]\n" : "[compile failed]\n";
                if (ok && !e.cpp->DllPath().empty()) e.log += "[DLL: " + e.cpp->DllPath() + "]\n";
                e.status = ok ? "" : "Compile failed - see the output below.";
                e.busy = 0;
            }
        }
        else if (e.busy == 3 && !e.cpp->Running())
            e.busy = 0;
        else if (e.busy == 2 && !e.cpp->Running())
        {
            for (uint64_t h : e.hookEntries) m_detours.Remove(m_proc, h);
            e.hookEntries.clear();
            e.busy = 0;
            e.active = false;
            Log("Table: " + e.name + " off");
        }
        if (e.cpp->Attached()) e.cpp->DrainOutput(e.log);
        TrimLog(e.log, 256u << 10, 192u << 10);
    });
}

void App::TableDeactivateAll(bool processAlive)
{
    ForEachEntry(m_table.entries, [&](CtEntry& e, int) {
        std::string err;
        TableFinishAsmJob(e, true); // let a running switch finish, so what it wrote is undone below
        if (processAlive && e.active && e.kind == CtKind::Asm) AsmDisable(m_proc, e.script, e.asmState, err);
        if (processAlive && e.kind == CtKind::Cpp)
            for (uint64_t h : e.hookEntries) m_detours.Remove(m_proc, h);
        e.hookEntries.clear();
        if (e.cpp) e.cpp->Detach(); // stops its DLL (dropping it alone would leave the script running)
        e.cpp.reset();
        e.builtSource.clear();
        e.asmState = AsmState{}; // allocations belonged to that process
        e.active = false;
        e.busy = 0;
    });
}

// ---------------------------------------------------------------------------------------- files

void App::TableOpenFile()
{
    std::wstring path;
    if (PickFile(m_hwnd, false, kOpenFilter, L"x90t", path)) TableLoadPath(path);
}

bool App::TableLoadPath(const std::wstring& path)
{
    std::ifstream f(path, std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();
    CheatTable t;
    std::string err;
    const bool legacy = f && ParseAddressTableV1(ss.str(), t);
    if (!legacy && (!f || !ParseTable(ss.str(), t, err)))
    {
        Log("Could not open the cheat table: " + (err.empty() ? std::string("unreadable file") : err));
        return false;
    }
    TableDeactivateAll(m_proc.IsOpen() && m_proc.IsAlive());
    if (legacy)
    {
        // Converted, not overwritten: Save asks where to put the .x90t.
        std::wstring stem = path.substr(path.find_last_of(L"\\/") + 1);
        stem = stem.substr(0, stem.find_last_of(L'.'));
        t.name = WideToUtf8(stem.c_str());
        if (m_proc.IsOpen()) t.game = m_proc.Name();
        t.dirty = true;
    }
    else
    {
        t.path = WideToUtf8(path.c_str());
        t.fromFile = true;
    }
    m_table = std::move(t);
    TableForgetSignatureCheck();
    m_tableScriptWins.clear();
    TableSelectOnly(0);
    m_tableListing.clear();
    Log("Opened cheat table " + m_table.name);
    if (!legacy) TableRemember();
    return true;
}

void App::TableRemember()
{
    if (!m_proc.IsOpen() || m_table.path.empty()) return;
    m_gameTables[Lower(m_proc.Name())] = m_table.path;
}

void App::TableAutoLoad()
{
    if (!m_tableAutoLoad || !m_proc.IsOpen()) return;
    const auto it = m_gameTables.find(Lower(m_proc.Name()));
    if (it == m_gameTables.end() || _stricmp(it->second.c_str(), m_table.path.c_str()) == 0) return;
    const std::wstring path = Utf8ToWide(it->second);
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES)
    {
        Log("The cheat table last used with " + m_proc.Name() + " is gone: " + it->second);
        return;
    }
    if (m_table.dirty)
    {
        Log("Not opening " + it->second + " (last used with " + m_proc.Name() +
            "): the open cheat table has unsaved changes.");
        return;
    }
    if (TableLoadPath(path)) Log("That is the table last used with " + m_proc.Name() + ".");
}

void App::TableRequestOpen()
{
    OpenWindow(m_showTable, kWinTable);
    m_tableConfirm = m_table.dirty ? 2 : -2; // DrawTable asks first when there are unsaved changes
}

void App::TableAddWatches(bool selectedOnly)
{
    if (TableDeferInsert([this, selectedOnly] { TableAddWatches(selectedOnly); })) return;
    int n = 0;
    for (const auto& w : m_watches)
    {
        if (selectedOnly && !w.selected) continue;
        CtEntry e;
        e.id = m_table.nextId++;
        e.kind = CtKind::Value;
        e.name = w.description;
        e.address = w.expression;
        e.type = w.type;
        e.length = w.length;
        e.hex = w.hex;
        e.options = w.names;
        m_table.entries.push_back(std::move(e));
        n++;
    }
    if (!n) return;
    if (m_table.game.empty() && m_proc.IsOpen()) m_table.game = m_proc.Name();
    m_table.dirty = true;
    OpenWindow(m_showTable, kWinTable);
    Log("Added " + std::to_string(n) + (n == 1 ? " entry" : " entries") + " to cheat table " + m_table.name);
}

void App::TableCheckSignatures()
{
    if (!m_proc.IsOpen() || m_sigCheckJob.valid()) return;
    std::vector<ScriptRef> scripts;
    ForEachEntry(m_table.entries, [&](CtEntry& e, int) {
        if (e.kind == CtKind::Asm) scripts.push_back({ e.id, e.name, e.script });
    });
    m_sigCheckGen = m_tableGen;
    m_sigCheckJob = std::async(std::launch::async, [this, scripts] { return CheckSignatures(m_proc, scripts); });
}

void App::DrawSignatureHealth()
{
    // A finished check: keep the details here and the summary in the table (saved with it).
    if (m_sigCheckJob.valid() && m_sigCheckJob.wait_for(std::chrono::seconds(0)) == std::future_status::ready &&
        m_sigCheckGen != m_tableGen)
        m_sigCheckJob.get(); // checked a table that has since been closed: its entry ids mean nothing here
    if (m_sigCheckJob.valid() && m_sigCheckJob.wait_for(std::chrono::seconds(0)) == std::future_status::ready)
    {
        m_sigHealth = m_sigCheckJob.get();
        m_table.checked = SummarizeSignatures(m_proc, m_sigHealth);
        m_table.dirty = true;
        const SigCheck& k = m_table.checked;
        Log("Cheat table: " + std::to_string(k.ok) + " of " + std::to_string(k.total) + " signatures match " + k.module +
            (k.missing ? ", " + std::to_string(k.missing) + " missing" : "") +
            (k.ambiguous ? ", " + std::to_string(k.ambiguous) + " match more than once" : ""));
    }
    if (m_sigBuildPid != m_proc.Pid())
    {
        SigCheck now;
        m_sigBuildNow = m_proc.IsOpen() && GameBuild(m_proc, now) ? now.timestamp : 0;
        m_sigBuildPid = m_proc.Pid();
    }

    const SigCheck& k = m_table.checked;
    if (m_sigCheckJob.valid())
    {
        ImGui::TextDisabled(ICON_SHIELD "  Checking the signatures...");
        return;
    }
    if (k.module.empty()) return;
    const bool otherBuild = m_sigBuildNow && _stricmp(k.module.c_str(), m_proc.Name().c_str()) == 0 && k.timestamp != m_sigBuildNow;
    const ImVec4 col = k.missing ? kColErr : k.ambiguous || otherBuild ? kColChanged : kColOk;
    ImGui::TextColored(col, ICON_SHIELD "  Signatures: %d of %d match", k.ok, k.total);
    ImGui::SameLine();
    std::string issues;
    if (k.missing) issues += std::to_string(k.missing) + " missing  ";
    if (k.ambiguous) issues += std::to_string(k.ambiguous) + " match more than once  ";
    ImGui::TextDisabled("%s(checked %s against %s build %08X)", issues.c_str(), k.date.c_str(), k.module.c_str(), k.timestamp);
    if (otherBuild)
    {
        ImGui::TextColored(kColChanged, ICON_WARNING "  The attached %s is a different build (%08X). Check the signatures again.",
                           m_proc.Name().c_str(), m_sigBuildNow);
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Details")) ImGui::OpenPopup("##sighealth");
    int confident = 0;
    for (const SigHealth& h : m_sigHealth) confident += h.Confident();
    if (confident)
    {
        ImGui::SameLine();
        char label[64];
        snprintf(label, sizeof(label), ICON_FLASH " Fix %d broken signature%s", confident, confident == 1 ? "" : "s");
        if (ImGui::SmallButton(label))
        {
            int fixed = 0;
            for (SigHealth& h : m_sigHealth)
                if (h.Confident()) fixed += TableHealSignature(h);
            if (fixed) m_table.checked = SummarizeSignatures(m_proc, m_sigHealth);
        }
        ImGui::SetItemTooltip("Each of these matches one place in the code now at 85%% or more, well ahead of any other:\n"
                              "makes a fresh signature there and puts it in the script's aobscan line.\n"
                              "Details lists them all, including the ones that need a look first.");
    }
    if (ImGui::BeginPopup("##sighealth"))
    {
        if (m_sigHealth.empty())
        {
            ImGui::TextDisabled("From the saved check:");
            for (const auto& d : k.details) ImGui::TextUnformatted(d.c_str());
            if (k.details.empty()) ImGui::TextDisabled("(details are listed after a check in this session)");
        }
        else if (ImGui::BeginTable("##sh", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingFixedFit | ImGuiTableFlags_BordersInnerV))
        {
            ImGui::TableSetupColumn("Script");
            ImGui::TableSetupColumn("Symbol");
            ImGui::TableSetupColumn("State");
            ImGui::TableSetupColumn("Where");
            ImGui::TableSetupColumn("Closest now");
            ImGui::TableHeadersRow();
            bool healed = false;
            for (size_t i = 0; i < m_sigHealth.size(); i++)
            {
                SigHealth& h = m_sigHealth[i];
                ImGui::PushID((int)i);
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(h.entry.c_str());
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(h.sig.name.c_str());
                ImGui::SetItemTooltip("%s", h.sig.pattern.c_str());
                ImGui::TableNextColumn();
                if (h.matches == 1) ImGui::TextColored(kColOk, "ok");
                else if (h.matches > 1) ImGui::TextColored(kColChanged, "more than one match");
                else
                {
                    ImGui::TextColored(kColErr, "missing");
                    ImGui::SameLine();
                    if (ImGui::TextLink("Re-find"))
                    {
                        OpenAobRefind(h.sig.pattern, h.sig.module, h.entryId, h.sig.name);
                        ImGui::CloseCurrentPopup();
                    }
                }
                ImGui::TableNextColumn();
                if (h.address)
                {
                    if (ImGui::TextLink(m_proc.Symbolize(h.address).c_str())) ShowDisasm(h.address);
                }
                else ImGui::TextDisabled("%s", h.error.c_str());
                ImGui::TableNextColumn();
                if (h.healed) ImGui::TextColored(kColOk, ICON_CHECK " new signature");
                else if (h.matches == 0 && !h.closest.empty())
                {
                    // The best candidate, how close it is, and a one-click fix.
                    const AobNearMatch& m = h.closest[0];
                    if (ImGui::TextLink(m_proc.Symbolize(m.address + h.resultOffset).c_str()))
                        ShowDisasm(m.address + h.resultOffset);
                    ImGui::SameLine();
                    ImGui::TextColored(h.Confident() ? kColOk : kColChanged, "%d%%", m.similarity);
                    if (h.closest.size() > 1)
                    {
                        ImGui::SameLine();
                        ImGui::TextDisabled("(next %d%%)", h.closest[1].similarity);
                    }
                    ImGui::SameLine();
                    ImGui::BeginDisabled(m.shifted && h.resultOffset != 0);
                    if (ImGui::SmallButton(ICON_FLASH " Fix")) healed |= TableHealSignature(h);
                    ImGui::EndDisabled();
                    ImGui::SetItemTooltip(m.shifted && h.resultOffset
                                              ? "Bytes were inserted or removed before the spot the script points at:\n"
                                                "use Re-find and pick the place yourself."
                                              : "Makes a fresh signature at %s and puts it in the %s line of %s.\n"
                                                "Check the place first when it isn't a clear winner (orange).",
                                          m_proc.Symbolize(m.address + h.resultOffset).c_str(), h.sig.name.c_str(),
                                          h.entry.c_str());
                }
                else if (h.matches == 0) ImGui::TextDisabled("nothing close");
                ImGui::PopID();
            }
            ImGui::EndTable();
            if (healed) m_table.checked = SummarizeSignatures(m_proc, m_sigHealth);
        }
        ImGui::Separator();
        if (ImGui::Button(ICON_COPY "  Copy report"))
        {
            std::string r = m_table.name + " - signatures checked " + k.date + " against " + k.module + " build " +
                            [&] { char b[16]; snprintf(b, sizeof(b), "%08X", k.timestamp); return std::string(b); }() + "\n";
            for (const auto& d : k.details) r += d + "\n";
            ImGui::SetClipboardText(r.c_str());
        }
        ImGui::SameLine();
        ImGui::TextDisabled("Saved with the table, so whoever opens it sees which build it was checked on.");
        ImGui::EndPopup();
    }
}

bool App::TableHealSignature(SigHealth& h)
{
    if (h.matches != 0 || h.closest.empty()) return false;
    const AobNearMatch& m = h.closest[0];
    if (m.shifted && h.resultOffset) return false; // can't tell where the symbol's instruction went
    CtEntry* e = FindEntry(m_table.entries, h.entryId);
    if (!e) return false;
    const uint64_t at = m.address + h.resultOffset;
    const SigMakerResult sig = MakeSignature(m_proc, at, m_sigOpts);
    if (!sig.ok || !sig.unique)
    {
        Log("Cheat table: " + e->name + ": no unique signature at " + m_proc.Symbolize(at) +
            (sig.error.empty() ? std::string() : " (" + sig.error + ")"));
        return false;
    }
    const std::string pattern = sig.pattern.ToIda();
    if (!ReplaceScriptAob(e->script, h.sig.name, pattern))
    {
        Log("Cheat table: could not find the aobscan line for " + h.sig.name + " in " + e->name);
        return false;
    }
    m_table.dirty = true;
    e->status.clear();
    h.healed = true;
    h.matches = 1;
    h.address = at;
    h.sig.pattern = pattern;
    Log("Cheat table: " + e->name + ": " + h.sig.name + " re-found at " + m_proc.Symbolize(at) + " (" +
        std::to_string(m.similarity) + "% like before), now " + pattern);
    return true;
}

bool App::TableSave(bool saveAs)
{
    std::wstring path = Utf8ToWide(m_table.path);
    if (saveAs || path.empty())
    {
        if (path.empty())
        {
            // Only a name built from the table's title needs cleaning; an existing path keeps its folder.
            path = Utf8ToWide(m_table.name);
            for (auto& c : path)
                if (wcschr(L"\\/:*?\"<>|", c)) c = L'_';
        }
        if (!PickFile(m_hwnd, true, kTableFilter, L"x90t", path)) return false;
    }
    if (!WriteTextFile(path, SerializeTable(m_table))) { Log("Could not write the cheat table."); return false; }
    m_table.path = WideToUtf8(path.c_str());
    m_table.dirty = false;
    Log("Saved cheat table " + m_table.path);
    TableRemember();
    return true;
}

void App::TableAdd(CtKind kind, int nearId)
{
    if (TableDeferInsert([this, kind, nearId] { TableAdd(kind, nearId); })) return;
    CtEntry e;
    e.id = m_table.nextId++;
    e.kind = kind;
    switch (kind)
    {
    case CtKind::Group: e.name = "New group"; break;
    case CtKind::Value:
        e.name = "New value";
        e.address = m_proc.IsOpen() ? m_proc.Symbolize(m_hex.Cursor()) : "";
        break;
    case CtKind::Asm: e.name = "New asm script"; e.script = kAsmTemplate; break;
    case CtKind::Cpp: e.name = "New C++ script"; e.script = kCppTemplate; break;
    }
    std::vector<CtEntry>* parent = nullptr;
    size_t index = 0;
    if (nearId && Locate(m_table.entries, nearId, parent, index))
    {
        if ((*parent)[index].kind == CtKind::Group)
        {
            (*parent)[index].open = true;
            (*parent)[index].children.push_back(std::move(e));
        }
        else parent->insert(parent->begin() + index + 1, std::move(e));
    }
    else m_table.entries.push_back(std::move(e));
    m_tableSel = m_table.nextId - 1;
    m_table.dirty = true;
    if (kind == CtKind::Asm || kind == CtKind::Cpp) TableOpenScript(m_tableSel);
}

void App::TableAddDetourScript(uint64_t a)
{
    if (!m_proc.IsOpen()) return;
    const std::string sym = m_proc.Symbolize(a);

    // Instructions overwritten by the 5-byte jmp (whole instructions only).
    struct Stolen { AobInsn ins; std::vector<uint8_t> bytes; };
    std::vector<Stolen> stolen;
    int len = 0;
    while (len < 5)
    {
        AobInsn ins = AobDecode(m_proc, a + len);
        if (!ins.ok || ins.length <= 0 || ins.text.empty())
        {
            Log("Detour script: can't decode the instruction at " + m_proc.Symbolize(a + len));
            return;
        }
        Stolen s{ ins, std::vector<uint8_t>((size_t)ins.length) };
        m_proc.Read(a + len, s.bytes.data(), s.bytes.size());
        len += ins.length;
        stolen.push_back(std::move(s));
    }

    const std::string findLine = TableFindLine(a);

    // Copy the stolen instructions into the cave. Branch / RIP-relative targets become names relative
    // to INJECT (define), so they follow the game when it loads somewhere else next time.
    std::string defines, copied;
    int refs = 0;
    for (const Stolen& s : stolen)
    {
        std::string text = s.ins.text;
        if (s.ins.hasTarget)
        {
            // Replace the hex number Zydis printed for the target ("0x00007FF6A0001234") with refN.
            for (size_t p = text.find("0x"); p != std::string::npos; p = text.find("0x", p + 2))
            {
                size_t q = p + 2;
                while (q < text.size() && isxdigit((unsigned char)text[q])) q++;
                if (q == p + 2 || strtoull(text.substr(p + 2, q - p - 2).c_str(), nullptr, 16) != s.ins.target) continue;
                const std::string name = "ref" + std::to_string(++refs);
                const int64_t d = (int64_t)(s.ins.target - a);
                defines += "define(" + name + ", INJECT" + (d < 0 ? "-" : "+") + ToHex((uint64_t)(d < 0 ? -d : d)) + ")\n";
                text.replace(p, q - p, name);
                break;
            }
        }
        std::string line = "  " + text;
        if (line.size() < 40) line.resize(40, ' ');
        copied += line + "   // " + BytesToHex(s.bytes.data(), s.bytes.size()) + "\n";
    }

    std::string script;
    script += "// Detour at " + sym + " (" + std::to_string(len) + " bytes taken by the jump).\n";
    script += "// Switching off puts the original bytes back.\n";
    script += findLine;
    script += "alloc(newmem, 0x1000, INJECT)\n";
    script += defines;
    script += "\nnewmem:\n";
    script += "  // your code here\n\n";
    script += "  // original code:\n";
    script += copied;
    script += "  jmp return\n\n";
    script += "INJECT:\n";
    script += "  jmp newmem\n";
    if (len > 5) script += "  nop " + std::to_string(len - 5) + "\n";
    script += "return:\n";

    TableAddScript("Detour " + sym, std::move(script));
    Log("Added a detour script for " + sym + " to the cheat table");
}

std::string App::TableFindLine(uint64_t a)
{
    // Where the code is found: a signature (unique in its module) survives game updates. It is
    // searched for in all memory, not just that module: modules named with a build hash
    // ("game-image-b99f876b74d4a77f.dll") change name with every update, and the scan runs on a
    // worker thread anyway. Otherwise a fixed module+offset (or a raw address).
    std::string module;
    if (ModuleInfo mi; m_proc.ModuleFromAddress(a, mi)) module = mi.name; // plain name, never the quoted form
    if (!module.empty())
    {
        SigMakerResult sig = MakeSignature(m_proc, a, SigMakerOptions{});
        if (sig.ok && sig.unique && sig.pattern.resultOffset == 0)
            return "aobscan(INJECT, " + sig.pattern.ToIda() + ")   // in " + module + "\n";
    }
    return "define(INJECT, " + (module.empty() ? ToHex(a) : m_proc.Symbolize(a)) +
           ")   // fixed address: no unique signature here\n";
}

void App::TableAddScript(const std::string& name, std::string script)
{
    if (TableDeferInsert([this, name, script] { TableAddScript(name, script); })) return;
    CtEntry e;
    e.id = m_table.nextId++;
    e.kind = CtKind::Asm;
    e.name = name;
    e.script = std::move(script);
    m_table.entries.push_back(std::move(e));
    if (m_table.game.empty()) m_table.game = m_proc.Name();
    m_tableSel = m_table.nextId - 1;
    m_table.dirty = true;
    OpenWindow(m_showTable, kWinTable);
    TableOpenScript(m_tableSel);
}

void App::TableAddNopScript(uint64_t a)
{
    if (!m_proc.IsOpen()) return;
    AobInsn ins = AobDecode(m_proc, a);
    if (!ins.ok || ins.length <= 0)
    {
        Log("NOP script: can't decode the instruction at " + m_proc.Symbolize(a));
        return;
    }
    const std::string sym = m_proc.Symbolize(a);
    std::string script;
    script += "// Stops " + ins.text + " at " + sym + " from running (" + std::to_string(ins.length) + " bytes).\n";
    script += "// For a value it writes, that freezes it at whatever it is now. Switching off restores it.\n";
    script += TableFindLine(a);
    script += "\nINJECT:\n";
    script += "  nop " + std::to_string(ins.length) + "\n";
    TableAddScript("NOP " + ins.text, std::move(script));
    Log("Added a NOP script for " + sym + " to the cheat table");
}

// ---------------------------------------------------------------------------------------- UI

namespace
{
const char* EntryIcon(const CtEntry& e)
{
    return e.kind == CtKind::Group ? ICON_LAYERS : e.kind == CtKind::Value ? ICON_STAR : e.kind == CtKind::Asm ? ICON_CHIP : ICON_CODE;
}

// What the Type column says.
std::string EntryTypeText(const CtEntry& e)
{
    switch (e.kind)
    {
    case CtKind::Group: return "Group (" + std::to_string(e.children.size()) + ")";
    case CtKind::Asm: return "Asm script";
    case CtKind::Cpp: return "C++ script";
    default:
        if (e.type == ValueType::String || e.type == ValueType::WString || e.type == ValueType::ByteArray)
            return std::string(ValueTypeName(e.type)) + "[" + std::to_string(e.length) + "]";
        return ValueTypeName(e.type);
    }
}

// True when the entry or anything inside it matches the filter (already lower-case).
bool EntryMatches(const CtEntry& e, const std::string& f)
{
    if (f.empty()) return true;
    if (Lower(e.name).find(f) != std::string::npos || Lower(e.address).find(f) != std::string::npos ||
        Lower(EntryTypeText(e)).find(f) != std::string::npos)
        return true;
    for (const auto& c : e.children)
        if (EntryMatches(c, f)) return true;
    return false;
}

bool Contains(const CtEntry& e, int id)
{
    for (const auto& c : e.children)
        if (c.id == id || Contains(c, id)) return true;
    return false;
}
} // namespace

// Sort key for the Value column: numbers compare as numbers, anything else by its text.
double App::TableValueKey(const CtEntry& e, std::string* text)
{
    if (e.kind != CtKind::Value || !m_proc.IsOpen()) return -DBL_MAX;
    uint64_t a = 0;
    std::vector<uint8_t> buf(EntrySize(e));
    if (!EvaluateAddress(m_proc, e.address, a) || !m_proc.ReadExact(a, buf.data(), buf.size())) return -DBL_MAX;
    const std::string s = FormatValue(e.type, buf.data(), buf.size(), e.hex);
    if (text) *text = s;
    char* end = nullptr;
    const double d = e.hex ? (double)strtoull(s.c_str(), &end, 16) : strtod(s.c_str(), &end);
    return end && end != s.c_str() ? d : -DBL_MAX / 2;
}

// Order of `v`'s entries as shown: the table's own order, or sorted by the clicked column (groups
// first, so categories stay on top). Sorting only changes the view until "Keep this order".
std::vector<int> App::TableOrder(std::vector<CtEntry>& v)
{
    std::vector<int> idx(v.size());
    for (int i = 0; i < (int)v.size(); i++) idx[i] = i;
    if (m_tableSortCol < 0) return idx;
    std::vector<double> num(v.size(), 0.0);
    std::vector<std::string> str(v.size());
    for (int i = 0; i < (int)v.size(); i++)
    {
        const CtEntry& e = v[i];
        switch (m_tableSortCol)
        {
        case 0: num[i] = e.active; break;
        case 1: str[i] = Lower(e.name); break;
        case 2: num[i] = (double)e.kind * 1000 + (double)e.type; str[i] = Lower(e.name); break;
        case 3: num[i] = TableValueKey(e, &str[i]); break;
        case 4: str[i] = e.hotkey.vk ? Lower(HotkeyText(e.hotkey)) : "\x7f"; break;
        }
    }
    const bool desc = m_tableSortDesc;
    std::stable_sort(idx.begin(), idx.end(), [&](int a, int b) {
        const bool ga = v[a].kind == CtKind::Group, gb = v[b].kind == CtKind::Group;
        if (ga != gb) return ga; // groups first either way
        int c = 0;
        if (m_tableSortCol == 1 || m_tableSortCol == 4) c = str[a].compare(str[b]);
        else
        {
            c = num[a] < num[b] ? -1 : num[a] > num[b] ? 1 : 0;
            if (!c && m_tableSortCol == 2) c = str[a].compare(str[b]);
            if (!c && m_tableSortCol == 3) c = str[a].compare(str[b]);
        }
        return desc ? c > 0 : c < 0;
    });
    return idx;
}

// Moves entries (with what's inside them) before / after / into the target, or to the end of the table.
void App::TableMoveEntries(const std::vector<int>& ids, int targetId, int mode)
{
    // Never into itself or one of its own children.
    for (int id : ids)
    {
        if (id == targetId) return;
        if (CtEntry* e = FindEntry(m_table.entries, id))
            if (targetId && Contains(*e, targetId)) return;
    }
    std::vector<CtEntry> moved;
    for (int id : ids)
    {
        std::vector<CtEntry>* p = nullptr;
        size_t i = 0;
        if (!Locate(m_table.entries, id, p, i)) continue;
        moved.push_back(std::move((*p)[i]));
        p->erase(p->begin() + i);
    }
    if (moved.empty()) return;
    std::vector<CtEntry>* dest = &m_table.entries;
    size_t at = dest->size();
    std::vector<CtEntry>* p = nullptr;
    size_t i = 0;
    if (mode != TableDropEnd && targetId && Locate(m_table.entries, targetId, p, i))
    {
        if (mode == TableDropInto)
        {
            (*p)[i].open = true;
            dest = &(*p)[i].children;
            at = dest->size();
        }
        else
        {
            dest = p;
            at = mode == TableDropAfter ? i + 1 : i;
        }
    }
    dest->insert(dest->begin() + at, std::make_move_iterator(moved.begin()), std::make_move_iterator(moved.end()));
    m_table.dirty = true;
}

// The entries a drag or a "Move to" carries: the selection if the row is part of it, else that row.
std::vector<int> App::TableDragIds(int id)
{
    return TableIsSel(id) ? TableTopSelected() : std::vector<int>{ id };
}

void App::TableMoveToMenu(const std::vector<int>& ids)
{
    if (!ImGui::BeginMenu(ICON_LAYERS "  Move to group")) return;
    if (ImGui::MenuItem("Top level")) m_tableMove = { ids, 0, TableDropEnd };
    if (ImGui::MenuItem(ICON_ADD "  New group", "Ctrl+G")) m_tableBatch = TableBatchGroup;
    bool any = false;
    std::function<void(std::vector<CtEntry>&, int)> walk = [&](std::vector<CtEntry>& v, int depth) {
        for (auto& g : v)
        {
            if (g.kind != CtKind::Group) continue;
            if (std::find(ids.begin(), ids.end(), g.id) != ids.end()) continue; // not into itself
            if (!any) ImGui::Separator(), any = true;
            ImGui::PushID(g.id);
            const std::string label = std::string(depth * 3, ' ') + ICON_LAYERS "  " + g.name;
            if (ImGui::MenuItem(label.c_str())) m_tableMove = { ids, g.id, TableDropInto };
            ImGui::PopID();
            walk(g.children, depth + 1);
        }
    };
    walk(m_table.entries, 0);
    ImGui::EndMenu();
}

// Sorts the table's data the way the view is sorted now, then drops the view sort.
void App::TableKeepOrder()
{
    std::function<void(std::vector<CtEntry>&)> apply = [&](std::vector<CtEntry>& v) {
        const auto idx = TableOrder(v);
        std::vector<CtEntry> out;
        out.reserve(v.size());
        for (int i : idx) out.push_back(std::move(v[i]));
        v = std::move(out);
        for (auto& e : v) apply(e.children);
    };
    apply(m_table.entries);
    m_table.dirty = true;
    m_tableClearSort = true;
}

void App::TableRows(std::vector<CtEntry>& v, int depth)
{
    const std::string filter = Lower(m_tableFilter);
    const ImGuiPayload* dragging = ImGui::GetDragDropPayload();
    const bool reorderable = m_tableSortCol < 0; // dropping between rows only means something unsorted
    for (int index : TableOrder(v))
    {
        CtEntry& e = v[index];
        if (!EntryMatches(e, filter)) continue;
        ImGui::PushID(e.id);
        ImGui::TableNextRow();

        // On / off
        ImGui::TableNextColumn();
        if (e.kind != CtKind::Group)
        {
            bool on = e.active;
            ImGui::BeginDisabled(e.busy != 0);
            if (ImGui::Checkbox("##on", &on)) TableSetActive(e, on);
            ImGui::EndDisabled();
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip(e.kind == CtKind::Value ? "Freeze at the current value" : "Switch the script on / off");
        }

        // Name (tree)
        ImGui::TableNextColumn();
        const bool renaming = m_tableRenameId == e.id;
        ImGuiTreeNodeFlags tf = ImGuiTreeNodeFlags_SpanAvailWidth | ImGuiTreeNodeFlags_OpenOnArrow;
        if (e.kind != CtKind::Group) tf |= ImGuiTreeNodeFlags_Leaf | ImGuiTreeNodeFlags_NoTreePushOnOpen;
        if (TableIsSel(e.id)) tf |= ImGuiTreeNodeFlags_Selected;
        m_tableVisible.push_back(e.id);
        // A filter opens the groups it finds things in (without changing whether they're saved open).
        if (e.kind == CtKind::Group) ImGui::SetNextItemOpen(!filter.empty() || e.open);
        bool open;
        if (renaming) open = ImGui::TreeNodeEx("##node", tf, "%s", EntryIcon(e));
        else open = ImGui::TreeNodeEx("##node", tf, "%s  %s", EntryIcon(e), e.name.c_str());
        if (e.kind == CtKind::Group && filter.empty()) e.open = open;
        const ImRect row(ImGui::GetItemRectMin(), ImGui::GetItemRectMax());

        if (ImGui::IsItemClicked() && !ImGui::IsItemToggledOpen())
        {
            // Pressing on part of a multi-selection may be the start of a drag: decide on release.
            const ImGuiIO& io = ImGui::GetIO();
            if (TableIsSel(e.id) && m_tableMulti.size() > 1 && !io.KeyCtrl && !io.KeyShift) m_tablePendingClick = e.id;
            else TableSelClick(e.id);
        }
        if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && !ImGui::IsItemToggledOpen())
        {
            if (e.kind == CtKind::Asm || e.kind == CtKind::Cpp) TableOpenScript(e.id);
            else TableStartRename(e.id);
        }

        // Drag to move; drop onto a group to put things in it, or between rows to reorder.
        if (!renaming && ImGui::BeginDragDropSource())
        {
            m_tablePendingClick = 0;
            const int id = e.id;
            ImGui::SetDragDropPayload("X90_CT_ENTRY", &id, sizeof(id));
            const auto ids = TableDragIds(e.id);
            if (ids.size() > 1) ImGui::Text(ICON_LAYERS "  %d entries", (int)ids.size());
            else ImGui::Text("%s  %s", EntryIcon(e), e.name.c_str());
            ImGui::TextDisabled(e.kind == CtKind::Group ? "Drop on a group to nest it" : "Drop on a group to move it there");
            ImGui::EndDragDropSource();
        }
        if (dragging && ImGui::BeginDragDropTarget())
        {
            // Where on the row decides: a group's middle = into it, top / bottom edges = before / after.
            const float y = ImGui::GetMousePos().y, h = row.GetHeight();
            int mode = TableDropInto;
            if (e.kind == CtKind::Group)
            {
                if (reorderable && y < row.Min.y + h * 0.25f) mode = TableDropBefore;
                else if (reorderable && y > row.Max.y - h * 0.25f && !(open && !e.children.empty())) mode = TableDropAfter;
            }
            else mode = !reorderable ? -1 : y < row.Min.y + h * 0.5f ? TableDropBefore : TableDropAfter;
            if (mode >= 0)
            {
                ImDrawList* dl = ImGui::GetWindowDrawList();
                const ImU32 col = ImGui::GetColorU32(ImGuiCol_DragDropTarget);
                const float x0 = ImGui::GetWindowPos().x, x1 = x0 + ImGui::GetWindowWidth();
                if (mode == TableDropInto) dl->AddRect(row.Min, row.Max, col, Px(3), 0, Px(2));
                else
                {
                    const float ly = mode == TableDropBefore ? row.Min.y : row.Max.y;
                    dl->AddLine(ImVec2(x0, ly), ImVec2(x1, ly), col, Px(2));
                }
                if (const ImGuiPayload* pl = ImGui::AcceptDragDropPayload("X90_CT_ENTRY", ImGuiDragDropFlags_AcceptNoDrawDefaultRect))
                    m_tableMove = { TableDragIds(*(const int*)pl->Data), e.id, mode };
            }
            ImGui::EndDragDropTarget();
        }

        // Rename in place.
        if (renaming)
        {
            ImGui::SameLine();
            if (m_tableRenameFocus)
            {
                ImGui::SetKeyboardFocusHere();
                m_tableRenameFocus = false;
            }
            ImGui::SetNextItemWidth(-FLT_MIN);
            const bool enter = ImGui::InputText("##rename", &m_tableRenameBuf,
                                                ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_AutoSelectAll);
            if (ImGui::IsKeyPressed(ImGuiKey_Escape)) m_tableRenameId = 0;
            else if (enter || ImGui::IsItemDeactivated())
            {
                if (!m_tableRenameBuf.empty() && m_tableRenameBuf != e.name)
                {
                    e.name = m_tableRenameBuf;
                    m_table.dirty = true;
                }
                m_tableRenameId = 0;
            }
        }

        // Right-clicking outside the selection selects just that row; inside it keeps the selection.
        if (ImGui::IsItemClicked(ImGuiMouseButton_Right) && !TableIsSel(e.id)) TableSelectOnly(e.id);
        if (m_tableMulti.size() > 1 && TableIsSel(e.id) && ImGui::BeginPopupContextItem("##ctx"))
        {
            TableBatchMenu();
            ImGui::EndPopup();
        }
        else if (ImGui::BeginPopupContextItem("##ctx"))
        {
            m_tableSel = e.id;
            if (ImGui::BeginMenu(ICON_ADD "  Add"))
            {
                for (CtKind k : { CtKind::Value, CtKind::Asm, CtKind::Cpp, CtKind::Group })
                    if (ImGui::MenuItem(KindName(k))) m_tableOp = { 4, e.id, k };
                ImGui::EndMenu();
            }
            if ((e.kind == CtKind::Asm || e.kind == CtKind::Cpp) && ImGui::MenuItem(ICON_CODE "  Edit script", "Double-click"))
                TableOpenScript(e.id);
            if (ImGui::MenuItem(ICON_EDIT "  Rename", "F2")) TableStartRename(e.id);
            if (ImGui::MenuItem(ICON_COPY "  Duplicate", "Ctrl+D")) m_tableOp = { 3, e.id };
            if (ImGui::MenuItem(ICON_COPY "  Copy entry", "Ctrl+C")) TableCopySelected();
            if (ImGui::MenuItem(ICON_OPEN "  Paste", "Ctrl+V")) TablePaste();
            TableMoveToMenu({ e.id });
            if (e.kind == CtKind::Group)
            {
                ImGui::Separator();
                if (ImGui::MenuItem("Sort contents by name"))
                {
                    std::stable_sort(e.children.begin(), e.children.end(), [](const CtEntry& a, const CtEntry& b) {
                        if ((a.kind == CtKind::Group) != (b.kind == CtKind::Group)) return a.kind == CtKind::Group;
                        return Lower(a.name) < Lower(b.name);
                    });
                    m_table.dirty = true;
                }
                if (ImGui::MenuItem("Ungroup", nullptr, false, true)) m_tableOp = { 6, e.id };
                ImGui::SetItemTooltip("Take everything out of this group and remove the group");
            }
            uint64_t at = 0;
            if (e.kind == CtKind::Value && m_proc.IsOpen() && EvaluateAddress(m_proc, e.address, at))
            {
                ImGui::Separator();
                if (ImGui::MenuItem(ICON_ADD "  Add to address list"))
                {
                    AddWatchExpr(e.address, e.name, e.type, e.length, e.hex);
                    m_watches.back().names = e.options;
                }
                if (ImGui::MenuItem(ICON_COPY "  Copy address")) ImGui::SetClipboardText(e.address.c_str());
                ImGui::SetItemTooltip("%s", e.address.c_str());
                if (ImGui::MenuItem(ICON_COPY "  Copy resolved address")) ImGui::SetClipboardText(ToHex(at).c_str());
                ImGui::SetItemTooltip("%s (where it points right now)", ToHex(at).c_str());
                DrawAddressTools(at, e.type, (int)EntrySize(e));
                if (IsCodeAddress(at)) DrawCodeTools(at);
            }
            if (e.kind == CtKind::Asm)
            {
                ImGui::Separator();
                const auto sigs = ScriptAobScans(e.script);
                if (ImGui::BeginMenu(ICON_SEARCH "  Re-find signature", m_proc.IsOpen() && !sigs.empty()))
                {
                    for (const auto& sig : sigs)
                        if (ImGui::MenuItem(sig.name.c_str(), sig.pattern.substr(0, 32).c_str()))
                            OpenAobRefind(sig.pattern, sig.module, e.id, sig.name);
                    ImGui::EndMenu();
                }
                ImGui::SetItemTooltip("For a script that stopped working after a game update: find where the\n"
                                      "signature's code went and put a new signature in the script.");
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Move up", "Ctrl+Up", false, reorderable)) m_tableOp = { 1, e.id };
            if (ImGui::MenuItem("Move down", "Ctrl+Down", false, reorderable)) m_tableOp = { 2, e.id };
            ImGui::Separator();
            if (ImGui::MenuItem(ICON_DELETE "  Delete", "Del")) m_tableBatch = TableBatchDelete;
            ImGui::EndPopup();
        }

        // Type
        ImGui::TableNextColumn();
        ImGui::TextDisabled("%s", EntryTypeText(e).c_str());

        // Value / status
        ImGui::TableNextColumn();
        if (e.kind == CtKind::Cpp && e.status.rfind(CppHook::kNoCompiler, 0) == 0 && !toolchain::Ready())
        {
            // No compiler: one click to set up the built-in one (or get Visual Studio's).
            if (ImGui::TextLink(ICON_WARNING " Set up the C++ compiler")) ImGui::OpenPopup("##compilersetup");
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", e.status.c_str());
            if (ImGui::BeginPopup("##compilersetup"))
            {
                ImGui::PushTextWrapPos(ImGui::GetCursorPosX() + Px(480));
                DrawCompilerSetup();
                ImGui::PopTextWrapPos();
                ImGui::EndPopup();
            }
        }
        else if (!e.status.empty())
        {
            // A signature that no longer matches: one click to look for where the code went.
            if (e.kind == CtKind::Asm && !e.busy && m_proc.IsOpen() && e.status.find("not found (game updated?)") != std::string::npos)
            {
                const size_t a = e.status.find("pattern for ") + 12, b = e.status.find(" not found");
                const std::string name = a >= 12 && b > a ? e.status.substr(a, b - a) : "";
                for (const auto& sig : ScriptAobScans(e.script))
                {
                    if (sig.name != name) continue;
                    if (ImGui::TextLink(ICON_SEARCH " Re-find")) OpenAobRefind(sig.pattern, sig.module, e.id, sig.name);
                    ImGui::SetItemTooltip("Look for where %s's code went after the update", name.c_str());
                    ImGui::SameLine();
                    break;
                }
            }
            ImGui::TextColored(e.busy ? kColAccent : kColErr, "%s", e.status.c_str());
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", e.status.c_str());
        }
        else if (e.kind == CtKind::Value)
        {
            uint64_t a = 0;
            std::vector<uint8_t> buf(EntrySize(e));
            if (m_proc.IsOpen() && EvaluateAddress(m_proc, e.address, a) && m_proc.ReadExact(a, buf.data(), buf.size()))
            {
                std::string text = FormatValue(e.type, buf.data(), buf.size(), e.hex);
                // Named values show the name (the number when none matches); one click lists them.
                const bool named = !e.options.empty() && IsNumeric(e.type);
                const CtOption* opt = named ? MatchNamedValue(e.type, e.options, buf.data(), buf.size()) : nullptr;
                const std::string shown = named ? (opt ? opt->name : text) + "  " ICON_CHEVRON_DOWN : text;
                if (m_mono && !opt) ImGui::PushFont(m_mono);
                ImGui::Selectable((shown + "##val").c_str(), false, ImGuiSelectableFlags_AllowDoubleClick);
                if (m_mono && !opt) ImGui::PopFont();
                if (ImGui::IsItemHovered() && (ImGui::IsMouseDoubleClicked(0) || (named && ImGui::IsMouseClicked(0))))
                {
                    m_tableEditId = e.id;
                    snprintf(m_tableEditBuf, sizeof(m_tableEditBuf), "%s", text.c_str());
                    m_tableOpenEdit = true;
                }
                if (opt)
                    ImGui::SetItemTooltip("%s = %s\n%s  (%s)\nClick to pick another", opt->name.c_str(), text.c_str(),
                                          AddrText(a).c_str(), ValueTypeName(e.type));
                else
                    ImGui::SetItemTooltip("%s  (%s)\n%s to change", AddrText(a).c_str(), ValueTypeName(e.type),
                                          named ? "Click" : "Double-click");
            }
            else
                ImGui::TextDisabled(m_proc.IsOpen() ? "??" : "-");
        }
        else if (e.kind != CtKind::Group)
            ImGui::TextDisabled("%s", e.busy == 2 ? "switching off..." : e.active ? "on" : KindName(e.kind));
        else
        {
            int on = 0, total = 0;
            std::vector<CtEntry>& kids = e.children;
            ForEachEntry(kids, [&](CtEntry& c, int) {
                if (c.kind == CtKind::Group) return;
                total++;
                on += c.active;
            });
            if (on) ImGui::TextColored(kColOk, "%d of %d on", on, total);
        }

        // Hotkey
        ImGui::TableNextColumn();
        if (m_tableCapture == e.id) ImGui::TextColored(kColAccent, "press keys...");
        else if (e.hotkey.vk) ImGui::TextDisabled("%s", HotkeyText(e.hotkey).c_str());

        if (e.kind == CtKind::Group && open)
        {
            TableRows(e.children, depth + 1);
            ImGui::TreePop();
        }
        ImGui::PopID();
    }
}

void App::TableStartRename(int id)
{
    CtEntry* e = FindEntry(m_table.entries, id);
    if (!e) return;
    m_tableRenameId = id;
    m_tableRenameBuf = e->name;
    m_tableRenameFocus = true;
}

void App::TableExpandAll(bool open)
{
    ForEachEntry(m_table.entries, [&](CtEntry& e, int) {
        if (e.kind == CtKind::Group) e.open = open;
    });
}

// ------------------------------------------------------------------------------- selection & batch
// Several entries can be selected (Ctrl / Shift click, Ctrl+A); the editor shows when one is, and a
// batch panel when more are. m_tableSel is the focused entry, m_tableMulti everything selected.

namespace
{
// Clears what only makes sense for the entry that was running (copies start switched off).
void ResetRuntime(std::vector<CtEntry>& v)
{
    ForEachEntry(v, [](CtEntry& c, int) {
        c.active = false;
        c.busy = 0;
        c.status.clear();
        c.frozenBytes.clear();
        c.cpp.reset();
        c.job.reset();
        c.asmState = AsmState{};
        c.hookEntries.clear();
        c.builtSource.clear();
        c.log.clear();
    });
}
} // namespace

bool App::TableIsSel(int id) const
{
    return m_tableMulti.count(id) != 0;
}

void App::TableSelectOnly(int id)
{
    m_tableMulti.clear();
    if (id) m_tableMulti.insert(id);
    m_tableSel = id;
    m_tableAnchor = id;
}

void App::TableSelClick(int id)
{
    const ImGuiIO& io = ImGui::GetIO();
    if (io.KeyShift && m_tableAnchor)
    {
        // Range over the rows as shown (last frame's order), from the anchor to here.
        auto a = std::find(m_tableVisible.begin(), m_tableVisible.end(), m_tableAnchor);
        auto b = std::find(m_tableVisible.begin(), m_tableVisible.end(), id);
        if (a != m_tableVisible.end() && b != m_tableVisible.end())
        {
            if (a > b) std::swap(a, b);
            if (!io.KeyCtrl) m_tableMulti.clear();
            for (auto it = a; it <= b; ++it) m_tableMulti.insert(*it);
            m_tableSel = id;
            return;
        }
    }
    if (io.KeyCtrl)
    {
        if (TableIsSel(id))
        {
            m_tableMulti.erase(id);
            if (m_tableSel == id) m_tableSel = m_tableMulti.empty() ? 0 : *m_tableMulti.begin();
        }
        else
        {
            m_tableMulti.insert(id);
            m_tableSel = id;
        }
        m_tableAnchor = id;
        return;
    }
    TableSelectOnly(id);
}

// Selected entries whose parent group isn't also selected (a group carries its children).
std::vector<int> App::TableTopSelected()
{
    std::vector<int> out;
    std::function<void(std::vector<CtEntry>&)> walk = [&](std::vector<CtEntry>& v) {
        for (auto& e : v)
        {
            if (TableIsSel(e.id)) out.push_back(e.id);
            else walk(e.children);
        }
    };
    walk(m_table.entries);
    return out;
}

void App::TableDeleteEntry(int id)
{
    std::vector<CtEntry>* parent = nullptr;
    size_t i = 0;
    if (!Locate(m_table.entries, id, parent, i)) return;
    // Switch it (and anything inside) off first, so nothing is left patched.
    std::vector<CtEntry> gone{ std::move((*parent)[i]) };
    parent->erase(parent->begin() + i);
    ForEachEntry(gone, [&](CtEntry& c, int) {
        std::string err;
        TableFinishAsmJob(c, true);
        if (c.active && c.kind == CtKind::Asm) AsmDisable(m_proc, c.script, c.asmState, err);
        if (c.kind == CtKind::Cpp)
        {
            if (c.active && c.cpp && c.cpp->Loaded()) c.cpp->StartRun("@x90:disable", err);
            for (uint64_t h : c.hookEntries) m_detours.Remove(m_proc, h);
            if (c.cpp) c.cpp->Detach();
        }
        m_tableMulti.erase(c.id);
        if (m_tableSel == c.id) m_tableSel = 0;
    });
    m_table.dirty = true;
}

void App::TableDeleteSelected()
{
    const auto ids = TableTopSelected();
    for (int id : ids) TableDeleteEntry(id);
    m_tableMulti.clear();
    m_tableSel = 0;
}

void App::TableDuplicateSelected()
{
    std::set<int> added;
    for (int id : TableTopSelected())
    {
        std::vector<CtEntry>* parent = nullptr;
        size_t i = 0;
        if (!Locate(m_table.entries, id, parent, i)) continue;
        std::vector<CtEntry> one{ (*parent)[i] };
        ResetRuntime(one);
        Renumber(one, m_table.nextId);
        one[0].name += " (copy)";
        added.insert(one[0].id);
        parent->insert(parent->begin() + i + 1, std::move(one[0]));
    }
    if (added.empty()) return;
    m_tableMulti = added;
    m_tableSel = *added.rbegin();
    m_table.dirty = true;
}

void App::TableGroupSelected()
{
    const auto ids = TableTopSelected();
    if (ids.empty()) return;
    std::vector<CtEntry>* parent = nullptr;
    size_t at = 0;
    if (!Locate(m_table.entries, ids[0], parent, at)) return;
    CtEntry group;
    group.id = m_table.nextId++;
    group.kind = CtKind::Group;
    group.name = "New group";
    group.open = true;
    const int gid = group.id;
    parent->insert(parent->begin() + at, std::move(group));
    std::vector<CtEntry> moved;
    for (int id : ids)
    {
        std::vector<CtEntry>* p = nullptr;
        size_t i = 0;
        if (!Locate(m_table.entries, id, p, i)) continue;
        moved.push_back(std::move((*p)[i]));
        p->erase(p->begin() + i);
    }
    if (CtEntry* g = FindEntry(m_table.entries, gid)) g->children = std::move(moved);
    TableSelectOnly(gid); // its name is in the editor, ready to change
    m_table.dirty = true;
}

void App::TableCopySelected()
{
    CheatTable t;
    t.name = m_table.name;
    for (int id : TableTopSelected())
        if (CtEntry* e = FindEntry(m_table.entries, id)) t.entries.push_back(*e);
    if (t.entries.empty()) return;
    ResetRuntime(t.entries);
    ImGui::SetClipboardText(SerializeTable(t).c_str());
    Log("Copied " + std::to_string(t.entries.size()) + (t.entries.size() == 1 ? " entry" : " entries") +
        " from the cheat table");
}

// Pastes entries copied from a table (this one or another x90), or, from plain text, one value entry per
// line: an address list copy ("name<TAB>address<TAB>..."), or bare addresses / pointer paths.
void App::TablePaste()
{
    if (TableDeferInsert([this] { TablePaste(); })) return;
    const char* clip = ImGui::GetClipboardText();
    if (!clip || !*clip) return;
    CheatTable t;
    std::string err;
    if (!ParseTable(clip, t, err) || t.entries.empty())
    {
        t = CheatTable{};
        std::istringstream in(clip);
        std::string line;
        while (std::getline(in, line))
        {
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
            if (line.empty()) continue;
            CtEntry e;
            e.kind = CtKind::Value;
            const size_t tab = line.find('\t');
            if (tab != std::string::npos)
            {
                e.name = line.substr(0, tab);
                const size_t tab2 = line.find('\t', tab + 1);
                e.address = line.substr(tab + 1, tab2 == std::string::npos ? std::string::npos : tab2 - tab - 1);
            }
            else
            {
                e.address = line;
                e.name = "Pasted value";
            }
            if (e.address.empty() || e.address.size() > 512) continue;
            t.entries.push_back(std::move(e));
            if (t.entries.size() >= 1000) break;
        }
        if (t.entries.empty())
        {
            Log("Nothing to paste: the clipboard has no table entries or addresses.");
            return;
        }
    }
    ResetRuntime(t.entries);
    Renumber(t.entries, m_table.nextId);

    // After the focused entry (inside it, if it's an open group), else at the end.
    std::vector<CtEntry>* parent = &m_table.entries;
    size_t at = m_table.entries.size();
    std::vector<CtEntry>* p = nullptr;
    size_t i = 0;
    if (m_tableSel && Locate(m_table.entries, m_tableSel, p, i))
    {
        if ((*p)[i].kind == CtKind::Group)
        {
            (*p)[i].open = true;
            parent = &(*p)[i].children;
            at = parent->size();
        }
        else
        {
            parent = p;
            at = i + 1;
        }
    }
    m_tableMulti.clear();
    for (auto& e : t.entries) m_tableMulti.insert(e.id);
    m_tableSel = t.entries.back().id;
    const size_t n = t.entries.size();
    parent->insert(parent->begin() + at, std::make_move_iterator(t.entries.begin()),
                   std::make_move_iterator(t.entries.end()));
    if (m_table.game.empty() && m_proc.IsOpen()) m_table.game = m_proc.Name();
    m_table.dirty = true;
    Log("Pasted " + std::to_string(n) + (n == 1 ? " entry" : " entries") + " into the cheat table");
}

// Switches every selected value / script on, or off if they're all on already.
void App::TableToggleSelected()
{
    std::vector<CtEntry*> list;
    for (int id : m_tableMulti)
        if (CtEntry* e = FindEntry(m_table.entries, id))
            if (e->kind != CtKind::Group && !e->busy) list.push_back(e);
    if (list.empty()) return;
    const bool allOn = std::all_of(list.begin(), list.end(), [](CtEntry* e) { return e->active; });
    for (CtEntry* e : list) TableSetActive(*e, !allOn);
}

void App::TableSelectedToWatches()
{
    int n = 0;
    ForEachEntry(m_table.entries, [&](CtEntry& e, int) {
        if (e.kind == CtKind::Value && TableIsSel(e.id))
        {
            AddWatchExpr(e.address, e.name, e.type, e.length, e.hex);
            m_watches.back().names = e.options;
            n++;
        }
    });
    if (n) Log("Added " + std::to_string(n) + (n == 1 ? " value" : " values") + " to the address list");
}

void App::TableKeyboard()
{
    if (!ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows) || ImGui::GetIO().WantTextInput) return;
    if (ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopupId)) return;
    const bool ctrl = ImGui::GetIO().KeyCtrl;
    if (ctrl && ImGui::IsKeyPressed(ImGuiKey_A, false))
    {
        m_tableMulti.clear();
        ForEachEntry(m_table.entries, [&](CtEntry& e, int) { m_tableMulti.insert(e.id); });
        if (!m_tableSel && !m_table.entries.empty()) m_tableSel = m_table.entries[0].id;
    }
    if (ImGui::IsKeyPressed(ImGuiKey_Escape, false)) TableSelectOnly(0);
    if (m_tableMulti.empty())
    {
        if (ctrl && ImGui::IsKeyPressed(ImGuiKey_V, false)) TablePaste();
        return;
    }
    if (ImGui::IsKeyPressed(ImGuiKey_Delete, false)) m_tableBatch = TableBatchDelete;
    if (ctrl && ImGui::IsKeyPressed(ImGuiKey_C, false)) TableCopySelected();
    if (ctrl && ImGui::IsKeyPressed(ImGuiKey_X, false)) { TableCopySelected(); m_tableBatch = TableBatchDelete; }
    if (ctrl && ImGui::IsKeyPressed(ImGuiKey_V, false)) TablePaste();
    if (ctrl && ImGui::IsKeyPressed(ImGuiKey_D, false)) m_tableBatch = TableBatchDuplicate;
    if (ctrl && ImGui::IsKeyPressed(ImGuiKey_G, false)) m_tableBatch = TableBatchGroup;
    // Space on a focused widget (a row's checkbox) already toggles that one through keyboard nav.
    if (ImGui::IsKeyPressed(ImGuiKey_Space, false) && ImGui::GetCurrentContext()->NavActivateId == 0) TableToggleSelected();
    if (ImGui::IsKeyPressed(ImGuiKey_F2, false) && m_tableSel) TableStartRename(m_tableSel);
    if (ctrl && m_tableSel && m_tableMulti.size() == 1 && m_tableSortCol < 0)
    {
        if (ImGui::IsKeyPressed(ImGuiKey_UpArrow)) m_tableOp = { 1, m_tableSel };
        if (ImGui::IsKeyPressed(ImGuiKey_DownArrow)) m_tableOp = { 2, m_tableSel };
    }
}

// The selection's right-click menu when more than one entry is selected.
void App::TableBatchMenu()
{
    const int n = (int)m_tableMulti.size();
    ImGui::TextDisabled("%d entries selected", n);
    ImGui::Separator();
    if (ImGui::MenuItem(ICON_PLAY "  Switch on / off", "Space")) TableToggleSelected();
    if (ImGui::MenuItem(ICON_ADD "  Add values to address list")) TableSelectedToWatches();
    ImGui::Separator();
    if (ImGui::MenuItem(ICON_COPY "  Copy", "Ctrl+C")) TableCopySelected();
    if (ImGui::MenuItem(ICON_COPY "  Duplicate", "Ctrl+D")) m_tableBatch = TableBatchDuplicate;
    if (ImGui::MenuItem(ICON_LAYERS "  Group", "Ctrl+G")) m_tableBatch = TableBatchGroup;
    TableMoveToMenu(TableTopSelected());
    ImGui::Separator();
    if (ImGui::MenuItem(ICON_DELETE "  Delete", "Del")) m_tableBatch = TableBatchDelete;
}

// In place of the editor while several entries are selected.
void App::TableBatchPanel()
{
    int values = 0, scripts = 0, groups = 0, on = 0;
    std::vector<CtEntry*> vals;
    for (int id : m_tableMulti)
        if (CtEntry* e = FindEntry(m_table.entries, id))
        {
            if (e->kind == CtKind::Value) values++, vals.push_back(e);
            else if (e->kind == CtKind::Group) groups++;
            else scripts++;
            on += e->active;
        }
    ImGui::PushFont(Glass::GetFonts().bold ? Glass::GetFonts().bold : ImGui::GetFont());
    ImGui::Text("%d entries selected", (int)m_tableMulti.size());
    ImGui::PopFont();
    ImGui::SameLine();
    std::string parts;
    auto part = [&](int k, const char* one, const char* many) {
        if (!k) return;
        if (!parts.empty()) parts += ", ";
        parts += std::to_string(k) + " " + (k == 1 ? one : many);
    };
    part(values, "value", "values");
    part(scripts, "script", "scripts");
    part(groups, "group", "groups");
    if (on) parts += "  -  " + std::to_string(on) + " on";
    ImGui::TextDisabled("%s", parts.c_str());

    if (Glass::AccentButton(ICON_PLAY "  Switch on / off")) TableToggleSelected();
    ImGui::SetItemTooltip("Space. Switches them all on, or all off if they're all on.");
    ImGui::SameLine();
    if (ImGui::Button(ICON_COPY "  Copy")) TableCopySelected();
    ImGui::SetItemTooltip("Ctrl+C. Paste into this or another table with Ctrl+V.");
    ImGui::SameLine();
    if (ImGui::Button(ICON_COPY "  Duplicate")) m_tableBatch = TableBatchDuplicate;
    ImGui::SameLine();
    if (ImGui::Button(ICON_LAYERS "  Group")) m_tableBatch = TableBatchGroup;
    ImGui::SetItemTooltip("Ctrl+G. Put them in a new group.");
    ImGui::SameLine();
    if (ImGui::Button(ICON_DELETE "  Delete")) m_tableBatch = TableBatchDelete;

    if (!vals.empty())
    {
        ImGui::SeparatorText("Values");
        if (ImGui::Button(ICON_ADD "  Add to address list")) TableSelectedToWatches();
        ImGui::SameLine();
        // Set the type of all of them at once.
        const ValueType first = vals[0]->type;
        const bool same = std::all_of(vals.begin(), vals.end(), [&](CtEntry* e) { return e->type == first; });
        ImGui::SetNextItemWidth(Px(150));
        if (ImGui::BeginCombo("Type##batch", same ? ValueTypeName(first) : "(mixed)"))
        {
            for (int t = 0; t < (int)ValueType::Count; t++)
                if (IsTypeListed((ValueType)t) && ImGui::Selectable(ValueTypeName((ValueType)t), same && first == (ValueType)t))
                {
                    for (CtEntry* e : vals) e->type = (ValueType)t, e->frozenBytes.clear();
                    m_table.dirty = true;
                }
            ImGui::EndCombo();
        }
        ImGui::SameLine();
        const bool allHex = std::all_of(vals.begin(), vals.end(), [](CtEntry* e) { return e->hex; });
        bool hex = allHex;
        if (ImGui::Checkbox("Hex##batch", &hex))
        {
            for (CtEntry* e : vals) e->hex = hex;
            m_table.dirty = true;
        }
    }
    ImGui::Spacing();
    ImGui::TextDisabled("Ctrl+A select all   Ctrl/Shift+click to pick   Esc clear   Ctrl+X cut   Ctrl+V paste");
}

// Runs the batch action asked for this frame (outside the row loop), confirming bigger deletes.
void App::TableRunBatch()
{
    if (m_tableBatch == TableBatchDuplicate) TableDuplicateSelected();
    else if (m_tableBatch == TableBatchGroup) TableGroupSelected();
    else if (m_tableBatch == TableBatchDelete)
    {
        // One plain entry goes straight away; more (or a group with things in it) asks first.
        const auto ids = TableTopSelected();
        bool big = ids.size() > 1;
        for (int id : ids)
            if (CtEntry* e = FindEntry(m_table.entries, id))
                big |= !e->children.empty();
        if (big) ImGui::OpenPopup("Delete entries?");
        else TableDeleteSelected();
    }
    m_tableBatch = 0;

    if (ImGui::BeginPopupModal("Delete entries?", nullptr, ImGuiWindowFlags_AlwaysAutoResize))
    {
        int total = 0;
        for (int id : TableTopSelected())
            if (CtEntry* e = FindEntry(m_table.entries, id))
            {
                std::vector<CtEntry> one{ *e };
                ForEachEntry(one, [&](CtEntry&, int) { total++; });
            }
        ImGui::Text("Delete %d %s?", total, total == 1 ? "entry" : "entries");
        ImGui::TextDisabled("Scripts that are on are switched off first. This can't be undone.");
        if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
        if (Glass::AccentButton(ICON_DELETE "  Delete") || ImGui::IsKeyPressed(ImGuiKey_Enter, false))
        {
            TableDeleteSelected();
            ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (ImGui::Button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape, false)) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
}

void App::TableEditor(CtEntry& e)
{
    const float labelW = Px(90);
    auto label = [&](const char* t) {
        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("%s", t);
        ImGui::SameLine(labelW);
    };
    label("Name");
    ImGui::SetNextItemWidth(Px(300));
    if (ImGui::InputText("##name", &e.name)) m_table.dirty = true;
    ImGui::SameLine();
    ImGui::TextDisabled("Hotkey");
    ImGui::SameLine();
    std::string hk = m_tableCapture == e.id ? "Press keys... (Esc)" : e.hotkey.vk ? HotkeyText(e.hotkey) : "(none)";
    if (ImGui::Button((hk + "##hk").c_str(), ImVec2(Px(150), 0)))
    {
        m_tableCapture = m_tableCapture == e.id ? 0 : e.id;
        m_hkCaptureArmed = false;
    }
    if (e.hotkey.vk)
    {
        ImGui::SameLine();
        if (ImGui::SmallButton(ICON_DELETE "##clearhk")) { e.hotkey = CtHotkey{}; m_table.dirty = true; }
        ImGui::SetItemTooltip("Remove the hotkey");
    }

    if (e.kind == CtKind::Value)
    {
        label("Address");
        ImGui::SetNextItemWidth(Px(420));
        if (ImGui::InputTextWithHint("##addr", "game.exe+1234  or  [[game.exe+1234]+10]+8", &e.address)) m_table.dirty = true;
        label("Type");
        ImGui::SetNextItemWidth(Px(150));
        if (ImGui::BeginCombo("##type", ValueTypeName(e.type)))
        {
            for (int i = 0; i < (int)ValueType::Count; i++)
                if (IsTypeListed((ValueType)i) && ImGui::Selectable(ValueTypeName((ValueType)i), (int)e.type == i))
                {
                    e.type = (ValueType)i;
                    e.active = false;
                    m_table.dirty = true;
                }
            ImGui::EndCombo();
        }
        ImGui::SameLine();
        if (ImGui::Checkbox("Hex", &e.hex)) m_table.dirty = true;
        if (e.type == ValueType::String || e.type == ValueType::WString || e.type == ValueType::ByteArray)
        {
            ImGui::SameLine();
            ImGui::SetNextItemWidth(Px(110));
            if (ImGui::InputInt("Length", &e.length)) { e.length = std::clamp(e.length, 1, 4096); m_table.dirty = true; }
        }
        if (!IsNumeric(e.type)) return;
        // Named values: the table shows "Hard" for 2 and lists the names when the value is clicked.
        label("Names");
        if (NamedValuesEditor(e.type, e.options)) m_table.dirty = true;
        return;
    }
    if (e.kind == CtKind::Group) return;

    if (e.kind == CtKind::Cpp)
    {
        label("Hooks");
        std::vector<CppHook::HookDecl> decls;
        std::string perr;
        if (!CppHook::ParseHooks(e.script, decls, perr)) ErrorText("%s", perr.c_str());
        else if (decls.empty()) ImGui::TextDisabled("none - write HOOK(\"game.exe+1A2B30\") { ... } in the code to run it at an address");
        else
        {
            std::string list;
            for (const auto& d : decls) list += (list.empty() ? "" : ",  ") + d.expr;
            ImGui::TextDisabled("%s", list.c_str());
        }
    }

    // The code itself lives in a pop-up editor window; here, a way to it.
    const bool inWindow = std::find(m_tableScriptWins.begin(), m_tableScriptWins.end(), e.id) != m_tableScriptWins.end();
    if (Glass::AccentButton(inWindow ? ICON_CODE "  Show editor" : ICON_CODE "  Open editor")) TableOpenScript(e.id);
    ImGui::SetItemTooltip("Edit the script in its own window (double-click the entry does the same)");
    ImGui::SameLine();
    ImGui::BeginDisabled(e.busy != 0 || !m_proc.IsOpen());
    if (ImGui::Button(e.active ? ICON_STOP "  Switch off" : ICON_PLAY "  Switch on")) TableSetActive(e, !e.active);
    ImGui::EndDisabled();
    ImGui::SameLine();
    TableScriptBody(e, false); // toolbar and output only: the code is edited in the pop-up
}

void App::TableOpenScript(int id)
{
    CtEntry* e = FindEntry(m_table.entries, id);
    if (!e || (e->kind != CtKind::Asm && e->kind != CtKind::Cpp)) return;
    if (std::find(m_tableScriptWins.begin(), m_tableScriptWins.end(), id) == m_tableScriptWins.end())
        m_tableScriptWins.push_back(id);
    m_tableScriptFocus = id;
}

void App::DrawScriptEditors()
{
    for (size_t i = 0; i < m_tableScriptWins.size();)
    {
        const int id = m_tableScriptWins[i];
        CtEntry* e = FindEntry(m_table.entries, id);
        if (!e || (e->kind != CtKind::Asm && e->kind != CtKind::Cpp))
        {
            m_tableScriptWins.erase(m_tableScriptWins.begin() + i);
            continue;
        }
        const std::string title = std::string(e->kind == CtKind::Asm ? ICON_CODE "  " : ICON_CODE "  C++: ") + e->name +
                                  (m_table.dirty ? " *" : "") + "###ctscript" + std::to_string(id);
        Glass::PrepareWindow(title.c_str());
        ImGui::SetNextWindowSize(ImVec2(Px(760), Px(560)), ImGuiCond_FirstUseEver);
        if (m_tableScriptFocus == id)
        {
            ImGui::SetNextWindowFocus();
            ImGui::SetNextWindowCollapsed(false);
            m_tableScriptFocus = 0;
        }
        bool open = true;
        if (ImGui::Begin(title.c_str(), &open))
        {
            ImGui::PushID(id);
            if (ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows))
            {
                if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_S)) TableSave(false);
                if (ImGui::IsKeyPressed(ImGuiKey_F5, false) && !e->busy && m_proc.IsOpen()) TableSetActive(*e, !e->active);
            }
            ImGui::AlignTextToFramePadding();
            ImGui::TextDisabled("Name");
            ImGui::SameLine();
            ImGui::SetNextItemWidth(Px(260));
            if (ImGui::InputText("##name", &e->name)) m_table.dirty = true;
            ImGui::SameLine();
            ImGui::BeginDisabled(e->busy != 0 || !m_proc.IsOpen());
            if (Glass::AccentButton(e->active ? ICON_STOP "  Switch off" : ICON_PLAY "  Switch on")) TableSetActive(*e, !e->active);
            ImGui::EndDisabled();
            ImGui::SetItemTooltip("F5. A C++ script is compiled when it's switched on (if the code changed).");
            ImGui::SameLine();
            if (ImGui::Button(ICON_SAVE "  Save table")) TableSave(false);
            ImGui::SetItemTooltip("Ctrl+S");
            ImGui::SameLine();
            ImGui::AlignTextToFramePadding();
            if (e->busy) ImGui::TextColored(kColAccent, "Working...");
            else if (e->active) ImGui::TextColored(kColOk, ICON_SHIELD_FILL "  On");
            else ImGui::TextDisabled("Off");
            TableScriptBody(*e, true);
            ImGui::PopID();
        }
        ImGui::End();
        if (!open) m_tableScriptWins.erase(m_tableScriptWins.begin() + i);
        else i++;
    }
}

void App::TableCompileCheck(CtEntry& e)
{
    if (e.kind != CtKind::Cpp || e.busy || e.active) return;
    std::string err;
    if (!e.cpp) e.cpp = std::make_shared<CppHook>((uint32_t)e.id);
    e.cpp->SetName(e.name);
    if (!e.cpp->Available(err) || !e.cpp->StartCompile(e.script, err))
    {
        e.status = err;
        return;
    }
    e.busy = 5;
    e.errorLine = 0;
    e.status = "Compiling...";
    e.log += "[compiling to check...]\n";
}

void App::TableScriptBody(CtEntry& e, bool window)
{
    // Toolbar for the source.
    if (e.kind == CtKind::Asm)
    {
        ImGui::BeginDisabled(e.busy != 0);
        if (ImGui::Button(e.busy && e.job && e.job->mode == CtJob::Check ? ICON_PLAY "  Checking..." : ICON_PLAY "  Check"))
        {
            m_tableListingFor = e.id;
            if (!m_proc.IsOpen()) m_tableListing = "Attach to the game to check the script.";
            else
            {
                m_tableListing = "Checking (scanning for the AOB patterns)...";
                TableStartAsmJob(e, CtJob::Check);
            }
        }
        ImGui::EndDisabled();
        ImGui::SetItemTooltip("Assemble without writing anything and show the bytes");
        if (window)
        {
            ImGui::SameLine();
            ImGui::TextDisabled("aobscanmodule  alloc  define  label  name:  [ENABLE]/[DISABLE] optional");
        }
    }
    else
    {
        ImGui::BeginDisabled(e.busy != 0 || e.active);
        if (ImGui::Button(e.busy == 5 ? ICON_CHECK "  Compiling..." : ICON_CHECK "  Compile")) TableCompileCheck(e);
        ImGui::EndDisabled();
        ImGui::SetItemTooltip("Compile only, to check for errors: nothing changes in the game (F7).\n"
                              "Switch it on to compile and apply.");
        ImGui::SameLine();
        {
            const std::string dll = e.cpp ? e.cpp->DllPath() : std::string();
            if (ImGui::Button(ICON_OPEN "  DLL")) ShowBuiltDll(dll);
            ImGui::SetItemTooltip("%s", dll.empty() ? "Open the folder the built DLLs go to (%APPDATA%\\x90\\builds).\n"
                                                      "Each script's last good build is kept there as <entry name>.dll."
                                                    : ("The last good build, to use outside x90 too:\n" + dll).c_str());
        }
        if (window && ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows) &&
            ImGui::IsKeyPressed(ImGuiKey_F7, false) && !e.busy && !e.active)
            TableCompileCheck(e);
        if (window)
        {
            ImGui::SameLine();
            ImGui::TextDisabled(e.active ? "Switch it off to edit. Switching on rebuilds when the code changed."
                                         : "Print() output shows below.");
        }
        std::string whyNot;
        if (!e.active && !m_cpp->Available(whyNot) && !CppHook::Searching()) DrawCompilerSetup();
    }

    if (e.kind == CtKind::Cpp && e.cpp) DrawCppWatches(*e.cpp);
    const bool showOut = (e.kind == CtKind::Asm && m_tableListingFor == e.id && !m_tableListing.empty()) ||
                         (e.kind == CtKind::Cpp && !e.log.empty());
    const float outH = showOut ? std::max(Px(90), ImGui::GetContentRegionAvail().y * 0.28f) : 0.0f;
    if (window)
    {
        ImGui::BeginDisabled(e.kind == CtKind::Cpp && (e.active || e.busy));
        // Fill the rest of the editor. A height of exactly 0 means ImGui's default (~8 lines), which left a
        // short box and a big empty gap under it, so without the output pane use all the space.
        const float srcH = showOut ? ImGui::GetContentRegionAvail().y - outH - ImGui::GetStyle().ItemSpacing.y
                                   : ImGui::GetContentRegionAvail().y;
        const int errLine = e.kind == CtKind::Cpp ? e.errorLine : 0;
        if (CodeBox("##src", e.script, ImVec2(-FLT_MIN, std::max(srcH, Px(80))), e.kind == CtKind::Asm ? 1 : 0, errLine))
            m_table.dirty = true;
        ImGui::EndDisabled();
    }
    if (m_mono) ImGui::PushFont(m_mono);
    if (showOut)
    {
        std::string& out = e.kind == CtKind::Asm ? m_tableListing : e.log;
        ImGui::BeginChild("##out", ImVec2(0, 0), ImGuiChildFlags_Borders);
        ImGui::TextUnformatted(out.c_str());
        if (e.kind == CtKind::Cpp && ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 4) ImGui::SetScrollHereY(1.0f);
        ImGui::EndChild();
    }
    if (m_mono) ImGui::PopFont();
}

void App::DrawTable()
{
    if (!Glass::BeginPanel(kWinTable, &m_showTable, ImVec2(Px(900), Px(640)))) return;

    // Shortcuts while the table (or a popup of it) has focus.
    if (ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows))
    {
        if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_S)) TableSave(false);
        if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_S)) TableSave(true);
        if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_O)) TableRequestOpen();
        if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_N)) m_tableConfirm = m_table.dirty ? 1 : -1;
    }

    // Toolbar: the file menu, one Save button that lights up when there's something to save, Add.
    if (ImGui::Button(ICON_DOC "  File")) ImGui::OpenPopup("##filemenu");
    if (ImGui::BeginPopup("##filemenu"))
    {
        if (ImGui::MenuItem(ICON_ADD "  New table", "Ctrl+N")) m_tableConfirm = m_table.dirty ? 1 : -1;
        if (ImGui::MenuItem(ICON_OPEN "  Open...", "Ctrl+O")) TableRequestOpen();
        ImGui::Separator();
        if (ImGui::MenuItem(ICON_SAVE "  Save", "Ctrl+S")) TableSave(false);
        if (ImGui::MenuItem(ICON_SAVE "  Save as...", "Ctrl+Shift+S")) TableSave(true);
        ImGui::Separator();
        if (ImGui::MenuItem(ICON_EDIT "  Name, author, game...")) m_tableInfoOpen = true;
        if (!m_table.path.empty())
        {
            ImGui::Separator();
            ImGui::TextDisabled("%s", m_table.path.c_str());
        }
        ImGui::EndPopup();
    }
    ImGui::SameLine();
    {
        const bool dirty = m_table.dirty;
        if (dirty ? Glass::AccentButton(ICON_SAVE "  Save") : ImGui::Button(ICON_SAVE "  Save")) TableSave(false);
        ImGui::SetItemTooltip(m_table.path.empty() ? "Save the table to a file (Ctrl+S)" : "Save to %s (Ctrl+S)",
                              m_table.path.c_str());
    }
    ImGui::SameLine();
    if (ImGui::Button(ICON_ADD "  Add")) ImGui::OpenPopup("##addmenu");
    if (ImGui::BeginPopup("##addmenu"))
    {
        for (CtKind k : { CtKind::Value, CtKind::Asm, CtKind::Cpp, CtKind::Group })
            if (ImGui::MenuItem(KindName(k))) TableAdd(k, m_tableSel);
        ImGui::Separator();
        if (ImGui::MenuItem("Everything in the address list", nullptr, false, !m_watches.empty())) TableAddWatches(false);
        ImGui::EndPopup();
    }
    // Only for tables with signature-based (aobscan) scripts.
    int aobScripts = 0;
    ForEachEntry(m_table.entries, [&](CtEntry& e, int) { aobScripts += e.kind == CtKind::Asm && e.script.find("aobscan") != std::string::npos; });
    if (aobScripts)
    {
        ImGui::SameLine();
        ImGui::BeginDisabled(!m_proc.IsOpen() || m_sigCheckJob.valid());
        if (ImGui::Button(ICON_SHIELD "  Check signatures")) TableCheckSignatures();
        ImGui::EndDisabled();
        ImGui::SetItemTooltip("Scan the game for every aobscan in the table's scripts: which still match once, and\n"
                              "which broke with an update. The result is saved with the table.");
    }

    // Header: the table's name (click to edit its details), who / what it's for, and save state.
    ImGui::PushFont(Glass::GetFonts().bold ? Glass::GetFonts().bold : ImGui::GetFont());
    ImGui::TextUnformatted(m_table.name.c_str());
    ImGui::PopFont();
    if (ImGui::IsItemClicked()) m_tableInfoOpen = true;
    if (ImGui::IsItemHovered()) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
    ImGui::SetItemTooltip("Click to edit the name, author, game and description");
    ImGui::SameLine();
    std::string sub;
    if (!m_table.author.empty()) sub += "by " + m_table.author + "   ";
    if (!m_table.game.empty()) sub += "for " + m_table.game + "   ";
    if (!sub.empty())
    {
        ImGui::TextDisabled("%s", sub.c_str());
        ImGui::SameLine();
    }
    if (m_table.dirty) ImGui::TextColored(kColChanged, m_table.path.empty() ? "not saved yet" : "unsaved changes");
    else ImGui::TextDisabled(ICON_CHECK "  saved");
    if (m_tableInfoOpen)
    {
        ImGui::OpenPopup("##info");
        m_tableInfoOpen = false;
    }
    if (ImGui::BeginPopup("##info"))
    {
        ImGui::TextDisabled("Shown to anyone who opens the table.");
        bool ch = false;
        ImGui::SetNextItemWidth(Px(360));
        ch |= ImGui::InputText("Name", &m_table.name);
        ImGui::SetNextItemWidth(Px(360));
        ch |= ImGui::InputText("Author", &m_table.author);
        ImGui::SetNextItemWidth(Px(360));
        ch |= ImGui::InputTextWithHint("Game", "game.exe", &m_table.game);
        if (m_proc.IsOpen() && m_table.game.empty() && ImGui::SmallButton(("Use " + m_proc.Name()).c_str()))
        {
            m_table.game = m_proc.Name();
            ch = true;
        }
        ch |= ImGui::InputTextMultiline("About", &m_table.about, ImVec2(Px(360), Px(90)));
        if (ch) m_table.dirty = true;
        ImGui::EndPopup();
    }
    if (!m_table.about.empty()) ImGui::TextWrapped("%s", m_table.about.c_str());
    if (m_proc.IsOpen() && !m_table.game.empty() && _stricmp(m_table.game.c_str(), m_proc.Name().c_str()) != 0)
        ErrorText("Made for %s, but x90 is attached to %s.", m_table.game.c_str(), m_proc.Name().c_str());
    DrawSignatureHealth();
    if (m_table.fromFile)
    {
        int scripts = 0;
        ForEachEntry(m_table.entries, [&](CtEntry& e, int) { scripts += e.kind == CtKind::Asm || e.kind == CtKind::Cpp; });
        if (scripts)
        {
            ImGui::TextColored(kColErr, ICON_SHIELD "  This table has %d script%s that run code inside the game. "
                                                     "Read them before switching them on if you don't know who made it.",
                               scripts, scripts == 1 ? "" : "s");
            ImGui::SameLine();
            if (ImGui::SmallButton("Got it")) m_table.fromFile = false;
        }
    }

    // Selection: drop ids that are gone; an entry focused elsewhere (Add, paste) becomes the selection.
    for (auto it = m_tableMulti.begin(); it != m_tableMulti.end();)
        it = FindEntry(m_table.entries, *it) ? std::next(it) : m_tableMulti.erase(it);
    if (m_tableSel && !TableIsSel(m_tableSel)) TableSelectOnly(m_tableSel);
    TableKeyboard();

    // Entry tree (top) and the selected entry's editor (bottom), or the batch panel for several.
    const bool batch = m_tableMulti.size() > 1;
    CtEntry* sel = !batch && m_tableSel ? FindEntry(m_table.entries, m_tableSel) : nullptr;
    if (!sel && !batch) m_tableSel = 0;
    const bool bigEditor = sel && (sel->kind == CtKind::Asm || sel->kind == CtKind::Cpp);
    const float avail = ImGui::GetContentRegionAvail().y;
    // The panel under the tree: just tall enough for what it shows, or the height its splitter was dragged to.
    const float splitH = Px(8);
    float panelH = 0.f;
    if (sel || batch)
    {
        const bool hasOut = sel && ((sel->kind == CtKind::Asm && m_tableListingFor == sel->id && !m_tableListing.empty()) ||
                                    (sel->kind == CtKind::Cpp && !sel->log.empty()));
        const float row = ImGui::GetFrameHeightWithSpacing();
        float fit = batch ? Px(130) : bigEditor ? row * 3 + (hasOut ? Px(110) : 0.f) : row * 3;
        if (sel && sel->kind == CtKind::Value) fit = row * 3 + Px(4);
        panelH = m_tablePanelH > 0 ? Px((float)m_tablePanelH) : fit;
        panelH = ImClamp(panelH, row, ImMax(row, avail - Px(140)));
    }
    const float treeH = (sel || batch) ? avail - panelH - splitH - ImGui::GetStyle().ItemSpacing.y * 2 : 0.0f;
    if (m_table.entries.empty())
    {
        Glass::EmptyState(ICON_PIN, "Empty table",
                          "Add values to watch and freeze, and asm or C++ scripts to switch on and off. Give any of them "
                          "a hotkey, then save the table to share it.",
                          nullptr);
    }
    else
    {
        // Tree toolbar: filter, expand / collapse, and the sort in effect.
        ImGui::SetNextItemWidth(ImMin(Px(240), ImGui::GetContentRegionAvail().x * 0.4f));
        ImGui::InputTextWithHint("##ctfilter", ICON_SEARCH "  Filter name, address or type", &m_tableFilter);
        ImGui::SameLine();
        if (ImGui::Button(ICON_ADD "##expand")) TableExpandAll(true);
        ImGui::SetItemTooltip("Expand all groups");
        ImGui::SameLine();
        if (ImGui::Button("-##collapse")) TableExpandAll(false);
        ImGui::SetItemTooltip("Collapse all groups");
        int total = 0, on = 0;
        ForEachEntry(m_table.entries, [&](CtEntry& e, int) {
            if (e.kind == CtKind::Group) return;
            total++;
            on += e.active;
        });
        ImGui::SameLine();
        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("%d entr%s, %d on", total, total == 1 ? "y" : "ies", on);
        if (m_tableSortCol >= 0)
        {
            static const char* const kCols[] = { "On", "Name", "Type", "Value", "Hotkey" };
            ImGui::SameLine();
            ImGui::TextDisabled("  sorted by %s %s", kCols[m_tableSortCol], m_tableSortDesc ? "(desc)" : "");
            ImGui::SameLine();
            if (ImGui::SmallButton("Keep this order")) TableKeepOrder();
            ImGui::SetItemTooltip("Save the entries in this order (inside every group too)");
            ImGui::SameLine();
            if (ImGui::SmallButton("Unsort")) m_tableClearSort = true;
            ImGui::SetItemTooltip("Back to the table's own order (click a header a third time does the same)");
        }

        const float treeAvail = treeH > 0 ? treeH - ImGui::GetFrameHeightWithSpacing() : 0.f;
        if (ImGui::BeginTable("##ct", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV |
                                             ImGuiTableFlags_Resizable | ImGuiTableFlags_Sortable |
                                             ImGuiTableFlags_SortTristate | ImGuiTableFlags_Hideable,
                              ImVec2(0, treeAvail)))
        {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("On", ImGuiTableColumnFlags_WidthFixed, Px(34));
            ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch | ImGuiTableColumnFlags_NoHide);
            ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed, Px(110));
            ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthFixed, Px(200));
            ImGui::TableSetupColumn("Hotkey", ImGuiTableColumnFlags_WidthFixed, Px(100));
            if (m_tableClearSort)
            {
                for (int c = 0; c < 5; c++) ImGui::TableSetColumnSortDirection(c, ImGuiSortDirection_None, c > 0);
                m_tableClearSort = false;
            }
            if (ImGuiTableSortSpecs* ss = ImGui::TableGetSortSpecs())
            {
                if (ss->SpecsCount > 0)
                {
                    m_tableSortCol = ss->Specs[0].ColumnIndex;
                    m_tableSortDesc = ss->Specs[0].SortDirection == ImGuiSortDirection_Descending;
                }
                else m_tableSortCol = -1;
                ss->SpecsDirty = false;
            }
            ImGui::TableHeadersRow();
            m_tableVisible.clear();
            m_tableInRows = true;
            TableRows(m_table.entries, 0);
            m_tableInRows = false;
            // While dragging: a strip under the rows that moves things out to the top level.
            if (ImGui::GetDragDropPayload())
            {
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(1);
                ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
                ImGui::Selectable("Drop here: top level, at the end", false, ImGuiSelectableFlags_SpanAllColumns,
                                  ImVec2(0, ImGui::GetFrameHeight()));
                ImGui::PopStyleColor();
                if (ImGui::BeginDragDropTarget())
                {
                    if (const ImGuiPayload* pl = ImGui::AcceptDragDropPayload("X90_CT_ENTRY"))
                        m_tableMove = { TableDragIds(*(const int*)pl->Data), 0, TableDropEnd };
                    ImGui::EndDragDropTarget();
                }
            }
            ImGui::EndTable();
        }
    }
    // A press on a multi-selection that didn't turn into a drag selects just that row.
    if (m_tablePendingClick && ImGui::IsMouseReleased(ImGuiMouseButton_Left))
    {
        if (!ImGui::IsMouseDragPastThreshold(ImGuiMouseButton_Left)) TableSelectOnly(m_tablePendingClick);
        m_tablePendingClick = 0;
    }
    if (!m_tableMove.ids.empty())
    {
        TableMoveEntries(m_tableMove.ids, m_tableMove.target, m_tableMove.mode);
        m_tableMove = {};
    }
    {
        auto after = std::move(m_tableAfterRows);
        m_tableAfterRows.clear();
        for (auto& f : after) f();
    }
    // `sel` points into the entry vectors: a move (or a paste / new script from a row menu) may have
    // erased or reallocated it since it was looked up.
    if (sel) sel = FindEntry(m_table.entries, m_tableSel);
    if (sel || batch)
    {
        // Splitter: drag to resize the panel, double-click to fit it to its contents again.
        ImGui::InvisibleButton("##ctsplit", ImVec2(-FLT_MIN, splitH));
        const bool hot = ImGui::IsItemHovered() || ImGui::IsItemActive();
        if (hot) ImGui::SetMouseCursor(ImGuiMouseCursor_ResizeNS);
        if (ImGui::IsItemActive() && ImGui::GetIO().MouseDelta.y != 0.f)
            m_tablePanelH = ImMax(1, (int)((panelH - ImGui::GetIO().MouseDelta.y) / Px(1.f)));
        if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) m_tablePanelH = 0;
        ImGui::SetItemTooltip("Drag to resize, double-click to fit");
        const ImVec2 a = ImGui::GetItemRectMin(), b = ImGui::GetItemRectMax();
        const float y = (a.y + b.y) * 0.5f;
        ImGui::GetWindowDrawList()->AddLine(ImVec2(a.x, y), ImVec2(b.x, y),
                                            ImGui::GetColorU32(hot ? ImGuiCol_SeparatorHovered : ImGuiCol_Separator),
                                            hot ? Px(2) : 1.f);
    }
    if (sel)
    {
        ImGui::BeginChild("##editor", ImVec2(0, 0));
        TableEditor(*sel);
        ImGui::EndChild();
    }
    else if (batch)
    {
        ImGui::BeginChild("##batch", ImVec2(0, 0));
        TableBatchPanel();
        ImGui::EndChild();
    }
    TableRunBatch();

    // Deferred tree edits (safe now that nothing is iterating the entries).
    if (m_tableOp.op)
    {
        std::vector<CtEntry>* parent = nullptr;
        size_t i = 0;
        if (Locate(m_table.entries, m_tableOp.id, parent, i))
        {
            switch (m_tableOp.op)
            {
            case 1: if (i > 0) std::swap((*parent)[i], (*parent)[i - 1]); break;
            case 2: if (i + 1 < parent->size()) std::swap((*parent)[i], (*parent)[i + 1]); break;
            case 3:
            {
                CtEntry copy = (*parent)[i];
                std::vector<CtEntry> one{ copy };
                ForEachEntry(one, [](CtEntry& c, int) { c.active = false; c.busy = 0; c.cpp.reset(); c.job.reset(); c.asmState = AsmState{}; c.hookEntries.clear(); c.builtSource.clear(); });
                Renumber(one, m_table.nextId);
                one[0].name += " (copy)";
                const int copyId = one[0].id;
                parent->insert(parent->begin() + i + 1, std::move(one[0]));
                TableSelectOnly(copyId);
                break;
            }
            case 4: TableAdd(m_tableOp.kind, m_tableOp.id); break;
            case 5: TableDeleteEntry(m_tableOp.id); break;
            case 6:
            {
                // Ungroup: its entries take the group's place.
                std::vector<CtEntry> kids = std::move((*parent)[i].children);
                parent->erase(parent->begin() + i);
                parent->insert(parent->begin() + i, std::make_move_iterator(kids.begin()), std::make_move_iterator(kids.end()));
                m_tableMulti.erase(m_tableOp.id);
                if (m_tableSel == m_tableOp.id) m_tableSel = 0;
                break;
            }
            }
            if (m_tableOp.op != 4) m_table.dirty = true;
        }
        m_tableOp = {};
    }

    // New / Open with unsaved changes.
    if (m_tableConfirm > 0) ImGui::OpenPopup("Discard changes?");
    if (ImGui::BeginPopupModal("Discard changes?", nullptr, ImGuiWindowFlags_AlwaysAutoResize))
    {
        ImGui::Text("\"%s\" has unsaved changes.", m_table.name.c_str());
        switch (Glass::UnsavedButtons(ICON_SAVE "  Save first"))
        {
        case Glass::UnsavedChoice::Save: m_tableConfirm = TableSave(false) ? -m_tableConfirm : 0; break;
        case Glass::UnsavedChoice::Discard: m_tableConfirm = -m_tableConfirm; break;
        case Glass::UnsavedChoice::Cancel: m_tableConfirm = 0; break;
        default: break;
        }
        ImGui::EndPopup();
    }
    if (m_tableConfirm == -1)
    {
        TableDeactivateAll(m_proc.IsOpen() && m_proc.IsAlive());
        m_table = CheatTable{};
        TableForgetSignatureCheck();
        m_tableScriptWins.clear();
        if (m_proc.IsOpen()) m_table.game = m_proc.Name();
        TableSelectOnly(0);
        m_tableConfirm = 0;
    }
    else if (m_tableConfirm == -2)
    {
        m_tableConfirm = 0;
        TableOpenFile();
    }

    // Value edit popup.
    if (m_tableOpenEdit) { ImGui::OpenPopup("##tedit"); m_tableOpenEdit = false; }
    if (ImGui::BeginPopup("##tedit"))
    {
        CtEntry* e = FindEntry(m_table.entries, m_tableEditId);
        if (!e) ImGui::CloseCurrentPopup();
        else
        {
            // Named values first: one click writes the value.
            const bool named = !e->options.empty() && IsNumeric(e->type);
            const ParsedValue current = named ? ParseValue(e->type, m_tableEditBuf, e->hex) : ParsedValue{};
            std::optional<ParsedValue> pick;
            if (named)
            {
                ParsedValue v;
                if (NamedValuesPicker(e->type, e->options, current, v)) pick = v;
                ImGui::Separator();
                ImGui::TextDisabled("Or type a value");
            }
            if (ImGui::IsWindowAppearing() && !named) ImGui::SetKeyboardFocusHere();
            ImGui::SetNextItemWidth(Px(220));
            bool enter = ImGui::InputText("##v", m_tableEditBuf, sizeof(m_tableEditBuf), ImGuiInputTextFlags_EnterReturnsTrue);
            ImGui::SameLine();
            if (ImGui::Button("Set") || enter || pick)
            {
                ParsedValue v = pick ? *pick : ParseValue(e->type, m_tableEditBuf, e->hex);
                uint64_t a = 0;
                if (v.ok && (e->type == ValueType::String || e->type == ValueType::WString))
                {
                    v.bytes.push_back(0);
                    if (e->type == ValueType::WString) v.bytes.push_back(0);
                }
                if (!v.ok) Log(std::string("Not a valid ") + ValueTypeName(e->type));
                else if (!EvaluateAddress(m_proc, e->address, a) || !m_proc.Write(a, v.bytes.data(), v.bytes.size()))
                    Log("Could not write " + e->name);
                else if (e->active) e->frozenBytes = v.bytes;
                ImGui::CloseCurrentPopup();
            }
        }
        ImGui::EndPopup();
    }
    ImGui::End();
}

void App::RequestQuit()
{
    if (m_table.dirty) m_quitAsk = true;
    else m_quit = true;
}

void App::DrawQuitPrompt()
{
    if (m_quitAsk)
    {
        ImGui::OpenPopup("Unsaved cheat table");
        m_quitAsk = false;
    }
    ImGui::SetNextWindowPos(ImGui::GetMainViewport()->GetCenter(), ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    if (!ImGui::BeginPopupModal("Unsaved cheat table", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) return;
    ImGui::Text(ICON_WARNING "  \"%s\" has unsaved changes.", m_table.name.c_str());
    ImGui::TextDisabled("Save them before x90 closes?");
    ImGui::Spacing();
    switch (Glass::UnsavedButtons(ICON_SAVE "  Save and exit", "Exit without saving"))
    {
    case Glass::UnsavedChoice::Save: m_quit = TableSave(false); break; // a cancelled Save As keeps x90 open
    case Glass::UnsavedChoice::Discard: m_quit = true; break;
    default: break;
    }
    ImGui::EndPopup();
}

// ----------------------------------------------------------------------------------- named values

bool NamedValuesEditor(ValueType t, std::vector<NamedValue>& names)
{
    bool changed = false;
    if (names.empty())
    {
        if (ImGui::SmallButton(ICON_ADD " Name a value"))
        {
            names.push_back({ "0", "Off" });
            names.push_back({ "1", "On" });
            changed = true;
        }
        ImGui::SetItemTooltip("Give values names (0 = Off, 1 = On, ...): the list shows the name\n"
                              "and clicking the value lists the names to pick from");
        return changed;
    }
    int remove = -1;
    ImGui::BeginGroup();
    for (int i = 0; i < (int)names.size(); i++)
    {
        NamedValue& n = names[i];
        ImGui::PushID(i);
        ImGui::SetNextItemWidth(Px(90));
        changed |= ImGui::InputTextWithHint("##v", "value", &n.value, ImGuiInputTextFlags_CharsNoBlank);
        if (!n.value.empty() && !ParseNamedValue(t, n.value).ok)
        {
            ImGui::SameLine(0, 2);
            ImGui::TextColored(kColErr, ICON_WARNING);
            ImGui::SetItemTooltip("Not a valid %s (decimal, or 0x for hex)", ValueTypeName(t));
        }
        ImGui::SameLine();
        ImGui::SetNextItemWidth(Px(200));
        changed |= ImGui::InputTextWithHint("##n", "name", &n.name);
        ImGui::SameLine();
        if (ImGui::SmallButton(ICON_DELETE)) remove = i;
        ImGui::SetItemTooltip("Remove this name");
        ImGui::PopID();
    }
    if (ImGui::SmallButton(ICON_ADD " Add"))
    {
        // The number after the last one, as a guess.
        std::string next = "0";
        char* end = nullptr;
        const std::string& last = names.back().value;
        const long long v = strtoll(last.c_str(), &end, 0);
        if (end && *end == 0 && end != last.c_str()) next = std::to_string(v + 1);
        names.push_back({ next, "" });
        changed = true;
    }
    ImGui::EndGroup();
    if (remove >= 0)
    {
        names.erase(names.begin() + remove);
        changed = true;
    }
    return changed;
}

bool NamedValuesPicker(ValueType t, const std::vector<NamedValue>& names, const ParsedValue& current, ParsedValue& out)
{
    bool picked = false;
    for (size_t i = 0; i < names.size(); i++)
    {
        const NamedValue& n = names[i];
        const ParsedValue v = ParseNamedValue(t, n.value);
        const bool sel = v.ok && current.ok && v.bytes == current.bytes;
        ImGui::PushID((int)i);
        if (ImGui::Selectable(n.name.empty() ? n.value.c_str() : n.name.c_str(), sel, 0, ImVec2(Px(220), 0)) && v.ok)
        {
            out = v;
            picked = true;
        }
        ImGui::SameLine(Px(230));
        ImGui::TextDisabled("%s", n.value.c_str());
        ImGui::PopID();
    }
    return picked;
}
