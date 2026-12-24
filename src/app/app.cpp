#include "app/app.h"
#include "core/strutil.h"
#include "app/app_ui.h"

#include "code/decompiler.h"
#include "code/disasm.h"
#include "code/embedded.h"
#include "code/toolchain.h"
#include "core/paths.h"
#include <shellapi.h>
#include "ui/glass.h"
#include "ui/icons.h"
#include "ui/syntax.h"
#include "code/opcodes.h"
#include "imgui.h"
#include "ui/ui.h"
#include "imgui_internal.h"
#include "misc/cpp/imgui_stdlib.h"

#include <windows.h>
#include <commdlg.h>
#include <psapi.h>
#include <array>
#include <algorithm>
#include <cctype>
#include <climits>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <sstream>
#include <string_view>

namespace
{
bool Contains(const std::string& hay, const char* needle)
{
    if (!needle || !*needle) return true;
    return Lower(hay).find(Lower(needle)) != std::string::npos;
}

bool CompareAllowed(ScanCompare c, ValueType t, bool first)
{
    bool numeric = IsNumeric(t);
    if (!numeric)
    {
        if (c == ScanCompare::Exact || c == ScanCompare::NotEqual) return true;
        return !first && (c == ScanCompare::Changed || c == ScanCompare::Unchanged);
    }
    if (first) return !CompareNeedsPrevious(c);
    return c != ScanCompare::Unknown;
}
} // namespace

bool PickFile(void* owner, bool save, const wchar_t* filter, const wchar_t* defExt, std::wstring& path)
{
    wchar_t buf[MAX_PATH * 2] = {};
    if (!path.empty()) wcsncpy_s(buf, path.c_str(), _TRUNCATE);
    OPENFILENAMEW ofn{ sizeof(ofn) };
    ofn.hwndOwner = (HWND)owner;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = buf;
    ofn.nMaxFile = (DWORD)std::size(buf);
    ofn.lpstrDefExt = defExt;
    ofn.Flags = OFN_NOCHANGEDIR | (save ? OFN_OVERWRITEPROMPT : OFN_FILEMUSTEXIST);
    BOOL ok = save ? GetSaveFileNameW(&ofn) : GetOpenFileNameW(&ofn);
    if (ok) path = buf;
    return ok != FALSE;
}

// ---------------------------------------------------------------------------

void App::Init(void* hwnd, ImFont* uiFont, ImFont* monoFont)
{
    (void)uiFont;
    m_hwnd = hwnd;
    RegisterSettings();
    m_mono = monoFont;
    m_hex.monoFont = monoFont;
    m_hex.onAddToList = [this](uint64_t a, ValueType t) { AddWatch(a, t); };
    m_hex.onLog = [this](const std::string& s) { Log(s); };
    CppHook::WarmUp(); // find the C++ compiler in the background, before anyone needs it
    m_hex.onFindAccess = [this](uint64_t a, int size, TraceKind k) { StartTrace(a, size, k); };
    m_hex.onRequestAttach = [this] { m_openPicker = true; };
    m_hex.drawToolsMenu = [this](uint64_t a, int size) { DrawAddressTools(a, ValueType::Int32, size, false); };
    m_hex.drawCodeMenu = [this](uint64_t a, const char* text) { DrawCodeTools(a, text, 0, true); };
    m_hex.isBreakpoint = [this](uint64_t a) { return m_bp.Attached() && m_bp.HasBreakpoint(a); };
    m_hex.onToggleBreakpoint = [this](uint64_t a) { ToggleBreakpoint(a); };
    m_hex.fixCode = [this](uint64_t a, uint8_t* b, size_t n) { if (m_bp.Attached()) m_bp.FixBytes(a, b, n); };
    m_hex.onAssembleHook = [this](uint64_t a, const std::vector<uint8_t>& bytes, std::string& status) -> bool {
        // Inside an existing trampoline's cave? Never hook a cave address. Any instruction in the
        // cave ([head stolen][free][trailing jmp/jump back]) is editable except the jump back, which
        // stays last. Editing one reflows the rest: a longer one pushes the following code down into
        // the free padding, a shorter one pulls it up and re-pads with NOPs.
        if (m_detours.CaveForAddress(a))
        {
            if (!m_detours.EditCaveCode(m_proc, a, bytes, status)) return false;
            status = "written into the cave at " + ToHex(a) + " (following code reflowed to fit)";
            return true;
        }
        if (!m_detours.ReplaceInstruction(m_proc, a, bytes, status)) return false;
        const Detour* d = m_detours.Find(a);
        status = "cave at " + ToHex(d ? d->cave : 0);
        RunDecompile();
        return true;
    };
    m_elevated = IsElevated();
    bool dbg = EnableDebugPrivilege();
    Log(std::string("Started. ") + (m_elevated ? "Running as administrator" : "Not elevated - some processes will be inaccessible") +
        (dbg ? ", SeDebugPrivilege enabled." : "."));
}

// ---- Log ----------------------------------------------------------------------------------------
// Each entry has a kind (picked from its wording) that gives it an icon and an accent colour, and its
// message is drawn with addresses, modules, numbers and quoted text picked out. A message logged
// again straight away bumps a "xN" count instead of adding a line.

namespace
{
enum LogKind { LogInfo, LogOk, LogWarn, LogError, LogScan, LogTrace, LogPatch, LogInject, LogProcess, LogKindCount };

int ClassifyLog(const std::string& msg)
{
    std::string low = msg;
    for (auto& ch : low) ch = (char)tolower((unsigned char)ch);
    auto has = [&](const char* s) { return low.find(s) != std::string::npos; };
    if (has("fail") || has("error") || has("invalid") || has("could not") || has("cannot") || has("couldn't") ||
        has("denied"))
        return LogError;
    if (has("inject") || has("unload") || has(".dll")) return LogInject;
    if (has("detached") || has("exited") || has("suspended") || has("not elevated") || has("cancel") ||
        has("waiting for") || has("warning"))
        return LogWarn;
    if (has("attached") || has("re-attached") || has("resumed")) return LogProcess;
    if (has("watching") || has("trace") || has("breakpoint") || has("accesses") || has("writes to")) return LogTrace;
    if (has("nop") || has("redirect") || has("patch") || has("cave") || has("detour") || has("assembl") ||
        has("hook"))
        return LogPatch;
    if (has("scan") || has("results") || has("matches") || has("paths")) return LogScan;
    if (has("saved") || has("loaded") || has("installed") || has("running as administrator") || has("restored") ||
        has("started") || has("done") || has("copied"))
        return LogOk;
    return LogInfo;
}

const char* LogIcon(int k)
{
    switch (k)
    {
    case LogOk: return ICON_CHECK;
    case LogWarn: return ICON_WARNING;
    case LogError: return ICON_ERROR;
    case LogScan: return ICON_SEARCH;
    case LogTrace: return ICON_PULSE;
    case LogPatch: return ICON_FLASH;
    case LogInject: return ICON_NEEDLE;
    case LogProcess: return ICON_LINK;
    default: return ICON_INFO;
    }
}

ImVec4 LogAccent(int k)
{
    switch (k)
    {
    case LogOk: return Syntax::kModule;
    case LogWarn: return Syntax::kCall;
    case LogError: return Syntax::kSystem;
    case LogScan: return Syntax::kMove;
    case LogTrace: return Syntax::kJump;
    case LogPatch: return Syntax::kSimd;
    case LogInject: return Syntax::kCompare;
    case LogProcess: return Syntax::kNumber;
    default: return Syntax::kDim;
    }
}

const char* LogKindName(int k)
{
    static const char* const names[] = { "Info", "Success", "Warning", "Error", "Scan",
                                         "Debugger", "Patch", "Injection", "Process" };
    return k >= 0 && k < LogKindCount ? names[k] : "Info";
}

// Colour for one word of a message, or the text colour.
ImVec4 LogWordColor(std::string_view w, const ImVec4& text)
{
    // Ignore trailing punctuation and wrapping brackets when deciding.
    while (!w.empty() && strchr(",.;:)]!", w.back())) w.remove_suffix(1);
    while (!w.empty() && strchr("([", w.front())) w.remove_prefix(1);
    if (w.empty()) return text;
    if (w.front() == '"' || w.front() == '\'') return Syntax::kCall;
    std::string low(w);
    for (auto& ch : low) ch = (char)tolower((unsigned char)ch);
    if (low.find(".exe") != std::string::npos || low.find(".dll") != std::string::npos ||
        low.find(".sys") != std::string::npos)
        return Syntax::kModule;
    std::string_view h = low;
    if (h.size() > 2 && h[0] == '0' && h[1] == 'x') return Syntax::kMove;
    bool hex = true, digits = true, anyDigit = false;
    for (char c : h)
    {
        const bool d = c >= '0' && c <= '9';
        anyDigit |= d;
        digits &= d || c == '%';
        hex &= d || (c >= 'a' && c <= 'f');
    }
    if (hex && anyDigit && h.size() >= 6) return Syntax::kMove; // an address
    if (digits && anyDigit) return Syntax::kNumber;
    return text;
}
} // namespace

void App::Log(const std::string& msg)
{
    SYSTEMTIME t;
    GetLocalTime(&t);
    char ts[16];
    snprintf(ts, sizeof(ts), "%02d:%02d:%02d", t.wHour, t.wMinute, t.wSecond);
    if (!m_log.empty() && m_log.back().msg == msg)
    {
        m_log.back().count++;
        m_log.back().time = ts;
    }
    else m_log.push_back({ ts, msg, ClassifyLog(msg), 1 });
    if (m_log.size() > 2000) m_log.erase(m_log.begin(), m_log.begin() + 500);
    m_logScroll = true;
}

void App::DrawLog()
{
    if (!Glass::BeginPanel(kWinLog, &m_showLog)) return;
    const ImGuiStyle& st = ImGui::GetStyle();

    // Toolbar: search, an errors-only toggle, then copy / clear on the right.
    int errors = 0, warnings = 0;
    for (const auto& e : m_log) errors += e.kind == LogError, warnings += e.kind == LogWarn;
    const float btnW = ImGui::CalcTextSize(ICON_COPY).x + st.FramePadding.x * 2;
    ImGui::SetNextItemWidth(ImClamp(ImGui::GetContentRegionAvail().x - btnW * 2 - Px(200), Px(100), Px(260)));
    ImGui::InputTextWithHint("##logfilter", ICON_SEARCH "  Filter", m_logFilter, sizeof(m_logFilter));
    ImGui::SameLine();
    {
        char label[48];
        snprintf(label, sizeof(label), ICON_ERROR " %d##logerr", errors);
        const bool on = m_logErrorsOnly;
        if (on) ImGui::PushStyleColor(ImGuiCol_Button, ImGui::GetStyleColorVec4(ImGuiCol_ButtonActive));
        ImGui::PushStyleColor(ImGuiCol_Text, errors ? Syntax::kSystem : ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
        if (ImGui::Button(label)) m_logErrorsOnly = !m_logErrorsOnly;
        ImGui::PopStyleColor(on ? 2 : 1);
        ImGui::SetItemTooltip(on ? "Showing errors and warnings only. Click to show everything."
                                 : "Show only errors and warnings");
        if (warnings)
        {
            ImGui::SameLine();
            ImGui::AlignTextToFramePadding();
            ImGui::TextColored(Syntax::kCall, ICON_WARNING " %d", warnings);
            ImGui::SetItemTooltip("%d warning%s", warnings, warnings == 1 ? "" : "s");
        }
    }
    ImGui::SameLine(ImGui::GetContentRegionMax().x - btnW * 2 - st.ItemSpacing.x);
    if (ImGui::Button(ICON_COPY "##logcopy", ImVec2(btnW, 0)))
    {
        std::string all;
        for (const auto& e : m_log)
        {
            all += "[" + e.time + "] " + e.msg;
            if (e.count > 1) all += " (x" + std::to_string(e.count) + ")";
            all += "\n";
        }
        ImGui::SetClipboardText(all.c_str());
    }
    ImGui::SetItemTooltip("Copy the whole log");
    ImGui::SameLine();
    if (ImGui::Button(ICON_DELETE "##logclear", ImVec2(btnW, 0))) m_log.clear();
    ImGui::SetItemTooltip("Clear the log");

    ImGui::BeginChild("##logscroll", ImVec2(0, 0), ImGuiChildFlags_Borders);
    if (m_log.empty())
    {
        Glass::EmptyState(ICON_LOG, "Nothing logged yet", "Attaching, scans, patches and errors show up here.");
        ImGui::EndChild();
        ImGui::End();
        return;
    }

    std::string filter = m_logFilter;
    for (auto& ch : filter) ch = (char)tolower((unsigned char)ch);
    const bool wasAtBottom = ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - Px(4);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImFont* font = ImGui::GetFont();
    const float fs = ImGui::GetFontSize();
    const float lineH = ImGui::GetTextLineHeight();
    const float padY = Px(3);
    const ImVec4 text = ImGui::GetStyleColorVec4(ImGuiCol_Text);
    const float iconW = Px(22);
    float timeW = 0.f;
    if (m_mono) ImGui::PushFont(m_mono);
    timeW = ImGui::CalcTextSize("00:00:00").x;
    const float monoFs = ImGui::GetFontSize();
    ImFont* mono = ImGui::GetFont();
    if (m_mono) ImGui::PopFont();

    int shown = 0, copyRow = -1;
    for (int i = 0; i < (int)m_log.size(); i++)
    {
        const LogEntry& e = m_log[i];
        if (m_logErrorsOnly && e.kind != LogError && e.kind != LogWarn) continue;
        if (!filter.empty())
        {
            std::string low = e.msg;
            for (auto& ch : low) ch = (char)tolower((unsigned char)ch);
            if (low.find(filter) == std::string::npos) continue;
        }
        shown++;

        // Lay the message out word by word, wrapping at the right edge.
        const ImVec2 origin = ImGui::GetCursorScreenPos();
        const float rowW = ImGui::GetContentRegionAvail().x;
        const float msgX = origin.x + Px(8) + iconW + timeW + Px(10);
        const float right = origin.x + rowW - Px(6);
        char badge[16] = "";
        if (e.count > 1) snprintf(badge, sizeof(badge), "x%d", e.count);
        const float badgeW = badge[0] ? ImGui::CalcTextSize(badge).x + Px(10) : 0.f;

        struct Word { size_t a, b; float x, y; };
        static std::vector<Word> words;
        words.clear();
        float x = msgX, y = origin.y + padY;
        const char* s = e.msg.c_str();
        const float spaceW = ImGui::CalcTextSize(" ").x;
        for (size_t p = 0; p < e.msg.size();)
        {
            size_t q = e.msg.find(' ', p);
            if (q == std::string::npos) q = e.msg.size();
            const float w = font->CalcTextSizeA(fs, FLT_MAX, 0.f, s + p, s + q).x;
            if (x > msgX && x + w > right - (q == e.msg.size() ? badgeW : 0.f))
            {
                x = msgX;
                y += lineH;
            }
            words.push_back({ p, q, x, y });
            x += w + spaceW;
            p = q + 1;
        }
        const float rowH = (y - origin.y) + lineH + padY * 2;

        ImGui::PushID(i);
        ImGui::InvisibleButton("##row", ImVec2(rowW, rowH));
        const bool hovered = ImGui::IsItemHovered();
        if (ImGui::IsItemClicked(ImGuiMouseButton_Right)) ImGui::OpenPopup("##logctx");
        if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) copyRow = i;
        if (ImGui::BeginPopup("##logctx"))
        {
            ImGui::TextDisabled("%s  %s", LogKindName(e.kind), e.time.c_str());
            ImGui::Separator();
            if (ImGui::MenuItem(ICON_COPY "  Copy message")) ImGui::SetClipboardText(e.msg.c_str());
            if (ImGui::MenuItem(ICON_COPY "  Copy with time")) ImGui::SetClipboardText(("[" + e.time + "] " + e.msg).c_str());
            ImGui::EndPopup();
        }
        ImGui::PopID();

        const ImVec4 accent = LogAccent(e.kind);
        const ImVec2 rmin = origin, rmax(origin.x + rowW, origin.y + rowH);
        // Background: errors and warnings tinted, others banded; hover lifts the row.
        if (e.kind == LogError || e.kind == LogWarn)
            dl->AddRectFilled(rmin, rmax, ImGui::GetColorU32(ImVec4(accent.x, accent.y, accent.z, 0.08f)), Px(4));
        else if (shown & 1)
            dl->AddRectFilled(rmin, rmax, IM_COL32(255, 255, 255, 6), Px(4));
        if (hovered) dl->AddRectFilled(rmin, rmax, IM_COL32(255, 255, 255, 12), Px(4));
        // Accent bar on the left.
        dl->AddRectFilled(ImVec2(rmin.x, rmin.y + Px(3)), ImVec2(rmin.x + Px(2), rmax.y - Px(3)),
                          ImGui::GetColorU32(ImVec4(accent.x, accent.y, accent.z, 0.85f)), Px(1));

        const float ty = origin.y + padY;
        dl->AddText(font, fs, ImVec2(origin.x + Px(8), ty), ImGui::GetColorU32(accent), LogIcon(e.kind));
        dl->AddText(mono, monoFs, ImVec2(origin.x + Px(8) + iconW, ty + (lineH - monoFs) * 0.5f),
                    ImGui::GetColorU32(Syntax::kDim), e.time.c_str());

        const ImVec4 base = e.kind == LogError ? ImVec4(0.93f, 0.78f, 0.78f, 1.f) : text;
        for (const Word& w : words)
        {
            const ImVec4 c = LogWordColor(std::string_view(s + w.a, w.b - w.a), base);
            dl->AddText(font, fs, ImVec2(w.x, w.y), ImGui::GetColorU32(c), s + w.a, s + w.b);
        }
        if (badge[0])
        {
            const ImVec2 bmin(right - badgeW + Px(2), ty + Px(1)), bmax(right, ty + lineH - Px(1));
            dl->AddRectFilled(bmin, bmax, ImGui::GetColorU32(ImVec4(accent.x, accent.y, accent.z, 0.22f)), lineH);
            dl->AddText(ImVec2(bmin.x + Px(4), ty), ImGui::GetColorU32(accent), badge);
        }
        if (hovered && e.count > 1) ImGui::SetTooltip("Logged %d times in a row (last at %s)", e.count, e.time.c_str());
        ImGui::SetCursorScreenPos(ImVec2(origin.x, origin.y + rowH + Px(1)));
    }
    ImGui::Dummy(ImVec2(0, 0));
    if (copyRow >= 0) ImGui::SetClipboardText(m_log[copyRow].msg.c_str());
    if (shown == 0) ImGui::TextDisabled("Nothing matches the filter.");

    // Follow new lines only while already at the bottom, so reading older ones isn't interrupted.
    if (m_logScroll)
    {
        if (wasAtBottom) ImGui::SetScrollHereY(1.0f);
        m_logScroll = false;
    }
    ImGui::EndChild();
    ImGui::End();
}

std::string App::AddrText(uint64_t a) const
{
    return ToHex(a, m_proc.Is64() ? 16 : 8);
}

void App::Attach(DWORD pid)
{
    m_reattachName.clear();
    m_reattachSeenPid = 0;
    if (m_scanner.Busy())
    {
        Log("Cannot attach while a scan is running");
        Glass::Toast(ICON_WARNING, "A scan is running", "Attach again when it finishes", kColChanged);
        return;
    }
    Detach();
    std::string err;
    if (!m_proc.Open(pid, err))
    {
        Log(err);
        Glass::Toast(ICON_ERROR, "Couldn't attach", err, kColErr);
        return;
    }
    m_opts.endAddress = m_proc.MaxAddress();
    snprintf(m_rangeEnd, sizeof(m_rangeEnd), "%llX", (unsigned long long)m_opts.endAddress);
    Log("Attached to " + m_proc.Name() + " (PID " + std::to_string(pid) + ", " + (m_proc.Is64() ? "x64" : "x86") +
        "), " + std::to_string(m_proc.Modules().size()) + " modules");
    m_lastProcName = m_proc.Name();
    RememberProcess(m_lastProcName);
    m_start = false;
    Glass::Toast(ICON_LINK, "Attached to " + m_proc.Name(),
                 "PID " + std::to_string(pid) + ", " + (m_proc.Is64() ? "x64, " : "x86, ") + std::to_string(m_proc.Modules().size()) + " modules", kColOk);
    m_reattachOldPid = 0;
    auto mods = m_proc.Modules();
    if (!mods.empty()) m_hex.GoTo(mods.front().base, false);
    m_regionsRefreshed = -100;
    StartSymbols();
    TableAutoLoad();
    CppReconnect(); // scripts and the in-game menu an earlier x90 left running in this game
}

// Debug symbols for the attached game, as Settings > Debugger says (restarted when those change).
void App::StartSymbols()
{
    m_proc.Symbols().Stop();
    if (!m_proc.IsOpen() || !m_symbolsOn) return;
    m_proc.Symbols().Start(m_proc.Handle(), DataDir() + L"\\symbols", m_symbolsDownload);
    m_proc.Symbols().Sync(m_proc.Modules());
}

void App::Detach()
{
    if (m_scanner.Busy()) return;
    TableDeactivateAll(m_proc.IsOpen() && m_proc.IsAlive());
    if (m_proc.IsOpen()) Log("Detached from " + m_proc.Name());
    // Keep the debugger tabs (as stopped, with their results) so detaching doesn't lose them.
    for (auto& t : m_traces)
    {
        if (!t.Running()) continue;
        t.frozen = Dbg()->Hits(t.slot);
        t.slot = -1;
    }
    m_tracer.Shutdown();
    m_veh.Shutdown();
    m_bp.Detach();
    m_codeFilter.Stop();
    for (int i = 0; i < (int)m_cppTabs.size(); i++)
        CppWithTab(i, [&] {
            m_cpp->Detach();
            m_cppHooked.clear();
            m_cppAppliedSites.clear();
            m_cppRunPending = false;
        });
    m_cpp->Detach();
    m_cppHooked.clear();
    m_cppAppliedSites.clear();
    m_graphs.clear();
    m_speed.Reset();
    m_speedUi = 1.0f;
    m_overlay.Detach(); // a running overlay stays up in the game; showing the window reconnects to it
    // The packet sniffer unhooks: nothing would read what it records. The packets stay in the list.
    if (m_net.Block()) m_net.Stop();
    m_net.Detach();
    StopUnityFind();
    m_unity.Reset();
    m_strScan.Reset();
    // A pointer scan reads the game through its own handle; stop it, but keep its paths for a rescan
    // after the game restarts.
    m_ptrScan.Cancel();
    m_watchPtrScan.Cancel();
    m_strSel = -1;
    m_strViewFor = nullptr;
    m_strModule.clear();
    m_unityInstances.clear();
    m_unitySel = -1;
    m_unityViewDump = nullptr;
    m_rttiCache.clear();
    m_cppRunPending = false;
    // Undo detours and free their caves while we still have the handle.
    if (m_proc.IsOpen() && m_proc.IsAlive())
    {
        std::vector<uint64_t> es;
        for (const auto& d : m_detours.All()) es.push_back(d.entry);
        for (uint64_t e : es) m_detours.Remove(m_proc, e);
    }
    m_detours.Clear();
    m_patchmgr.Clear();
    m_instructions.clear();
    m_aob.Reset(); // results are addresses in the old process; also stops a scan still reading it
    // The other background jobs that read through m_proc: stop them before the handle closes.
    m_aobNearCancel = true;
    if (m_aobNearJob.valid()) m_aobNearJob.wait();
    m_aobNearJob = {};
    m_aobNear.clear();
    m_aobNearDone = false;
    m_aobNearAuto = false;
    m_aobFixEntry = 0;
    if (m_sigCheckJob.valid()) m_sigCheckJob.wait(); // not cancellable; a few signature scans at most
    m_sigCheckJob = {};
    m_sigHealth.clear(); // addresses in the old process
    if (m_watchResolveTag) WatchResolveDone(); // its scan thread reads through m_proc too
    m_proc.Close();
    m_scanner.Reset();
    m_regions.clear();
    m_resSel.Clear();
    m_aobSel.Clear();
    m_aobModules.clear();
    m_aobScope = 0;
    for (auto& e : m_sigList) e.scanned = false;
    for (auto& w : m_watches) w.frozen = false;
    m_injected.clear();
    m_nextInjectedCheck = 0;
    {
        std::lock_guard<std::mutex> lock(m_injectResultMutex);
        m_injectResults.clear();
    }
}

void App::InjectUserDll()
{
    if (!m_proc.IsOpen()) return;
    std::wstring path;
    if (!PickFile(m_hwnd, false, L"DLL files (*.dll)\0*.dll\0All files (*.*)\0*.*\0", L"dll", path)) return;
    InjectPath(path);
}

static std::string ClockNow()
{
    SYSTEMTIME t;
    GetLocalTime(&t);
    char buf[16];
    snprintf(buf, sizeof(buf), "%02d:%02d:%02d", t.wHour, t.wMinute, t.wSecond);
    return buf;
}

void App::InjectPath(const std::wstring& path) { InjectPath(path, m_injectMethod); }

App::InjectedDll& App::InjectedEntry(const std::wstring& path)
{
    for (InjectedDll& d : m_injected)
        if (SameDll(d.path, path)) return d;
    InjectedDll d;
    d.path = path;
    const std::string full = WideToUtf8(path.c_str());
    const size_t sep = full.find_last_of("\\/");
    d.name = sep == std::string::npos ? full : full.substr(sep + 1);
    d.folder = sep == std::string::npos ? std::string() : full.substr(0, sep);
    d.state = InjectedDll::Unloaded;
    m_injected.push_back(std::move(d));
    return m_injected.back();
}

void App::InjectPath(const std::wstring& path, InjectMethod method)
{
    if (!m_proc.IsOpen()) return;
    InjectedDll& d = InjectedEntry(path);
    if (d.state == InjectedDll::Injecting || d.state == InjectedDll::Unloading) return;
    d.state = InjectedDll::Injecting;
    d.error.clear();
    d.canForce = false;
    d.when = ClockNow();
    m_showInjected = true;
    if (std::none_of(m_everInjected.begin(), m_everInjected.end(), [&](const std::wstring& p) { return SameDll(p, path); }))
        m_everInjected.push_back(path);

    InjectResult r;
    r.path = d.path;
    r.pid = m_proc.Pid();
    r.method = method;
    std::string dllName = d.name;
    std::string procName = m_proc.Name();
    const unsigned timeoutMs = (unsigned)m_injectTimeoutSec * 1000;
    std::thread([this, r, dllName, procName, timeoutMs]() mutable {
        HANDLE proc = (HANDLE)OpenForInjection(r.pid, r.error);
        // Loading a DLL that is loaded does nothing but add a reference, which then keeps it from unloading.
        r.already = proc && DllLoaded(proc, r.path);
        r.ok = r.already || (proc && InjectDll(proc, r.path, timeoutMs, r.method, r.method, r.error));
        if (proc) CloseHandle(proc);
        r.when = ClockNow();
        r.logMsg = r.already ? dllName + " is already loaded in " + procName + ": unload it first to load it again"
                 : r.ok      ? "Injected " + dllName + " via " + InjectMethodName(r.method) + " into " + procName
                             : "Inject " + dllName + " failed: " + r.error;
        std::lock_guard<std::mutex> lock(m_injectResultMutex);
        m_injectResults.push_back(std::move(r));
    }).detach();
}

void App::UnloadInjected(InjectedDll& d, bool force)
{
    if (d.state == InjectedDll::Unloading || d.state == InjectedDll::Injecting) return;
    if (d.method == InjectMethod::ManualMap)
    {
        // A manual-mapped image isn't in the loader's module list, so there is nothing to
        // FreeLibrary: it keeps running. Say so instead of marking it unloaded (and offering to
        // map a second copy).
        d.error = "Manual-mapped DLLs can't be unloaded";
        Log("Can't unload " + d.name + ": it was manual-mapped, so it stays loaded until the game exits");
        return;
    }
    d.state = InjectedDll::Unloading;
    d.error.clear();
    d.canForce = false;
    d.when = ClockNow();

    InjectResult r;
    r.path = d.path;
    r.pid = m_proc.Pid();
    r.unload = true;
    std::string dllName = d.name;
    const unsigned timeoutMs = (unsigned)m_injectTimeoutSec * 1000;
    std::thread([this, r, dllName, timeoutMs, force]() mutable {
        HANDLE proc = (HANDLE)OpenForInjection(r.pid, r.error);
        r.ok = proc && EjectDll(proc, r.path, timeoutMs, r.error, force, &r.canForce);
        if (proc) CloseHandle(proc);
        r.when = ClockNow();
        r.logMsg = r.ok ? "Unloaded " + dllName : "Couldn't unload " + dllName + ": " + r.error;
        std::lock_guard<std::mutex> lock(m_injectResultMutex);
        m_injectResults.push_back(std::move(r));
    }).detach();
}

void App::DrainInjectResults()
{
    std::vector<InjectResult> results;
    {
        std::lock_guard<std::mutex> lock(m_injectResultMutex);
        results.swap(m_injectResults);
    }
    for (InjectResult& r : results)
    {
        Log(r.logMsg);
        if (!m_proc.IsOpen() || r.pid != m_proc.Pid()) continue; // attached to something else meanwhile
        InjectedDll& d = InjectedEntry(r.path);
        // A DLL that couldn't be unloaded is still there, and stays listed that way.
        d.state = r.unload ? (r.ok ? InjectedDll::Unloaded : InjectedDll::Loaded) : (r.ok ? InjectedDll::Loaded : InjectedDll::Failed);
        d.error = r.ok ? std::string() : r.error;
        d.canForce = r.canForce;
        if (r.already) Glass::Toast(ICON_NEEDLE, d.name + " is already loaded", "Unload it first to load it again.", kColChanged);
        else
        {
            d.when = r.when;
            if (!r.unload) { d.method = r.method; d.found = false; }
            m_proc.RefreshModules();
        }
        m_nextInjectedCheck = 0;
    }
    CheckInjected();
}

// DLLs come and go without x90: many unload themselves on a key, and one x90 loaded before it was restarted
// is still in the game. About once a second the list is brought in line with what is loaded.
void App::CheckInjected()
{
    if (!m_proc.IsOpen() || ImGui::GetTime() < m_nextInjectedCheck) return;
    m_nextInjectedCheck = ImGui::GetTime() + 1.0;
    if (m_injected.empty() && m_savedDlls.empty() && m_everInjected.empty()) return;
    const std::vector<std::wstring> loaded = LoadedDlls(m_proc.Handle());
    if (loaded.empty()) return; // couldn't be read
    auto isLoaded = [&](const std::wstring& path) {
        return std::any_of(loaded.begin(), loaded.end(), [&](const std::wstring& p) { return SameDll(p, path); });
    };
    for (InjectedDll& d : m_injected)
    {
        if (d.state == InjectedDll::Injecting || d.state == InjectedDll::Unloading || d.method == InjectMethod::ManualMap) continue;
        const bool there = isLoaded(d.path);
        if (there == (d.state == InjectedDll::Loaded)) continue;
        d.state = there ? InjectedDll::Loaded : InjectedDll::Unloaded;
        d.error.clear();
        d.canForce = false;
        d.when = ClockNow();
        d.found = there;
        Log(d.name + (there ? " is loaded in " : " is no longer loaded in ") + m_proc.Name());
    }
    for (const std::vector<std::wstring>* known : { &m_savedDlls, &m_everInjected })
        for (const std::wstring& p : *known)
        {
            if (std::any_of(m_injected.begin(), m_injected.end(), [&](const InjectedDll& d) { return SameDll(d.path, p); }) || !isLoaded(p)) continue;
            InjectedDll& d = InjectedEntry(p);
            d.state = InjectedDll::Loaded;
            d.found = true;
        }
}

// ---------------------------------------------------------------------------
// Settings: a [X90][Settings] section in config.ini, read and written with the window layout.

void App::RegisterSettings()
{
    ImGuiSettingsHandler h;
    h.TypeName = "X90";
    h.TypeHash = ImHashStr("X90");
    h.UserData = this;
    h.ReadOpenFn = [](ImGuiContext*, ImGuiSettingsHandler* h, const char* name) -> void* {
        return strcmp(name, "Settings") == 0 ? h->UserData : nullptr;
    };
    h.ReadLineFn = [](ImGuiContext*, ImGuiSettingsHandler*, void* entry, const char* line) {
        App* app = (App*)entry;
        int v = 0;
        if (sscanf(line, "AutoReattach=%d", &v) == 1) app->m_autoReattach = v != 0;
        else if (sscanf(line, "InjectMethod=%d", &v) == 1 && v >= 0 && v < (int)InjectMethod::Count)
            app->m_injectMethod = (InjectMethod)v;
        else if (strncmp(line, "SavedDll=", 9) == 0 && line[9])
        {
            std::wstring path = Utf8ToWide(line + 9);
            if (!app->IsSavedDll(path)) app->m_savedDlls.push_back(path);
        }
        else if (sscanf(line, "KeepUndo=%d", &v) == 1) app->m_scanner.SetKeepUndo(v != 0);
        else if (sscanf(line, "TempFile=%d", &v) == 1) app->m_scanner.SetUseTempFile(v != 0);
        else if (strncmp(line, "LastProcess=", 12) == 0) app->m_lastProcName = line + 12;
        else if (strncmp(line, "RecentProcess=", 14) == 0 && line[14])
        {
            if (app->m_recentProcs.size() < 8 && app->RecentRank(line + 14) == INT_MAX) app->m_recentProcs.push_back(line + 14);
        }
        else if (strncmp(line, "GameTable=", 10) == 0)
        {
            // game.exe|C:\path\to\table.x90t ('|' can't be in either)
            const char* bar = strchr(line + 10, '|');
            if (bar && bar > line + 10 && bar[1]) app->m_gameTables[Lower(std::string(line + 10, bar))] = bar + 1;
        }
        else if (strncmp(line, "CppTab=", 7) == 0)
        {
            // name|file - the file is a bare name inside the data folder
            const char* bar = strrchr(line + 7, '|');
            if (bar && bar[1] && !strpbrk(bar + 1, "\\/:") && !strstr(bar + 1, ".."))
            {
                CppTab t;
                t.name.assign(line + 7, bar - (line + 7));
                t.file = bar + 1;
                t.uid = app->m_cppNextUid++;
                bool dup = false;
                for (const auto& o : app->m_cppTabs) dup |= _stricmp(o.file.c_str(), t.file.c_str()) == 0;
                if (!dup) app->m_cppTabs.push_back(std::move(t));
            }
        }
        else if (sscanf(line, "CppTabActive=%d", &v) == 1) app->m_cppActive = app->m_cppCur = v;
        else if (strncmp(line, "CppIncludeDirs=", 15) == 0) app->m_cppIncludeDirs = line + 15;
        else if (strncmp(line, "CppLibDirs=", 11) == 0) app->m_cppLibDirs = line + 11;
        else if (strncmp(line, "CppLibs=", 8) == 0) app->m_cppLibs = line + 8;
        else if (strncmp(line, "OnTopPanel=", 11) == 0 && line[11])
        {
            std::vector<std::string> ids = Glass::OnTopPanels();
            if (std::find(ids.begin(), ids.end(), line + 11) == ids.end()) ids.push_back(line + 11);
            Glass::SetOnTopPanels(ids);
        }
        else if (strncmp(line, "Bookmark=", 9) == 0)
        {
            // expression|name (an address expression has no '|')
            const char* bar = strchr(line + 9, '|');
            if (bar && bar > line + 9) app->m_hex.BookmarksSetting()->push_back({ std::string(line + 9, bar), bar + 1 });
        }
        else if (strncmp(line, "CustomType=", 11) == 0)
        {
            CustomType ct;
            if (CustomTypeFromLine(line + 11, ct) && CustomTypeByName(ct.name) == ValueType::Count)
                for (int i = 0; i < kCustomTypeSlots; i++)
                    if (!CustomTypeDef(CustomSlot(i)).used)
                    {
                        CustomTypeDef(CustomSlot(i)) = ct;
                        break;
                    }
        }
        else if (strncmp(line, "PtrMaxOffset=", 13) == 0)
            snprintf(app->m_ptrMaxOffset, sizeof(app->m_ptrMaxOffset), "%s", line + 13);
        else if (strncmp(line, "PtrEndOffsets=", 14) == 0)
            snprintf(app->m_ptrEnds, sizeof(app->m_ptrEnds), "%s", line + 14);
        else if (const char* eq = strchr(line, '='))
        {
            const std::string key(line, eq - line);
            for (const SavedSetting& s : app->SettingsTable())
                if (key == s.key)
                {
                    v = atoi(eq + 1);
                    if (s.b) *s.b = v != 0;
                    else *s.i = ImClamp(v, s.lo, s.hi);
                    break;
                }
        }
    };
    h.ApplyAllFn = [](ImGuiContext*, ImGuiSettingsHandler* h) {
        App* app = (App*)h->UserData;
        int& bpr = *app->m_hex.BytesPerRowSetting();
        if (bpr != 8 && bpr != 16 && bpr != 32) bpr = 16;
        if (app->m_opts.alignment != 1 && app->m_opts.alignment != 2 && app->m_opts.alignment != 4 &&
            app->m_opts.alignment != 8)
            app->m_opts.alignment = 4;
        if (!IsTypeListed(app->m_opts.type)) app->m_opts.type = ValueType::Int32; // a custom type since removed
        app->m_settingsHash = app->SettingsHash(); // what was just loaded is what's saved
    };
    h.WriteAllFn = [](ImGuiContext*, ImGuiSettingsHandler* h, ImGuiTextBuffer* out) {
        const App* app = (const App*)h->UserData;
        out->appendf("[%s][Settings]\n", h->TypeName);
        out->appendf("AutoReattach=%d\n", app->m_autoReattach ? 1 : 0);
        out->appendf("InjectMethod=%d\n", (int)app->m_injectMethod);
        for (const auto& p : app->m_savedDlls) out->appendf("SavedDll=%s\n", WideToUtf8(p.c_str()).c_str());
        out->appendf("KeepUndo=%d\n", app->m_scanner.KeepUndo() ? 1 : 0);
        out->appendf("TempFile=%d\n", app->m_scanner.UseTempFile() ? 1 : 0);
        out->appendf("PtrMaxOffset=%s\n", app->m_ptrMaxOffset);
        out->appendf("PtrEndOffsets=%s\n", app->m_ptrEnds);
        if (!app->m_lastProcName.empty()) out->appendf("LastProcess=%s\n", app->m_lastProcName.c_str());
        for (const auto& p : app->m_recentProcs) out->appendf("RecentProcess=%s\n", p.c_str());
        for (const auto& [game, path] : app->m_gameTables) out->appendf("GameTable=%s|%s\n", game.c_str(), path.c_str());
        for (const auto& t : app->m_cppTabs) out->appendf("CppTab=%s|%s\n", t.name.c_str(), t.file.c_str());
        if (!app->m_cppTabs.empty()) out->appendf("CppTabActive=%d\n", app->m_cppActive);
        out->appendf("CppIncludeDirs=%s\nCppLibDirs=%s\nCppLibs=%s\n", app->m_cppIncludeDirs.c_str(),
                     app->m_cppLibDirs.c_str(), app->m_cppLibs.c_str());
        for (const std::string& id : Glass::OnTopPanels()) out->appendf("OnTopPanel=%s\n", id.c_str());
        for (const auto& b : *const_cast<App*>(app)->m_hex.BookmarksSetting())
            out->appendf("Bookmark=%s|%s\n", b.expr.c_str(), b.name.c_str());
        for (int i = 0; i < kCustomTypeSlots; i++)
            if (CustomTypeDef(CustomSlot(i)).used)
                out->appendf("CustomType=%s\n", CustomTypeToLine(CustomTypeDef(CustomSlot(i))).c_str());
        for (const SavedSetting& s : const_cast<App*>(app)->SettingsTable())
            out->appendf("%s=%d\n", s.key, s.b ? (*s.b ? 1 : 0) : *s.i);
        out->append("\n");
    };
    ImGui::AddSettingsHandler(&h);
}

static std::string PtrCount(double n); // "1,234,567" (pointer scan counts)

std::vector<App::SavedSetting> App::SettingsTable()
{
    auto B = [](const char* k, bool& v) { return SavedSetting{ k, &v, nullptr, 0, 1 }; };
    auto I = [](const char* k, int& v, int lo, int hi) { return SavedSetting{ k, nullptr, &v, lo, hi }; };
    return {
        // Windows that are open
        B("ShowScanner", m_showScanner), B("ShowResults", m_showResults), B("ShowMemoryView", m_showHex),
        B("ShowAddressList", m_showWatch), B("ShowRegions", m_showRegions), B("ShowModules", m_showModules),
        B("ShowLog", m_showLog),
        // Memory View
        B("Disasm", *m_hex.DisasmSetting()), I("BytesPerRow", *m_hex.BytesPerRowSetting(), 8, 32),
        // Scanner
        I("ScanType", (int&)m_opts.type, 0, (int)ValueType::Count - 1),
        B("ScanAllTypes", m_opts.allTypes),
        I("ScanCompare", (int&)m_opts.compare, 0, (int)ScanCompare::Count - 1),
        B("ScanHex", m_opts.hexInput), B("ScanCaseSensitive", m_opts.caseSensitive),
        B("FastScan", m_opts.fastScan), I("Alignment", m_opts.alignment, 1, 8),
        B("WritableOnly", m_opts.requireWritable), B("IncludeExecutable", m_opts.includeExecutable),
        B("IncludeImage", m_opts.includeImage), B("IncludePrivate", m_opts.includePrivate),
        B("IncludeMapped", m_opts.includeMapped),
        // Process picker, regions
        B("HideInaccessible", m_hideInaccessible), B("AttachAppsOnly", m_procAppsOnly),B("RegionsCommittedOnly", m_regionsCommittedOnly),
        // Debugger, pointer scan, AOB scan, signatures
        I("Debugger", m_debuggerMode, 0, 1), B("Symbols", m_symbolsOn), B("SymbolsDownload", m_symbolsDownload),
        I("PtrMaxDepth", m_ptrMaxDepth, 1, 16), B("PtrAllowNegative", m_ptrAllowNeg),
        B("PtrEndsWith", m_ptrUseEnds), I("PtrMaxResults", m_ptrMaxResults, 1, 10000000),
        B("PtrThreadStacks", m_ptrThreadStacks), I("PtrStackThreads", m_ptrStackThreads, 1, 64),
        I("PtrStackSize", m_ptrStackSize, 0x10, 0x100000), B("PtrStopAtStatic", m_ptrStopAtStatic),
        B("PtrSkipCode", m_ptrSkipCode), B("PtrIncludeMapped", m_ptrIncludeMapped), B("PtrPause", m_ptrPause),
        B("AobExecutableOnly", m_aobExecOnly), B("AobWritableOnly", m_aobWritableOnly),
        B("AobMapped", m_aobIncludeMapped),
        B("SigWildcardRelative", m_sigOpts.wildcardRelative), B("SigWildcardWide", m_sigOpts.wildcardWide),
        B("SigWholeProcess", m_sigOpts.wholeProcess), I("SigMaxBytes", m_sigOpts.maxBytes, 8, 512),
        // Editors
        B("CppHighlight", m_cppHighlight), B("CalcHex", m_calcHex), B("CppOutputWindow", m_cppOutputOut),
        I("CppHookStyle", m_cppHookStyle, 0, 3), B("CppHookOwnTab", m_cppHookOwnTab),
        B("CppWarnings", m_cppWarnings), B("CppSmallDll", m_cppSmallDll), I("DllMenuKey", m_dllMenuKey, 1, 254), B("CppLiveCheck", m_cppLiveCheck), B("CppGenHeaders", m_cppGenHeaders),
        B("TableAutoLoad", m_tableAutoLoad),
        // FPS overlay
        I("OverlayShow", m_ovlShow, 0, 0x1FF), I("OverlayCorner", m_ovlCorner, 0, 3),
        I("OverlaySize", m_ovlScalePct, 50, 300), I("OverlayBackground", m_ovlOpacity, 0, 255),
        B("OverlayOnlyFocused", m_ovlOnlyFocused), I("OverlayMenuKey", m_ovlMenuKey, 1, 254),
        I("TablePanelHeight", m_tablePanelH, 0, 4000), I("CppOutputHeight", m_cppOutPx, 40, 3000),
        // Settings window
        I("ReattachDelayMs", m_reattachDelayMs, 0, 10000), I("InjectTimeoutSec", m_injectTimeoutSec, 5, 120),
        I("UiZoom", m_uiZoom, 75, 150), I("Accent", m_accent, 0, Glass::kAccentCount - 1), B("IconColors", m_iconColors),
        B("SmoothScroll", m_smoothScroll), B("Motion", m_motion), B("StartScreen", m_startOnLaunch), I("WheelLines", *m_hex.WheelLinesSetting(), 1, 20),
        I("ChangeFadeMs", *m_hex.ChangeFadeSetting(), 0, 5000),
    };
}

uint64_t App::SettingsHash()
{
    uint64_t h = 1469598103934665603ull;
    auto mix = [&](uint64_t v) { h = (h ^ v) * 1099511628211ull; };
    for (const SavedSetting& s : SettingsTable()) mix(s.b ? (uint64_t)*s.b : (uint64_t)(uint32_t)*s.i);
    mix(m_scanner.KeepUndo());
    mix(m_scanner.UseTempFile());
    for (const auto& b : *m_hex.BookmarksSetting())
    {
        for (char c : b.expr) mix((uint8_t)c);
        mix('|');
        for (char c : b.name) mix((uint8_t)c);
        mix('\n');
    }
    for (int i = 0; i < kCustomTypeSlots; i++)
        if (CustomTypeDef(CustomSlot(i)).used)
            for (char c : CustomTypeToLine(CustomTypeDef(CustomSlot(i)))) mix((uint8_t)c);
    for (const char* c = m_ptrMaxOffset; *c; c++) mix((uint8_t)*c);
    for (const char* c = m_ptrEnds; *c; c++) mix((uint8_t)*c);
    for (char c : m_lastProcName) mix((uint8_t)c);
    for (const auto& p : m_recentProcs)
    {
        for (char c : p) mix((uint8_t)c);
        mix('|');
    }
    for (const auto& [game, path] : m_gameTables)
    {
        for (char c : game) mix((uint8_t)c);
        mix('|');
        for (char c : path) mix((uint8_t)c);
    }
    for (const auto& t : m_cppTabs)
    {
        for (char c : t.name) mix((uint8_t)c);
        mix('|');
        for (char c : t.file) mix((uint8_t)c);
    }
    mix((uint64_t)m_cppActive);
    for (const std::string& id : Glass::OnTopPanels())
    {
        for (char c : id) mix((uint8_t)c);
        mix('|');
    }
    for (const std::string* s : { &m_cppIncludeDirs, &m_cppLibDirs, &m_cppLibs })
    {
        for (char c : *s) mix((uint8_t)c);
        mix(';');
    }
    return h;
}

void App::CheckSettingsChanged()
{
    const uint64_t h = SettingsHash();
    if (h == m_settingsHash) return;
    m_settingsHash = h;
    ImGui::MarkIniSettingsDirty();
}

// Settings window: pages on the left, that page's options on the right. Everything here is saved to
// config.ini as soon as it changes (CheckSettingsChanged).
void App::DrawSettings()
{
    static const char* const kTitle = ICON_SETTINGS "  Settings###Settings";
    Glass::PrepareWindow(kTitle);
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x + vp->WorkSize.x * 0.5f, vp->WorkPos.y + vp->WorkSize.y * 0.5f),
                            ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSize(ImVec2(Px(620), Px(440)), ImGuiCond_FirstUseEver);
    if (!ImGui::Begin(kTitle, &m_showSettings, ImGuiWindowFlags_NoDocking | ImGuiWindowFlags_NoCollapse))
    {
        ImGui::End();
        return;
    }
    if (ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows) && ImGui::IsKeyPressed(ImGuiKey_Escape, false))
        m_showSettings = false;

    static const char* const kPages[] = { ICON_SETTINGS "  General",  ICON_EYE "  Appearance",
                                          ICON_CHIP "  Memory View",  ICON_SEARCH "  Scanner",
                                          ICON_PULSE "  Debugger",    ICON_NEEDLE "  Injection",
                                          ICON_LINK "  Pointers & AOB", ICON_CODE "  Scripts",
                                          ICON_SAVE "  Files",        ICON_SLIDERS "  Custom types" };
    const int pageCount = (int)IM_ARRAYSIZE(kPages);

    // Page list: as wide as its longest entry, within reason.
    float listW = 0.f;
    for (const char* p : kPages) listW = ImMax(listW, ImGui::CalcTextSize(p).x);
    listW = ImMin(listW + Px(28), ImGui::GetContentRegionAvail().x * 0.4f);
    ImGui::BeginChild("##pages", ImVec2(listW, 0), ImGuiChildFlags_None);
    ImGui::PushStyleVar(ImGuiStyleVar_SelectableTextAlign, ImVec2(0.f, 0.5f));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(ImGui::GetStyle().ItemSpacing.x, Px(3)));
    ImGui::Indent(Px(4));
    for (int i = 0; i < pageCount; i++)
        if (ImGui::Selectable(kPages[i], m_settingsPage == i, 0, ImVec2(0, ImGui::GetFrameHeight()))) m_settingsPage = i;
    ImGui::Unindent(Px(4));
    ImGui::PopStyleVar(2);
    ImGui::EndChild();
    ImGui::SameLine(0, Px(8));
    ImGui::SeparatorEx(ImGuiSeparatorFlags_Vertical);
    ImGui::SameLine(0, Px(14));

    ImGui::BeginChild("##page", ImVec2(0, 0), ImGuiChildFlags_None);
    const float fieldW = ImMin(Px(200), ImGui::GetContentRegionAvail().x * 0.5f);
    auto hint = [](const char* text) {
        if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) ImGui::SetTooltip("%s", text);
    };
    auto note = [](const char* text) {
        ImGui::PushTextWrapPos(0.f);
        ImGui::TextDisabled("%s", text);
        ImGui::PopTextWrapPos();
    };
    auto sliderInt = [&](const char* label, int* v, int lo, int hi, const char* fmt) {
        ImGui::SetNextItemWidth(fieldW);
        ImGui::SliderInt(label, v, lo, hi, fmt, ImGuiSliderFlags_AlwaysClamp);
    };

    switch (m_settingsPage)
    {
    case 0: // General
        ImGui::SeparatorText("Process");
        if (ImGui::Checkbox("Re-attach when the game restarts", &m_autoReattach) && !m_autoReattach)
            m_reattachName.clear();
        hint("Finds the game by its exe name (a restart gives it a new PID). Also attaches when x90 starts\n"
             "if the game you were last attached to is running, or as soon as it starts.");
        ImGui::BeginDisabled(!m_autoReattach);
        sliderInt("Wait before re-attaching", &m_reattachDelayMs, 0, 10000, "%d ms");
        hint("Time to let the game start before attaching. Too soon and few of its modules are loaded.");
        ImGui::EndDisabled();
        ImGui::Checkbox("Open each game's cheat table when attaching", &m_tableAutoLoad);
        hint("x90 remembers the cheat table you last opened or saved while attached to a game, and opens it\n"
             "again the next time you attach to that game (not over a table with unsaved changes).");
        ImGui::Checkbox("Hide processes x90 can't open", &m_hideInaccessible);
        hint("In the Attach to process list.");
        ImGui::SeparatorText("Startup");
        ImGui::Checkbox("Show the start screen", &m_startOnLaunch);
        hint("The list of running programs x90 opens with. Off: straight to the panels.\nView > Start screen shows it at any time.");
        break;

    case 1: // Appearance
        ImGui::SeparatorText("Accent colour");
        for (int i = 0; i < Glass::kAccentCount; i++)
        {
            // A swatch per preset; the current one has a ring round it.
            const float d = Px(26);
            ImGui::PushID(i);
            if (i) ImGui::SameLine(0, Px(6));
            const ImVec2 p = ImGui::GetCursorScreenPos(), c(p.x + d * 0.5f, p.y + d * 0.5f);
            if (ImGui::InvisibleButton("##accent", ImVec2(d, d))) m_accent = i;
            const bool over = ImGui::IsItemHovered();
            ImDrawList* dl = ImGui::GetWindowDrawList();
            const ImU32 col = ImGui::ColorConvertFloat4ToU32(Glass::kAccents[i].color);
            dl->AddCircleFilled(c, d * 0.32f, col);
            if (m_accent == i) dl->AddCircle(c, d * 0.5f - 1.f, col, 0, Px(2));
            else if (over) dl->AddCircle(c, d * 0.5f - 1.f, IM_COL32(255, 255, 255, 70), 0, Px(1.5f));
            ImGui::SetItemTooltip("%s", Glass::kAccents[i].name);
            ImGui::PopID();
        }
        ImGui::SameLine(0, Px(12));
        ImGui::SetCursorPosY(ImGui::GetCursorPosY() + (Px(26) - ImGui::GetTextLineHeight()) * 0.5f);
        ImGui::TextDisabled("%s", Glass::kAccents[m_accent].name);
        ImGui::BeginDisabled(m_accent == Glass::kAccentMono);
        ImGui::Checkbox("Coloured icons", &m_iconColors);
        hint("In menus, tabs and buttons. The Mono accent always has grey icons.");
        ImGui::EndDisabled();
        ImGui::SeparatorText("Size");
        sliderInt("Interface zoom", &m_uiZoom, 75, 150, "%d%%");
        hint("On top of each monitor's own scaling. Text is drawn from the same font at any zoom, so\n"
             "it is sharpest at 100%.");
        ImGui::SameLine();
        if (ImGui::SmallButton("Reset##zoom")) m_uiZoom = 100;
        ImGui::SeparatorText("Motion");
        ImGui::Checkbox("Animations", &m_motion);
        hint("Buttons, tabs, menus and windows ease in and out. Off: everything switches at once.");
        ImGui::Checkbox("Smooth scrolling", &m_smoothScroll);
        hint("Mouse-wheel scrolling glides instead of jumping, in every window. Touchpads are smooth either way.");
        ImGui::SeparatorText("Calculator");
        ImGui::Checkbox("Calculator starts in hex", &m_calcHex);
        break;

    case 2: // Memory View
    {
        ImGui::SeparatorText("View");
        ImGui::Checkbox("Show disassembly", m_hex.DisasmSetting());
        hint("Same as the </> button in Memory View.");
        int& bpr = *m_hex.BytesPerRowSetting();
        int wi = bpr == 8 ? 0 : bpr == 16 ? 1 : 2;
        const char* widths[] = { "8", "16", "32" };
        ImGui::SetNextItemWidth(fieldW);
        if (ImGui::Combo("Bytes per row", &wi, widths, 3)) bpr = wi == 0 ? 8 : wi == 1 ? 16 : 32;
        ImGui::SeparatorText("Scrolling and highlights");
        sliderInt("Wheel step", m_hex.WheelLinesSetting(), 1, 20, "%d lines");
        hint("Rows (or instructions) moved per mouse-wheel notch. Hold Shift for a page.");
        sliderInt("Changed bytes stay lit", m_hex.ChangeFadeSetting(), 0, 5000, "%d ms");
        hint("How long a byte that just changed keeps its highlight. 0 turns it off.");
        break;
    }

    case 3: // Scanner
    {
        const bool locked = m_scanner.HasResults();
        if (locked) note("Locked while there are scan results: press New Scan in the Scanner to change them.");
        ImGui::BeginDisabled(locked);
        ImGui::SeparatorText("Memory to scan");
        ImGui::Checkbox("Writable only", &m_opts.requireWritable);
        ImGui::Checkbox("Include executable", &m_opts.includeExecutable);
        ImGui::Checkbox("Image (exe and DLLs)", &m_opts.includeImage);
        ImGui::SameLine();
        ImGui::Checkbox("Private", &m_opts.includePrivate);
        ImGui::SameLine();
        ImGui::Checkbox("Mapped", &m_opts.includeMapped);
        ImGui::SeparatorText("Speed");
        ImGui::Checkbox("Fast scan", &m_opts.fastScan);
        hint("Only look at addresses aligned to the value below: much faster, and values are almost\n"
             "always aligned.");
        ImGui::BeginDisabled(!m_opts.fastScan);
        int ai = m_opts.alignment == 1 ? 0 : m_opts.alignment == 2 ? 1 : m_opts.alignment == 8 ? 3 : 2;
        const char* aligns[] = { "1", "2", "4", "8" };
        ImGui::SetNextItemWidth(fieldW);
        if (ImGui::Combo("Alignment", &ai, aligns, 4)) m_opts.alignment = 1 << ai;
        hint("Picked automatically from the value type; change it for packed data.");
        ImGui::EndDisabled();
        ImGui::SeparatorText("Address range");
        if (m_mono) ImGui::PushFont(m_mono);
        ImGui::SetNextItemWidth(fieldW);
        ImGui::InputText("Start##rs", m_rangeStart, sizeof(m_rangeStart), ImGuiInputTextFlags_CharsHexadecimal);
        ImGui::SetNextItemWidth(fieldW);
        ImGui::InputText("Stop##re", m_rangeEnd, sizeof(m_rangeEnd), ImGuiInputTextFlags_CharsHexadecimal);
        if (m_mono) ImGui::PopFont();
        if (ImGui::Button("Whole address space"))
        {
            snprintf(m_rangeStart, sizeof(m_rangeStart), "0");
            snprintf(m_rangeEnd, sizeof(m_rangeEnd), "%llX",
                     (unsigned long long)(m_proc.IsOpen() ? m_proc.MaxAddress() : 0x7FFFFFFFFFFFull));
        }
        ImGui::EndDisabled();
        ImGui::SeparatorText("Memory use");
        bool keepUndo = m_scanner.KeepUndo();
        if (ImGui::Checkbox("Keep previous scan for Undo", &keepUndo)) m_scanner.SetKeepUndo(keepUndo);
        hint("Off: Next Scan frees the old results right away, roughly halving what a big scan holds,\n"
             "but Undo Scan is unavailable.");
        bool tempFile = m_scanner.UseTempFile();
        if (ImGui::Checkbox("Keep results in a temp file", &tempFile)) m_scanner.SetUseTempFile(tempFile);
        hint("Results go to a temporary file (deleted automatically) instead of RAM. Windows caches it\n"
             "while memory is free, so even huge scans stay light.");
        break;
    }

    case 4: // Debugger
    {
        ImGui::SeparatorText("Find what writes / accesses");
        // The two backends don't share hardware-breakpoint slots: only switch while nothing is traced.
        const bool canSwitch = CanSwitchDebugger();
        ImGui::BeginDisabled(!canSwitch);
        if (ImGui::RadioButton("Windows debugger", m_debuggerMode == 0)) m_debuggerMode = 0;
        hint("Attaches as a debugger. Simple, 32 and 64-bit, but some games notice a debugger.");
        if (ImGui::RadioButton("VEH debugger (injected)", m_debuggerMode == 1)) m_debuggerMode = 1;
        hint("Loads a small DLL into the game that catches the breakpoints itself. No debugger attached. 64-bit.");
        if (m_debuggerMode == 1)
        {
            ImGui::Indent();
            if (ImGui::RadioButton("Hardware watchpoints (DR0-DR3)", m_veh.Method() == 0)) m_veh.SetMethod(0);
            hint("Fast and exact, but anti-debug that checks the debug registers can see them.");
            if (ImGui::RadioButton("Page-guard watchpoints", m_veh.Method() == 1)) m_veh.SetMethod(1);
            hint("Use no debug registers, so register-checking anti-debug can't see them. Slower.");
            ImGui::Unindent();
        }
        ImGui::EndDisabled();
        if (!canSwitch) ImGui::TextDisabled("Stop the running traces to switch.");

        ImGui::SeparatorText("Debug symbols");
        bool restart = ImGui::Checkbox("Load debug symbols", &m_symbolsOn);
        hint("Function names in the disassembly, and kernel32!CreateFileW style names in any address box.\n"
             "From each module's PDB (beside it, or where its build left it) and each DLL's exports.");
        ImGui::BeginDisabled(!m_symbolsOn);
        restart |= ImGui::Checkbox("Download Windows' symbols from Microsoft", &m_symbolsDownload);
        hint("Fetches the PDBs of Windows' own DLLs (ntdll, kernel32, user32, d3d11, ...) from Microsoft's public\n"
             "symbol server (msdl.microsoft.com) the first time each is needed, and keeps them in the folder below.");
        ImGui::EndDisabled();
        if (restart) StartSymbols();
        const std::wstring cache = DataDir() + L"\\symbols";
        ImGui::TextDisabled("Cache: %s", WideToUtf8(cache.c_str()).c_str());
        ImGui::SameLine();
        if (ImGui::SmallButton(ICON_OPEN "##symdir"))
        {
            CreateDirectoryW(cache.c_str(), nullptr);
            ShellExecuteW(nullptr, L"open", cache.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        }
        hint("Open the folder");
        if (m_proc.IsOpen()) ImGui::TextDisabled("%s", m_proc.Symbols().Status().c_str());
        break;
    }

    case 5: // Injection
    {
        ImGui::SeparatorText("Method");
        for (int i = 0; i < (int)InjectMethod::Count; i++)
            if (ImGui::RadioButton(InjectMethodName((InjectMethod)i), m_injectMethod == (InjectMethod)i))
                m_injectMethod = (InjectMethod)i;
        note("Auto tries each method in turn until one works.");
        ImGui::SeparatorText("Timing");
        sliderInt("Give up after", &m_injectTimeoutSec, 5, 120, "%d s");
        hint("How long to wait for the DLL to load (and its DllMain to return) before reporting a failure.");
        ImGui::SeparatorText("Saved DLLs");
        if (m_savedDlls.empty()) ImGui::TextDisabled("None. Star a DLL in the DLL Injection window to save it.");
        std::wstring forget;
        for (int i = 0; i < (int)m_savedDlls.size(); i++)
        {
            ImGui::PushID(i);
            if (ImGui::SmallButton(ICON_DELETE)) forget = m_savedDlls[i];
            hint("Forget this one");
            ImGui::SameLine();
            ImGui::TextUnformatted(WideToUtf8(m_savedDlls[i].c_str()).c_str());
            ImGui::PopID();
        }
        if (!forget.empty()) ToggleSavedDll(forget);
        break;
    }

    case 6: // Pointers & AOB
        ImGui::SeparatorText("Pointer scan");
        sliderInt("Max depth", &m_ptrMaxDepth, 1, 16, "%d levels");
        ImGui::SetNextItemWidth(fieldW);
        ImGui::InputText("Max offset (hex)", m_ptrMaxOffset, sizeof(m_ptrMaxOffset), ImGuiInputTextFlags_CharsHexadecimal);
        ImGui::Checkbox("Allow negative offsets", &m_ptrAllowNeg);
        ImGui::Checkbox("Paths end with", &m_ptrUseEnds);
        ImGui::SameLine();
        ImGui::BeginDisabled(!m_ptrUseEnds);
        ImGui::SetNextItemWidth(fieldW);
        ImGui::InputTextWithHint("##ptrendsset", "8, ?, 18", m_ptrEnds, sizeof(m_ptrEnds));
        ImGui::EndDisabled();
        ImGui::SetItemTooltip("Hex offsets in path order, the last one last; ? = any offset at that level. Only paths\n"
                              "ending with them are searched, and Keep still-valid drops the others.");
        ImGui::SetNextItemWidth(fieldW);
        if (ImGui::InputInt("Max results", &m_ptrMaxResults, 1000, 10000)) m_ptrMaxResults = ImClamp(m_ptrMaxResults, 1, 10000000);
        ImGui::SetItemTooltip("Paths kept, shortest first. The total found is still counted.");
        ImGui::Checkbox("Stop at static slots", &m_ptrStopAtStatic);
        ImGui::SetItemTooltip("Don't continue a path through a slot in a module: [[game.exe+A]+8]+10 where game.exe+A\n"
                              "points into the module is a longer spelling of a shorter static path. Off finds every\n"
                              "path, many more of them.");
        ImGui::Checkbox("Thread stacks as bases", &m_ptrThreadStacks);
        ImGui::SetItemTooltip("Also start paths near the top of a thread's stack (THREADSTACK0-1A8): the locals of a\n"
                              "game's main loop. The thread number is its creation order, main thread first.");
        ImGui::BeginDisabled(!m_ptrThreadStacks);
        ImGui::Indent();
        ImGui::SetNextItemWidth(fieldW);
        if (ImGui::InputInt("Threads", &m_ptrStackThreads)) m_ptrStackThreads = ImClamp(m_ptrStackThreads, 1, 64);
        ImGui::SetNextItemWidth(fieldW);
        if (ImGui::InputScalar("Stack bytes (hex)", ImGuiDataType_S32, &m_ptrStackSize, nullptr, nullptr, "%X",
                               ImGuiInputTextFlags_CharsHexadecimal))
            m_ptrStackSize = ImClamp(m_ptrStackSize, 0x10, 0x100000);
        ImGui::Unindent();
        ImGui::EndDisabled();
        ImGui::Checkbox("Ignore code pages", &m_ptrSkipCode);
        ImGui::SetItemTooltip("Read-only executable memory neither holds nor is the target of pointer-path links:\n"
                              "skipping it makes the scan faster and smaller.");
        ImGui::SameLine();
        ImGui::Checkbox("Mapped memory##ptr", &m_ptrIncludeMapped);
        ImGui::SetItemTooltip("Also look for pointers in mapped (file / shared) memory.");
        ImGui::Checkbox("Pause the game while reading its memory", &m_ptrPause);
        ImGui::SetItemTooltip("Suspends the game for the snapshot (usually under a second), so every pointer is read\n"
                              "at the same moment. Paths that changed while reading are dropped either way.");
        ImGui::SeparatorText("AOB scan");
        ImGui::Checkbox("Executable only##aob", &m_aobExecOnly);
        ImGui::SameLine();
        ImGui::Checkbox("Writable only##aob", &m_aobWritableOnly);
        ImGui::SameLine();
        ImGui::Checkbox("Mapped##aob", &m_aobIncludeMapped);
        ImGui::SeparatorText("Signature maker");
        ImGui::Checkbox("Wildcard relative addresses", &m_sigOpts.wildcardRelative);
        ImGui::Checkbox("Also 32-bit offsets and constants", &m_sigOpts.wildcardWide);
        ImGui::Checkbox("Unique across all executable memory", &m_sigOpts.wholeProcess);
        sliderInt("Max bytes", &m_sigOpts.maxBytes, 8, 512, "%d");
        break;

    case 7: // C++ Hooks
    {
        auto folderButton = [&](const char* id, const wchar_t* sub) {
            ImGui::PushID(id);
            if (ImGui::SmallButton(ICON_OPEN "  Open"))
            {
                const std::wstring dir = DataDir() + sub;
                CreateDirectoryW(dir.c_str(), nullptr);
                ShellExecuteW(nullptr, L"open", dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            }
            ImGui::PopID();
        };
        ImGui::SeparatorText("Compiler");
        {
            std::string why;
            if (m_cpp && m_cpp->Available(why) && !toolchain::Ready())
                note("Visual C++ (Visual Studio / Build Tools) is installed: scripts are compiled with it.");
            else if (CppHook::Searching()) ImGui::TextDisabled("Looking for the Visual C++ compiler...");
            else DrawCompilerSetup();
            if (toolchain::Ready())
                note("Visual C++ is used instead whenever it's installed. Remove the built-in compiler by deleting\n"
                     "%APPDATA%\\x90\\toolchain.");
        }
        ImGui::SeparatorText("Headers");
        note("#include <Windows.h> and the rest of the Windows SDK and C++ standard library just work.\n"
             "Your own headers: drop them in the x90 include folder, or list their folders below.");
        ImGui::TextUnformatted(ICON_LAYERS "  %APPDATA%\\x90\\include");
        ImGui::SameLine();
        folderButton("inc", L"\\include");
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::InputTextWithHint("##cppinc", "More include folders, ';'-separated  (C:\\libs\\imgui; D:\\sdk\\include)",
                                 &m_cppIncludeDirs);
        ImGui::SeparatorText("Libraries");
        note("Always linked: user32 gdi32 advapi32 shell32 ole32 oleaut32 uuid winmm ws2_32 psapi shlwapi version.\n"
             "#pragma comment(lib, \"name.lib\") in the code also works.");
        ImGui::TextUnformatted(ICON_LAYERS "  %APPDATA%\\x90\\lib");
        ImGui::SameLine();
        folderButton("lib", L"\\lib");
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::InputTextWithHint("##cpplibdirs", "More library folders, ';'-separated", &m_cppLibDirs);
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::InputTextWithHint("##cpplibs", "Extra libraries to link  (d3d11.lib dxgi.lib mylib)", &m_cppLibs);
        ImGui::TextDisabled(m_cppSmallDll ? "Libraries must be 64-bit and built with /MD (or have no CRT dependency)."
                                          : "Libraries must be 64-bit and built with /MT (static CRT) or have no CRT dependency.");
        ImGui::Checkbox("Small DLL (needs the VC++ runtime in the game)", &m_cppSmallDll);
        hint("On: builds link the C runtime from the game's vcruntime140.dll instead of carrying their own copy,\n"
             "so a script DLL is about 40 KB instead of 175 KB. It won't load in a game that doesn't ship the\n"
             "Visual C++ runtime (or have it installed), and std::cout output isn't shown (Print and printf are).\n"
             "Your own libraries then need /MD too. Takes effect on the next build.");
        ImGui::Checkbox("Show compiler warnings", &m_cppWarnings);
        hint("Off: the compiler's warnings about your code (unused variables, conversions...) are left out of\n"
             "the output, for the Scripts window and C++ cheat-table scripts. Errors are always shown.");
        ImGui::SeparatorText("Editor");
        ImGui::Checkbox("Colour script source", &m_cppHighlight);
        ImGui::Checkbox("Check the code while typing", &m_cppLiveCheck);
        hint("When you stop typing for a moment, the compiler reads the code in the background (nothing is\n"
             "built or injected) and its errors and warnings are underlined. Hover a line to read them.");
        ImGui::Checkbox("Write x90_structs.h and x90_table.h", &m_cppGenHeaders);
        hint("Keeps two headers in %APPDATA%\\x90\\include up to date for your C++:\n"
             "  x90_structs.h - every structure from the Structures window, as packed C structs\n"
             "  x90_table.h   - the cheat table's values as functions: table::Health() is Mem<int> at its address\n"
             "#include them to get their names in completion, hover and Ctrl+click.");
        ImGui::SeparatorText("Hook with C++ here");
        ImGui::SetNextItemWidth(Px(260));
        ImGui::Combo("New hook code", &m_cppHookStyle,
                     "The function, decompiled\0Its arguments and watches\0Basic example\0Empty HOOK\0");
        ImGui::SetItemTooltip("What right-click > Detour this function > Hook with C++ here writes:\n"
                              "  The function, decompiled - its arguments by name and what it does, tidied up,\n"
                              "    as comments to copy from (only at a function's first instruction).\n"
                              "  Its arguments and watches - the arguments by name and Watch()es on them.\n"
                              "  Basic example - the instruction there and a commented ctx.Skip().\n"
                              "  Empty HOOK - just HOOK(\"...\") { }.");
        ImGui::Checkbox("Each hooked function gets its own tab", &m_cppHookOwnTab);
        ImGui::SetItemTooltip("On: a new tab named after the function, so every hook builds and runs on its own.\n"
                              "Off: the hook goes at the end of the tab that is open.");
        break;
    }

    case 8: // Files
    {
        ImGui::SeparatorText("Where x90 keeps its files");
        const std::string dir = WideToUtf8(DataDir().c_str());
        ImGui::TextUnformatted(dir.c_str());
        if (ImGui::Button(ICON_OPEN "  Open folder"))
            ShellExecuteW(nullptr, L"open", DataDir().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        ImGui::SameLine();
        if (ImGui::Button(ICON_COPY "  Copy path")) ImGui::SetClipboardText(dir.c_str());
        ImGui::Spacing();
        note("config.ini - layout and these settings\nhotkeys.txt - hotkeys\nstructs.txt - structures\n"
             "hooks.cpp, hooks-2.cpp, ... - the Scripts tabs\ninclude, lib - your headers and libraries for scripts");
        break;
    }
    case 9: // Custom types
    {
        ImGui::SeparatorText("Custom value types");
        note("For numbers a game stores its own way. Each one shows up in every type list (Scanner, address "
             "list, cheat table) and is saved into the cheat tables that use it.\n"
             "Shown value = (stored bytes, XOR'd and byte-swapped back) x scale + offset.");
        ImGui::Spacing();
        int remove = -1;
        int defined = 0;
        for (int i = 0; i < kCustomTypeSlots; i++)
        {
            CustomType& c = CustomTypeDef(CustomSlot(i));
            if (!c.used) continue;
            defined++;
            ImGui::PushID(i);
            ImGui::SetNextItemWidth(Px(150));
            char name[64];
            snprintf(name, sizeof(name), "%s", c.name.c_str());
            if (ImGui::InputTextWithHint("##name", "name", name, sizeof(name)))
            {
                // Names must be unique (tables find their types by name) and can't hold '|'.
                std::string n = name;
                n.erase(std::remove(n.begin(), n.end(), '|'), n.end());
                const ValueType other = CustomTypeByName(n);
                if (!n.empty() && (other == ValueType::Count || other == CustomSlot(i))) c.name = n;
            }
            ImGui::SameLine();
            ImGui::SetNextItemWidth(Px(90));
            if (ImGui::BeginCombo("##base", ValueTypeName(c.base)))
            {
                for (int t = 0; t <= (int)ValueType::Double; t++)
                    if (ImGui::Selectable(ValueTypeName((ValueType)t), (int)c.base == t)) c.base = (ValueType)t;
                ImGui::EndCombo();
            }
            hint("How the number is stored once the byte order and XOR are undone");
            ImGui::SameLine();
            ImGui::Checkbox("Big-endian", &c.bigEndian);
            hint("Most significant byte first (consoles, network data, some emulators)");
            ImGui::SameLine();
            if (ImGui::SmallButton(ICON_DELETE)) remove = i;
            ImGui::SetItemTooltip("Remove this type");

            ImGui::Indent(Px(16));
            ImGui::AlignTextToFramePadding();
            ImGui::TextDisabled("XOR");
            ImGui::SameLine();
            ImGui::SetNextItemWidth(Px(120));
            char xorText[24];
            snprintf(xorText, sizeof(xorText), "%llX", (unsigned long long)c.xorKey);
            if (ImGui::InputText("##xor", xorText, sizeof(xorText), ImGuiInputTextFlags_CharsHexadecimal))
            {
                uint64_t k = 0;
                c.xorKey = xorText[0] && ParseHexU64(xorText, k) ? k : 0;
            }
            hint("Hex key XOR'd over the stored bytes (0 = none). Byte 0 of the key goes over the first byte in memory.");
            ImGui::SameLine();
            ImGui::TextDisabled("Scale");
            ImGui::SameLine();
            ImGui::SetNextItemWidth(Px(70));
            double scale = c.scale;
            if (ImGui::InputDouble("##scale", &scale, 0, 0, "%.6g") && scale != 0 && std::isfinite(scale)) c.scale = scale;
            hint("The stored number is multiplied by this: 0.01 shows a stored 1050 as 10.5");
            ImGui::SameLine();
            ImGui::TextDisabled("Offset");
            ImGui::SameLine();
            ImGui::SetNextItemWidth(Px(70));
            double off = c.offset;
            if (ImGui::InputDouble("##offset", &off, 0, 0, "%.6g") && std::isfinite(off)) c.offset = off;
            hint("Added after scaling");
            // An example, so the settings can be checked at a glance.
            const ParsedValue ex = ParseValue(CustomSlot(i), IsFloat(CustomSlot(i)) ? "10.5" : "100", false);
            if (ex.ok)
                ImGui::TextDisabled("%s is stored as %s", IsFloat(CustomSlot(i)) ? "10.5" : "100",
                                    BytesToHex(ex.bytes.data(), ex.bytes.size()).c_str());
            ImGui::Unindent(Px(16));
            ImGui::Spacing();
            ImGui::PopID();
        }
        if (remove >= 0) CustomTypeDef(CustomSlot(remove)) = CustomType{};
        if (defined < kCustomTypeSlots && ImGui::Button(ICON_ADD "  Add a custom type"))
            for (int i = 0; i < kCustomTypeSlots; i++)
            {
                CustomType& c = CustomTypeDef(CustomSlot(i));
                if (c.used) continue;
                c = CustomType{};
                c.used = true;
                for (int n = 1;; n++)
                {
                    const std::string name = "My type " + std::to_string(n);
                    if (CustomTypeByName(name) == ValueType::Count) { c.name = name; break; }
                }
                break;
            }
        if (!defined) note("None yet.");
        break;
    }
    }
    ImGui::EndChild();
    ImGui::End();
}

bool App::IsSavedDll(const std::wstring& path) const
{
    return std::any_of(m_savedDlls.begin(), m_savedDlls.end(),
                       [&](const std::wstring& p) { return _wcsicmp(p.c_str(), path.c_str()) == 0; });
}

void App::ToggleSavedDll(const std::wstring& path)
{
    auto it = std::find_if(m_savedDlls.begin(), m_savedDlls.end(),
                           [&](const std::wstring& p) { return _wcsicmp(p.c_str(), path.c_str()) == 0; });
    if (it != m_savedDlls.end()) m_savedDlls.erase(it);
    else m_savedDlls.push_back(path);
    ImGui::MarkIniSettingsDirty();
}

// Auto re-attach: after the attached game exits, watch for an exe of the same name and attach to it
// once it has had a moment to start (attaching at its first instant finds few modules).
void App::PollReattach()
{
    if (m_reattachName.empty() || m_proc.IsOpen()) return;
    if (!m_autoReattach) { m_reattachName.clear(); return; }
    const uint64_t now = GetTickCount64();
    if (m_reattachSeenPid)
    {
        if (now - m_reattachSeenAt < (uint64_t)m_reattachDelayMs) return;
        // Look again by name: the one found may have been a launcher stub that has since gone.
        const DWORD pid = FindReattachTarget();
        m_reattachSeenPid = 0;
        if (!pid) return;
        const std::string name = m_reattachName;
        const DWORD oldPid = m_reattachOldPid;
        Attach(pid);
        if (m_proc.IsOpen()) Log("Re-attached to " + name + " (PID " + std::to_string(pid) + ")");
        else
        {
            m_reattachName = name; // couldn't open it yet: keep waiting
            m_reattachOldPid = oldPid;
        }
        return;
    }
    if (now - m_reattachPoll < 1000) return;
    m_reattachPoll = now;
    if (const DWORD pid = FindReattachTarget())
    {
        m_reattachSeenPid = pid;
        m_reattachSeenAt = now;
    }
}

// Matched by exe name only (a restarted game always has a new PID). Skips the copy that just exited,
// which can stay in the process list for a moment, and anything not running; with several copies,
// the most recently started one.
DWORD App::FindReattachTarget()
{
    DWORD best = 0;
    ULONGLONG bestStart = 0;
    for (const ProcessInfo& p : Process::Enumerate())
    {
        if (!p.accessible || p.pid == m_reattachOldPid || _stricmp(p.name.c_str(), m_reattachName.c_str()) != 0)
            continue;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p.pid);
        if (!h) continue;
        DWORD code = 0;
        FILETIME created{}, exited{}, kernel{}, user{};
        const bool alive = GetExitCodeProcess(h, &code) && code == STILL_ACTIVE;
        const bool timed = GetProcessTimes(h, &created, &exited, &kernel, &user) != 0;
        CloseHandle(h);
        if (!alive) continue;
        const ULONGLONG start = timed ? ((ULONGLONG)created.dwHighDateTime << 32) | created.dwLowDateTime : 0;
        if (!best || start > bestStart)
        {
            best = p.pid;
            bestStart = start;
        }
    }
    return best;
}

void App::DrawSettingsMenu()
{
    if (ImGui::MenuItem(ICON_SETTINGS "  Settings...", "Ctrl+,")) m_showSettings = true;
}

// The methods as a radio list (the chosen one is checked), under the inject submenu.
void App::DrawInjectMethodMenu()
{
    ImGui::SeparatorText("Method");
    // Picking a method keeps the menu open, so you can change it again or go on to Choose DLL.
    ImGui::PushItemFlag(ImGuiItemFlags_AutoClosePopups, false);
    for (int i = 0; i < (int)InjectMethod::Count; i++)
    {
        const InjectMethod m = (InjectMethod)i;
        if (ImGui::MenuItem(InjectMethodName(m), nullptr, m_injectMethod == m))
        {
            m_injectMethod = m;
            ImGui::MarkIniSettingsDirty();
        }
    }
    ImGui::PopItemFlag();
}

// Tools menu: "Inject DLL" opens a submenu to choose a DLL and the method, then lists
// injected and saved DLLs once there are any.
void App::DrawInjectMenu()
{
    const bool open = m_proc.IsOpen();
    if (!ImGui::BeginMenu(ICON_NEEDLE "  Inject DLL", open))
    {
        if (!open && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
            ImGui::SetTooltip("Attach to a process first");
        return;
    }

    if (ImGui::MenuItem(ICON_OPEN "  Choose DLL...")) InjectUserDll();
    DrawInjectMethodMenu();

    if (!m_injected.empty())
    {
        ImGui::SeparatorText("Injected");
        int remove = -1;
        for (int i = 0; i < (int)m_injected.size(); i++)
        {
            InjectedDll& d = m_injected[i];
            const bool live = d.state == InjectedDll::Loaded;
            ImGui::PushID(i);
            // Loaded names in normal text, unloaded dimmed, failed in the error colour.
            if (!live)
                ImGui::PushStyleColor(ImGuiCol_Text, d.state == InjectedDll::Failed
                                                         ? kColErr
                                                         : ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
            const bool sub = ImGui::BeginMenu(d.name.c_str());
            if (!live) ImGui::PopStyleColor();
            if (sub)
            {
                if (live) ImGui::TextColored(kColOk, d.found ? "Loaded" : "Loaded via %s", InjectMethodName(d.method));
                else if (d.state == InjectedDll::Failed) ImGui::TextColored(kColErr, "Failed");
                else ImGui::TextDisabled("Unloaded");
                if (!d.error.empty())
                {
                    ImGui::PushStyleColor(ImGuiCol_Text, kColErr);
                    ImGui::PushTextWrapPos(ImGui::GetCursorPosX() + Px(320));
                    ImGui::TextUnformatted(d.error.c_str());
                    ImGui::PopTextWrapPos();
                    ImGui::PopStyleColor();
                }
                if (!d.folder.empty()) ImGui::TextDisabled("%s", d.folder.c_str());
                ImGui::Separator();
                if (live)
                {
                    if (ImGui::MenuItem(ICON_STOP "  Unload")) UnloadInjected(d);
                    if (d.canForce && ImGui::MenuItem(ICON_WARNING "  Unload anyway (may crash it)")) UnloadInjected(d, true);
                }
                else
                {
                    if (ImGui::MenuItem(ICON_REFRESH "  Inject again")) InjectPath(std::wstring(d.path));
                    if (ImGui::MenuItem(ICON_DELETE "  Remove from list")) remove = i;
                }
                if (ImGui::MenuItem(ICON_STAR "  Save for quick access", nullptr, IsSavedDll(d.path)))
                    ToggleSavedDll(d.path);
                ImGui::EndMenu();
            }
            ImGui::PopID();
        }
        if (remove >= 0) m_injected.erase(m_injected.begin() + remove);
    }

    if (!m_savedDlls.empty())
    {
        ImGui::SeparatorText("Saved");
        std::wstring forget;
        for (int i = 0; i < (int)m_savedDlls.size(); i++)
        {
            const std::wstring& p = m_savedDlls[i];
            const std::string full = WideToUtf8(p.c_str());
            const size_t sep = full.find_last_of("\\/");
            const std::string name = sep == std::string::npos ? full : full.substr(sep + 1);
            const bool exists = GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES;
            ImGui::PushID(1000 + i);
            if (ImGui::MenuItem((ICON_STAR "  " + name).c_str(), nullptr, false, exists)) InjectPath(p);
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip(exists ? "Inject %s" : "Missing: %s", full.c_str());
            ImGui::PopID();
        }
        if (ImGui::BeginMenu("Forget saved"))
        {
            for (const auto& p : m_savedDlls)
                if (ImGui::MenuItem(WideToUtf8(p.c_str()).c_str())) forget = p;
            ImGui::EndMenu();
        }
        if (!forget.empty()) ToggleSavedDll(forget);
    }

    ImGui::Separator();
    if (ImGui::MenuItem(ICON_LIST "  Show window")) OpenWindow(m_showInjected, kWinInject);
    ImGui::EndMenu();
}

void App::DrawInjectMethodCombo(float width)
{
    ImGui::SetNextItemWidth(width);
    if (ImGui::BeginCombo("##injmethod", InjectMethodName(m_injectMethod)))
    {
        for (int i = 0; i < (int)InjectMethod::Count; i++)
        {
            const InjectMethod m = (InjectMethod)i;
            if (ImGui::Selectable(InjectMethodName(m), m == m_injectMethod))
            {
                m_injectMethod = m;
                ImGui::MarkIniSettingsDirty();
            }
        }
        ImGui::EndCombo();
    }
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("Injection method: how the DLL is loaded.\nAuto tries each method until one works.");
}

void App::DrawInjected()
{
    DrainInjectResults();
    if (!Glass::BeginPanel(kWinInject, &m_showInjected, ImVec2(Px(600), Px(320)))) return;
    if (EndIfNoProcess(ICON_NEEDLE, "Attach to a process to load your own DLLs into it.")) return;
    if (m_injected.empty())
    {
        const std::string hint = "Pick a DLL to load into " + m_proc.Name() +
                                 ". It runs inside the game until you unload it or the game exits.";
        if (Glass::EmptyState(ICON_NEEDLE, "Nothing injected", hint.c_str(), ICON_NEEDLE "  Inject DLL..."))
            InjectUserDll();
        // The method choice sits under the empty state, centred.
        const float w = ImMin(Px(160), ImGui::GetContentRegionAvail().x);
        ImGui::Spacing();
        ImGui::SetCursorPosX(ImMax(0.f, (ImGui::GetWindowWidth() - w) * 0.5f));
        DrawInjectMethodCombo(w);
        ImGui::End();
        return;
    }

    const ImGuiStyle& st = ImGui::GetStyle();
    const float fullW = ImGui::GetContentRegionAvail().x;
    const bool narrow = fullW < Px(340); // icon-only buttons
    // The name needs room more than these two do (its tooltip and right-click menu have both).
    const bool showMethod = fullW >= Px(480), showTime = fullW >= Px(560);

    // Toolbar row 1: inject button + default method combo.
    if (Glass::AccentButton(narrow ? ICON_NEEDLE "##inject" : ICON_NEEDLE "  Inject DLL...")) InjectUserDll();
    if (narrow && ImGui::IsItemHovered()) ImGui::SetTooltip("Inject DLL...");
    ImGui::SameLine();
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("Default:");
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Default method for new injections");
    ImGui::SameLine();
    DrawInjectMethodCombo(ImClamp(ImGui::GetContentRegionAvail().x * 0.45f, Px(90), Px(150)));

    const int loaded = (int)std::count_if(m_injected.begin(), m_injected.end(),
                                          [](const InjectedDll& d) { return d.state == InjectedDll::Loaded; });
    const int unloaded = (int)std::count_if(m_injected.begin(), m_injected.end(),
                                            [](const InjectedDll& d) { return d.state == InjectedDll::Unloaded || d.state == InjectedDll::Failed; });
    const int busy = (int)std::count_if(m_injected.begin(), m_injected.end(),
                                        [](const InjectedDll& d) { return d.state == InjectedDll::Injecting || d.state == InjectedDll::Unloading; });
    const bool anyIdle = unloaded > 0;

    // Status + batch actions on the same line when there's room.
    char count[64];
    if (busy) snprintf(count, sizeof(count), "%d loaded, %d pending", loaded, busy);
    else snprintf(count, sizeof(count), "%d loaded", loaded);
    ImGui::SameLine();
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("%s", count);
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s in %s", count, m_proc.Name().c_str());

    // Toolbar row 2: batch actions.
    if (loaded > 0)
    {
        if (ImGui::SmallButton(ICON_STOP "  Unload all"))
            for (auto& d : m_injected)
                if (d.state == InjectedDll::Loaded) UnloadInjected(d);
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("Unload all loaded DLLs");
        ImGui::SameLine();
    }
    if (anyIdle)
    {
        if (ImGui::SmallButton(ICON_REFRESH "  Inject all"))
            for (auto& d : m_injected)
                if (d.state == InjectedDll::Unloaded || d.state == InjectedDll::Failed)
                    InjectPath(std::wstring(d.path), d.method);
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("Re-inject all unloaded DLLs using their per-DLL method");
        ImGui::SameLine();
    }
    if (anyIdle)
    {
        if (ImGui::SmallButton(ICON_DELETE "  Clear unloaded"))
            m_injected.erase(std::remove_if(m_injected.begin(), m_injected.end(),
                                            [](const InjectedDll& d) { return d.state != InjectedDll::Loaded && d.state != InjectedDll::Injecting && d.state != InjectedDll::Unloading; }),
                             m_injected.end());
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("Remove the DLLs that aren't loaded from the list");
    }
    ImGui::Spacing();

    // What went wrong, and the way out if there is one.
    for (InjectedDll& d : m_injected)
    {
        if (d.error.empty() || d.state == InjectedDll::Injecting || d.state == InjectedDll::Unloading) continue;
        ImGui::PushID(&d);
        ImGui::PushTextWrapPos(0.f);
        if (d.state == InjectedDll::Loaded) ImGui::TextColored(kColChanged, ICON_WARNING "  Couldn't unload %s", d.name.c_str());
        else ErrorText("%s", d.name.c_str());
        ImGui::TextUnformatted(d.error.c_str());
        ImGui::PopTextWrapPos();
        if (d.canForce && d.state == InjectedDll::Loaded)
        {
            const bool force = ImGui::SmallButton("Unload anyway");
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Stops its threads and frees it. The game may crash.");
            ImGui::SameLine();
            if (force) UnloadInjected(d, true);
        }
        if (ImGui::SmallButton("Dismiss")) { d.error.clear(); d.canForce = false; if (d.state == InjectedDll::Failed) d.state = InjectedDll::Unloaded; }
        ImGui::Spacing();
        ImGui::PopID();
    }

    // The name column takes what's left; the others fit their contents.
    const ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV |
                               ImGuiTableFlags_SizingFixedFit | ImGuiTableFlags_NoSavedSettings;
    const int cols = 3 + showMethod + showTime;
    int remove = -1;
    if (ImGui::BeginTable("##injectedlist", cols, tf))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("DLL", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Status");
        if (showMethod) ImGui::TableSetupColumn("Method");
        if (showTime) ImGui::TableSetupColumn("Time");
        ImGui::TableSetupColumn("##actions");
        ImGui::TableHeadersRow();
        for (int i = 0; i < (int)m_injected.size(); i++)
        {
            InjectedDll& d = m_injected[i];
            const bool live = d.state == InjectedDll::Loaded;
            const bool rowBusy = d.state == InjectedDll::Injecting || d.state == InjectedDll::Unloading;
            ImGui::PushID(i);
            ImGui::TableNextRow();

            // Invisible selectable spanning the row for right-click context menu.
            ImGui::TableNextColumn();
            const float rowMinY = ImGui::GetCursorScreenPos().y;
            ImGui::Selectable("##row", false,
                              ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap,
                              ImVec2(0, ImGui::GetTextLineHeight()));
            ImGui::OpenPopupOnItemClick("##ctx", ImGuiPopupFlags_MouseButtonRight);
            ImGui::SameLine(0, 0);
            ImGui::SetCursorScreenPos(ImVec2(ImGui::GetCursorScreenPos().x, rowMinY));
            ImGui::PushStyleColor(ImGuiCol_Text, rowBusy                             ? ImGui::GetStyleColorVec4(ImGuiCol_Text)
                                                 : live                              ? kColOk
                                                 : d.state == InjectedDll::Failed    ? kColErr
                                                 : ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
            ImGui::TextUnformatted(ICON_NEEDLE);
            ImGui::PopStyleColor();
            ImGui::SameLine(0, st.ItemInnerSpacing.x);
            if (live || rowBusy) ImGui::TextUnformatted(d.name.c_str());
            else ImGui::TextDisabled("%s", d.name.c_str());
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("%s%s%s%s", d.name.c_str(), d.folder.empty() ? "" : "\n", d.folder.c_str(),
                                  !showTime && !d.when.empty() ? ("\n" + d.when).c_str() : "");

            ImGui::TableNextColumn();
            if (d.state == InjectedDll::Injecting)
            {
                ImGui::TextDisabled("Injecting...");
            }
            else if (d.state == InjectedDll::Unloading)
            {
                ImGui::TextDisabled("Unloading...");
            }
            else if (!d.error.empty())
            {
                if (live) ImGui::TextColored(kColChanged, "Still loaded");
                else ErrorText("Failed");
                if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", d.error.c_str());
            }
            else if (live)
            {
                ImGui::TextColored(kColOk, "Loaded");
                if (ImGui::IsItemHovered())
                    ImGui::SetTooltip(d.found ? "It was in the game already" : "via %s", InjectMethodName(d.method));
            }
            else ImGui::TextDisabled("Unloaded");

            if (showMethod)
            {
                ImGui::TableNextColumn();
                if (live || rowBusy)
                {
                    ImGui::TextDisabled("%s", d.found ? "-" : InjectMethodName(d.method));
                }
                else
                {
                    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(st.FramePadding.x, 0)); // as tall as the text beside it
                    ImGui::SetNextItemWidth(ImGui::CalcTextSize("CreateRemoteThread").x + st.FramePadding.x * 2);
                    const bool pick = ImGui::BeginCombo("##m", InjectMethodName(d.method), ImGuiComboFlags_NoArrowButton);
                    ImGui::PopStyleVar();
                    if (pick)
                    {
                        for (int mi = 0; mi < (int)InjectMethod::Count; mi++)
                        {
                            const InjectMethod mm = (InjectMethod)mi;
                            if (ImGui::Selectable(InjectMethodName(mm), mm == d.method))
                                d.method = mm;
                        }
                        ImGui::EndCombo();
                    }
                    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Method to use when re-injecting this DLL");
                }
            }

            if (showTime)
            {
                ImGui::TableNextColumn();
                ImGui::TextDisabled("%s", d.when.c_str());
            }

            ImGui::TableNextColumn();
            if (rowBusy)
            {
                ImGui::BeginDisabled();
                ImGui::SmallButton("...");
                ImGui::EndDisabled();
            }
            else
            {
                const bool saved = IsSavedDll(d.path);
                if (!saved) ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
                if (ImGui::SmallButton(ICON_STAR)) ToggleSavedDll(d.path);
                if (!saved) ImGui::PopStyleColor();
                if (ImGui::IsItemHovered())
                    ImGui::SetTooltip(saved ? "Saved for quick access (Tools > Inject DLL). Click to forget."
                                            : "Save for quick access (Tools > Inject DLL)");
                ImGui::SameLine(0, st.ItemInnerSpacing.x);
                if (live)
                {
                    if (ImGui::SmallButton(narrow ? ICON_STOP : ICON_STOP " Unload")) UnloadInjected(d);
                    if (narrow && ImGui::IsItemHovered()) ImGui::SetTooltip("Unload");
                }
                else
                {
                    if (ImGui::SmallButton(narrow ? ICON_REFRESH : ICON_REFRESH " Inject")) InjectPath(std::wstring(d.path), d.method);
                    if (narrow && ImGui::IsItemHovered()) ImGui::SetTooltip("Inject again");
                    ImGui::SameLine(0, st.ItemInnerSpacing.x);
                    if (ImGui::SmallButton(ICON_DELETE)) remove = i;
                    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Remove from the list");
                }
            }
            // Right-click context menu with full per-DLL options.
            if (ImGui::BeginPopup("##ctx"))
            {
                ImGui::TextDisabled("%s", d.name.c_str());
                if (!d.folder.empty()) ImGui::TextDisabled("%s", d.folder.c_str());
                if (!d.when.empty()) ImGui::TextDisabled("Last: %s", d.when.c_str());
                ImGui::Separator();
                if (!rowBusy)
                {
                    if (live)
                    {
                        ImGui::TextColored(kColOk, d.found ? "Loaded" : "Loaded via %s", InjectMethodName(d.method));
                        ImGui::Separator();
                        if (ImGui::MenuItem(ICON_STOP "  Unload")) UnloadInjected(d);
                        if (d.canForce && ImGui::MenuItem(ICON_WARNING "  Unload anyway (may crash it)")) UnloadInjected(d, true);
                    }
                    else
                    {
                        if (ImGui::MenuItem(ICON_REFRESH "  Inject again", InjectMethodName(d.method)))
                            InjectPath(std::wstring(d.path), d.method);
                        if (ImGui::BeginMenu(ICON_NEEDLE "  Inject with..."))
                        {
                            for (int mi = 0; mi < (int)InjectMethod::Count; mi++)
                            {
                                const InjectMethod mm = (InjectMethod)mi;
                                if (ImGui::MenuItem(InjectMethodName(mm)))
                                    InjectPath(std::wstring(d.path), mm);
                            }
                            ImGui::EndMenu();
                        }
                        ImGui::SeparatorText("Next inject method");
                        for (int mi = 0; mi < (int)InjectMethod::Count; mi++)
                        {
                            const InjectMethod mm = (InjectMethod)mi;
                            if (ImGui::MenuItem(InjectMethodName(mm), nullptr, mm == d.method))
                                d.method = mm;
                        }
                    }
                    ImGui::Separator();
                    const bool saved = IsSavedDll(d.path);
                    if (ImGui::MenuItem(ICON_STAR "  Save for quick access", nullptr, saved))
                        ToggleSavedDll(d.path);
                    if (!live && ImGui::MenuItem(ICON_DELETE "  Remove from list")) remove = i;
                }
                else ImGui::TextDisabled("Busy...");
                ImGui::EndPopup();
            }

            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    if (remove >= 0) m_injected.erase(m_injected.begin() + remove);
    ImGui::End();
}

void App::AddWatch(uint64_t address, ValueType type, int length)
{
    WatchEntry e;
    e.expression = m_proc.Symbolize(address);
    e.type = type;
    // `length` is in bytes; the watch stores characters for UTF-16 strings.
    e.length = type == ValueType::WString ? std::max(1, length / 2) : length;
    if (type == ValueType::ByteArray && length == 32) e.length = 8;
    m_watches.push_back(std::move(e));
}

void App::AddWatchExpr(const std::string& expression, const std::string& description, ValueType type, int length,
                       bool hex)
{
    WatchEntry e;
    e.expression = expression;
    if (!description.empty()) e.description = description;
    e.type = type;
    e.length = length; // same units as the address list (characters for UTF-16 strings)
    e.hex = hex;
    m_watches.push_back(std::move(e));
}

void App::UpdateWatches()
{
    if (!m_proc.IsOpen()) return;
    TableFreeze();
    for (auto& w : m_watches)
    {
        w.resolved = EvaluateAddress(m_proc, w.expression, w.address, &w.error);
        if (w.resolved) w.error.clear();
        if (w.frozen && w.resolved && !w.frozenBytes.empty())
            m_proc.Write(w.address, w.frozenBytes.data(), w.frozenBytes.size());
    }
}

static size_t WatchSize(const WatchEntry& w)
{
    size_t s = ValueTypeSize(w.type);
    if (s) return s;
    int len = std::clamp(w.length, 1, 4096);
    return w.type == ValueType::WString ? (size_t)len * 2 : (size_t)len;
}

// Freeze / unfreeze an entry at its current value (strings freeze up to their terminator).
bool App::SetWatchFrozen(WatchEntry& w, bool on)
{
    std::vector<uint8_t> buf(WatchSize(w));
    if (!on || !w.resolved || !m_proc.ReadExact(w.address, buf.data(), buf.size())) { w.frozen = false; return !on; }
    w.frozen = true;
    w.frozenBytes = buf;
    if (w.type == ValueType::String)
    {
        auto z = std::find(w.frozenBytes.begin(), w.frozenBytes.end(), 0);
        if (z != w.frozenBytes.end()) w.frozenBytes.erase(z + 1, w.frozenBytes.end());
    }
    return true;
}

// Writes `text` (parsed as the entry's type) to the entry; a frozen entry stays frozen at the new value.
bool App::WriteWatch(WatchEntry& w, const std::string& text)
{
    ParsedValue v = ParseValue(w.type, text, w.hex);
    if (!v.ok) return false;
    if (w.type == ValueType::String || w.type == ValueType::WString)
    {
        v.bytes.push_back(0);
        if (w.type == ValueType::WString) v.bytes.push_back(0);
    }
    if (!w.resolved || !m_proc.Write(w.address, v.bytes.data(), v.bytes.size())) return false;
    if (w.frozen) w.frozenBytes = v.bytes;
    return true;
}

void App::Background()
{
    PollHotkeys();
    SampleGraphs(); // drawn or not, so the graph has no gaps while x90 is minimized
    // Frame() keeps frozen values written; while nothing is drawn (minimized, or covered by a
    // fullscreen game) do it here, so a freeze holds while you play.
    const uint64_t now = GetTickCount64();
    if (now - m_lastFrameTick > 20 && now - m_lastBackgroundWatch >= 15)
    {
        m_lastBackgroundWatch = now;
        UpdateWatches();
    }
}

void App::Frame()
{
    m_lastFrameTick = GetTickCount64();
    if (m_proc.IsOpen() && !m_proc.IsAlive())
    {
        // A running scan must finish (cancelled) before we can detach.
        if (m_scanner.Busy()) m_scanner.Cancel();
        else
        {
            Log("Target process exited");
            const std::string name = m_proc.Name();
            const DWORD oldPid = m_proc.Pid();
            Detach();
            Glass::Toast(ICON_INFO, name + " closed", m_autoReattach ? "x90 attaches again when it restarts" : "Your address list is kept", kColChanged);
            if (m_autoReattach)
            {
                m_reattachName = name;
                m_reattachSeenPid = 0;
                m_reattachOldPid = oldPid;
                Log("Waiting for " + name + " to start again (Settings: re-attach)");
            }
        }
    }

    if (!m_startupReattach)
    {
        // Settings are loaded by now: with re-attach on, pick up the game x90 was last attached to,
        // whether it's already running or starts later.
        m_startupReattach = true;
        if (m_recentProcs.empty() && !m_lastProcName.empty()) m_recentProcs.push_back(m_lastProcName);
        if (m_startOnLaunch && !m_proc.IsOpen()) ShowStart();
        if (m_autoReattach && !m_lastProcName.empty() && !m_proc.IsOpen())
        {
            m_reattachName = m_lastProcName;
            m_reattachPoll = 0;
            Log("Waiting for " + m_lastProcName + " (Settings: re-attach)");
        }
    }
    PollReattach();
    CheckSettingsChanged();
    Glass::SetAccent(m_accent);
    Glass::SetIconColors(m_iconColors);
    Glass::SetUserZoom(m_uiZoom / 100.f);
    Glass::SetSmoothScroll(m_smoothScroll);
    Glass::SetMotion(m_motion);

    bool wasBusy = m_scanner.Busy();
    m_scanner.Update();
    if (!m_scanner.Busy())
    {
        // How many were left after each scan. Undo and New Scan shorten it again.
        const ScanState& s = m_scanner.State();
        const size_t n = m_scanner.HasResults() ? (size_t)s.scanNumber : 0;
        m_scanCounts.resize(n);
        if (n) m_scanCounts[n - 1] = s.Count();
    }
    if (wasBusy && !m_scanner.Busy())
    {
        if (!m_scanner.LastError().empty()) Log(m_scanner.LastError());
        else
            Log("Scan #" + std::to_string(m_scanner.State().scanNumber) + ": " +
                std::to_string(m_scanner.State().Count()) + " results in " +
                std::to_string((int)m_scanner.LastDurationMs()) + " ms");
    }

    if (m_ptrScan.Update()) // a scan or rescan just finished and its results are in
    {
        if (!m_ptrScan.LastError().empty()) m_ptrStatus = m_ptrScan.LastError();
        else if (m_ptrScan.LastWasMap()) m_ptrStatus = m_ptrScan.LastNote();
        else if (m_ptrScan.LastWasRescan())
            m_ptrStatus = PtrCount((double)m_ptrScan.Results().size()) + " of " + PtrCount((double)m_ptrScan.RescanBefore()) +
                          " paths " + m_ptrRescanWhat;
        else m_ptrStatus = PointerScanSummary();
        Log("Pointer scan: " + m_ptrStatus);
    }

    bool aobWasBusy = m_aob.Busy();
    m_aob.Update();
    if (aobWasBusy && !m_aob.Busy())
    {
        m_aobSel.Clear();
        Log("AOB scan: " + std::to_string(m_aob.Results().size()) + (m_aob.Truncated() ? "+" : "") + " matches for " +
            m_aob.Pattern().ToIda() + " in " + std::to_string((int)m_aob.LastDurationMs()) + " ms");
    }

    UpdateWatches();

    ImGuiIO& io = ImGui::GetIO();
    if (io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_O, false)) m_openPicker = true;
    if (io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_Comma, false)) m_showSettings = !m_showSettings;

    Glass::DrawBackdrop();
    // Each window is drawn at the DPI of the monitor it's on (see Glass::PrepareWindow).
    Glass::PrepareWindow("##MainMenuBar");
    DrawMenuBar();
    Glass::PrepareWindow("##statusbar");
    DrawStatusBar();
    Glass::PrepareMain();
    if (m_start && (m_proc.IsOpen() || OpenPanelBits() != m_startPanels)) m_start = false; // attached, or a panel was opened
    const bool start = m_start;
    const ImGuiID dock = start ? Glass::DockSpace([this] { DrawStart(); }) : Glass::DockSpace();
    if (!m_layoutInit)
    {
        m_layoutInit = true;
        ImGuiDockNode* node = ImGui::DockBuilderGetNode(dock);
        // An .ini from before the window IDs changed has no entry for them: rebuild the layout.
        bool knownIds = ImGui::FindWindowSettingsByID(ImHashStr(kWinScanner)) != nullptr;
        if (m_forceLayout || !node || !node->IsSplitNode() || !knownIds) SetupDefaultLayout(dock);
        m_forceLayout = false;
    }

    if (!start)
    {
        if (m_showScanner) DrawScanner();
        if (m_showResults) DrawResults();
        if (m_showHex) m_hex.Draw(kWinHex, &m_showHex, m_proc);
        if (m_showWatch) DrawAddressList();
        if (m_showRegions) DrawRegions();
        if (m_showModules) DrawModules();
        if (m_showLog) DrawLog();
    }
    // Startup: the bottom dock opens on the Address List, not the Log. ImGui selects the last tab when it
    // builds the tab bar, and that is the Log; a tab picked last session other than the Log is kept.
    if (m_startTabFrames > 0 && !start)
    {
        m_startTabFrames--;
        ImGuiWindow* log = ImGui::FindWindowByName(kWinLog);
        ImGuiWindow* list = ImGui::FindWindowByName(kWinWatch);
        if (log && list && m_showWatch && log->DockNode && log->DockNode == list->DockNode && log->DockNode->TabBar &&
            log->DockNode->TabBar->SelectedTabId == log->TabId)
        {
            log->DockNode->TabBar->NextSelectedTabId = list->TabId;
            log->DockNode->SelectedTabId = list->TabId;
            // A focused Log would take its tab straight back.
            if (GImGui->NavWindow && GImGui->NavWindow->RootWindow == log) ImGui::FocusWindow(list);
        }
    }
    if (m_showAbout) DrawAbout();
    if (m_showDecompile) DrawDecompile();
    if (m_showCalc) DrawCalculator();
    PollDocs(); // before anything reads OpcodeReference() / HookDocs() this frame
    if (m_showOpcodes) DrawOpcodes();
    DrawHeaderPeek();
    UpdateGeneratedHeaders();
    if (m_showHookGuide) DrawHookGuide();
    CppPollAll();
    if (m_showCppHook) DrawCppHooks();
    if (m_showCppHook && m_cppOutputOut) DrawCppOutputWindow();
    if (m_showScriptGui) DrawScriptGui();
    if (m_showStructs) DrawStructures();
    if (m_showGraph) DrawGraph();
    if (m_showSpeed) DrawSpeedhack();
    TickOverlay();
    if (m_showOverlay) DrawOverlay();
    TickPackets();
    if (m_showPackets) DrawPackets();
    if (m_showUnity) DrawUnity();
    if (m_showStrings) DrawStrings();
    if (m_showCodeFilter) DrawCodeFilter();
    if (m_showHotkeys) DrawHotkeys();
    TablePoll();
    if (m_showTable) DrawTable();
    DrawScriptEditors();
    DrawQuitPrompt();
    if (m_showPtrScan) DrawPointerScan();
    if (m_showAob) DrawAobScan();
    DrawTraceWindows();
    DrawBreakpoints();
    if (m_showSymbols) DrawSymbols();
    if (!m_showInjected) DrainInjectResults();
    if (m_showInjected) DrawInjected();
    if (m_showSettings) DrawSettings();
    Glass::PrepareMain(); // the modals open over the main window
    DrawProcessPicker();
    DrawEditValuePopup();
    if (!start && m_startOpened) // the panels coming up took the focus
    {
        ImGui::SetWindowFocus(m_startOpened);
        m_startOpened = nullptr;
    }
    if (start) // a tool window that lives in the dock was opened: it needs the panels' layout back
        for (ImGuiWindow* w : GImGui->Windows)
            if (w->Active && w->DockIsActive && w->DockNode && ImGui::DockNodeGetRootNode(w->DockNode)->IsDockSpace()) m_start = false;
    Glass::DecorateWindows();
    Glass::DrawToasts();
}

void LiveValue::Update(uint64_t readKey, const void* bytes, size_t size)
{
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < size; i++) h = (h ^ ((const uint8_t*)bytes)[i]) * 1099511628211ull;
    const double now = ImGui::GetTime();
    const int f = ImGui::GetFrameCount();
    if (readKey != key || frame < f - 1) changed = woke = -1e9; // another address or type, or off screen for a while: not a change
    else if (h != hash)
    {
        if (now - changed > 1.5) woke = now;
        changed = now;
    }
    key = readKey, hash = h, frame = f;
}

// Marks a value that is changing, in the current table cell: a small dot at its right edge while it keeps
// changing. One that had been still also lights up the cell for a moment.
static void DrawLive(const LiveValue& v)
{
    const double now = ImGui::GetTime();
    const float dot = 1.f - (float)ImClamp((now - v.changed - 0.3) / 0.6, 0.0, 1.0), wash = 1.f - (float)ImMin(1.0, (now - v.woke) / 0.8);
    const ImVec4& c = Glass::kAccent;
    if (wash > 0.f) ImGui::TableSetBgColor(ImGuiTableBgTarget_CellBg, ImGui::GetColorU32(ImVec4(c.x, c.y, c.z, 0.26f * wash * wash)));
    if (dot <= 0.f) return;
    const ImRect cell = ImGui::TableGetCellBgRect(GImGui->CurrentTable, ImGui::TableGetColumnIndex());
    const float mid = ImGui::GetCursorScreenPos().y + ImGui::GetTextLineHeight() * 0.5f;
    ImGui::GetWindowDrawList()->AddCircleFilled(ImVec2(cell.Max.x - Px(9), mid), Px(2.5f), ImGui::GetColorU32(ImVec4(c.x, c.y, c.z, 0.9f * dot)));
}

void App::SetupDefaultLayout(unsigned int id)
{
    ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::DockBuilderRemoveNode(id);
    ImGui::DockBuilderAddNode(id, ImGuiDockNodeFlags_DockSpace);
    ImGui::DockBuilderSetNodeSize(id, vp->WorkSize);

    ImGuiID left, right, leftTop, leftBottom, center, bottom;
    ImGui::DockBuilderSplitNode(id, ImGuiDir_Left, 0.33f, &left, &right);
    ImGui::DockBuilderSplitNode(left, ImGuiDir_Up, 0.36f, &leftTop, &leftBottom);
    ImGui::DockBuilderSplitNode(right, ImGuiDir_Down, 0.38f, &bottom, &center);

    ImGui::DockBuilderDockWindow(kWinScanner, leftTop);
    ImGui::DockBuilderDockWindow(kWinResults, leftBottom);
    ImGui::DockBuilderDockWindow(kWinHex, center);
    ImGui::DockBuilderDockWindow(kWinWatch, bottom);
    ImGui::DockBuilderDockWindow(kWinRegions, bottom);
    ImGui::DockBuilderDockWindow(kWinModules, bottom);
    ImGui::DockBuilderDockWindow(kWinLog, bottom);
    ImGui::DockBuilderDockWindow(kWinDebugger, bottom);
    ImGui::DockBuilderFinish(id);
}

// ---------------------------------------------------------------------------

void App::DrawMenuBar()
{
    // A taller bar: it doubles as the window's title bar (see Glass::Caption and WM_NCHITTEST).
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding,
                        ImVec2(ImGui::GetStyle().FramePadding.x, (Px(38) - ImGui::GetFontSize()) * 0.5f));
    ImGui::SetNextWindowBgAlpha(0.f); // straight on the backdrop, without an edge line
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0, 0, 0, 0));
    bool barOpen = ImGui::BeginMainMenuBar();
    ImGui::PopStyleColor();
    ImGui::PopStyleVar();
    if (!barOpen) return;

    ImGuiContext& g = *GImGui;
    Glass::Caption& cap = Glass::GetCaption();
    cap.solid.clear();
    const ImVec2 barMin = ImGui::GetWindowPos();
    const ImVec2 barMax(barMin.x + ImGui::GetWindowWidth(), barMin.y + ImGui::GetWindowHeight());
    cap.barMin = barMin;
    cap.barMax = barMax;
    cap.blocked = ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopupId) ||
                  (g.HoveredWindow && g.HoveredWindow != ImGui::GetCurrentWindow());
    ImDrawList* bar = ImGui::GetWindowDrawList();

    // Brand mark, matching the app icon.
    const float logo = IM_ROUND(Px(23));
    Glass::AsmLogo(bar, ImVec2(IM_ROUND(barMin.x + Px(12)), IM_ROUND(barMin.y + (barMax.y - barMin.y - logo) * 0.5f)), logo, m_mono);
    ImGui::SetCursorPosX(Px(12) + logo + Px(8));
    const float menusX0 = ImGui::GetCursorScreenPos().x;

    if (ImGui::BeginMenu("File"))
    {
        if (ImGui::MenuItem("Open table...")) TableRequestOpen();
        if (ImGui::MenuItem("Save table")) { OpenWindow(m_showTable, kWinTable); TableSave(false); }
        if (ImGui::MenuItem("Save table as...")) { OpenWindow(m_showTable, kWinTable); TableSave(true); }
        if (ImGui::MenuItem("Add address list to table", nullptr, false, !m_watches.empty())) TableAddWatches(false);
        ImGui::Separator();
        DrawSettingsMenu();
        ImGui::Separator();
        if (ImGui::MenuItem("Exit", "Alt+F4")) RequestQuit();
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Process"))
    {
        const bool open = m_proc.IsOpen();
        if (ImGui::MenuItem("Attach to process...", "Ctrl+O")) m_openPicker = true;
        if (ImGui::MenuItem("Detach", nullptr, false, open && !m_scanner.Busy())) Detach();
        if (!m_reattachName.empty() && ImGui::MenuItem(("Stop waiting for " + m_reattachName).c_str()))
            m_reattachName.clear();
        ImGui::Separator();
        if (m_proc.IsSuspended())
        {
            if (ImGui::MenuItem("Resume process", nullptr, false, open)) { m_proc.Resume(); Log("Process resumed"); }
        }
        else if (ImGui::MenuItem("Suspend process", nullptr, false, open))
        {
            if (m_proc.Suspend()) Log("Process suspended");
            else Log("Suspend failed");
        }
        if (ImGui::MenuItem("Refresh modules and regions", nullptr, false, open))
        {
            m_proc.RefreshModules();
            m_regionsRefreshed = -100;
            Log("Modules refreshed: " + std::to_string(m_proc.Modules().size()));
        }
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("View"))
    {
        ImGui::MenuItem(kWinScanner, nullptr, &m_showScanner);
        ImGui::MenuItem(kWinResults, nullptr, &m_showResults);
        ImGui::MenuItem(kWinHex, nullptr, &m_showHex);
        ImGui::MenuItem(kWinWatch, nullptr, &m_showWatch);
        ImGui::MenuItem(kWinRegions, nullptr, &m_showRegions);
        ImGui::MenuItem(kWinModules, nullptr, &m_showModules);
        ImGui::MenuItem(kWinLog, nullptr, &m_showLog);
        ImGui::MenuItem(kWinDecompile, nullptr, &m_showDecompile);
        ImGui::Separator();
        if (ImGui::MenuItem("Start screen", nullptr, m_start, !m_proc.IsOpen()))
        {
            if (m_start) m_start = false;
            else ShowStart();
        }
        if (ImGui::MenuItem("Reset layout"))
        {
            m_showScanner = m_showResults = m_showHex = m_showWatch = m_showRegions = m_showModules = m_showLog = true;
            m_layoutInit = false;
            m_forceLayout = true;
            m_start = false;
        }
        ImGui::EndMenu();
    }
    // Every tool window lives in Search, Tools or Help, once (View only toggles the docked panes).
    auto tool = [&](bool& show, const char* win) { if (ImGui::MenuItem(win)) OpenWindow(show, win); };
    if (ImGui::BeginMenu("Search"))
    {
        tool(m_showPtrScan, kWinPtrScan);
        tool(m_showAob, kWinAob);
        if (ImGui::MenuItem(kWinStrings)) OpenStrings("");
        tool(m_showCodeFilter, kWinCodeFilter);
        if (ImGui::MenuItem(kWinSymbols)) OpenSymbols();
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Tools"))
    {
        ImGui::SeparatorText("Scripting");
        tool(m_showCppHook, kWinCppHook);
        tool(m_showScriptGui, kWinScriptGui);
        if (ImGui::MenuItem(ICON_PACKAGE "  x90 master (projects)")) OpenMaster();
        ImGui::SetItemTooltip("An IDE for scripts too big for one tab: a folder of .cpp and .h files built\n"
                              "into one DLL (HOOKs, menu and all) that loads with any injector.");
        ImGui::SeparatorText("Game data");
        tool(m_showStructs, kWinStruct);
        tool(m_showUnity, kWinUnity);
        ImGui::SeparatorText("Values");
        tool(m_showTable, kWinTable);
        tool(m_showGraph, kWinGraph);
        tool(m_showHotkeys, kWinHotkeys);
        ImGui::SeparatorText("Game");
        tool(m_showSpeed, kWinSpeed);
        tool(m_showOverlay, kWinOverlay);
        tool(m_showPackets, kWinPackets);
        DrawInjectMenu();
        ImGui::Separator();
        tool(m_showBreak, kWinBreak);
        tool(m_showCalc, kWinCalc);
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Help"))
    {
        ImGui::MenuItem(ICON_INFO "  Expressions & shortcuts", nullptr, &m_showAbout);
        ImGui::Separator();
        tool(m_showHookGuide, kWinHookGuide);
        tool(m_showOpcodes, kWinOpcodes);
        ImGui::EndMenu();
    }
    const float menusX1 = ImGui::GetItemRectMax().x;
    cap.solid.push_back(ImVec4(menusX0, barMin.y, menusX1, barMax.y));

    // Window buttons, flush right like the system ones. Maximize is answered by the window
    // procedure (HTMAXBUTTON) so Windows 11 can show snap layouts; the UI only draws it.
    HWND hwnd = (HWND)m_hwnd;
    const float capW = Px(46);
    const float capX = barMax.x - capW * 3;
    auto captionButton = [&](int i, const char* icon, const char* id, bool danger) {
        ImVec2 b0(capX + capW * i, barMin.y), b1(b0.x + capW, barMax.y);
        bool pressed = false, hovered, held = false;
        if (id)
        {
            ImGui::SetCursorScreenPos(b0);
            pressed = ImGui::InvisibleButton(id, ImVec2(capW, b1.y - b0.y));
            hovered = ImGui::IsItemHovered();
            held = ImGui::IsItemActive();
            cap.solid.push_back(ImVec4(b0.x, b0.y, b1.x, b1.y));
        }
        else
        {
            hovered = !cap.blocked && ImGui::IsMouseHoveringRect(b0, b1, false);
            cap.maxMin = b0;
            cap.maxMax = b1;
        }
        if (hovered)
            bar->AddRectFilled(b0, b1, danger ? IM_COL32(196, 43, 28, held ? 190 : 230) : IM_COL32(255, 255, 255, held ? 14 : 24));
        ImVec2 ts = ImGui::CalcTextSize(icon);
        bar->AddText(ImVec2(b0.x + (capW - ts.x) * 0.5f, b0.y + (b1.y - b0.y - ts.y) * 0.5f),
                     ImGui::GetColorU32(ImGuiCol_Text, hovered ? 1.f : 0.8f), icon);
        return pressed;
    };
    if (captionButton(0, ICON_WIN_MIN, "##capmin", false)) ShowWindow(hwnd, SW_MINIMIZE);
    captionButton(1, IsZoomed(hwnd) ? ICON_WIN_RESTORE : ICON_WIN_MAX, nullptr, false);
    if (captionButton(2, ICON_WIN_CLOSE, "##capclose", true)) RequestQuit();

    // The process being worked on, centred like an address bar: click it to choose another.
    const bool open = m_proc.IsOpen();
    const float x0Min = menusX1 + Px(14), x1Max = capX - Px(14);
    const float boxW = ImMin(Px(380), x1Max - x0Min);
    if (boxW > Px(80))
    {
        const float boxH = IM_ROUND(Px(26));
        const ImVec2 b0(IM_ROUND(ImClamp((barMin.x + barMax.x - boxW) * 0.5f, x0Min, x1Max - boxW)),
                        IM_ROUND((barMin.y + barMax.y - boxH) * 0.5f));
        const ImVec2 b1(b0.x + boxW, b0.y + boxH);
        ImGui::SetCursorScreenPos(b0);
        if (ImGui::InvisibleButton("##process", ImVec2(boxW, boxH))) m_openPicker = true;
        const bool over = ImGui::IsItemHovered();
        ImGui::SetItemTooltip("Click to choose a process (Ctrl+O)");
        cap.solid.push_back(ImVec4(b0.x, b0.y, b1.x, b1.y));

        const float rounding = Px(7), ty = b0.y + (boxH - ImGui::GetTextLineHeight()) * 0.5f, midY = (b0.y + b1.y) * 0.5f;
        const ImU32 dim = ImGui::GetColorU32(ImGuiCol_TextDisabled);
        // Not attached is the one thing to fix first: the box is outlined in the accent colour.
        bar->AddRectFilled(b0, b1, ImGui::GetColorU32(over ? ImVec4(1, 1, 1, 0.095f) : ImVec4(1, 1, 1, 0.055f)), rounding);
        const ImVec4 edge = open && !over ? ImVec4(1, 1, 1, 0.09f) : ImVec4(Glass::kAccent.x, Glass::kAccent.y, Glass::kAccent.z, over ? 0.75f : 0.42f);
        bar->AddRect(b0, b1, ImGui::GetColorU32(edge), rounding);
        if (open)
        {
            // Status light, the exe's icon and name; what kind of process on the right.
            const ImVec2 dot(b0.x + Px(14), midY);
            const float pulse = 0.5f + 0.5f * sinf((float)ImGui::GetTime() * 2.4f);
            const ImVec4 light = m_proc.IsSuspended() ? kColChanged : kColOk;
            Glass::Glow(bar, dot, Px(8 + 3 * pulse), ImVec4(light.x, light.y, light.z, 0.30f + 0.25f * pulse));
            bar->AddCircleFilled(dot, Px(3.5f), ImGui::ColorConvertFloat4ToU32(light));
            float x = b0.x + Px(28);
            if (const ImTextureID icon = m_proc.Modules().empty() ? (ImTextureID)0 : ProcIcon(m_proc.Modules()[0].path))
            {
                const float s = IM_ROUND(Px(16)), iy = IM_ROUND(midY - s * 0.5f);
                bar->AddImage(icon, ImVec2(x, iy), ImVec2(x + s, iy + s));
                x += s + Px(8);
            }
            char info[48];
            snprintf(info, sizeof(info), "%s%s  PID %lu", m_proc.IsSuspended() ? "paused  " : "", m_proc.Is64() ? "x64" : "x86", m_proc.Pid());
            const float infoW = ImGui::CalcTextSize(info).x, infoX = b1.x - Px(28) - infoW;
            ImFont* bold = Glass::GetFonts().bold ? Glass::GetFonts().bold : ImGui::GetFont();
            const float nameW = bold->CalcTextSizeA(ImGui::GetFontSize(), FLT_MAX, 0.f, m_proc.Name().c_str()).x;
            const bool showInfo = x + nameW + Px(12) < infoX;
            const ImVec4 clip(x, b0.y, showInfo ? infoX - Px(6) : b1.x - Px(28), b1.y);
            bar->AddText(bold, ImGui::GetFontSize(), ImVec2(x, ty), ImGui::GetColorU32(ImGuiCol_Text), m_proc.Name().c_str(), nullptr, 0.f, &clip);
            if (showInfo) bar->AddText(ImVec2(infoX, ty), dim, info);
        }
        else
        {
            const char* text = m_reattachName.empty() ? ICON_LINK "  Attach to a process" : ICON_REFRESH "  Waiting for the game";
            bar->AddText(ImVec2(b0.x + Px(12), ty), ImGui::GetColorU32(ImGuiCol_Text), text);
            const char* key = "Ctrl+O";
            const float keyX = b1.x - Px(28) - ImGui::CalcTextSize(key).x;
            if (b0.x + Px(12) + ImGui::CalcTextSize(text).x + Px(12) < keyX) bar->AddText(ImVec2(keyX, ty), dim, key);
        }
        const ImVec2 cs = ImGui::CalcTextSize(ICON_CHEVRON_DOWN);
        const float chevron = ImGui::GetFontSize() * 0.75f; // the glyph is large for its line
        bar->AddText(ImGui::GetFont(), chevron, ImVec2(b1.x - Px(10) - cs.x * 0.75f, midY - cs.y * 0.375f), dim, ICON_CHEVRON_DOWN);
        if (m_scanner.Busy())
        {
            // A running scan's progress along the bottom edge.
            const float x0 = b0.x + rounding, x1 = b1.x - rounding;
            bar->AddRectFilled(ImVec2(x0, b1.y - Px(2)), ImVec2(x0 + (x1 - x0) * m_scanner.Progress(), b1.y), ImGui::GetColorU32(Glass::kAccent), Px(1));
        }
    }
    ImGui::EndMainMenuBar();
}

void App::DrawStatusBar()
{
    ImGuiWindowFlags flags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_MenuBar;
    float h = ImGui::GetFrameHeight();
    ImGui::SetNextWindowBgAlpha(0.f); // straight on the backdrop, without an edge line
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0, 0, 0, 0));
    const bool barOpen = ImGui::BeginViewportSideBar("##statusbar", ImGui::GetMainViewport(), ImGuiDir_Down, h, flags);
    ImGui::PopStyleColor();
    if (barOpen)
    {
        if (ImGui::BeginMenuBar())
        {
            ImDrawList* dl = ImGui::GetWindowDrawList();
            const ImVec2 wp = ImGui::GetWindowPos();
            const float midY = wp.y + ImGui::GetWindowHeight() * 0.5f;

            // Connection light, then process facts.
            ImVec4 dotCol = m_proc.IsOpen() ? kColOk : ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled);
            ImVec2 dot(ImGui::GetCursorScreenPos().x + Px(5), midY);
            if (m_proc.IsOpen()) Glass::Glow(dl, dot, Px(9), ImVec4(dotCol.x, dotCol.y, dotCol.z, 0.35f));
            dl->AddCircleFilled(dot, Px(3.5f), ImGui::ColorConvertFloat4ToU32(dotCol));
            ImGui::SetCursorPosX(ImGui::GetCursorPosX() + Px(16));
            if (m_proc.IsOpen())
            {
                ImGui::TextUnformatted(m_proc.Name().c_str());
                ImGui::TextDisabled("PID %lu", m_proc.Pid());
                ImGui::TextDisabled(ICON_CHIP " %s", m_proc.Is64() ? "x64" : "x86");
                if (m_proc.IsSuspended()) ImGui::TextColored(kColChanged, ICON_PAUSE " Suspended");
            }
            else ImGui::TextDisabled("Not attached");

            // Scan state: a slim progress track while scanning.
            if (m_scanner.Busy())
            {
                ImGui::Separator();
                ImGui::TextColored(kColAccent, ICON_SEARCH " Scanning");
                ImVec2 t0(ImGui::GetCursorScreenPos().x, midY - Px(2)), t1(t0.x + Px(120), midY + Px(2));
                dl->AddRectFilled(t0, t1, IM_COL32(255, 255, 255, 22), Px(2));
                dl->AddRectFilled(t0, ImVec2(t0.x + (t1.x - t0.x) * m_scanner.Progress(), t1.y),
                                  ImGui::GetColorU32(Glass::kAccent), Px(2));
                ImGui::Dummy(ImVec2(Px(120), 0));
                ImGui::TextDisabled("%.0f%%", m_scanner.Progress() * 100.f);
            }
            else if (m_scanner.HasResults())
            {
                ImGui::Separator();
                ImGui::TextDisabled(ICON_LIST " Scan #%llu: %zu results", (unsigned long long)m_scanner.State().scanNumber,
                                    m_scanner.State().Count());
            }

            // Right side: privilege and x90's own memory use (what Task Manager shows), refreshed twice a second.
            // PROCESS_MEMORY_COUNTERS_EX2's layout; Windows 10 21H2+ fills PrivateWorkingSetSize, older
            // versions reject the size and we fall back to the plain working set.
            struct MemCounters
            {
                DWORD cb;
                DWORD PageFaultCount;
                SIZE_T PeakWorkingSetSize, WorkingSetSize, QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage,
                    QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage, PagefileUsage, PeakPagefileUsage, PrivateUsage,
                    PrivateWorkingSetSize;
                ULONG64 SharedCommitUsage;
            };
            static double memAt = -1;
            static MemCounters pmc{};
            static size_t privateWs = 0;
            if (ImGui::GetTime() - memAt > 0.5)
            {
                memAt = ImGui::GetTime();
                pmc = {};
                if (GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS*)&pmc, sizeof(pmc)))
                    privateWs = pmc.PrivateWorkingSetSize;
                else
                {
                    GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS*)&pmc, sizeof(PROCESS_MEMORY_COUNTERS_EX));
                    privateWs = 0;
                }
            }
            char mem[48];
            snprintf(mem, sizeof(mem), ICON_CHIP " %s", HumanSize(privateWs ? privateWs : pmc.WorkingSetSize).c_str());
            const char* priv = m_elevated ? ICON_SHIELD_FILL " Administrator" : ICON_SHIELD " Not elevated";
            const ImGuiStyle& st = ImGui::GetStyle();
            float rightW = ImGui::CalcTextSize(priv).x + ImGui::CalcTextSize(mem).x + st.ItemSpacing.x * 4 + Px(8);
            ImGui::SetCursorPosX(std::max(ImGui::GetCursorPosX(), ImGui::GetWindowWidth() - rightW));
            if (m_elevated) ImGui::TextColored(kColOk, "%s", priv);
            else ImGui::TextDisabled("%s", priv);
            ImGui::Separator();
            ImGui::TextDisabled("%s", mem);
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("x90's memory use\nPrivate working set: %s (Task Manager's Memory column)\n"
                                  "Working set: %s\nCommitted: %s",
                                  HumanSize(privateWs).c_str(), HumanSize(pmc.WorkingSetSize).c_str(),
                                  HumanSize(pmc.PrivateUsage).c_str());
            ImGui::EndMenuBar();
        }
    }
    ImGui::End();
}

// ---------------------------------------------------------------------------

// An exe's icon as a size x size texture (0 if it has none).
static ImTextureID LoadExeIcon(const std::string& path, int size)
{
    HICON icon = nullptr; // the one drawn for this size, where the exe has several
    const std::wstring file = Utf8ToWide(path.c_str());
    if (file.size() >= MAX_PATH || PrivateExtractIconsW(file.c_str(), 0, size, size, &icon, nullptr, 1, 0) != 1 || !icon) return 0;
    BITMAPINFO bi{};
    bi.bmiHeader = { sizeof(BITMAPINFOHEADER), size, -size, 1, 32, BI_RGB };
    void* bits = nullptr;
    HDC dc = CreateCompatibleDC(nullptr);
    HBITMAP bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
    ImTextureID tex = 0;
    if (bmp && bits)
    {
        HGDIOBJ old = SelectObject(dc, bmp);
        memset(bits, 0, (size_t)size * size * 4);
        DrawIconEx(dc, 0, 0, icon, size, size, 0, nullptr, DI_NORMAL);
        GdiFlush();
        // DrawIconEx leaves premultiplied BGRA; ImGui wants straight RGBA. Icons without an alpha
        // channel (old 24-bit ones) come out with alpha 0 everywhere: those are opaque where drawn.
        uint8_t* px = (uint8_t*)bits;
        const size_t n = (size_t)size * size;
        bool anyAlpha = false;
        for (size_t i = 0; i < n && !anyAlpha; i++) anyAlpha = px[i * 4 + 3] != 0;
        std::vector<uint8_t> rgba(n * 4);
        for (size_t i = 0; i < n; i++)
        {
            uint8_t b = px[i * 4], g = px[i * 4 + 1], r = px[i * 4 + 2], a = px[i * 4 + 3];
            if (!anyAlpha) a = (r | g | b) ? 255 : 0;
            else if (a && a < 255)
            {
                r = (uint8_t)std::min(255, r * 255 / a);
                g = (uint8_t)std::min(255, g * 255 / a);
                b = (uint8_t)std::min(255, b * 255 / a);
            }
            rgba[i * 4] = r, rgba[i * 4 + 1] = g, rgba[i * 4 + 2] = b, rgba[i * 4 + 3] = a;
        }
        tex = MakeTextureRGBA(rgba.data(), size, size);
        SelectObject(dc, old);
    }
    if (bmp) DeleteObject(bmp);
    DeleteDC(dc);
    DestroyIcon(icon);
    return tex;
}

// 32 pixels: scaled down where it is drawn, and enough for a 20-unit icon on a 175% monitor. Large: 48, for a 30-unit one.
ImTextureID App::ProcIcon(const std::string& path, bool large)
{
    if (path.empty()) return 0;
    const std::string key = large ? path + "|" : path;
    const auto it = m_procIcons.find(key);
    return it != m_procIcons.end() ? it->second : (m_procIcons[key] = LoadExeIcon(path, large ? 48 : 32));
}

void App::DrawProcessPicker()
{
    if (m_openPicker)
    {
        m_openPicker = false;
        m_procList = Process::Enumerate();
        ImGui::OpenPopup(ICON_LINK "  Attach to Process###attach");
    }
    ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowSize(ImVec2(Px(620), Px(560)), ImGuiCond_Appearing);
    ImGui::SetNextWindowPos(vp->GetCenter(), ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    if (!ImGui::BeginPopupModal(ICON_LINK "  Attach to Process###attach", nullptr)) return;

    if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
    const float refreshW = ImGui::CalcTextSize(ICON_REFRESH).x + ImGui::GetStyle().FramePadding.x * 2;
    ImGui::SetNextItemWidth(-(refreshW + ImGui::GetStyle().ItemSpacing.x));
    ImGui::InputTextWithHint("##pfilter", m_procAppsOnly ? ICON_SEARCH "  Name, window title or PID" : ICON_SEARCH "  Name or PID",
                             m_procFilter, sizeof(m_procFilter));
    ImGui::SameLine();
    if (ImGui::Button(ICON_REFRESH "##prefresh", ImVec2(refreshW, 0))) m_procList = Process::Enumerate();
    ImGui::SetItemTooltip("Refresh the list");

    // Applications (processes with a window, like Task Manager's Apps) or every process.
    if (Glass::SegmentedButton("Applications", m_procAppsOnly)) m_procAppsOnly = true;
    ImGui::SameLine(0, Px(2));
    if (Glass::SegmentedButton("All processes", !m_procAppsOnly)) m_procAppsOnly = false;

    DWORD chosen = 0;
    static DWORD selected = 0;
    const float footer = ImGui::GetFrameHeightWithSpacing() + Px(6);
    ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV |
                         ImGuiTableFlags_Sortable | ImGuiTableFlags_Resizable | ImGuiTableFlags_Hideable;
    if (ImGui::BeginTable("##processes", 5, tf, ImVec2(0, -footer)))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch | ImGuiTableColumnFlags_DefaultSort, 1.f);
        ImGui::TableSetupColumn("Window", ImGuiTableColumnFlags_WidthStretch, 1.2f);
        ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_PreferSortDescending, Px(58));
        ImGui::TableSetupColumn("Arch", ImGuiTableColumnFlags_WidthFixed, Px(48));
        ImGui::TableSetupColumn("Threads", ImGuiTableColumnFlags_WidthFixed, Px(64));
        ImGui::TableSetColumnEnabled(4, !m_procAppsOnly);
        ImGui::TableHeadersRow();

        if (ImGuiTableSortSpecs* ss = ImGui::TableGetSortSpecs())
        {
            if (ss->SpecsDirty && ss->SpecsCount > 0)
            {
                auto spec = ss->Specs[0];
                std::sort(m_procList.begin(), m_procList.end(), [&](const ProcessInfo& a, const ProcessInfo& b) {
                    int c = 0;
                    switch (spec.ColumnIndex)
                    {
                    case 0: c = _stricmp(a.name.c_str(), b.name.c_str()); break;
                    case 1: c = _stricmp(a.title.c_str(), b.title.c_str()); break;
                    case 2: c = a.pid < b.pid ? -1 : a.pid > b.pid; break;
                    case 3: c = (int)a.is64 - (int)b.is64; break;
                    case 4: c = a.threads < b.threads ? -1 : a.threads > b.threads; break;
                    }
                    return spec.SortDirection == ImGuiSortDirection_Ascending ? c < 0 : c > 0;
                });
                ss->SpecsDirty = false;
            }
        }

        const float iconSize = IM_ROUND(Px(20)), lineH = ImGui::GetTextLineHeight(), textY = IM_ROUND((iconSize - lineH) * 0.5f);
        int iconsLoaded = 0; // a few new icons a frame, so opening the list never stalls
        // A PID typed in the filter finds that process even without a window (console programs:
        // their window belongs to the console host).
        const bool pidFilter = m_procFilter[0] && strspn(m_procFilter, "0123456789") == strlen(m_procFilter);
        auto cellText = [&](const char* text, bool dim) { // centred on the row's icon
            ImGui::SetCursorPosY(ImGui::GetCursorPosY() + textY);
            if (dim) ImGui::TextDisabled("%s", text);
            else ImGui::TextUnformatted(text);
        };
        for (const auto& p : m_procList)
        {
            if (m_hideInaccessible && !p.accessible) continue;
            if (m_procAppsOnly && p.title.empty() && !pidFilter) continue;
            if (m_procFilter[0] && !Contains(p.name, m_procFilter) && !Contains(p.title, m_procFilter) &&
                std::to_string(p.pid).find(m_procFilter) == std::string::npos)
                continue;
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::PushID((int)p.pid);
            if (!p.accessible) ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
            const ImVec2 rowPos = ImGui::GetCursorPos();
            if (ImGui::Selectable("##row", selected == p.pid, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick,
                                  ImVec2(0, iconSize)))
            {
                selected = p.pid;
                if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) chosen = p.pid;
            }
            // The exe's icon, then its name.
            ImTextureID icon = 0;
            const auto known = m_procIcons.find(p.path);
            if (known != m_procIcons.end()) icon = known->second;
            else if (!p.path.empty() && iconsLoaded < 6 && ImGui::IsItemVisible())
            {
                iconsLoaded++;
                icon = ProcIcon(p.path);
            }
            ImGui::SetCursorPos(ImVec2(rowPos.x + Px(4), rowPos.y));
            if (icon) ImGui::Image(icon, ImVec2(iconSize, iconSize));
            else ImGui::Dummy(ImVec2(iconSize, iconSize));
            ImGui::SameLine();
            ImGui::SetCursorPosY(rowPos.y + textY);
            ImGui::TextUnformatted(p.name.c_str());
            ImGui::TableNextColumn();
            cellText(p.title.c_str(), true);
            if (!p.title.empty() && ImGui::IsItemHovered() && ImGui::CalcTextSize(p.title.c_str()).x > ImGui::GetColumnWidth())
                ImGui::SetTooltip("%s", p.title.c_str());
            ImGui::TableNextColumn();
            cellText(std::to_string(p.pid).c_str(), false);
            ImGui::TableNextColumn();
            cellText(p.accessible ? (p.is64 ? "x64" : "x86") : "-", true);
            ImGui::TableNextColumn();
            cellText(std::to_string(p.threads).c_str(), true);
            if (!p.accessible) ImGui::PopStyleColor();
            ImGui::PopID();
        }
        ImGui::EndTable();
    }

    // Cancel and Attach, flush right.
    ImGui::Dummy(ImVec2(0, 0));
    const float btnW = Px(110);
    ImGui::SetCursorPosX(ImGui::GetContentRegionMax().x - btnW * 2 - ImGui::GetStyle().ItemSpacing.x);
    if (ImGui::Button("Cancel", ImVec2(btnW, 0)) || ImGui::IsKeyPressed(ImGuiKey_Escape)) ImGui::CloseCurrentPopup();
    ImGui::SameLine();
    ImGui::BeginDisabled(selected == 0);
    if (Glass::AccentButton("Attach", ImVec2(btnW, 0)) || (selected && ImGui::IsKeyPressed(ImGuiKey_Enter))) chosen = selected;
    ImGui::EndDisabled();
    if (chosen)
    {
        Attach(chosen);
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndPopup();
}

// ---------------------------------------------------------------------------

void App::DrawScanner()
{
    if (!Glass::BeginPanel(kWinScanner, &m_showScanner)) return;
    bool attached = m_proc.IsOpen();
    bool busy = m_scanner.Busy();
    bool hasResults = m_scanner.HasResults();
    ImGui::BeginDisabled(!attached || busy);

    bool doFirst = false, doNext = false;
    const ImGuiStyle& style = ImGui::GetStyle();
    const float fullW = ImGui::GetContentRegionAvail().x;
    // Two fields side by side, each under its label; one above the other when the panel is narrow.
    const bool wide = fullW > Px(320);
    const float colW = wide ? IM_TRUNC((fullW - style.ItemSpacing.x) * 0.5f) : fullW;
    auto beginField = [&](const char* label) {
        ImGui::BeginGroup();
        ImGui::GetCurrentWindow()->DC.CurrLineTextBaseOffset = 0.f; // level with the field before it on this row
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(style.ItemSpacing.x, Px(3)));
        ImGui::TextDisabled("%s", label);
        ImGui::PopStyleVar();
        ImGui::SetNextItemWidth(colW);
    };
    auto endField = [] { ImGui::EndGroup(); };

    // Value type
    // Byte patterns are scanned in Search > AOB Scan (wildcards, | offsets, module ranges), not here.
    if (m_opts.type == ValueType::ByteArray && !hasResults) m_opts.type = ValueType::Int32;
    beginField("Value type");
    ImGui::BeginDisabled(hasResults);
    if (ImGui::BeginCombo("##vtype", m_opts.allTypes ? "All (number types)" : ValueTypeName(m_opts.type)))
    {
        // Every number type at once, for when you don't know how the game stores it.
        if (ImGui::Selectable("All (number types)", m_opts.allTypes))
        {
            m_opts.allTypes = true;
            if (!IsNumeric(m_opts.type)) m_opts.type = ValueType::Int32; // keeps the scan-type list to numbers
            m_opts.alignment = 4;
            m_opts.hexInput = false;
            if (!CompareAllowed(m_opts.compare, m_opts.type, true)) m_opts.compare = ScanCompare::Exact;
        }
        ImGui::SetItemTooltip("Byte, 2, 4 and 8 byte integers, Float and Double in one scan.\n"
                              "Each result keeps the type it was found as.");
        ImGui::Separator();
        for (int t = 0; t < (int)ValueType::Count; t++)
        {
            if ((ValueType)t == ValueType::ByteArray || !IsTypeListed((ValueType)t)) continue;
            if (ImGui::Selectable(ValueTypeName((ValueType)t), !m_opts.allTypes && (int)m_opts.type == t))
            {
                m_opts.allTypes = false;
                m_opts.type = (ValueType)t;
                size_t s = ValueTypeSize(m_opts.type);
                m_opts.alignment = s ? (int)std::min<size_t>(s, 4) : 1;
                if (!CompareAllowed(m_opts.compare, m_opts.type, true)) m_opts.compare = ScanCompare::Exact;
            }
        }
        ImGui::EndCombo();
    }
    ImGui::EndDisabled();
    if (hasResults && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
        ImGui::SetTooltip("Fixed while there are results: New Scan to change it");
    endField();

    // Scan type
    if (wide) ImGui::SameLine();
    if (!CompareAllowed(m_opts.compare, m_opts.type, !hasResults)) m_opts.compare = ScanCompare::Exact;
    beginField("Scan type");
    if (ImGui::BeginCombo("##ctype", ScanCompareName(m_opts.compare)))
    {
        for (int c = 0; c < (int)ScanCompare::Count; c++)
        {
            if (!CompareAllowed((ScanCompare)c, m_opts.type, !hasResults)) continue;
            if (ImGui::Selectable(ScanCompareName((ScanCompare)c), (int)m_opts.compare == c)) m_opts.compare = (ScanCompare)c;
        }
        ImGui::EndCombo();
    }
    endField();

    // The value: a taller box, with its option (Hex or match case) as a switch at the end of the row.
    bool enter = false;
    if (CompareNeedsValue(m_opts.compare))
    {
        const bool two = CompareNeedsTwoValues(m_opts.compare);
        const bool canHex = IsNumeric(m_opts.type) && !IsFloat(m_opts.type) && !m_opts.allTypes;
        const bool canCase = m_opts.type == ValueType::String || m_opts.type == ValueType::WString;
        const char* option = canHex ? "Hex" : canCase ? "Aa" : nullptr;
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(style.ItemSpacing.x, Px(3)));
        ImGui::TextDisabled(two ? "Between" : "Value");
        ImGui::PopStyleVar();
        ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(style.FramePadding.x, Px(6)));
        const float optW = option ? ImGui::CalcTextSize(option).x + style.FramePadding.x * 2 + style.ItemSpacing.x : 0.f;
        const float boxW = two ? IM_TRUNC((fullW - optW - style.ItemSpacing.x) * 0.5f) : fullW - optW;
        const char* hint = IsFloat(m_opts.type) && !m_opts.allTypes ? "100.5" : "100";
        if (m_mono) ImGui::PushFont(m_mono);
        ImGui::SetNextItemWidth(boxW);
        enter |= ImGui::InputTextWithHint("##v1", two ? "from" : hint, m_value1, sizeof(m_value1), ImGuiInputTextFlags_EnterReturnsTrue);
        if (two)
        {
            ImGui::SameLine();
            ImGui::SetNextItemWidth(boxW);
            enter |= ImGui::InputTextWithHint("##v2", "to", m_value2, sizeof(m_value2), ImGuiInputTextFlags_EnterReturnsTrue);
        }
        const float boxH = ImGui::GetItemRectSize().y;
        if (m_mono) ImGui::PopFont();
        if (option)
        {
            bool& on = canHex ? m_opts.hexInput : m_opts.caseSensitive;
            ImGui::SameLine();
            // The mono box is a little shorter than this font's button would be.
            ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(style.FramePadding.x, (boxH - ImGui::GetFontSize()) * 0.5f));
            if (Glass::SegmentedButton(option, on)) on = !on;
            ImGui::PopStyleVar();
            ImGui::SetItemTooltip(canHex ? "The value is typed in hex" : "Match upper and lower case");
        }
        ImGui::PopStyleVar();
    }
    if (enter) (hasResults ? doNext : doFirst) = true;

    // The step you'd take next is the wide accent button; it stays in the same place for every scan.
    ImGui::Dummy(ImVec2(0, Px(1)));
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(style.FramePadding.x, Px(6)));
    if (!hasResults)
    {
        if (Glass::AccentButton(ICON_SEARCH "  First Scan", ImVec2(fullW, 0))) doFirst = true;
    }
    else
    {
        // The two side buttons lose their words when the panel is narrow.
        const char* newLabel = wide ? ICON_REFRESH "  New Scan" : ICON_REFRESH "##new";
        const char* undoLabel = wide ? ICON_UNDO "  Undo" : ICON_UNDO "##undo";
        const float newW = ImGui::CalcTextSize(newLabel, nullptr, true).x + style.FramePadding.x * 2;
        const float undoW = ImGui::CalcTextSize(undoLabel, nullptr, true).x + style.FramePadding.x * 2;
        if (Glass::AccentButton(ICON_FORWARD "  Next Scan", ImVec2(fullW - newW - undoW - style.ItemSpacing.x * 2, 0))) doNext = true;
        ImGui::SameLine();
        if (ImGui::Button(newLabel, ImVec2(newW, 0)))
        {
            m_scanner.Reset();
            m_resSel.Clear();
            if (!CompareAllowed(m_opts.compare, m_opts.type, true)) m_opts.compare = ScanCompare::Exact;
            hasResults = false;
        }
        ImGui::SetItemTooltip("Drop these results and start over");
        ImGui::SameLine();
        ImGui::BeginDisabled(!m_scanner.CanUndo());
        if (ImGui::Button(undoLabel, ImVec2(undoW, 0))) { m_scanner.Undo(); m_resSel.Clear(); }
        ImGui::EndDisabled();
        ImGui::SetItemTooltip("Back to the results before the last scan");
    }
    ImGui::PopStyleVar();
    ImGui::EndDisabled(); // !attached || busy

    // Runs to the new count on a log scale, so every digit moves. Called every frame, to start from 0 on a First Scan.
    const float countLog = log10f(1.f + (hasResults ? (float)m_scanner.State().Count() : 0.f));
    const float countNow = Glass::Animate("##count", countLog, 15.f, 0.002f);
    if (busy)
    {
        char overlay[64];
        snprintf(overlay, sizeof(overlay), "Scanning %.0f%%", m_scanner.Progress() * 100.f);
        ImGui::ProgressBar(m_scanner.Progress(), ImVec2(-Px(80), 0), overlay);
        ImGui::SameLine();
        if (ImGui::Button("Cancel", ImVec2(-FLT_MIN, 0))) m_scanner.Cancel();
    }
    else if (hasResults)
    {
        // The count is what you watch from scan to scan: big, with how it came about beside it.
        const ScanState& st = m_scanner.State();
        ImFont* title = Glass::GetFonts().title ? Glass::GetFonts().title : ImGui::GetFont();
        auto baseline = [] { return ImGui::GetFont()->Ascent * ImGui::GetFontSize() / ImGui::GetFont()->FontSize; };
        const float rowY = ImGui::GetCursorPosY();
        ImGui::PushFont(title);
        const float big = baseline();
        const std::string countText = PtrCount((double)st.Count());
        const float wordsX = ImGui::GetCursorPosX() + ImGui::CalcTextSize(countText.c_str()).x + Px(6);
        ImGui::TextColored(kColAccent, "%s", PtrCount(countNow == countLog ? (double)st.Count() : (double)(powf(10.f, countNow) - 1.f)).c_str());
        const float bigH = ImGui::GetItemRectSize().y;
        ImGui::PopFont();
        const float textY = rowY + IM_ROUND(big - baseline());
        ImGui::SameLine(0, Px(6));
        ImGui::SetCursorPos(ImVec2(ImMax(wordsX, ImGui::GetCursorPosX()), textY));
        ImGui::TextUnformatted(st.Count() == 1 ? "address found" : "addresses found");
        char info[96];
        snprintf(info, sizeof(info), "scan #%llu, %s, %.0f ms", (unsigned long long)st.scanNumber,
                 st.all ? "all number types" : ValueTypeName(st.type), m_scanner.LastDurationMs());
        ImGui::SameLine(0, Px(10));
        ImGui::SetCursorPosY(textY);
        ImGui::TextDisabled("%s", info);

        // What each scan left, as bars (log scale: a First Scan has millions, the last a handful).
        const int bars = (int)ImMin<size_t>(m_scanCounts.size(), 12), first = (int)m_scanCounts.size() - bars;
        const float barW = IM_ROUND(Px(5)), barGap = ImMax(2.f, IM_ROUND(Px(2))), barsW = (float)bars * (barW + barGap) - barGap;
        const float barsX = ImGui::GetContentRegionMax().x - barsW;
        ImGui::SameLine(0, Px(14));
        if (bars > 1 && ImGui::GetCursorPosX() <= barsX)
        {
            ImGui::SetCursorPos(ImVec2(barsX, rowY));
            const ImVec2 p = ImGui::GetCursorScreenPos();
            ImGui::Dummy(ImVec2(barsW, bigH));
            float top = 1.f;
            for (int i = 0; i < bars; i++) top = ImMax(top, log10f(1.f + (float)m_scanCounts[first + i]));
            std::string tip = "Addresses left after each scan";
            ImDrawList* dl = ImGui::GetWindowDrawList();
            for (int i = 0; i < bars; i++)
            {
                const uint64_t c = m_scanCounts[first + i];
                char id[24];
                snprintf(id, sizeof(id), "##bar%d", first + i);
                const float h = ImMax(IM_ROUND(Px(2)), IM_ROUND(bigH * Glass::Animate(id, log10f(1.f + (float)c) / top, 14.f)));
                const float x = p.x + (float)i * (barW + barGap);
                const ImVec4& a = Glass::kAccent;
                dl->AddRectFilled(ImVec2(x, p.y + bigH - h), ImVec2(x + barW, p.y + bigH), ImGui::GetColorU32(ImVec4(a.x, a.y, a.z, i == bars - 1 ? 1.f : 0.38f)),
                                  ImMin(Px(2), h * 0.5f), ImDrawFlags_RoundCornersTop);
                tip += "\n#" + std::to_string(first + i + 1) + "   " + PtrCount((double)c);
            }
            ImGui::SetItemTooltip("%s", tip.c_str());
        }
        else ImGui::NewLine();
    }
    if (!m_scanError.empty()) ErrorText("%s", m_scanError.c_str());

    ImGui::BeginDisabled(!attached || busy);
    {
        // The memory options live in Settings > Scanner; say what's in effect and link there.
        std::string what;
        auto add = [&](bool on, const char* name) { if (on) what += what.empty() ? name : std::string(", ") + name; };
        add(m_opts.includeImage, "image");
        add(m_opts.includePrivate, "private");
        add(m_opts.includeMapped, "mapped");
        if (what.empty()) what = "no memory types";
        if (m_opts.requireWritable) what += ", writable only";
        if (!m_opts.includeExecutable) what += ", no executable";
        if (m_opts.fastScan && IsNumeric(m_opts.type)) what += ", aligned " + std::to_string(m_opts.alignment);
        if (ImGui::SmallButton(ICON_SETTINGS "##scanopts"))
        {
            m_settingsPage = 3;
            m_showSettings = true;
        }
        ImGui::SetItemTooltip("Memory scan options (Settings > Scanner)");
        ImGui::SameLine();
        ImGui::TextDisabled("Scans %s", what.c_str());
        if (ImGui::IsItemHovered())
            ImGui::SetTooltip("Range %s - %s%s", m_rangeStart, m_rangeEnd,
                              m_scanner.KeepUndo() ? "" : "\nUndo is off (Settings > Scanner)");
    }
    ImGui::EndDisabled();
    if (!attached)
    {
        ImGui::TextDisabled("Attach to a process first");
        ImGui::SameLine();
        Glass::KeyCap("Ctrl+O");
    }

    if ((doFirst || doNext) && attached && !busy)
    {
        m_opts.value1 = m_value1;
        m_opts.value2 = m_value2;
        uint64_t s = 0, e = 0;
        ParseHexU64(m_rangeStart, s);
        if (!ParseHexU64(m_rangeEnd, e) || e == 0) e = m_proc.MaxAddress();
        m_opts.startAddress = s;
        m_opts.endAddress = e;
        m_scanError.clear();
        if (!m_scanner.Start(m_proc, m_opts, doFirst, m_scanError)) Log("Scan error: " + m_scanError);
        m_resSel.Clear();
    }
    ImGui::End();
}

void App::DrawResults()
{
    if (!Glass::BeginPanel(kWinResults, &m_showResults)) return;
    const ScanState& st = m_scanner.State();
    if (m_scanner.Busy())
    {
        char hint[64];
        snprintf(hint, sizeof(hint), "%.0f%% done. Results appear here when it finishes.", m_scanner.Progress() * 100.f);
        Glass::EmptyState(ICON_SEARCH, "Scanning", hint);
        ImGui::End();
        return;
    }
    if (!st.valid)
    {
        if (!m_proc.IsOpen()) Glass::EmptyState(ICON_LIST, "No results yet", "Attach to a process, then run a First Scan.");
        else Glass::EmptyState(ICON_LIST, "No results yet", "Run a First Scan in the Scanner to find addresses.");
        ImGui::End();
        return;
    }
    if (st.snapshot)
    {
        ImGui::TextWrapped("Captured %s of memory (%llu candidate addresses) for an unknown initial value%s.",
                           HumanSize(st.StoredBytes()).c_str(), (unsigned long long)st.Count(),
                           st.DiskBytes() ? ", kept in a temp file" : "");
        ImGui::TextDisabled("Change the value in the target, then Next Scan with\nChanged / Unchanged / Increased / Decreased.");
        ImGui::End();
        return;
    }

    const size_t count = st.Count();
    const size_t vs = st.valueSize;
    m_resSel.Resize(count);

    // Selected results -> address list (capped so a stray Ctrl+A on millions can't hang the UI).
    auto addSelected = [&] {
        size_t added = 0;
        m_resSel.ForEach([&](size_t k) {
            if (added++ < 5000) AddWatch(st.Address(k), st.TypeAt(k), (int)st.SizeAt(k));
        });
        if (added > 5000) Log("Added the first 5000 of " + std::to_string(added) + " selected results");
    };
    auto copySelected = [&] {
        std::string text;
        size_t n = 0;
        m_resSel.ForEach([&](size_t k) {
            if (n++ < 100000) text += m_proc.Symbolize(st.Address(k)) + "\n"; // module+offset when static
        });
        ImGui::SetClipboardText(text.c_str());
    };
    auto editSelected = [&] {
        m_editWatch = -2;
        m_editBuf[0] = 0;
        m_openEditPopup = true;
    };

    // Toolbar: counts plus actions on the selection.
    ImGui::AlignTextToFramePadding();
    Glass::Badge((PtrCount((double)count) + (count == 1 ? " result" : " results")).c_str(), kColAccent);
    if (m_scanner.DiskBytes())
        ImGui::SetItemTooltip("Results use %s of memory and %s in a temp file%s.", HumanSize(m_scanner.MemoryBytes()).c_str(),
                              HumanSize(m_scanner.DiskBytes()).c_str(),
                              m_scanner.CanUndo() ? " (including the previous scan, kept for Undo)" : "");
    else
        ImGui::SetItemTooltip("Results use %s of memory%s.", HumanSize(m_scanner.MemoryBytes()).c_str(),
                              m_scanner.CanUndo() ? " (including the previous scan, kept for Undo)" : "");
    if (m_resSel.Count())
    {
        ImGui::SameLine();
        ImGui::TextColored(kColAccent, "%zu selected", m_resSel.Count());
        ImGui::SameLine();
        if (ImGui::SmallButton(ICON_ADD " Add to list")) addSelected();
        ImGui::SetItemTooltip("Add the selected results to the address list (Enter)");
        ImGui::SameLine();
        if (ImGui::SmallButton(ICON_EDIT " Set value")) editSelected();
        ImGui::SameLine();
        if (ImGui::SmallButton(ICON_COPY " Copy")) copySelected();
        ImGui::SetItemTooltip("Copy the selected addresses (Ctrl+C)");
    }
    else
    {
        ImGui::SameLine();
        ImGui::TextDisabled("Double-click to save one, Ctrl or Shift+click to select several");
    }

    // Keyboard, while this panel has focus and no text field is being edited.
    if (ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows) && !ImGui::GetIO().WantTextInput)
    {
        const bool ctrl = ImGui::GetIO().KeyCtrl;
        if (ctrl && ImGui::IsKeyPressed(ImGuiKey_A, false)) m_resSel.SelectAll();
        if (ctrl && ImGui::IsKeyPressed(ImGuiKey_C, false) && m_resSel.Count()) copySelected();
        if (ImGui::IsKeyPressed(ImGuiKey_Enter, false) && m_resSel.Count()) addSelected();
        if (ImGui::IsKeyPressed(ImGuiKey_Escape, false)) m_resSel.Clear();
    }

    ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV |
                         ImGuiTableFlags_Resizable;
    // An "All" scan's results each have their own type: show it in a column of its own.
    if (ImGui::BeginTable(st.all ? "##resultsall" : "##results", st.all ? 4 : 3, tf))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthStretch, 1.4f);
        if (st.all) ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthStretch, 0.5f);
        ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableSetupColumn("Previous", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableHeadersRow();

        if (m_mono) ImGui::PushFont(m_mono);
        ImGuiListClipper clipper;
        clipper.Begin((int)std::min<size_t>(count, INT_MAX));
        std::vector<uint8_t> cur(std::max<size_t>(vs, 8));
        std::erase_if(m_resLive, [](const auto& e) { return e.second.frame < ImGui::GetFrameCount() - 1; });
        while (clipper.Step())
        {
            for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; i++)
            {
                uint64_t a = 0;
                const uint8_t* prev = nullptr;
                if (!st.At((size_t)i, a, &prev)) continue;
                const ValueType rt = st.TypeAt((size_t)i); // this result's type (All scans mix them)
                const size_t rvs = st.SizeAt((size_t)i);
                if (cur.size() < rvs) cur.resize(rvs);
                bool ok = m_proc.ReadExact(a, cur.data(), rvs);
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::PushID(i);
                bool selected = m_resSel.Get(i);
                ModuleInfo m;
                bool isStatic = m_proc.ModuleFromAddress(a, m);
                std::string label = isStatic ? m_proc.Symbolize(a) : AddrText(a);
                if (isStatic) ImGui::PushStyleColor(ImGuiCol_Text, kColOk);
                if (ImGui::Selectable(label.c_str(), selected,
                                      ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick))
                {
                    if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) AddWatch(a, rt, (int)rvs);
                    else m_resSel.Click(i);
                }
                if (isStatic) ImGui::PopStyleColor();
                if (ImGui::IsItemClicked(ImGuiMouseButton_Right)) m_resSel.SelectForContextMenu(i);
                if (ImGui::BeginPopupContextItem("##rctx"))
                {
                    if (m_mono) ImGui::PopFont(); // the menu uses the normal UI face, not the table's mono one
                    const size_t n = m_resSel.Count();
                    std::string addLabel = n > 1 ? "Add " + std::to_string(n) + " selected to address list" : "Add to address list";
                    if (ImGui::MenuItem((ICON_ADD "  " + addLabel).c_str(), "Enter")) addSelected();
                    if (ImGui::MenuItem(n > 1 ? ICON_EDIT "  Change value of selected..." : ICON_EDIT "  Change value..."))
                    {
                        editSelected();
                        snprintf(m_editBuf, sizeof(m_editBuf), "%s", ok ? FormatValue(rt, cur.data(), rvs, false).c_str() : "");
                    }
                    ImGui::Separator();
                    DrawAddressTools(a, rt, (int)rvs);
                    ImGui::Separator();
                    if (ImGui::MenuItem(n > 1 ? ICON_COPY "  Copy selected addresses" : ICON_COPY "  Copy address", "Ctrl+C"))
                        copySelected();
                    if (ImGui::MenuItem(ICON_COPY "  Copy value", nullptr, false, ok))
                        ImGui::SetClipboardText(FormatValue(rt, cur.data(), rvs, false).c_str());
                    ImGui::Separator();
                    if (ImGui::MenuItem("Select all", "Ctrl+A")) m_resSel.SelectAll();
                    if (ImGui::MenuItem("Clear selection", "Esc", false, n > 0)) m_resSel.Clear();
                    if (m_mono) ImGui::PushFont(m_mono);
                    ImGui::EndPopup();
                }
                ImGui::PopID();
                if (isStatic) ImGui::SetItemTooltip("Static address inside %s", m.name.c_str());

                if (st.all)
                {
                    ImGui::TableNextColumn();
                    ImGui::TextColored(Syntax::TypeColor(rt), "%s", ValueTypeName(rt));
                }
                ImGui::TableNextColumn();
                if (ok)
                {
                    bool changed = memcmp(cur.data(), prev, rvs) != 0;
                    LiveValue& live = m_resLive[a];
                    live.Update((uint64_t)rt << 32 | rvs, cur.data(), rvs);
                    DrawLive(live);
                    std::string v = FormatValue(rt, cur.data(), rvs, false);
                    ImGui::TextColored(changed ? kColChanged : Syntax::TypeColor(rt), "%s", v.c_str());
                }
                else
                {
                    ImGui::TextDisabled("??");
                }
                ImGui::TableNextColumn();
                ImGui::TextDisabled("%s", FormatValue(rt, prev, rvs, false).c_str());
            }
        }
        if (m_mono) ImGui::PopFont();
        ImGui::EndTable();
    }
    ImGui::End();
}

// ---------------------------------------------------------------------------

void App::DrawEditValuePopup()
{
    if (m_openEditPopup)
    {
        m_openEditPopup = false;
        ImGui::OpenPopup("Change value");
    }
    ImGui::SetNextWindowPos(ImGui::GetMainViewport()->GetCenter(), ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    if (!ImGui::BeginPopupModal("Change value", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) return;

    ValueType type = ValueType::Int32;
    bool hex = false;
    if (m_editWatch >= 0 && m_editWatch < (int)m_watches.size())
    {
        type = m_watches[m_editWatch].type;
        hex = m_watches[m_editWatch].hex;
        ImGui::Text("%s", m_watches[m_editWatch].description.c_str());
    }
    else if (m_editWatch == -2)
    {
        // An "All" scan's results are each written as their own type.
        const ScanState& st = m_scanner.State();
        type = st.type;
        bool first = true;
        if (st.all)
            m_resSel.ForEach([&](size_t k) {
                if (first && k < st.Count()) type = st.TypeAt(k), first = false;
            });
        ImGui::Text("Set %zu selected result(s)", m_resSel.Count());
    }
    else if (m_editWatch == -3)
    {
        // Several address-list entries: each is written with its own type.
        size_t n = 0;
        for (const auto& w : m_watches)
            if (w.selected && !n++) type = w.type, hex = w.hex;
        ImGui::Text("Set %zu selected entries", n);
    }
    ImGui::TextDisabled("Type: %s%s", ValueTypeName(type), hex ? " (hex)" : "");

    if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
    ImGui::SetNextItemWidth(Px(320));
    if (m_mono) ImGui::PushFont(m_mono);
    bool enter = ImGui::InputText("##editval", m_editBuf, sizeof(m_editBuf), ImGuiInputTextFlags_EnterReturnsTrue);
    if (m_mono) ImGui::PopFont();

    bool apply = ImGui::Button("OK", ImVec2(Px(100), 0)) || enter;
    ImGui::SameLine();
    if (ImGui::Button("Cancel", ImVec2(Px(100), 0)) || ImGui::IsKeyPressed(ImGuiKey_Escape)) ImGui::CloseCurrentPopup();

    if (apply)
    {
        ParsedValue pv = ParseValue(type, m_editBuf, hex);
        const bool perResult = m_editWatch == -2 && m_scanner.State().all; // parsed per result below
        if (!pv.ok && !perResult)
        {
            Log(std::string("Invalid value for ") + ValueTypeName(type));
        }
        else if (m_editWatch >= 0 && m_editWatch < (int)m_watches.size())
        {
            WatchEntry& w = m_watches[m_editWatch];
            if (w.type == ValueType::String || w.type == ValueType::WString)
            {
                pv.bytes.push_back(0);
                if (w.type == ValueType::WString) pv.bytes.push_back(0);
            }
            if (!w.resolved || !m_proc.Write(w.address, pv.bytes.data(), pv.bytes.size())) Log("Write failed: " + w.expression);
            if (w.frozen) w.frozenBytes = pv.bytes;
        }
        else if (m_editWatch == -2)
        {
            const ScanState& st = m_scanner.State();
            int fails = 0, skipped = 0;
            m_resSel.ForEach([&](size_t k) {
                if (k >= st.Count()) return;
                ParsedValue v = perResult ? ParseValue(st.TypeAt(k), m_editBuf, false) : pv;
                if (!v.ok) skipped++; // 1.5 can't go in an integer
                else if (!m_proc.Write(st.Address(k), v.bytes.data(), v.bytes.size())) fails++;
            });
            if (fails) Log(std::to_string(fails) + " writes failed");
            if (skipped) Log(std::to_string(skipped) + " results skipped: the value doesn't fit their type");
        }
        else if (m_editWatch == -3)
        {
            int fails = 0;
            for (auto& w : m_watches)
            {
                if (!w.selected) continue;
                ParsedValue v = ParseValue(w.type, m_editBuf, w.hex);
                if (!v.ok) { fails++; continue; }
                if (w.type == ValueType::String || w.type == ValueType::WString)
                {
                    v.bytes.push_back(0);
                    if (w.type == ValueType::WString) v.bytes.push_back(0);
                }
                if (!w.resolved || !m_proc.Write(w.address, v.bytes.data(), v.bytes.size())) fails++;
                else if (w.frozen) w.frozenBytes = v.bytes;
            }
            if (fails) Log(std::to_string(fails) + " of the selected entries could not be written");
        }
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndPopup();
}

void App::WatchResolvePointer(int idx, bool toTable)
{
    if (!m_proc.IsOpen() || m_watchPtrScan.Busy()) return;
    if (idx < 0 || idx >= (int)m_watches.size()) return;
    WatchEntry& w = m_watches[idx];
    if (!w.resolved) return;
    PointerScanOptions opts;
    opts.target = w.address;
    opts.maxDepth = std::min(m_ptrMaxDepth, 5);
    uint64_t maxOff = 0;
    opts.maxOffset = ParseHexU64(m_ptrMaxOffset, maxOff) && maxOff && maxOff <= 0x1000000 ? maxOff : 0x1000;
    opts.allowNegative = m_ptrAllowNeg;
    opts.skipCode = m_ptrSkipCode;
    opts.maxResults = 500;
    std::string err;
    if (m_watchPtrScan.Start(m_proc, opts, err))
    {
        m_watchResolveTag = ++m_watchResolveNext;
        w.resolveTag = m_watchResolveTag;
        m_watchResolveToTable = toTable;
        Log("Scanning for pointer paths to " + ToHex(w.address) + "...");
    }
    else Log("Pointer scan failed: " + err);
}

int App::WatchResolveIndex() const
{
    if (!m_watchResolveTag) return -1;
    for (int i = 0; i < (int)m_watches.size(); i++)
        if (m_watches[i].resolveTag == m_watchResolveTag) return i;
    return -1;
}

void App::WatchPollResolve()
{
    if (!m_watchResolveTag) return;
    m_watchPtrScan.Update();
    if (m_watchPtrScan.Busy()) return;

    const auto& results = m_watchPtrScan.Results();
    const std::string& err = m_watchPtrScan.LastError();
    if (!err.empty() && results.empty())
    {
        Log("Pointer resolve: " + err);
        WatchResolveDone();
        return;
    }

    // Pick the best chain: shortest static path.
    const PointerChain* best = nullptr;
    for (const auto& ch : results)
    {
        if (!ch.Static()) continue;
        if (!best || ch.offsets.size() < best->offsets.size()) best = &ch;
    }

    if (!best)
    {
        Log("No static pointer path found (" + std::to_string(results.size()) + " non-static paths)");
        WatchResolveDone();
        return;
    }

    const std::string expr = best->Expression();
    const int idx = WatchResolveIndex(); // the entry may have moved, or been deleted, meanwhile
    if (idx < 0) Log("Pointer path found (" + expr + "), but its address-list entry was removed");

    if (m_watchResolveToTable)
    {
        // Create a cheat table entry directly with the pointer path.
        if (idx >= 0)
        {
            const WatchEntry& w = m_watches[idx];
            CtEntry e;
            e.id = m_table.nextId++;
            e.kind = CtKind::Value;
            e.name = w.description;
            e.address = expr;
            e.type = w.type;
            e.length = w.length;
            e.hex = w.hex;
            m_table.entries.push_back(std::move(e));
            if (m_table.game.empty()) m_table.game = m_proc.Name();
            m_table.dirty = true;
            OpenWindow(m_showTable, kWinTable);
            Log("Added \"" + w.description + "\" to cheat table with path " + expr);
        }
    }
    else
    {
        // Update the watch entry's expression in place.
        if (idx >= 0)
        {
            WatchEntry& w = m_watches[idx];
            w.expression = expr;
            Log("Resolved pointer path: " + expr);
        }
    }

    WatchResolveDone();
}

void App::WatchResolveDone()
{
    for (auto& w : m_watches) w.resolveTag = 0;
    m_watchResolveTag = 0;
    m_watchPtrScan.Reset();
}

void App::DrawAddressList()
{
    WatchPollResolve();
    if (!Glass::BeginPanel(kWinWatch, &m_showWatch)) return;
    auto addCursor = [&] {
        WatchEntry e;
        e.expression = m_proc.IsOpen() ? m_proc.Symbolize(m_hex.Cursor()) : "0";
        m_watches.push_back(e);
    };
    if (m_watches.empty())
    {
        if (Glass::EmptyState(ICON_STAR, "No saved addresses", "Double-click a scan result to keep it here, where you can name it, edit it and freeze it.",
                              ICON_ADD "  Add address", false))
            addCursor();
        ImGui::End();
        return;
    }
    if (ImGui::Button(ICON_ADD "  Add address")) addCursor();
    ImGui::SetItemTooltip("Adds the memory view's cursor address. Edit the address cell to change it.");
    ImGui::SameLine();
    ImGui::BeginDisabled(m_watches.empty());
    const bool anySel = std::any_of(m_watches.begin(), m_watches.end(), [](const WatchEntry& w) { return w.selected; });
    if (ImGui::Button(ICON_PIN "  To cheat table")) TableAddWatches(anySel);
    ImGui::SetItemTooltip(anySel ? "Add the selected entries to the cheat table (save it from there)"
                                 : "Add every entry to the cheat table (save it from there)");
    ImGui::SameLine();
    if (ImGui::Button(ICON_DELETE "  Clear")) m_watches.clear();
    ImGui::EndDisabled();
    const int selCount = (int)std::count_if(m_watches.begin(), m_watches.end(), [](const WatchEntry& w) { return w.selected; });
    ImGui::SameLine();
    ImGui::TextDisabled("%zu %s", m_watches.size(), m_watches.size() == 1 ? "entry" : "entries");
    if (selCount)
    {
        ImGui::SameLine();
        ImGui::TextColored(kColAccent, "%d selected", selCount);
    }

    // Reads the live value of an entry (also used for sorting and freezing).
    auto readValue = [&](const WatchEntry& w, std::vector<uint8_t>& buf) {
        buf.resize(WatchSize(w));
        return w.resolved && m_proc.ReadExact(w.address, buf.data(), buf.size());
    };
    auto setFrozen = [&](WatchEntry& w, bool on) {
        std::vector<uint8_t> buf;
        if (!on || !readValue(w, buf)) { w.frozen = false; return; }
        w.frozen = true;
        w.frozenBytes = buf;
        if (w.type == ValueType::String) // freeze only up to the terminator
        {
            auto z = std::find(w.frozenBytes.begin(), w.frozenBytes.end(), 0);
            if (z != w.frozenBytes.end()) w.frozenBytes.erase(z + 1, w.frozenBytes.end());
        }
    };
    auto forSelected = [&](auto fn) {
        for (auto& w : m_watches)
            if (w.selected) fn(w);
    };
    auto deleteSelected = [&] {
        m_watches.erase(std::remove_if(m_watches.begin(), m_watches.end(), [](const WatchEntry& w) { return w.selected; }),
                        m_watches.end());
        m_watchAnchor = -1;
    };
    auto toggleFreezeSelected = [&] {
        bool anyThawed = false;
        forSelected([&](WatchEntry& w) { anyThawed |= !w.frozen; });
        forSelected([&](WatchEntry& w) { setFrozen(w, anyThawed); });
    };
    auto copySelected = [&] {
        std::string text;
        forSelected([&](WatchEntry& w) {
            std::vector<uint8_t> buf;
            bool ok = readValue(w, buf);
            text += w.description + "\t" + w.expression + "\t" + (w.resolved ? ToHex(w.address) : "?") + "\t" +
                    (ok ? FormatValue(w.type, buf.data(), buf.size(), w.hex) : "??") + "\n";
        });
        ImGui::SetClipboardText(text.c_str());
    };
    auto duplicateSelected = [&] {
        std::vector<WatchEntry> out;
        out.reserve(m_watches.size() * 2);
        for (auto& w : m_watches)
        {
            out.push_back(w);
            out.back().selected = false;
            if (w.selected)
            {
                WatchEntry copy = w;
                copy.frozen = false;
                copy.resolveTag = 0;
                out.push_back(std::move(copy)); // the copies become the selection
            }
        }
        m_watches = std::move(out);
    };
    auto editSelected = [&] {
        m_editWatch = -3;
        m_editBuf[0] = 0;
        m_openEditPopup = true;
    };

    // Keyboard, while this panel has focus and no text field is being edited.
    if (ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows) && !ImGui::GetIO().WantTextInput)
    {
        const bool ctrl = ImGui::GetIO().KeyCtrl;
        if (ctrl && ImGui::IsKeyPressed(ImGuiKey_A, false)) for (auto& w : m_watches) w.selected = true;
        if (selCount)
        {
            if (ImGui::IsKeyPressed(ImGuiKey_Delete, false)) deleteSelected();
            else if (ImGui::IsKeyPressed(ImGuiKey_Space, false)) toggleFreezeSelected();
            else if (ImGui::IsKeyPressed(ImGuiKey_Enter, false)) editSelected();
            else if (ctrl && ImGui::IsKeyPressed(ImGuiKey_C, false)) copySelected();
            else if (ctrl && ImGui::IsKeyPressed(ImGuiKey_D, false)) duplicateSelected();
            else if (ImGui::IsKeyPressed(ImGuiKey_Escape, false)) for (auto& w : m_watches) w.selected = false;
        }
    }

    int removeIdx = -1, dupIdx = -1, moveFrom = -1, moveTo = -1, clickRow = -1;
    bool bulkDelete = false;
    ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV |
                         ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable | ImGuiTableFlags_Sortable |
                         ImGuiTableFlags_SortTristate;
    // Compact rows: tighter frame/cell padding shrinks GetFrameHeight(), which sizes every row and its widgets.
    const ImGuiStyle& st0 = ImGui::GetStyle();
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(st0.FramePadding.x, Px(2)));
    ImGui::PushStyleVar(ImGuiStyleVar_CellPadding, ImVec2(st0.CellPadding.x, Px(2)));
    if (ImGui::BeginTable("##watch", 6, tf))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Freeze", ImGuiTableColumnFlags_WidthFixed, Px(56));
        ImGui::TableSetupColumn("Description", ImGuiTableColumnFlags_WidthStretch, 1.2f);
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthStretch, 1.6f);
        ImGui::TableSetupColumn("Resolved", ImGuiTableColumnFlags_WidthStretch, 1.4f);
        ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed, Px(110));
        ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch, 1.2f);
        ImGui::TableHeadersRow();

        // Clicking a header sorts the list in place (once - values that change later don't reshuffle rows).
        if (ImGuiTableSortSpecs* specs = ImGui::TableGetSortSpecs())
        {
            if (specs->SpecsDirty && specs->SpecsCount > 0)
            {
                const ImGuiTableColumnSortSpecs& s = specs->Specs[0];
                const bool desc = s.SortDirection == ImGuiSortDirection_Descending;
                // Numeric key for the Value column; text values fall back to string order.
                std::vector<std::pair<double, std::string>> keys(m_watches.size());
                std::vector<uint8_t> buf;
                for (size_t k = 0; k < m_watches.size(); k++)
                {
                    const WatchEntry& w = m_watches[k];
                    bool ok = readValue(w, buf);
                    keys[k].second = ok ? FormatValue(w.type, buf.data(), buf.size(), false) : "";
                    keys[k].first = ok && IsNumeric(w.type) ? strtod(keys[k].second.c_str(), nullptr) : -HUGE_VAL;
                }
                std::vector<size_t> order(m_watches.size());
                for (size_t k = 0; k < order.size(); k++) order[k] = k;
                std::stable_sort(order.begin(), order.end(), [&](size_t x, size_t y) {
                    const WatchEntry& a = m_watches[x];
                    const WatchEntry& b = m_watches[y];
                    int c = 0;
                    switch (s.ColumnIndex)
                    {
                    case 0: c = (int)b.frozen - (int)a.frozen; break;
                    case 1: c = Lower(a.description).compare(Lower(b.description)); break;
                    case 2: c = Lower(a.expression).compare(Lower(b.expression)); break;
                    case 3: c = a.resolved != b.resolved ? (a.resolved ? -1 : 1) : a.address < b.address ? -1 : a.address > b.address; break;
                    case 4: c = (int)a.type - (int)b.type; break;
                    case 5:
                        c = keys[x].first < keys[y].first ? -1 : keys[x].first > keys[y].first;
                        if (!c) c = keys[x].second.compare(keys[y].second);
                        break;
                    }
                    return desc ? c > 0 : c < 0;
                });
                std::vector<WatchEntry> sorted;
                sorted.reserve(m_watches.size());
                for (size_t k : order) sorted.push_back(std::move(m_watches[k]));
                m_watches = std::move(sorted);
                m_watchAnchor = -1;
                specs->SpecsDirty = false;
            }
        }

        for (int i = 0; i < (int)m_watches.size(); i++)
        {
            WatchEntry& w = m_watches[i];
            ImGui::PushID(i);
            bool openNames = false; // "Name values..." picked this frame
            ImGui::TableNextRow(0, ImGui::GetFrameHeight());

            size_t sz = WatchSize(w);
            std::vector<uint8_t> buf(sz);
            bool readOk = w.resolved && m_proc.ReadExact(w.address, buf.data(), sz);

            // Right-click anywhere on the row: select it (unless it's already part of the selection), open the menu.
            auto rowContext = [&] {
                if (!ImGui::IsItemClicked(ImGuiMouseButton_Right)) return;
                if (!w.selected)
                {
                    for (auto& o : m_watches) o.selected = false;
                    w.selected = true;
                    m_watchAnchor = i;
                }
                ImGui::OpenPopup("##wctx");
            };

            // Whole-row selectable underneath the cells; the widgets on top still get their clicks.
            ImGui::TableNextColumn();
            ImVec2 cell = ImGui::GetCursorPos();
            if (ImGui::Selectable("##row", w.selected, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap,
                                  ImVec2(0, ImGui::GetFrameHeight())))
                clickRow = i;
            rowContext();
            ImGui::SetCursorPos(cell);

            bool frozen = w.frozen;
            if (ImGui::Checkbox("##frz", &frozen))
            {
                // Toggling a selected row's box applies to the whole selection.
                if (w.selected && selCount > 1) forSelected([&](WatchEntry& o) { setFrozen(o, frozen); });
                else setFrozen(w, frozen);
            }

            ImGui::TableNextColumn();
            ImGui::SetNextItemWidth(-FLT_MIN);
            ImGui::InputText("##desc", &w.description);
            if (ImGui::IsItemActivated() && !w.selected) clickRow = i;
            rowContext();

            ImGui::TableNextColumn();
            ImGui::SetNextItemWidth(-FLT_MIN);
            if (m_mono) ImGui::PushFont(m_mono);
            if (!w.resolved) ImGui::PushStyleColor(ImGuiCol_Text, kColErr);
            ImGui::InputText("##expr", &w.expression);
            if (!w.resolved) ImGui::PopStyleColor();
            if (m_mono) ImGui::PopFont();
            if (ImGui::IsItemActivated() && !w.selected) clickRow = i;
            rowContext();
            if (!w.error.empty()) ImGui::SetItemTooltip("%s", w.error.c_str());

            ImGui::TableNextColumn();
            if (m_mono) ImGui::PushFont(m_mono);
            if (m_watchResolveTag && w.resolveTag == m_watchResolveTag)
            {
                ImGui::PushStyleColor(ImGuiCol_Text, IM_COL32(100, 200, 255, 255));
                ImGui::TextUnformatted(ICON_SEARCH " Scanning...");
                ImGui::PopStyleColor();
            }
            else if (w.resolved) ImGui::TextDisabled("%s", AddrText(w.address).c_str());
            else ImGui::TextDisabled("-");
            if (m_mono) ImGui::PopFont();

            // Type: picking one on a selected row retypes the whole selection.
            const bool multi = w.selected && selCount > 1;
            ImGui::TableNextColumn();
            ImGui::SetNextItemWidth(-FLT_MIN);
            ImGui::PushStyleColor(ImGuiCol_Text, Syntax::TypeColor(w.type));
            const bool typeOpen = ImGui::BeginCombo("##type", ValueTypeName(w.type));
            ImGui::PopStyleColor(); // the list itself keeps normal text
            if (typeOpen)
            {
                for (int t = 0; t < (int)ValueType::Count; t++)
                    if (IsTypeListed((ValueType)t) && ImGui::Selectable(ValueTypeName((ValueType)t), (int)w.type == t))
                    {
                        auto retype = [&](WatchEntry& o) { o.type = (ValueType)t; o.frozen = false; };
                        if (multi) forSelected(retype);
                        else retype(w);
                    }
                if (ValueTypeSize(w.type) == 0)
                {
                    ImGui::Separator();
                    ImGui::SetNextItemWidth(StepperWidth(50));
                    ImGui::InputInt("Length", &w.length);
                    w.length = std::clamp(w.length, 1, 4096);
                }
                ImGui::Checkbox("Show as hex", &w.hex);
                ImGui::EndCombo();
            }
            if (ImGui::IsItemActivated() && !w.selected) clickRow = i;
            rowContext();

            ImGui::TableNextColumn();
            if (readOk)
            {
                w.live.Update(w.address ^ (uint64_t)w.type << 56 ^ (uint64_t)sz << 48, buf.data(), sz);
                DrawLive(w.live);
            }
            if (m_mono) ImGui::PushFont(m_mono);
            std::string val = readOk ? FormatValue(w.type, buf.data(), sz, w.hex) : "??";
            // Named values show the name (the number when none matches); one click lists them.
            const bool named = readOk && !w.names.empty() && IsNumeric(w.type);
            const NamedValue* nv = named ? MatchNamedValue(w.type, w.names, buf.data(), sz) : nullptr;
            const std::string shown = named ? (nv ? nv->name : val) + "  " ICON_CHEVRON_DOWN : val;
            // Frozen values glow in the accent; others take their type's colour.
            ImGui::PushStyleColor(ImGuiCol_Text, w.frozen ? kColAccent : readOk ? Syntax::TypeColor(w.type) : Syntax::kDim);
            if (nv && m_mono) ImGui::PopFont(); // names read as words
            if (ImGui::Selectable((shown + "##val").c_str(), false, ImGuiSelectableFlags_AllowDoubleClick))
            {
                if (named && !multi) ImGui::OpenPopup("##wpick");
                else if (!ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) clickRow = i;
                else if (multi) editSelected();
                else if (readOk)
                {
                    m_editWatch = i;
                    snprintf(m_editBuf, sizeof(m_editBuf), "%s", val.c_str());
                    m_openEditPopup = true;
                }
            }
            ImGui::PopStyleColor();
            if (m_mono && !nv) ImGui::PopFont();
            rowContext();
            if (nv) ImGui::SetItemTooltip("%s = %s\nClick to pick another", nv->name.c_str(), val.c_str());
            else ImGui::SetItemTooltip(named ? "Click to pick a value" : "Double-click to change the value");
            if (ImGui::BeginPopup("##wpick"))
            {
                ParsedValue pv;
                if (NamedValuesPicker(w.type, w.names, ParseValue(w.type, val, w.hex), pv))
                {
                    if (!w.resolved || !m_proc.Write(w.address, pv.bytes.data(), pv.bytes.size())) Log("Write failed: " + w.expression);
                    else if (w.frozen) w.frozenBytes = pv.bytes;
                    ImGui::CloseCurrentPopup();
                }
                ImGui::Separator();
                if (ImGui::Selectable(ICON_EDIT "  Type a value...", false, 0, ImVec2(Px(220), 0)))
                {
                    m_editWatch = i;
                    snprintf(m_editBuf, sizeof(m_editBuf), "%s", val.c_str());
                    m_openEditPopup = true;
                }
                if (ImGui::Selectable(ICON_SETTINGS "  Edit names...", false, 0, ImVec2(Px(220), 0))) openNames = true;
                ImGui::EndPopup();
            }

            if (ImGui::BeginPopup("##wctx"))
            {
                const int n = selCount > 0 ? selCount : 1;
                if (n > 1)
                {
                    ImGui::TextDisabled("%d entries selected", n);
                    ImGui::Separator();
                    if (ImGui::MenuItem(ICON_EDIT "  Change value of selected...", "Enter")) editSelected();
                    if (ImGui::MenuItem(ICON_PIN "  Freeze / unfreeze selected", "Space")) toggleFreezeSelected();
                    if (ImGui::BeginMenu(ICON_SETTINGS "  Set type"))
                    {
                        for (int t = 0; t < (int)ValueType::Count; t++)
                            if (IsTypeListed((ValueType)t) && ImGui::MenuItem(ValueTypeName((ValueType)t)))
                                forSelected([&](WatchEntry& o) { o.type = (ValueType)t; o.frozen = false; });
                        ImGui::EndMenu();
                    }
                    if (ImGui::MenuItem("Show as hex", nullptr, w.hex)) { bool h = !w.hex; forSelected([&](WatchEntry& o) { o.hex = h; }); }
                    ImGui::Separator();
                    if (ImGui::MenuItem(ICON_COPY "  Copy selected", "Ctrl+C")) copySelected();
                    if (ImGui::MenuItem(ICON_ADD "  Duplicate selected", "Ctrl+D")) duplicateSelected();
                    ImGui::Separator();
                    if (ImGui::MenuItem(ICON_DELETE "  Delete selected", "Del")) bulkDelete = true;
                }
                else
                {
                    if (ImGui::MenuItem(ICON_EDIT "  Change value...", "Enter", false, readOk))
                    {
                        m_editWatch = i;
                        snprintf(m_editBuf, sizeof(m_editBuf), "%s", val.c_str());
                        m_openEditPopup = true;
                    }
                    if (ImGui::MenuItem(ICON_PIN "  Freeze", "Space", w.frozen)) setFrozen(w, !w.frozen);
                    ImGui::BeginDisabled(!w.resolved);
                    DrawAddressTools(w.address, w.type, (int)sz);
                    if (w.resolved && IsCodeAddress(w.address))
                    {
                        ImGui::Separator();
                        DrawCodeTools(w.address);
                    }
                    ImGui::EndDisabled();
                    ImGui::Separator();
                    if (ImGui::MenuItem(ICON_COPY "  Copy address", nullptr, false, !w.expression.empty()))
                        ImGui::SetClipboardText(w.expression.c_str());
                    ImGui::SetItemTooltip("%s", w.expression.c_str());
                    if (ImGui::MenuItem(ICON_COPY "  Copy resolved address", nullptr, false, w.resolved))
                        ImGui::SetClipboardText(ToHex(w.address).c_str());
                    if (w.resolved) ImGui::SetItemTooltip("%s (where it points right now)", ToHex(w.address).c_str());
                    if (ImGui::MenuItem(ICON_COPY "  Copy value")) ImGui::SetClipboardText(val.c_str());
                    ImGui::MenuItem("Show as hex", nullptr, &w.hex);
                    if (IsNumeric(w.type) && ImGui::MenuItem(ICON_LIST "  Name values...")) openNames = true;
                    if (IsNumeric(w.type)) ImGui::SetItemTooltip("Give values names (0 = Off, 1 = On, ...) to show and pick from");
                    if (ImGui::MenuItem("Dereference (wrap in [ ])")) w.expression = "[" + w.expression + "]";
                    if (ImGui::MenuItem(ICON_ADD "  Duplicate", "Ctrl+D")) dupIdx = i;
                    if (ImGui::MenuItem(ICON_PIN "  Add to cheat table")) TableAddWatches(true);
                    if (ImGui::MenuItem(ICON_SEARCH "  Find pointer path", nullptr, false, w.resolved && !m_watchResolveTag))
                        WatchResolvePointer(i, false);
                    if (ImGui::MenuItem(ICON_PIN "  Add to table (find pointer)", nullptr, false, w.resolved && !m_watchResolveTag))
                        WatchResolvePointer(i, true);
                    ImGui::Separator();
                    if (ImGui::MenuItem("Move up", nullptr, false, i > 0)) { moveFrom = i; moveTo = i - 1; }
                    if (ImGui::MenuItem("Move down", nullptr, false, i + 1 < (int)m_watches.size())) { moveFrom = i; moveTo = i + 1; }
                    if (ImGui::MenuItem(ICON_DELETE "  Delete", "Del")) removeIdx = i;
                }
                ImGui::EndPopup();
            }
            if (openNames)
            {
                ImGui::OpenPopup("##wnames");
                openNames = false;
            }
            if (ImGui::BeginPopup("##wnames"))
            {
                ImGui::TextDisabled("Names for %s", w.description.c_str());
                NamedValuesEditor(w.type, w.names);
                ImGui::EndPopup();
            }
            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    ImGui::PopStyleVar(2);

    // Structural changes after the loop, so indices stayed valid while drawing.
    if (clickRow >= 0 && clickRow < (int)m_watches.size())
        ClickSelect(clickRow, (int)m_watches.size(), m_watchAnchor, [&](int k) { return m_watches[k].selected; },
                    [&](int k, bool on) { m_watches[k].selected = on; });
    if (bulkDelete) deleteSelected();
    if (dupIdx >= 0)
    {
        WatchEntry copy = m_watches[dupIdx];
        copy.frozen = false;
        copy.selected = false;
        copy.resolveTag = 0;
        m_watches.insert(m_watches.begin() + dupIdx + 1, std::move(copy));
    }
    if (removeIdx >= 0) m_watches.erase(m_watches.begin() + removeIdx);
    if (moveFrom >= 0) std::swap(m_watches[moveFrom], m_watches[moveTo]);
    ImGui::End();
}

// ---------------------------------------------------------------------------

void App::DrawRegions()
{
    if (!Glass::BeginPanel(kWinRegions, &m_showRegions)) return;
    if (EndIfNoProcess(ICON_GRID, "Attach to a process to list its memory regions.")) return;
    double now = ImGui::GetTime();
    bool refresh = ImGui::Button("Refresh");
    ImGui::SameLine();
    refresh |= ImGui::Checkbox("Committed only", &m_regionsCommittedOnly);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(Px(220));
    ImGui::InputTextWithHint("##rfilter", "Filter (module, RWX, Private...)", m_regionFilter, sizeof(m_regionFilter));
    if (refresh || now - m_regionsRefreshed > 3.0)
    {
        m_regions = m_proc.QueryRegions(m_regionsCommittedOnly);
        m_regionsRefreshed = now;
    }

    // Build the filtered view.
    struct Row
    {
        const RegionInfo* r;
        std::string owner;
    };
    std::vector<Row> rows;
    rows.reserve(m_regions.size());
    uint64_t totalCommit = 0;
    for (const auto& r : m_regions)
    {
        ModuleInfo m;
        std::string owner;
        if (m_proc.ModuleFromAddress(r.base, m)) owner = m.name;
        if (m_regionFilter[0])
        {
            std::string hay = owner + " " + ProtectToString(r.protect) + " " + StateToString(r.state) + " " +
                              TypeToString(r.type) + " " + ToHex(r.base);
            if (!Contains(hay, m_regionFilter)) continue;
        }
        if (r.state == MEM_COMMIT) totalCommit += r.size;
        rows.push_back({ &r, std::move(owner) });
    }
    ImGui::SameLine();
    ImGui::TextDisabled("%zu regions, %s committed", rows.size(), HumanSize(totalCommit).c_str());

    ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV |
                         ImGuiTableFlags_Resizable | ImGuiTableFlags_Sortable | ImGuiTableFlags_Hideable;
    if (ImGui::BeginTable("##regions", 6, tf))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Base", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_DefaultSort, Px(150));
        ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_PreferSortDescending, Px(90));
        ImGui::TableSetupColumn("Protect", ImGuiTableColumnFlags_WidthFixed, Px(70));
        ImGui::TableSetupColumn("State", ImGuiTableColumnFlags_WidthFixed, Px(65));
        ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed, Px(65));
        ImGui::TableSetupColumn("Owner", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetColumnEnabled(3, !m_regionsCommittedOnly); // every row would say Commit
        ImGui::TableHeadersRow();

        // The row list is rebuilt every frame, so sorting it every frame keeps the order live.
        if (ImGuiTableSortSpecs* specs = ImGui::TableGetSortSpecs(); specs && specs->SpecsCount > 0)
        {
            const ImGuiTableColumnSortSpecs s = specs->Specs[0];
            const bool desc = s.SortDirection == ImGuiSortDirection_Descending;
            std::stable_sort(rows.begin(), rows.end(), [&](const auto& x, const auto& y) {
                const RegionInfo& a = *x.r;
                const RegionInfo& b = *y.r;
                int c = 0;
                switch (s.ColumnIndex)
                {
                case 0: c = a.base < b.base ? -1 : a.base > b.base; break;
                case 1: c = a.size < b.size ? -1 : a.size > b.size; break;
                case 2: c = ProtectToString(a.protect).compare(ProtectToString(b.protect)); break;
                case 3: c = (int)a.state - (int)b.state; break;
                case 4: c = (int)a.type - (int)b.type; break;
                case 5: c = Lower(x.owner).compare(Lower(y.owner)); break;
                }
                return desc ? c > 0 : c < 0;
            });
            specs->SpecsDirty = false;
        }

        ImGuiListClipper clipper;
        clipper.Begin((int)rows.size());
        while (clipper.Step())
        {
            for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; i++)
            {
                const RegionInfo& r = *rows[i].r;
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::PushID(i);
                if (m_mono) ImGui::PushFont(m_mono);
                if (ImGui::Selectable(AddrText(r.base).c_str(), false, ImGuiSelectableFlags_SpanAllColumns))
                    BrowseMemory(r.base);
                if (m_mono) ImGui::PopFont();
                if (ImGui::BeginPopupContextItem("##regctx"))
                {
                    if (ImGui::MenuItem(ICON_CHIP "  Browse memory")) m_hex.GoTo(r.base);
                    if (ImGui::MenuItem(ICON_SEARCH "  Scan only this region"))
                    {
                        snprintf(m_rangeStart, sizeof(m_rangeStart), "%llX", (unsigned long long)r.base);
                        snprintf(m_rangeEnd, sizeof(m_rangeEnd), "%llX", (unsigned long long)(r.base + r.size));
                        Log("Scan range set to " + ToHex(r.base) + "-" + ToHex(r.base + r.size));
                    }
                    if (ImGui::MenuItem(ICON_SAVE "  Dump to file...", nullptr, false, r.state == MEM_COMMIT))
                        DumpMemory(r.base, r.size, ToHex(r.base) + ".bin");
                    if (ImGui::MenuItem(ICON_COPY "  Copy base address")) ImGui::SetClipboardText(ToHex(r.base).c_str());
                    ImGui::EndPopup();
                }
                ImGui::PopID();
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(HumanSize(r.size).c_str());
                ImGui::TableNextColumn();
                // Protection: RWX stands out (code you can patch in place), code is amber, data sky,
                // read-only dim, inaccessible red.
                std::string prot = ProtectToString(r.protect);
                ImVec4 protCol = !IsReadable(r.protect)                            ? Syntax::kSystem
                                 : IsExecutable(r.protect) && IsWritable(r.protect) ? Syntax::kJump
                                 : IsExecutable(r.protect)                          ? Syntax::kCall
                                 : IsWritable(r.protect)                            ? Syntax::kMove
                                                                                    : Syntax::kDim;
                if (r.state != MEM_COMMIT) protCol = Syntax::kDim;
                ImGui::TextColored(protCol, "%s", prot.c_str());
                ImGui::TableNextColumn();
                ImGui::TextColored(r.state == MEM_COMMIT ? ImGui::GetStyleColorVec4(ImGuiCol_Text) : Syntax::kDim, "%s",
                                   StateToString(r.state).c_str());
                ImGui::TableNextColumn();
                // Type: module images green (like static addresses), heap/stack sky, file mappings orchid.
                ImVec4 typeCol = r.type == MEM_IMAGE ? Syntax::kModule : r.type == MEM_MAPPED ? Syntax::kSimd : Syntax::kMove;
                ImGui::TextColored(typeCol, "%s", TypeToString(r.type).c_str());
                ImGui::TableNextColumn();
                ImGui::TextColored(rows[i].owner.empty() ? Syntax::kDim : Syntax::kModule, "%s", rows[i].owner.c_str());
            }
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void App::DrawModules()
{
    if (!Glass::BeginPanel(kWinModules, &m_showModules)) return;
    if (EndIfNoProcess(ICON_PUZZLE, "Attach to a process to list its loaded modules.")) return;
    if (ImGui::Button("Refresh")) m_proc.RefreshModules();
    ImGui::SameLine();
    ImGui::SetNextItemWidth(Px(220));
    ImGui::InputTextWithHint("##mfilter", "Filter modules", m_moduleFilter, sizeof(m_moduleFilter));
    auto mods = m_proc.Modules();
    ImGui::SameLine();
    ImGui::TextDisabled("%zu modules", mods.size());

    ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV |
                         ImGuiTableFlags_Resizable | ImGuiTableFlags_Sortable | ImGuiTableFlags_SortTristate;
    if (ImGui::BeginTable("##mods", 4, tf))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthFixed, Px(180));
        ImGui::TableSetupColumn("Base", ImGuiTableColumnFlags_WidthFixed, Px(150));
        ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_PreferSortDescending, Px(90));
        ImGui::TableSetupColumn("Path", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();

        // `mods` is a fresh copy each frame; with no sort column it keeps the load order.
        if (ImGuiTableSortSpecs* specs = ImGui::TableGetSortSpecs(); specs && specs->SpecsCount > 0)
        {
            const ImGuiTableColumnSortSpecs s = specs->Specs[0];
            const bool desc = s.SortDirection == ImGuiSortDirection_Descending;
            std::stable_sort(mods.begin(), mods.end(), [&](const ModuleInfo& a, const ModuleInfo& b) {
                int c = 0;
                switch (s.ColumnIndex)
                {
                case 0: c = Lower(a.name).compare(Lower(b.name)); break;
                case 1: c = a.base < b.base ? -1 : a.base > b.base; break;
                case 2: c = a.size < b.size ? -1 : a.size > b.size; break;
                case 3: c = Lower(a.path).compare(Lower(b.path)); break;
                }
                return desc ? c > 0 : c < 0;
            });
            specs->SpecsDirty = false;
        }
        int i = 0;
        for (const auto& m : mods)
        {
            if (!Contains(m.name, m_moduleFilter) && !Contains(m.path, m_moduleFilter)) continue;
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::PushID(i++);
            // The program's own modules in green; Windows' system DLLs dimmed so they recede.
            const bool system = Contains(m.path, "\\windows\\");
            const bool mainExe = Lower(m.name) == Lower(m_proc.Name());
            ImGui::PushStyleColor(ImGuiCol_Text, mainExe ? kColAccent : system ? Syntax::kDim : Syntax::kModule);
            bool picked = ImGui::Selectable(m.name.c_str(), false, ImGuiSelectableFlags_SpanAllColumns);
            ImGui::PopStyleColor();
            if (picked)
                BrowseMemory(m.base);
            if (ImGui::BeginPopupContextItem("##modctx"))
            {
                if (ImGui::MenuItem(ICON_CHIP "  Browse memory")) m_hex.GoTo(m.base);
                if (ImGui::MenuItem(ICON_SEARCH "  Scan only this module"))
                {
                    snprintf(m_rangeStart, sizeof(m_rangeStart), "%llX", (unsigned long long)m.base);
                    snprintf(m_rangeEnd, sizeof(m_rangeEnd), "%llX", (unsigned long long)(m.base + m.size));
                    m_opts.includeImage = true;
                    Log("Scan range set to " + m.name + " (enable/disable 'Writable only' as needed)");
                }
                if (ImGui::MenuItem(ICON_TEXT "  Find string references")) OpenStrings(m.name);
                if (ImGui::MenuItem(ICON_SAVE "  Dump module to file...")) DumpMemory(m.base, m.size, m.name);
                if (ImGui::MenuItem(ICON_COPY "  Copy base address")) ImGui::SetClipboardText(ToHex(m.base).c_str());
                if (ImGui::MenuItem(ICON_COPY "  Copy path")) ImGui::SetClipboardText(m.path.c_str());
                ImGui::EndPopup();
            }
            ImGui::PopID();
            ImGui::TableNextColumn();
            if (m_mono) ImGui::PushFont(m_mono);
            ImGui::TextUnformatted(AddrText(m.base).c_str());
            if (m_mono) ImGui::PopFont();
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(HumanSize(m.size).c_str());
            ImGui::TableNextColumn();
            ImGui::TextDisabled("%s", m.path.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void App::DrawAbout()
{
    ImGui::SetNextWindowSize(ImVec2(Px(520), Px(420)), ImGuiCond_FirstUseEver);
    if (!Glass::BeginPanel("Help", &m_showAbout)) return;
    ImGui::TextColored(kColAccent, "Address expressions");
    ImGui::BulletText("Numbers are hexadecimal: 7FF6A0001000, 0x1F0");
    ImGui::BulletText("Decimal with #: base+#100");
    ImGui::BulletText("Module names resolve to their base: game.exe+1F0");
    ImGui::BulletText("Quote names with spaces: \"My Game.exe\"+10");
    ImGui::BulletText("[ ] dereferences a pointer: [[game.exe+1F0]+18]+4");
    ImGui::BulletText("Operators: + - * and parentheses");
    ImGui::Spacing();
    ImGui::TextColored(kColAccent, "Scanning");
    ImGui::BulletText("First Scan with a known value, change it in the target, Next Scan.");
    ImGui::BulletText("Unknown initial value snapshots memory; filter with Changed/Increased...");
    ImGui::BulletText("Byte patterns (48 8B ?? ?? 89) are in Search > AOB Scan.");
    ImGui::BulletText("Green results are static (inside a module) - they survive restarts.");
    ImGui::BulletText("Double-click a result to add it to the address list.");
    ImGui::Spacing();
    ImGui::TextColored(kColAccent, "AOB scan (array of bytes)");
    ImGui::BulletText("48 8B 05 ?? ?? ?? ??  -  ?? or ? is any byte; 4? and ?8 match half a byte.");
    ImGui::BulletText("A | marks where results point: E8 | ?? ?? ?? ?? points at the call's offset.");
    ImGui::BulletText("Code style works too: \\x48\\x8B\\x05 with a mask like xx?");
    ImGui::BulletText("Right-click an instruction > Make AOB signature here for a pattern that survives updates.");
    ImGui::BulletText("Save signatures in the Signature list and Scan all after the program updates.");
    ImGui::Spacing();
    ImGui::TextColored(kColAccent, "Lists (Scan Results, Address List)");
    ImGui::BulletText("Click selects, Ctrl+click adds/removes a row, Shift+click selects a range.");
    ImGui::BulletText("Ctrl+A select all, Ctrl+C copy, Esc clear selection.");
    ImGui::BulletText("Results: Enter adds the selection to the address list.");
    ImGui::BulletText("Address list: Enter changes values, Space freezes, Del deletes, Ctrl+D duplicates.");
    ImGui::BulletText("Right-click acts on the whole selection. Click a column header to sort.");
    ImGui::Spacing();
    ImGui::TextColored(kColAccent, "Memory view");
    ImGui::BulletText("Type hex digits to edit, Tab to edit ASCII.");
    ImGui::BulletText("Recently changed bytes flash red.");
    ImGui::BulletText("Right-click: follow pointer, copy, fill, add to list.");
    ImGui::BulletText("Ctrl+F find (bytes, text, values), F3 / Shift+F3 next / previous, Ctrl+B bookmark.");
    ImGui::BulletText("Names work anywhere an address goes: kernel32!CreateFileW, game.exe!main+10.");
    ImGui::Spacing();
    ImGui::TextColored(kColAccent, "Breakpoints (stop the game on an instruction)");
    ImGui::BulletText("Instruction view: F2 sets or removes a breakpoint (or right-click > Breakpoint).");
    ImGui::BulletText("When one is hit the whole game freezes; Tools > Breakpoints shows registers and the stack.");
    ImGui::BulletText("F9 continue, F7 step into, F8 step over, Shift+F8 step out.");
    ImGui::BulletText("Double-click a register to change it. Remove all lets the game run on.");
    ImGui::BulletText("Right-click an address > Break when written / accessed: stops on the instruction that did it.");
    ImGui::BulletText("Breakpoints tab: a condition (rcx == 5, float[rbx+30] < #50) and Stop or Log each hit.");
    ImGui::BulletText("Search > Symbols finds functions and globals by name (Health, Damage, ...).");
    ImGui::Spacing();
    ImGui::TextColored(kColAccent, "Find out what writes / accesses an address");
    ImGui::BulletText("Right-click an address list entry (or bytes in the memory view).");
    ImGui::BulletText("Uses hardware breakpoints: up to 4 watches at once, 1/2/4/8 bytes each.");
    ImGui::BulletText("Attaches as a debugger; closing the last window detaches safely.");
    ImGui::BulletText("Select an instruction to see registers, NOP it out, or restore it.");
    ImGui::Spacing();
    ImGui::TextDisabled("Run as administrator to attach to elevated processes.");
    ImGui::End();
}

// ---------------------------------------------------------------------------

static const char* TraceTitle(TraceKind k)
{
    return k == TraceKind::Writes ? "Writes: " : k == TraceKind::Accesses ? "Accesses: " : "Addresses used by ";
}

// The value type an instruction's memory operand most likely holds: floats for SSE scalar moves.
static ValueType TypeForAccess(const TraceHit& h)
{
    const bool xmm = h.text.find("xmm") != std::string::npos;
    switch (h.dataSize)
    {
    case 1: return ValueType::UInt8;
    case 2: return ValueType::Int16;
    case 4: return xmm ? ValueType::Float : ValueType::Int32;
    case 8: return xmm ? ValueType::Double : ValueType::Int64;
    default: return ValueType::ByteArray;
    }
}

bool App::CanSwitchDebugger() const
{
    return std::none_of(m_traces.begin(), m_traces.end(), [](const TraceWindow& t) { return t.Running(); }) &&
           std::none_of(m_graphs.begin(), m_graphs.end(), [](const GraphSeries& g) { return g.traceSlot >= 0; });
}

void App::StartTrace(uint64_t address, int size, TraceKind kind)
{
    if (!m_proc.IsOpen()) return;
    // Already watching this live? Just bring its tab forward. Stopped tabs don't count: starting
    // again gives a fresh tab next to the old results.
    for (const auto* list : {&m_traces, &m_tracesPending})
        for (auto& t : *list)
        {
            if (t.Running() && t.address == address && t.kind == kind)
            {
                m_traceFocus = t.id;
                return;
            }
        }
    TraceWindow t;
    t.id = m_nextTraceId++;
    t.kind = kind;
    t.address = address;
    t.size = size;
    t.label = m_proc.Symbolize(address);
    if (kind == TraceKind::Instruction)
    {
        AobInsn ins = AobDecode(m_proc, address);
        if (!ins.ok)
        {
            Log("Trace: can't decode an instruction at " + t.label);
            return;
        }
        t.insText = ins.text;
        t.size = 1;
    }
    if (!StartTraceSlot(t)) return;
    m_traceFocus = t.id;
    if (m_drawingTraces) m_tracesPending.push_back(std::move(t));
    else m_traces.push_back(std::move(t));
}

bool App::StartTraceSlot(TraceWindow& t)
{
    std::string err;
    int slot = Dbg()->Add(m_proc.Pid(), m_proc.Is64(), t.address, t.size, t.kind, err);
    if (slot < 0)
    {
        Log("Trace: " + err + " (stop another trace to free a breakpoint)");
        return false;
    }
    t.slot = slot;
    t.frozen.clear();
    Log(std::string("Watching ") +
        (t.kind == TraceKind::Writes ? "writes to " : t.kind == TraceKind::Accesses ? "accesses to " : "the addresses used by ") +
        t.label + " with hardware breakpoint DR" + std::to_string(slot));
    return true;
}

void App::StopTrace(TraceWindow& t)
{
    if (!t.Running()) return;
    t.frozen = Dbg()->Hits(t.slot);
    Dbg()->Remove(t.slot);
    t.slot = -1;
    Log("Stopped watching " + t.label + " (" + std::to_string(t.frozen.size()) +
        (t.kind == TraceKind::Instruction ? " address(es) kept)" : " instruction(s) kept)"));
}

// Register snapshot of a trace hit. Values are read-only text fields, so they can be selected with
// the mouse and copied (Ctrl+C); right-click one to copy it, or copy them all at once. "32-bit"
// shows the low halves (EAX, EDX, R8D...), which is what most game values are held in.
void App::DrawInstructionActions(uint64_t address, const std::vector<uint8_t>& bytes, const std::string& text)
{
    ImGui::BeginDisabled(bytes.empty() || !m_proc.IsOpen());
    if (const CodePatch* p = m_patchmgr.Find(address))
    {
        const std::string label = p->label; // Remove() below erases *p
        if (ImGui::Button("Restore original"))
        {
            m_patchmgr.Remove(m_proc, address);
            Log("Restored " + m_proc.Symbolize(address));
        }
        ImGui::SetItemTooltip("Currently patched (%s). Puts the original bytes back.", label.c_str());
    }
    else if (ImGui::Button("Replace with NOPs"))
    {
        InstructionRow row;
        row.address = address;
        row.bytes = bytes;
        row.text = text;
        std::string err;
        if (m_patchmgr.Nop(m_proc, row, err))
            Log("NOPed " + std::to_string(bytes.size()) + " bytes at " + m_proc.Symbolize(address) + " (" + text + ")");
        else Log("Patch failed at " + m_proc.Symbolize(address) + ": " + err);
    }
    else ImGui::SetItemTooltip("Overwrites this instruction with NOPs so it no longer runs: whatever it writes\n"
                               "stays as it is now. Listed in the Decompile window's Patches tab.");
    ImGui::SameLine();
    if (ImGui::Button(ICON_PIN "  NOP script"))
        TableAddNopScript(address);
    ImGui::SetItemTooltip("Adds a cheat-table entry that NOPs this instruction when ticked, found by an AOB\n"
                          "signature so it keeps working after game updates.");
    ImGui::SameLine();
    if (ImGui::Button(ICON_CHIP "  Detour script")) TableAddDetourScript(address);
    ImGui::SetItemTooltip("Adds a cheat-table asm script that runs your own code at this instruction.");
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (ImGui::Button("Copy")) ImGui::SetClipboardText((m_proc.Symbolize(address) + " - " + text).c_str());
}

static void DrawTraceRegs(const TraceRegs& r, ImFont* mono)
{
    static bool low32 = false;
    const bool show32 = low32 || !r.is64;
    const int n = r.is64 ? 16 : 8;
    static const char* r32[] = { "EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI",
                                 "R8D", "R9D", "R10D", "R11D", "R12D", "R13D", "R14D", "R15D" };
    auto name = [&](int i) { return show32 ? r32[i] : AccessTracer::RegName(i, true); };
    auto value = [&](uint64_t v) { return show32 ? ToHex(v & 0xFFFFFFFF, 8) : ToHex(v, 16); };

    if (r.is64)
    {
        ImGui::Checkbox("32-bit (EAX, EDX, R8D...)", &low32);
        ImGui::SameLine();
    }
    if (ImGui::SmallButton("Copy registers"))
    {
        std::string all;
        for (int i = 0; i < n; i++) all += std::string(name(i)) + " = " + value(r.gp[i]) + "\n";
        all += std::string(r.is64 ? "RIP" : "EIP") + " = " + ToHex(r.ip, r.is64 ? 16 : 8) + "\n";
        all += "FLAGS = " + ToHex(r.flags, 8) + "\n";
        ImGui::SetClipboardText(all.c_str());
    }

    if (mono) ImGui::PushFont(mono);
    ImGui::PushStyleColor(ImGuiCol_FrameBg, IM_COL32(0, 0, 0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(0, 0));
    const float nameW = ImGui::CalcTextSize("R15D ").x;
    auto cell = [&](const char* label, const std::string& text, uint64_t raw) {
        ImGui::TableNextColumn();
        ImGui::TextDisabled("%s", label);
        ImGui::SameLine(nameW);
        std::string buf = text;
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::PushID(label);
        ImGui::InputText("##v", &buf, ImGuiInputTextFlags_ReadOnly | ImGuiInputTextFlags_AutoSelectAll);
        if (ImGui::BeginItemTooltip())
        {
            ImGui::Text("%s = %llu (signed %lld)", label, (unsigned long long)raw, (long long)raw);
            ImGui::EndTooltip();
        }
        if (ImGui::BeginPopupContextItem("##rc"))
        {
            if (ImGui::MenuItem("Copy")) ImGui::SetClipboardText(text.c_str());
            if (ImGui::MenuItem("Copy as decimal")) ImGui::SetClipboardText(std::to_string(raw).c_str());
            ImGui::EndPopup();
        }
        ImGui::PopID();
    };
    if (ImGui::BeginTable("##regs", 4, ImGuiTableFlags_SizingStretchSame))
    {
        for (int i = 0; i < n; i++)
        {
            const uint64_t v = show32 ? (r.gp[i] & 0xFFFFFFFF) : r.gp[i];
            cell(name(i), value(r.gp[i]), v);
        }
        cell(r.is64 ? "RIP" : "EIP", ToHex(r.ip, r.is64 ? 16 : 8), r.ip);
        cell("FLG", ToHex(r.flags, 8), r.flags);
        ImGui::EndTable();
    }
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
    if (mono) ImGui::PopFont();
}

void App::DrawInstructionTrace(TraceWindow& t, const std::vector<TraceHit>& hits)
{
    ImGui::TextDisabled("Instruction");
    ImGui::SameLine();
    if (m_mono) ImGui::PushFont(m_mono);
    Syntax::Instruction(t.insText.c_str());
    if (m_mono) ImGui::PopFont();
    ImGui::SameLine();
    if (ImGui::SmallButton("Show")) ShowDisasm(t.address);
    ImGui::SameLine();
    std::vector<uint8_t> insBytes(hits.empty() ? 0 : hits.front().bytes.size());
    if (!hits.empty()) insBytes = hits.front().bytes;
    else if (AobInsn ins = AobDecode(m_proc, t.address); ins.ok)
    {
        insBytes.resize((size_t)ins.length);
        m_proc.Read(t.address, insBytes.data(), insBytes.size());
    }
    DrawInstructionActions(t.address, insBytes, t.insText);

    const TraceHit* sel = nullptr;
    const float detailsH = Px(175);
    ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV |
                         ImGuiTableFlags_Resizable;
    if (ImGui::BeginTable("##targets", 4, tf, ImVec2(0, -detailsH)))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Count", ImGuiTableColumnFlags_WidthFixed, Px(60));
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthStretch, 1.2f);
        ImGui::TableSetupColumn("Access", ImGuiTableColumnFlags_WidthFixed, Px(90));
        ImGui::TableSetupColumn("Value now", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableHeadersRow();
        if (m_mono) ImGui::PushFont(m_mono);
        for (const auto& h : hits)
        {
            const ValueType type = TypeForAccess(h);
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::PushID((void*)(uintptr_t)h.address);
            const bool selected = t.selected == h.address;
            if (selected) sel = &h;
            char cnt[32];
            snprintf(cnt, sizeof(cnt), "%llu", (unsigned long long)h.count);
            if (ImGui::Selectable(cnt, selected, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick))
            {
                t.selected = h.address;
                if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) AddWatch(h.address, type, h.dataSize);
            }
            ImGui::SetItemTooltip("Double-click to add it to the address list");
            if (ImGui::BeginPopupContextItem("##tgtctx"))
            {
                t.selected = h.address;
                if (ImGui::MenuItem(ICON_ADD "  Add to address list")) AddWatch(h.address, type, h.dataSize);
                DrawPointerScanFrom(h.address, h);
                DrawAddressTools(h.address, type, h.dataSize);
                if (ImGui::MenuItem("Copy address")) ImGui::SetClipboardText(ToHex(h.address).c_str());
                ImGui::EndPopup();
            }
            ImGui::PopID();
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(AddrText(h.address).c_str());
            ImGui::TableNextColumn();
            ImGui::TextDisabled("%s %d byte%s", h.dataWrite ? "write" : "read", h.dataSize, h.dataSize == 1 ? "" : "s");
            ImGui::TableNextColumn();
            uint8_t buf[64];
            const size_t n = (size_t)std::min(h.dataSize, (int)sizeof(buf));
            if (m_proc.ReadExact(h.address, buf, n)) ImGui::TextUnformatted(FormatValue(type, buf, n, false).c_str());
            else ImGui::TextDisabled("??");
        }
        if (m_mono) ImGui::PopFont();
        ImGui::EndTable();
    }

    ImGui::BeginChild("##details", ImVec2(0, 0), ImGuiChildFlags_Borders);
    if (hits.empty())
        ImGui::TextDisabled(t.Running() ? "Waiting for the instruction to run. Do whatever in the game makes it run\n"
                                          "(for a health write: take damage)."
                                        : "The instruction didn't run while it was traced.");
    else if (!sel)
        ImGui::TextDisabled("Select an address to see the registers the last time it was used.\n"
                            "Double-click one to add it to the address list.");
    else
    {
        if (ImGui::Button(ICON_ADD "  Add to address list")) AddWatch(sel->address, TypeForAccess(*sel), sel->dataSize);
        ImGui::SameLine();
        if (ImGui::Button("Browse memory")) BrowseMemory(sel->address);
        ImGui::SameLine();
        if (ImGui::Button("Copy")) ImGui::SetClipboardText(ToHex(sel->address).c_str());
        DrawTraceRegs(sel->regs, m_mono);
        ImGui::TextDisabled("Registers just before the instruction ran (the last time it used this address).");
    }
    ImGui::EndChild();
}

void App::DrawTraceWindows()
{
    if (m_traces.empty()) return;

    ImGui::SetNextWindowSize(ImVec2(Px(760), Px(480)), ImGuiCond_FirstUseEver);
    Glass::PrepareWindow(kWinDebugger);
    if (m_traceFocus) ImGui::SetNextWindowFocus();
    const int focusAtStart = m_traceFocus;
    if (!ImGui::Begin(kWinDebugger))
    {
        // Collapsed: the focus request was served (it only brings the window forward); keeping it
        // would steal focus from every other window each frame.
        m_traceFocus = 0;
        ImGui::End();
        return;
    }

    ImGuiTabBarFlags tbf = ImGuiTabBarFlags_Reorderable | ImGuiTabBarFlags_FittingPolicyScroll |
                           ImGuiTabBarFlags_TabListPopupButton;
    if (ImGui::BeginTabBar("##traces", tbf))
    {
    m_drawingTraces = true;
    for (auto& t : m_traces)
    {
        std::string title = std::string(t.Running() ? "" : "[stopped] ") +
                            TraceTitle(t.kind) + t.label +
                            "###trace" + std::to_string(t.id);
        ImGuiTabItemFlags tif = 0;
        if (m_traceFocus == t.id) tif |= ImGuiTabItemFlags_SetSelected;
        if (!ImGui::BeginTabItem(title.c_str(), &t.open, tif)) continue;

        std::vector<TraceHit> hits = t.Running() ? Dbg()->Hits(t.slot) : t.frozen;
        std::string err = t.Running() ? Dbg()->Error() : std::string();
        const char* dbgName = m_debuggerMode == 1 ? "VEH debugger (injected)" : "Windows debugger";
        const bool insTrace = t.kind == TraceKind::Instruction;
        if (!t.Running())
        {
            if (insTrace)
                ImGui::TextDisabled("Stopped - instruction at %s. Results kept; the breakpoint is free.", t.label.c_str());
            else
                ImGui::TextDisabled("Stopped - %d byte(s) at %s. Results kept; the breakpoint is free.", t.size,
                                    AddrText(t.address).c_str());
        }
        else if (!err.empty()) ImGui::TextColored(kColErr, "%s", err.c_str());
        else if (Dbg()->Attached() && insTrace)
            ImGui::TextColored(kColOk, "%s - breakpoint on the instruction at %s (DR%d)", dbgName, t.label.c_str(), t.slot);
        else if (Dbg()->Attached())
            ImGui::TextColored(kColOk, "%s - watching %d byte(s) at %s (DR%d)", dbgName, t.size,
                               AddrText(t.address).c_str(), t.slot);
        else ImGui::TextDisabled("Starting debugger...");

        if (t.Running())
        {
            if (ImGui::Button("Clear")) Dbg()->Clear(t.slot);
            ImGui::SameLine();
            if (ImGui::Button("Stop")) t.stopRequested = true;
            ImGui::SetItemTooltip("Remove the breakpoint but keep this tab and its results.");
        }
        else
        {
            if (ImGui::Button("Clear")) t.frozen.clear();
            ImGui::SameLine();
            ImGui::BeginDisabled(!m_proc.IsOpen());
            if (Glass::AccentButton("Restart")) StartTraceSlot(t);
            ImGui::EndDisabled();
            ImGui::SetItemTooltip("Arm the breakpoint again (starts with an empty list).");
        }
        ImGui::SameLine();
        ImGui::TextDisabled("%zu %s.%s", hits.size(), insTrace ? "address(es)" : "instruction(s)",
                            t.Running() ? " The target is paused briefly on every hit." : "");
        if (insTrace)
        {
            DrawInstructionTrace(t, hits);
            ImGui::EndTabItem();
            continue;
        }

        const TraceHit* sel = nullptr;
        float detailsH = Px(175);
        ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV |
                             ImGuiTableFlags_Resizable;
        if (ImGui::BeginTable("##hits", 4, tf, ImVec2(0, -detailsH)))
        {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Count", ImGuiTableColumnFlags_WidthFixed, Px(60));
            ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthStretch, 1.0f);
            ImGui::TableSetupColumn("Instruction", ImGuiTableColumnFlags_WidthStretch, 1.6f);
            ImGui::TableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthStretch, 0.9f);
            ImGui::TableHeadersRow();
            if (m_mono) ImGui::PushFont(m_mono);
            for (const auto& h : hits)
            {
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::PushID((void*)(uintptr_t)h.address);
                bool selected = t.selected == h.address;
                if (selected) sel = &h;
                char cnt[32];
                snprintf(cnt, sizeof(cnt), "%llu", (unsigned long long)h.count);
                if (ImGui::Selectable(cnt, selected, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick))
                {
                    t.selected = h.address;
                    if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left))
                        BrowseMemory(h.address);
                }
                if (ImGui::BeginPopupContextItem("##hitctx"))
                {
                    t.selected = h.address;
                    DrawPointerScanFrom(t.address, h);
                    DrawCodeTools(h.address, h.text.c_str());
                    if (ImGui::MenuItem(ICON_COPY "  Copy with instruction"))
                        ImGui::SetClipboardText((m_proc.Symbolize(h.address) + " - " + h.text).c_str());
                    ImGui::EndPopup();
                }
                ImGui::PopID();
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(m_proc.Symbolize(h.address).c_str());
                ImGui::TableNextColumn();
                if (const CodePatch* cp = m_patchmgr.Find(h.address); cp && cp->enabled)
                    ImGui::TextColored(kColChanged, "%s  [%s]", h.text.c_str(), cp->label.c_str());
                else Syntax::Instruction(h.text.c_str());
                ImGui::TableNextColumn();
                ImGui::TextDisabled("%s", BytesToHex(h.bytes.data(), h.bytes.size()).c_str());
            }
            if (m_mono) ImGui::PopFont();
            ImGui::EndTable();
        }

        // Details for the selected instruction
        ImGui::BeginChild("##details", ImVec2(0, 0), ImGuiChildFlags_Borders);
        if (!sel)
        {
            ImGui::TextDisabled("Select an instruction to see the registers when it last ran.\n"
                                "Double-click to open it in the memory view.");
        }
        else
        {
            if (ImGui::Button("Show in memory view")) BrowseMemory(sel->address);
            ImGui::SameLine();
            if (ImGui::Button("Decompile function")) StartDecompile(sel->address);
            ImGui::SameLine();
            DrawInstructionActions(sel->address, sel->bytes, sel->text);

            DrawTraceRegs(sel->regs, m_mono);
            ImGui::TextDisabled("RIP/EIP is the instruction after the access, as reported by the CPU.");
        }
        ImGui::EndChild();
        ImGui::EndTabItem();
    }
        m_drawingTraces = false;
        ImGui::EndTabBar();
    }
    ImGui::End();
    // A trace started (or re-focused) from a menu above is appended now and its tab gets selected
    // next frame; a focus request that was already served this frame is cleared.
    for (auto& t : m_tracesPending) m_traces.push_back(std::move(t));
    m_tracesPending.clear();
    if (m_traceFocus == focusAtStart) m_traceFocus = 0;

    // Stop frees the breakpoint and keeps the tab; closing the tab also discards it.
    for (auto it = m_traces.begin(); it != m_traces.end();)
    {
        if (it->stopRequested || !it->open)
        {
            it->stopRequested = false;
            StopTrace(*it);
        }
        if (!it->open)
        {
            it = m_traces.erase(it);
        }
        else ++it;
    }
}

// ---------------------------------------------------------------------------

// Parse space/comma separated hex byte pairs ("90 90", "DE,AD") into bytes.
static bool ParseBytes(const char* s, std::vector<uint8_t>& out)
{
    out.clear();
    int hi = -1;
    for (const char* p = s; *p; p++)
    {
        char c = *p;
        if (c == ' ' || c == '\t' || c == ',')
        {
            if (hi >= 0) { out.push_back((uint8_t)hi); hi = -1; }
            continue;
        }
        int v;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else return false;
        if (hi < 0) hi = v;
        else { out.push_back((uint8_t)((hi << 4) | v)); hi = -1; }
    }
    if (hi >= 0) out.push_back((uint8_t)hi);
    return !out.empty();
}

void App::StartDecompile(uint64_t address)
{
    snprintf(m_decompileExpr, sizeof(m_decompileExpr), "%llX", (unsigned long long)address);
    m_showDecompile = true;
    RunDecompile();
    m_selectedInsn = address;
    m_scrollToSelected = true;
    m_newImm[0] = m_newBytes[0] = '\0';
    m_patchStatus.clear();
    ImGui::SetWindowFocus(kWinDecompile);
}

void App::RunDecompile()
{
    m_decompileText.clear();
    m_decompileError.clear();
    m_instructions.clear();
    m_instructionsGen++;
    if (!m_proc.IsOpen())
    {
        m_decompileError = "No process attached. Attach with Ctrl+O first.";
        return;
    }
    uint64_t address = 0;
    std::string err;
    if (!EvaluateAddress(m_proc, m_decompileExpr, address, &err))
    {
        m_decompileError = err;
        return;
    }
    m_decompileEntry = address;
    std::string code;
    if (!DecompileFunction(m_proc, address, code, err))
    {
        m_decompileError = err;
        return;
    }
    m_decompileText = code;
    if (!DisassembleFunction(m_proc, address, m_instructions, err))
    {
        m_decompileError = err;
        return;
    }
    bool have = false;
    for (const auto& r : m_instructions)
        if (r.address == m_selectedInsn) have = true;
    if (!have && !m_instructions.empty()) m_selectedInsn = m_instructions.front().address;
    Log("Decompiled " + m_proc.Symbolize(address));
}

void App::DrawPatchPanel(const InstructionRow& selRow)
{
    // A copy: the buttons below re-decompile, which rebuilds m_instructions (where selRow lives).
    const InstructionRow row = selRow;
    if (m_mono) ImGui::PushFont(m_mono);
    ImGui::TextColored(kColAccent, "%s", m_proc.Symbolize(row.address).c_str());
    ImGui::SameLine();
    Syntax::Instruction(row.text.c_str());
    if (m_mono) ImGui::PopFont();

    const CodePatch* existing = m_patchmgr.Find(row.address);

    if (row.hasImmediate)
    {
        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("value");
        ImGui::SameLine();
        ImGui::SetNextItemWidth(Px(150));
        bool go = ImGui::InputText("##imm", m_newImm, sizeof(m_newImm), ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SameLine();
        if (ImGui::Button("Set value") || go)
        {
            uint64_t v = 0;
            std::string perr;
            if (!ParseNumber(m_newImm, v)) m_patchStatus = "Enter a number: decimal 28 or hex 0x1C.";
            else if (!m_patchmgr.SetImmediate(m_proc, row, v, perr))
            {
                m_patchStatus = perr;
                Log("Patch failed at " + m_proc.Symbolize(row.address) + ": " + perr);
            }
            else
            {
                m_patchStatus = "Set value to " + std::to_string(v);
                Log(m_patchStatus + " at " + m_proc.Symbolize(row.address));
                RunDecompile();
            }
        }
        ImGui::SameLine();
        ImGui::TextDisabled("(now %llu / 0x%llX)", (unsigned long long)row.immediate, (unsigned long long)row.immediate);
    }
    else ImGui::TextDisabled("No immediate value in this instruction - use NOP or raw bytes.");

    if (ImGui::Button("NOP out"))
    {
        std::string perr;
        if (!m_patchmgr.Nop(m_proc, row, perr)) m_patchStatus = perr;
        else
        {
            m_patchStatus = "Replaced with " + std::to_string(row.bytes.size()) + " NOP(s)";
            Log("NOPed " + m_proc.Symbolize(row.address) + " (" + row.text + ")");
            RunDecompile();
        }
    }
    if (row.isBranch) ImGui::SetItemTooltip("This is a call/jump - NOPing it removes the control flow.");
    ImGui::SameLine();

    ImGui::SetNextItemWidth(Px(220));
    bool goBytes = ImGui::InputText("##bytes", m_newBytes, sizeof(m_newBytes), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    if (ImGui::Button("Write bytes") || goBytes)
    {
        std::vector<uint8_t> bytes;
        std::string perr;
        if (!ParseBytes(m_newBytes, bytes)) m_patchStatus = "Enter hex bytes like 90 90 90.";
        else if (!m_patchmgr.SetBytes(m_proc, row, bytes, perr)) m_patchStatus = perr;
        else
        {
            m_patchStatus = "Wrote " + std::to_string(bytes.size()) + " bytes";
            Log(m_patchStatus + " at " + m_proc.Symbolize(row.address));
            RunDecompile();
        }
    }
    ImGui::SetItemTooltip("Overwrite this instruction with raw hex, same length (%zu bytes).", row.bytes.size());

    if (existing)
    {
        ImGui::SameLine();
        if (ImGui::Button("Restore"))
        {
            m_patchmgr.Remove(m_proc, row.address);
            m_patchStatus = "Restored original bytes";
            Log("Restored " + m_proc.Symbolize(row.address));
            RunDecompile();
        }
    }

    if (!m_patchStatus.empty()) ImGui::TextColored(kColAccent, "%s", m_patchStatus.c_str());
}

void App::DrawDisasm()
{
    if (m_instructions.empty())
    {
        ImGui::TextDisabled("Decompile a function to see its instructions.");
        return;
    }

    const InstructionRow* sel = nullptr;
    for (const auto& r : m_instructions)
        if (r.address == m_selectedInsn) sel = &r;

    float panelH = Px(sel ? 118.0f : 36.0f);
    ImGui::BeginChild("##patchpanel", ImVec2(0, panelH), ImGuiChildFlags_Borders);
    if (sel) DrawPatchPanel(*sel);
    else ImGui::TextDisabled("Click an instruction below to patch it.");
    ImGui::EndChild();

    if (m_mono) ImGui::PushFont(m_mono);
    ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV |
                         ImGuiTableFlags_Resizable;
    if (ImGui::BeginTable("##insns", 3, tf))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, Px(190));
        ImGui::TableSetupColumn("Instruction", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthStretch, 0.7f);
        ImGui::TableHeadersRow();
        const int gen = m_instructionsGen;
        for (const auto& r : m_instructions)
        {
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::PushID((void*)(uintptr_t)r.address);
            bool selected = r.address == m_selectedInsn;
            if (ImGui::Selectable(m_proc.Symbolize(r.address).c_str(), selected,
                                  ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick))
            {
                m_selectedInsn = r.address;
                snprintf(m_newImm, sizeof(m_newImm), "%llu", (unsigned long long)r.immediate);
                std::string hex = BytesToHex(r.bytes.data(), r.bytes.size());
                snprintf(m_newBytes, sizeof(m_newBytes), "%s", hex.c_str());
                m_patchStatus.clear();
                // Double-click jumps to this instruction in the Memory View to edit/assemble it.
                if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left))
                    ShowDisasm(r.address);
            }
            ImGui::SetItemTooltip("Double-click to edit this instruction in the Memory View");
            if (ImGui::BeginPopupContextItem("##insctx"))
            {
                if (m_mono) ImGui::PopFont(); // the menu uses the normal UI face, not the table's mono one
                DrawCodeTools(r.address, r.text.c_str());
                if (m_mono) ImGui::PushFont(m_mono);
                ImGui::EndPopup();
                if (gen != m_instructionsGen)
                {
                    // An action re-decompiled (patch, detour, another function): `r` and the loop's
                    // iterators point into the old list. Draw the new one next frame.
                    ImGui::PopID();
                    break;
                }
            }
            if (selected && m_scrollToSelected)
            {
                ImGui::SetScrollHereY(0.4f);
                m_scrollToSelected = false;
            }
            ImGui::PopID();
            ImGui::TableNextColumn();
            const CodePatch* p = m_patchmgr.Find(r.address);
            if (p && p->enabled) ImGui::TextColored(kColChanged, "%s", r.text.c_str());
            else if (p) ImGui::TextDisabled("%s  (patch off)", r.text.c_str());
            else Syntax::Instruction(r.text.c_str());
            ImGui::TableNextColumn();
            ImGui::TextDisabled("%s", BytesToHex(r.bytes.data(), r.bytes.size()).c_str());
        }
        ImGui::EndTable();
    }
    if (m_mono) ImGui::PopFont();
}

void App::DrawActivePatches()
{
    if (m_patchmgr.Empty())
    {
        ImGui::TextDisabled("No patches yet. Select an instruction in the Disassembly tab to make one.");
        return;
    }

    if (ImGui::Button("Disable all"))
    {
        m_patchmgr.RestoreAll(m_proc);
        RunDecompile();
    }
    ImGui::SameLine();
    if (ImGui::Button("Remove all"))
    {
        std::vector<uint64_t> addrs;
        for (const auto& p : m_patchmgr.All()) addrs.push_back(p.address);
        for (uint64_t a : addrs) m_patchmgr.Remove(m_proc, a);
        RunDecompile();
    }
    ImGui::SameLine();
    ImGui::TextDisabled("%zu patch(es). Patches live in the target's memory only.", m_patchmgr.All().size());

    ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV;
    if (ImGui::BeginTable("##patches", 4, tf))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("On", ImGuiTableColumnFlags_WidthFixed, Px(30));
        ImGui::TableSetupColumn("Location", ImGuiTableColumnFlags_WidthFixed, Px(190));
        ImGui::TableSetupColumn("Change", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, SmallButtonWidth("Remove"));
        ImGui::TableHeadersRow();

        uint64_t toRemove = 0;
        bool remove = false;
        for (const auto& p : m_patchmgr.All())
        {
            ImGui::TableNextRow();
            ImGui::PushID((void*)(uintptr_t)p.address);
            ImGui::TableNextColumn();
            bool on = p.enabled;
            if (ImGui::Checkbox("##on", &on)) m_patchmgr.SetEnabled(m_proc, p.address, on);
            ImGui::TableNextColumn();
            if (ImGui::Selectable(p.location.c_str(), false, ImGuiSelectableFlags_SpanAllColumns))
            {
                m_selectedInsn = p.address;
                m_scrollToSelected = true;
            }
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(p.label.c_str());
            ImGui::TableNextColumn();
            if (ImGui::SmallButton("Remove")) { toRemove = p.address; remove = true; }
            ImGui::PopID();
        }
        ImGui::EndTable();
        if (remove)
        {
            m_patchmgr.Remove(m_proc, toRemove);
            RunDecompile();
        }
    }
}

void App::DrawDecompile()
{
    ImGui::SetNextWindowSize(ImVec2(Px(780), Px(600)), ImGuiCond_FirstUseEver);
    if (!Glass::BeginPanel(kWinDecompile, &m_showDecompile)) return;

    ImGui::SetNextItemWidth(Px(240));
    bool enter = ImGui::InputText("Function address", m_decompileExpr, sizeof(m_decompileExpr),
                                  ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    if (ImGui::Button("Decompile") || enter) RunDecompile();
    ImGui::SameLine();
    ImGui::BeginDisabled(m_decompileText.empty());
    if (ImGui::Button("Copy C")) ImGui::SetClipboardText(m_decompileText.c_str());
    ImGui::EndDisabled();
    ImGui::SetItemTooltip("Copy the pseudo-C to the clipboard");

    if (!m_decompileError.empty()) ImGui::TextColored(kColErr, "%s", m_decompileError.c_str());

    if (ImGui::BeginTabBar("##decompile_tabs"))
    {
        if (ImGui::BeginTabItem("Pseudo-C"))
        {
            if (m_mono) ImGui::PushFont(m_mono);
            ImGui::InputTextMultiline("##decompiled", &m_decompileText, ImGui::GetContentRegionAvail(),
                                      ImGuiInputTextFlags_ReadOnly);
            if (m_mono) ImGui::PopFont();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Disassembly"))
        {
            DrawDisasm();
            ImGui::EndTabItem();
        }
        const char* patchTab = m_patchmgr.Empty() ? "Patches" : "Patches *";
        if (ImGui::BeginTabItem(patchTab))
        {
            DrawActivePatches();
            ImGui::EndTabItem();
        }
        // "###Detours" keeps the tab's identity while the label gains a '*'.
        const char* detourTab = m_detours.Empty() ? "Detours###Detours" : "Detours *###Detours";
        if (ImGui::BeginTabItem(detourTab, nullptr, m_decompileTabRequest == 3 ? ImGuiTabItemFlags_SetSelected : 0))
        {
            DrawDetours();
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    m_decompileTabRequest = -1;
    ImGui::End();
}

void App::OpenDetours(uint64_t entry)
{
    StartDecompile(entry); // loads the function and selects `entry`, which the Detours tab acts on
    m_decompileTabRequest = 3;
    m_detourStatus.clear();
}

void App::InstallCaveAt(uint64_t entry)
{
    OpenDetours(entry);
    std::string e;
    const int bytes = RecommendCaveBytes();
    if (!m_detours.InstallTrampoline(m_proc, entry, (size_t)bytes, e))
    {
        m_detourStatus = e;
        Log("Detour failed at " + m_proc.Symbolize(entry) + ": " + e);
        return;
    }
    const Detour* d = m_detours.Find(entry);
    const uint64_t cave = d ? d->cave : 0;
    m_detourStatus = "Cave at " + ToHex(cave) + " with " + std::to_string(bytes) +
                     " free bytes - the original still runs; write your code into the cave.";
    Log("Installed trampoline on " + m_proc.Symbolize(entry) + ", cave at " + ToHex(cave));
    RunDecompile();
    // Straight to the cave, where the new code goes.
    if (cave)
        ShowDisasm(cave);
}

void App::DrawDetourMenu(uint64_t a)
{
    // Every way of hooking this address, in one submenu so the right-click menu stays short.
    if (!ImGui::BeginMenu(ICON_FLASH "  Detour this function")) return;
    if (const Detour* d = m_detours.Find(a))
    {
        // Already hooked: manage it instead of offering a second detour.
        if (d->slotHook && ImGui::MenuItem(ICON_CODE "  Open its script")) OpenCppHooks(0);
        const uint64_t cave = d->cave;
        if (ImGui::MenuItem(ICON_EDIT "  Edit detour cave", nullptr, false, cave != 0 && !d->slotHook))
            ShowDisasm(cave);
        if (ImGui::MenuItem(ICON_FORWARD "  Show in Detours tab")) OpenDetours(a);
        if (ImGui::MenuItem(ICON_DELETE "  Remove detour"))
        {
            m_detours.Remove(m_proc, a);
            Log("Removed detour on " + m_proc.Symbolize(a));
            if (m_showDecompile) RunDecompile();
        }
        ImGui::EndMenu();
        return;
    }
    if (m_proc.Is64())
    {
        if (ImGui::MenuItem(ICON_CODE "  Hook with C++ here")) OpenCppHooks(a);
        ImGui::SetItemTooltip("Adds a HOOK(\"...\") for this address to the Scripts window, filled in from the\n"
                              "function: its arguments, the fields it uses and its return type.");
        if (ImGui::MenuItem(ICON_CODE "  Hook with C++ here, found by AOB")) OpenCppHooksByAob(a);
        ImGui::SetItemTooltip("The same, but the HOOK finds this instruction by a byte pattern\n"
                              "(HOOK(\"aob:game.exe:48 8B ...\")) instead of a fixed address, so it keeps\n"
                              "working after the game updates.");
    }
    if (ImGui::MenuItem(ICON_ADD "  Trampoline cave (original still runs)")) InstallCaveAt(a);
    ImGui::SetItemTooltip("Hooks this entry with a jump to a new code cave sized for it, then opens the cave\n"
                          "in the Memory View so you can write your own code there.");
    if (ImGui::MenuItem(ICON_FORWARD "  Redirect to another function..."))
    {
        OpenDetours(a);
        m_focusDetourTarget = true;
    }
    ImGui::SetItemTooltip("Opens the Detours tab with this entry selected; type where it should jump to.");
    ImGui::SeparatorText("Cheat table");
    if (ImGui::MenuItem(ICON_PIN "  NOP script here")) TableAddNopScript(a);
    ImGui::SetItemTooltip("Adds a cheat-table entry that stops this instruction from running while ticked\n"
                          "(freezes what it writes), found by an AOB signature so it survives updates.");
    if (ImGui::MenuItem(ICON_CHIP "  Detour script here")) TableAddDetourScript(a);
    ImGui::SetItemTooltip("Adds an asm script to the cheat table that jumps from this instruction to a new\n"
                          "code cave, runs the original instructions there and jumps back. Write your code\n"
                          "at the marked spot and tick the box to switch it on.");
    ImGui::Separator();
    if (ImGui::MenuItem(ICON_SETTINGS "  Open in Detours tab...")) OpenDetours(a);
    ImGui::EndMenu();
}

void App::OpenCppHooks(uint64_t entry)
{
    OpenWindow(m_showCppHook, kWinCppHook);
    if (!entry) return;
    const std::string expr = m_proc.Symbolize(entry);
    if (m_cppHookOwnTab) CppHookInOwnTab(entry, expr);
    else CppInsertHook(entry, expr);
    snprintf(m_cppEntry, sizeof(m_cppEntry), "%s", expr.c_str());
}

void App::OpenCppHooksByAob(uint64_t entry)
{
    const SigMakerResult sig = MakeSignature(m_proc, entry, m_sigOpts);
    if (!sig.ok || !sig.unique)
    {
        Log("Hook by AOB: no unique pattern at " + m_proc.Symbolize(entry) +
            (sig.error.empty() ? std::string() : ": " + sig.error) + " - hooked by address instead.");
        OpenCppHooks(entry);
        return;
    }
    std::string module;
    for (const ModuleInfo& m : m_proc.Modules())
        if (entry >= m.base && entry < m.base + m.size) module = m.name;
    const std::string expr = "aob:" + (module.empty() ? std::string() : module + ":") + sig.pattern.ToIda();
    m_cppAob[expr] = { m_proc.Pid(), entry + (uint64_t)sig.pattern.resultOffset, {} }; // just proven unique here
    OpenWindow(m_showCppHook, kWinCppHook);
    if (m_cppHookOwnTab) CppHookInOwnTab(entry, expr);
    else CppInsertHook(entry, expr);
}

std::string App::CppStarter() const
{
    return
        "#include \"memhook.h\"\n"
        "using namespace memhook;\n"
        "\n"
        "// F5 compiles and applies, F6 runs main. Guide (F1) lists everything you can use.\n"
        "// Add a hook: right-click an instruction > Detour this function > Hook with C++ here.\n"
        "\n"
        "// HOOK(\"game.exe+1A2B30\") {\n"
        "//     Mem<int>(ctx.rax) -= 20;\n"
        "//     ctx.Skip();\n"
        "// }\n"
        "\n"
        "// argv[1], argv[2], ... are the words in the params box next to Run.\n"
        "int main(int argc, char** argv) {\n"
        "    Print(\"Hello from inside the game! %d param(s)\\n\", argc - 1);\n"
        "    return 0;\n"
        "}\n";
}

std::string App::CppInsnText(uint64_t address) const
{
    uint8_t buf[16] = {};
    if (!m_proc.Read(address, buf, sizeof(buf))) return {};
    if (const Detour* d = m_detours.Find(address)) // show what was there before we patched it
        memcpy(buf, d->original.data(), std::min(d->original.size(), sizeof(buf)));
    ZydisDecoder dec = MakeDecoder(m_proc.Is64());
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, buf, sizeof(buf), &ins, ops))) return {};
    return FormatInsn(MakeFormatter(), ins, ops, address);
}

namespace
{
// `s` as the inside of a C string literal.
std::string CEscape(const std::string& s)
{
    std::string o;
    for (char c : s)
    {
        if (c == '"' || c == '\\') o += '\\';
        o += c;
    }
    return o;
}
} // namespace

std::string App::CppHookSnippet(uint64_t address, const std::string& expr) const
{
    uint8_t buf[16] = {};
    m_proc.Read(address, buf, sizeof(buf));
    if (const Detour* d = m_detours.Find(address))
        memcpy(buf, d->original.data(), std::min(d->original.size(), sizeof(buf)));
    ZydisDecoder dec = MakeDecoder(true);
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    const bool decoded = ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, buf, sizeof(buf), &ins, ops));

    // The memory the instruction works on, as code: `Mem<int>(ctx.rsi + 0x8)`.
    std::string addr, type;
    for (int i = 0; decoded && i < ins.operand_count_visible && addr.empty(); i++)
    {
        const ZydisDecodedOperand& op = ops[i];
        if (op.type != ZYDIS_OPERAND_TYPE_MEMORY || op.mem.type != ZYDIS_MEMOP_TYPE_MEM) continue;
        if (op.mem.segment == ZYDIS_REGISTER_FS || op.mem.segment == ZYDIS_REGISTER_GS) continue;
        if (op.element_type == ZYDIS_ELEMENT_TYPE_FLOAT32) type = "float";
        else if (op.element_type == ZYDIS_ELEMENT_TYPE_FLOAT64) type = "double";
        else if (op.size == 8) type = "uint8_t";
        else if (op.size == 16) type = "int16_t";
        else if (op.size == 32) type = "int";
        else if (op.size == 64) type = "int64_t";
        else continue;
        auto regName = [](ZydisRegister r) {
            return std::string("ctx.") + ZydisRegisterGetString(ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r));
        };
        if (op.mem.base == ZYDIS_REGISTER_RIP)
        {
            const uint64_t abs = address + ins.length + (uint64_t)op.mem.disp.value;
            ModuleInfo m;
            addr = m_proc.ModuleFromAddress(abs, m) ? "Module(\"" + CEscape(m.name) + "\") + " + Hex(abs - m.base) : Hex(abs);
            continue;
        }
        if (op.mem.base != ZYDIS_REGISTER_NONE) addr = regName(op.mem.base);
        if (op.mem.index != ZYDIS_REGISTER_NONE)
        {
            if (!addr.empty()) addr += " + ";
            addr += regName(op.mem.index);
            if (op.mem.scale > 1) addr += " * " + std::to_string(op.mem.scale);
        }
        const int64_t disp = op.mem.disp.value;
        if (addr.empty()) addr = Hex((uint64_t)disp);
        else if (disp > 0) addr += " + " + Hex((uint64_t)disp);
        else if (disp < 0) addr += " - " + Hex((uint64_t)-disp);
    }

    const std::string lit = "\"" + CEscape(expr) + "\"";
    const std::string insn = decoded ? FormatInsn(MakeFormatter(), ins, ops, address) : "?";
    if (m_cppHookStyle == 3) return "HOOK(" + lit + ") {\n}\n";
    if (m_cppHookStyle == 2)
        return "// " + expr + ":  " + insn + "\nHOOK(" + lit + ") {\n    // Print(\"rcx = %llX\\n\", ctx.rcx);\n"
               "    // ctx.Skip();\n}\n";
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> originals;
    for (const Detour& d : m_detours.All()) originals.push_back({ d.entry, d.original });
    FunctionShape fn;
    const bool inFunction = AnalyzeFunction(m_proc, address, fn, &originals);

    std::string s;
    if (inFunction && fn.isEntry)
    {
        // A function's first instruction: its arguments by name, the fields it uses, and how to
        // replace its result.
        std::string params, types, names;
        for (size_t i = 0; i < fn.args.size(); i++)
        {
            const std::string n = "a" + std::to_string(i), sep = i ? ", " : "";
            params += sep + fn.args[i].type + " " + n;
            types += sep + fn.args[i].type;
            names += sep + n;
        }
        s = "// " + expr + ":  " + fn.ret + " fn(" + params + ")\n";
        s += "HOOK(" + lit + ") {\n";
        std::string watches;
        for (size_t i = 0; i < fn.args.size(); i++)
        {
            const FunctionShape::Arg& a = fn.args[i];
            const std::string n = "a" + std::to_string(i);
            s += "    " + a.type + " " + n + " = ctx.Arg<" + a.type + ">(" + std::to_string(i) + ");";
            if (!a.fields.empty())
            {
                s += "   //";
                for (size_t f = 0; f < a.fields.size() && f < 8; f++)
                    s += (f ? ", +" : " +") + Hex((uint64_t)a.fields[f].offset).substr(2) + " " + a.fields[f].type;
                if (a.fields.size() > 8) s += ", ...";
            }
            s += "\n";
            if (!a.pointer) watches += "    Watch(\"" + n + "\", " + n + ");\n";
            else if (a.fields.empty()) watches += "    Watch(\"" + n + "\", (void*)" + n + ");\n";
            for (size_t f = 0; a.pointer && f < a.fields.size() && f < 3; f++)
            {
                const std::string off = Hex((uint64_t)a.fields[f].offset);
                watches += "    Watch(\"" + n + "+" + off.substr(2) + "\", Mem<" + a.fields[f].type + ">(" + n + " + " + off + "));\n";
            }
        }
        // The function itself, decompiled and tidied, to copy from.
        int omitted = 0;
        const std::vector<std::string> body = m_cppHookStyle == 0
                                                  ? DecompileForHook(m_proc, fn.begin, 60, omitted, [this](uint64_t v) {
                                                        ModuleInfo m;
                                                        if (!m_proc.ModuleFromAddress(v, m)) return std::string();
                                                        return "Module(\"" + CEscape(m.name) + "\") + " + Hex(v - m.base);
                                                    })
                                                  : std::vector<std::string>{};
        if (!body.empty())
        {
            s += "\n    // What the game's function does (decompiled; a0.. are the arguments above):\n";
            for (const std::string& l : body) s += "    //   " + l + "\n";
            if (omitted)
                s += "    //   (" + std::to_string(omitted) + " instruction" + (omitted == 1 ? "" : "s") +
                     " it couldn't turn into C left out: float / SSE and the like)\n";
            s += "\n";
        }
        else s += watches + "\n";
        if (fn.ret == "void") s += "    // ctx.Return();\n";
        else
        {
            s += "    // " + fn.ret + " r = Fn<" + fn.ret + "(" + types + ")>(Original(" + lit + "))(" + names + ");\n";
            s += "    // ctx.Return(r);\n";
        }
        s += "}\n";
        return s;
    }

    // Inside a function: the instruction, and the memory or register it works on.
    s = "// " + expr + ":  " + insn;
    if (inFunction) s += "   (in " + m_proc.Symbolize(fn.begin) + ", +" + Hex(address - fn.begin).substr(2) + ")";
    s += "\nHOOK(" + lit + ") {\n";
    if (!addr.empty())
    {
        const std::string mem = "Mem<" + type + ">(" + addr + ")";
        s += "    Watch(" + lit + ", " + mem + ");\n";
        s += "    // " + mem + " = 0;\n";
    }
    else
    {
        std::string reg = "rcx";
        for (int i = 0; decoded && i < ins.operand_count_visible; i++)
            if (ops[i].type == ZYDIS_OPERAND_TYPE_REGISTER && ZydisRegisterGetClass(ops[i].reg.value) >= ZYDIS_REGCLASS_GPR8 &&
                ZydisRegisterGetClass(ops[i].reg.value) <= ZYDIS_REGCLASS_GPR64)
            {
                reg = ZydisRegisterGetString(ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, ops[i].reg.value));
                break;
            }
        s += "    Watch(\"" + reg + "\", ctx." + reg + ");\n";
    }
    s += "    // ctx.Skip();\n";
    s += "}\n";
    return s;
}

void App::CppInsertHook(uint64_t address, const std::string& expr)
{
    CppLoadSource();
    std::vector<CppHook::HookDecl> decls;
    std::string err;
    CppHook::ParseHooks(m_cppSource, decls, err);
    for (const auto& d : decls)
    {
        uint64_t a = 0;
        if (d.expr == expr || (CppResolveHook(d.expr, a, nullptr, CppAobNever) && a == address))
        {
            m_cppLog += "[HOOK(\"" + d.expr + "\") is already in the code, on line " + std::to_string(d.line) + "]\n";
            m_cppScrollLog = true;
            return;
        }
    }
    if (!m_cppSource.empty() && m_cppSource.back() != '\n') m_cppSource += '\n';
    m_cppSource += "\n" + CppHookSnippet(address, expr);
    m_cppSaveAt = ImGui::GetTime() + 0.5;
    m_cppLog += "[added HOOK(\"" + expr + "\") at the end of the code - edit it, then F5]\n";
    m_cppScrollLog = true;
}

void App::CppHookInOwnTab(uint64_t address, const std::string& expr)
{
    CppEnsureTabs();
    // Already hooked in some tab: show that one.
    for (int i = 0; i < (int)m_cppTabs.size(); i++)
    {
        int line = 0;
        CppWithTab(i, [&] {
            CppLoadSource();
            std::vector<CppHook::HookDecl> decls;
            std::string err;
            CppHook::ParseHooks(m_cppSource, decls, err);
            for (const auto& d : decls)
            {
                uint64_t a = 0;
                if (!line && (d.expr == expr || (CppResolveHook(d.expr, a, nullptr, CppAobNever) && a == address))) line = d.line;
            }
        });
        if (!line) continue;
        CppSwitchTab(i);
        m_cppSelectTab = i;
        m_cppLog += "[HOOK(\"" + expr + "\") is already in this tab, on line " + std::to_string(line) + "]\n";
        m_cppScrollLog = true;
        return;
    }
    // A short tab name: the symbol, or module+offset.
    std::string name = CppIsAobHook(expr) ? m_proc.Symbolize(address) : expr;
    if (name.size() > 32) name = name.substr(0, 31) + "~";
    // The open tab is still the untouched example (nothing hooked, nothing built): use it.
    CppLoadSource();
    const bool fresh = m_cppHooked.empty() && m_cppAppliedSource.empty() && m_cppSource == CppStarter();
    if (!fresh) CppNewTab(name);
    else m_cppTabs[m_cppActive].name = name;
    m_cppSource = "#include \"memhook.h\"\nusing namespace memhook;\n\n" + CppHookSnippet(address, expr);
    m_cppErrorLine = 0;
    m_cppSaveAt = ImGui::GetTime() + 0.5;
    m_cppLog += "[new tab for HOOK(\"" + expr + "\") - edit it, then F5]\n";
    m_cppScrollLog = true;
}

bool App::CppIsAobHook(const std::string& expr)
{
    size_t i = expr.find_first_not_of(" \t");
    return i != std::string::npos && expr.size() >= i + 4 && _strnicmp(expr.c_str() + i, "aob:", 4) == 0;
}

bool App::CppAobSearched(const std::string& expr) const
{
    auto it = m_cppAob.find(expr);
    return it != m_cppAob.end() && it->second.pid == m_proc.Pid();
}

bool App::CppResolveHook(const std::string& expr, uint64_t& address, std::string* error, CppAobMode mode)
{
    if (!CppIsAobHook(expr)) return EvaluateAddress(m_proc, expr, address, error);
    auto fail = [&](const std::string& why) {
        if (error) *error = why;
        return false;
    };
    if (!m_proc.IsOpen()) return fail("attach to a process first");

    auto it = m_cppAob.find(expr);
    if (it != m_cppAob.end() && it->second.pid == m_proc.Pid())
    {
        const CppAobResult& c = it->second;
        // Hooked: our jump replaced some of the bytes the pattern matched, so a new scan can't find it.
        if (c.address && m_detours.Find(c.address)) { address = c.address; return true; }
        if (mode != CppAobRescan)
        {
            if (!c.address) return fail(c.error);
            address = c.address;
            return true;
        }
    }
    else if (mode == CppAobNever) return fail("not searched yet: F5 searches for the pattern");

    // "aob:game.exe:48 8B ?? | 89 ..." or "aob:48 8B ..." (all executable memory).
    std::string body = expr.substr(expr.find_first_not_of(" \t") + 4), module;
    const size_t colon = body.find(':');
    if (colon != std::string::npos)
    {
        module = Trim(body.substr(0, colon));
        body = body.substr(colon + 1);
    }
    CppAobResult res;
    res.pid = m_proc.Pid();
    AobPattern pat;
    std::string perr;
    AobScanOptions o;
    o.executableOnly = true;
    o.includeMapped = false;
    std::string scope = "executable memory";
    ModuleInfo mod;
    if (!pat.Parse(body, perr)) res.error = "bad pattern: " + perr;
    else if (!module.empty() && !m_proc.FindModule(module, mod)) res.error = "no module named \"" + module + "\" is loaded";
    else
    {
        if (!module.empty())
        {
            o.start = mod.base;
            o.end = mod.base + mod.size;
            scope = mod.name;
        }
        const std::vector<uint64_t> hits = AobFind(m_proc, pat, o, 2);
        if (hits.empty()) res.error = "the pattern isn't in " + scope + " (the game changed? AOB Scan > Find similar)";
        else if (hits.size() > 1)
            res.error = "the pattern matches more than one place in " + scope +
                        ": make it longer (right-click the instruction > Make AOB signature here)";
        else res.address = hits[0];
    }
    m_cppAob[expr] = res;
    if (!res.address) return fail(res.error);
    address = res.address;
    return true;
}

bool App::CppPrepareSites(const std::string& source, const char* kind, std::vector<uint64_t>& owned,
                          std::vector<CppHook::Site>& sites, std::string& error)
{
    sites.clear();
    std::vector<CppHook::HookDecl> decls;
    if (!CppHook::ParseHooks(source, decls, error)) return false;
    if (!decls.empty() && !m_proc.Is64()) { error = "Scripts need a 64-bit target."; return false; }

    std::vector<uint64_t> fresh; // installed by this call: taken back out if a later HOOK fails
    auto fail = [&](const CppHook::HookDecl& d, const std::string& what) {
        error = "line " + std::to_string(d.line) + ": " + what;
        for (uint64_t a : fresh)
        {
            m_detours.Remove(m_proc, a);
            owned.erase(std::remove(owned.begin(), owned.end(), a), owned.end());
        }
        sites.clear();
        return false;
    };
    for (const auto& d : decls)
    {
        uint64_t a = 0;
        std::string err;
        if (!CppResolveHook(d.expr, a, &err, CppAobRescan))
            return fail(d, "can't find \"" + d.expr + "\"" + (err.empty() ? std::string() : ": " + err));
        for (const auto& s : sites)
            if (s.address == a) return fail(d, "\"" + d.expr + "\" is the same address as \"" + s.expr + "\"");
        const Detour* det = m_detours.Find(a);
        const bool mine = std::find(owned.begin(), owned.end(), a) != owned.end();
        if (det && !(mine && det->slotHook))
            return fail(d, m_proc.Symbolize(a) + " already has a " + det->kind + " detour. Remove it first (Detours tab).");
        for (const auto& other : m_detours.All())
            if (a > other.entry && a < other.entry + other.stolenLen)
                return fail(d, "\"" + d.expr + "\" is inside the bytes patched by the detour at " +
                                   m_proc.Symbolize(other.entry) + ". Hook a different instruction.");
        if (!det)
        {
            uint64_t tramp = 0;
            if (!m_detours.InstallHook(m_proc, a, 0, tramp, err, kind)) return fail(d, "can't hook \"" + d.expr + "\": " + err);
            fresh.push_back(a);
            if (!mine) owned.push_back(a);
            det = m_detours.Find(a);
        }
        sites.push_back({ d.expr, a, det->trampoline, det->skipTo,
                          SkipMovesStack(det->original) ? cpphookipc::kSiteSkipMovesStack : 0u, det->cave, det->original });
    }
    return true;
}

// A script an earlier x90 left running (it was closed, not detached): its HOOKs' detours become ours, so
// F5 reuses them instead of hooking the same instructions twice, and Detach / switching off removes them.
// Only hooks whose jump is still in place are taken over.
void App::CppAdopt(CppHook& h, std::vector<uint64_t>& owned, std::vector<CppHook::Site>* applied)
{
    const cpphookipc::Block* b = h.SharedBlock();
    if (!b) return;
    const uint32_t n = std::min<uint32_t>((uint32_t)b->siteCount, cpphookipc::kMaxSites);
    for (uint32_t i = 0; i < n; i++)
    {
        const cpphookipc::Site& s = b->sites[i];
        if (!s.address || !s.cave || !s.originalLen || s.originalLen > sizeof(s.original)) continue;
        if (m_detours.Find(s.address)) continue;
        std::vector<uint8_t> now(s.originalLen);
        if (!m_proc.ReadExact(s.address, now.data(), now.size())) continue;
        uint64_t to = 0;
        if (now.size() >= 5 && now[0] == 0xE9)
        {
            int32_t rel;
            memcpy(&rel, &now[1], 4);
            to = s.address + 5 + (int64_t)rel;
        }
        else if (now.size() >= 14 && now[0] == 0xFF && now[1] == 0x25 && !now[2] && !now[3] && !now[4] && !now[5])
            memcpy(&to, &now[6], 8);
        if (to != s.cave) continue; // not our jump any more
        uint64_t slot = 0;
        m_proc.ReadPointer(s.cave + 8, slot);
        Detour d;
        d.entry = s.address;
        d.original.assign(s.original, s.original + s.originalLen);
        d.hook = now;
        d.target = slot;
        d.cave = s.cave;
        // InstallHook's layout: 16-byte dispatch, the stolen bytes, a jump back as long as the entry's
        // jump. CaveForAddress needs it, or an adopted cave could itself be hooked.
        d.caveSize = 16 + s.originalLen + (now[0] == 0xE9 ? 5 : 14);
        d.stolenLen = s.originalLen;
        d.kind = "C++ hook";
        d.slotHook = true;
        d.trampoline = s.trampoline;
        d.skipTo = s.skipTo;
        d.location = m_proc.Symbolize(s.address);
        if (!m_detours.Adopt(d)) continue;
        if (std::find(owned.begin(), owned.end(), s.address) == owned.end()) owned.push_back(s.address);
        const std::string expr(s.expr, strnlen(s.expr, sizeof(s.expr)));
        if (CppIsAobHook(expr)) m_cppAob[expr] = { m_proc.Pid(), s.address, {} }; // its bytes are our jump now
        if (applied) applied->push_back({ expr, s.address, s.trampoline, s.skipTo, s.flags, s.cave, d.original });
    }
}

void App::CppReconnect()
{
    if (!m_proc.IsOpen() || !m_proc.Is64()) return;
    CppEnsureTabs();
    const DWORD pid = m_proc.Pid();
    std::string err;
    int scripts = 0;
    for (int i = 0; i < (int)m_cppTabs.size(); i++)
        CppWithTab(i, [&] {
            if (!CppHook::LiveInGame(pid, m_cpp->Channel()) || !m_cpp->Attach(m_proc, err)) return;
            m_cppAppliedSites.clear();
            CppAdopt(*m_cpp, m_cppHooked, &m_cppAppliedSites);
            scripts++;
        });
    ForEachEntry(m_table.entries, [&](CtEntry& e, int) {
        if (e.kind != CtKind::Cpp || !CppHook::LiveInGame(pid, (uint32_t)e.id)) return;
        if (!e.cpp) e.cpp = std::make_shared<CppHook>((uint32_t)e.id);
        if (!e.cpp->Attach(m_proc, err)) return;
        CppAdopt(*e.cpp, e.hookEntries, nullptr);
        // On unless its last command was to switch off.
        e.active = strncmp(e.cpp->SharedBlock()->args, "@x90:disable", 12) != 0;
        e.builtSource.clear(); // switching it on again rebuilds
        scripts++;
    });
    if (scripts) Log("Reconnected to " + std::to_string(scripts) + " C++ script(s) still running in the game");
    if (OverlayHost::Running(pid)) StartOverlayAgent(); // logs that it reconnected
}

namespace
{
// The first tab's code is kept here between sessions (next to the layout .ini, in %APPDATA%\x90).
const std::wstring& CppSourceFile()
{
    static const std::wstring path = DataPath(L"hooks.cpp", L"x90_hooks.cpp");
    return path;
}
}

std::wstring App::CppTabPath(const CppTab& t) const
{
    if (_stricmp(t.file.c_str(), "hooks.cpp") == 0) return CppSourceFile();
    return DataDir() + L"\\" + Utf8ToWide(t.file.c_str());
}

void App::CppSwap(CppTab& t)
{
    using std::swap;
    swap(m_cpp, t.hook);
    swap(m_cppEntry, t.entry);
    swap(m_cppHooked, t.hooked);
    swap(m_cppAppliedSites, t.appliedSites);
    swap(m_cppBuildSites, t.buildSites);
    swap(m_cppAppliedSource, t.appliedSource);
    swap(m_cppBuildSource, t.buildSource);
    swap(m_cppSource, t.source);
    swap(m_cppLog, t.log);
    swap(m_cppErrorLine, t.errorLine);
    swap(m_cppScrollToError, t.scrollToError);
    swap(m_cppScrollLog, t.scrollLog);
    swap(m_cppRunPending, t.runPending);
    swap(m_cppInit, t.init);
    swap(m_cppSaveAt, t.saveAt);
    swap(m_cppRunArgs, t.runArgs);
}

void App::CppWithTab(int i, const std::function<void()>& fn)
{
    if (i == m_cppCur || i < 0 || i >= (int)m_cppTabs.size())
    {
        if (i == m_cppCur) fn();
        return;
    }
    const int was = m_cppCur;
    CppSwap(m_cppTabs[i]);
    m_cppCur = i;
    fn();
    CppSwap(m_cppTabs[i]);
    m_cppCur = was;
}

// A tab's DLL channel comes from its file name, so the same tab finds its script again after x90
// restarts (CppReconnect): hooks.cpp is 0, hooks-N.cpp is 0x40000000 + N.
uint32_t App::CppTabChannel(const CppTab& t)
{
    const char* f = t.file.c_str();
    if (_stricmp(f, "hooks.cpp") == 0) return 0;
    unsigned n = 0;
    char tail[8] = "";
    if (sscanf_s(f, "hooks-%u%7s", &n, tail, (unsigned)sizeof(tail)) == 2 && _stricmp(tail, ".cpp") == 0 && n > 0 &&
        n < 0x0FFFFFFF)
        return 0x40000000u + n;
    return m_cppNextChannel++;
}

void App::CppEnsureTabs()
{
    if (m_cppTabs.empty())
    {
        CppTab t;
        t.name = "Hooks";
        t.file = "hooks.cpp";
        t.uid = m_cppNextUid++;
        m_cppTabs.push_back(std::move(t));
    }
    if (m_cppActive < 0 || m_cppActive >= (int)m_cppTabs.size()) m_cppActive = m_cppCur = 0;
    // The m_cpp* members hold the active tab; every other tab owns its hook (its own DLL channel).
    if (!m_cppChannelsSet)
    {
        // First time: the hook x90 started with goes to whichever tab is active, so give it that tab's channel.
        m_cppChannelsSet = true;
        const uint32_t ch = CppTabChannel(m_cppTabs[m_cppActive]);
        if (m_cpp->Channel() != ch && !m_cpp->Attached()) m_cpp = std::make_unique<CppHook>(ch);
    }
    for (int i = 0; i < (int)m_cppTabs.size(); i++)
        if (i != m_cppActive && !m_cppTabs[i].hook) m_cppTabs[i].hook = std::make_unique<CppHook>(CppTabChannel(m_cppTabs[i]));
}

void App::CppSwitchTab(int i)
{
    if (i == m_cppActive || i < 0 || i >= (int)m_cppTabs.size()) return;
    CppSwap(m_cppTabs[m_cppActive]); // active state back into its slot
    CppSwap(m_cppTabs[i]);           // and the new one's out of it
    m_cppActive = m_cppCur = i;
    CppLoadSource();
}

int App::CppNewTab(const std::string& name)
{
    // A file no other tab uses and that isn't on disk already.
    std::string file;
    for (int n = 2;; n++)
    {
        file = "hooks-" + std::to_string(n) + ".cpp";
        bool used = false;
        for (const auto& t : m_cppTabs) used |= _stricmp(t.file.c_str(), file.c_str()) == 0;
        if (used) continue;
        CppTab probe;
        probe.file = file;
        if (GetFileAttributesW(CppTabPath(probe).c_str()) == INVALID_FILE_ATTRIBUTES) break;
    }
    CppTab t;
    t.name = name;
    t.file = file;
    t.uid = m_cppNextUid++;
    t.hook = std::make_unique<CppHook>(CppTabChannel(t));
    m_cppTabs.push_back(std::move(t));
    const int i = (int)m_cppTabs.size() - 1;
    CppSwitchTab(i);
    m_cppSelectTab = i;
    return i;
}

void App::CppCloseTab(int i)
{
    if (m_cppTabs.size() < 2 || i < 0 || i >= (int)m_cppTabs.size()) return;
    const std::wstring path = CppTabPath(m_cppTabs[i]);
    // Unhook what it hooked and unload its DLL.
    CppWithTab(i, [&] {
        for (uint64_t a : m_cppHooked)
            if (m_proc.IsOpen() && m_detours.Find(a)) m_detours.Remove(m_proc, a);
        m_cppHooked.clear();
        m_cpp->Detach();
        m_cppSaveAt = 0;
    });
    if (i == m_cppActive) CppSwitchTab(i + 1 < (int)m_cppTabs.size() ? i + 1 : i - 1);
    // The closed tab's slot holds its (now detached) state either way; drop it.
    m_cppTabs.erase(m_cppTabs.begin() + i);
    if (m_cppActive > i) m_cppActive--;
    m_cppCur = m_cppActive;
    DeleteFileW(path.c_str());
    m_cppSelectTab = m_cppActive;
}

void App::CppPollAll()
{
    CppEnsureTabs();
    const CppHook::BuildOptions bo = CppHook::GetBuildOptions();
    if (bo.includeDirs != m_cppIncludeDirs || bo.libDirs != m_cppLibDirs || bo.libs != m_cppLibs ||
        bo.warnings != m_cppWarnings || bo.smallDll != m_cppSmallDll || bo.menuKey != m_dllMenuKey)
        CppHook::SetBuildOptions({ m_cppIncludeDirs, m_cppLibDirs, m_cppLibs, m_cppWarnings, m_cppSmallDll, m_dllMenuKey });
    for (int i = 0; i < (int)m_cppTabs.size(); i++) CppWithTab(i, [&] { CppPoll(); });
}

void App::CppLoadSource()
{
    if (m_cppInit) return;
    CppEnsureTabs();
    ReadTextFile(CppTabPath(m_cppTabs[m_cppCur]), m_cppSource);
    if (m_cppSource.empty()) m_cppSource = CppStarter();
    // HOOK("\"my-game.exe\"+1A2B") from older builds: the quotes aren't needed, so drop them (and save).
    const std::string tidy = UnquoteHookModules(m_cppSource);
    if (tidy != m_cppSource)
    {
        m_cppSource = tidy;
        CppSaveSource();
    }
    m_cppInit = true;
}

void App::FlushPendingSaves()
{
    for (int i = 0; i < (int)m_cppTabs.size(); i++)
        CppWithTab(i, [&] { if (m_cppSaveAt != 0) CppSaveSource(); });
    StructFlushSave();
    if (m_hkSaveAt > 0)
    {
        m_hkSaveAt = 0;
        SaveHotkeys();
    }
}

void App::CppSaveSource()
{
    CppEnsureTabs();
    WriteTextFile(CppTabPath(m_cppTabs[m_cppCur]), m_cppSource);
    m_cppSaveAt = 0;
}

void App::CppApply()
{
    if (m_cpp->Busy() || !m_proc.IsOpen()) return;
    CppSaveSource();
    if (m_cppActive >= 0 && m_cppActive < (int)m_cppTabs.size()) m_cpp->SetName(m_cppTabs[m_cppActive].name);
    std::vector<CppHook::Site> sites;
    std::string err;
    if (!CppPrepareSites(m_cppSource, "C++ hook", m_cppHooked, sites, err) ||
        !m_cpp->StartApply(m_proc, sites, m_cppSource, err))
    {
        m_cppErrorLine = err.rfind("line ", 0) == 0 ? atoi(err.c_str() + 5) : 0;
        m_cppScrollToError = m_cppErrorLine > 0;
        m_cppLog += "error: " + err + "\n";
        m_cppScrollLog = true;
        return;
    }
    m_cppBuildSites = sites;
    m_cppBuildSource = m_cppSource;
    m_cppErrorLine = 0;
}

bool App::CodeBox(const char* id, std::string& text, const ImVec2& size, int lang, int markLine, bool scrollToMark)
{
    if (m_cppHighlight && m_mono)
    {
        if (lang != 0) return Glass::CodeEditor(id, text, size, lang, m_mono, markLine, scrollToMark);
        // C++: the game's module names complete too, and hovering a HOOK("...") shows the code it hooks.
        const double now = ImGui::GetTime();
        if (now - m_codeAssistAt > 2.0)
        {
            m_codeAssistAt = now;
            m_codeAssist.names.clear();
            if (m_proc.IsOpen())
                for (const ModuleInfo& m : m_proc.Modules()) m_codeAssist.names.push_back(m.name);
            if (!m_codeAssist.hover) m_codeAssist.hover = [this](const std::string& line, int col) { return CodeHoverTip(line, col); };
        }
        // And whatever its #includes declare, read in the background (searched like a build does).
        static const std::string userInclude = WideToUtf8(DataDir().c_str()) + "\\include";
        HeaderIndex::Watch(id, text, userInclude + ";" + m_cppIncludeDirs, CppHook::SystemIncludeDirs());
        m_codeAssist.headers = HeaderIndex::Current();
        m_codeAssist.headerStatus = HeaderIndex::Status();
        if (!m_codeAssist.doc) m_codeAssist.doc = [this](const std::string& name) { return CodeDoc(name); };
        if (!m_codeAssist.openHeader)
            m_codeAssist.openHeader = [this](const std::string& path, int line) { OpenHeaderPeek(path, line); };
        // Errors while typing: each box has its own background check.
        m_codeAssist.diags.clear();
        if (m_cppLiveCheck)
        {
            std::string why;
            auto& lint = m_linters[id];
            if (!lint && m_cpp && m_cpp->Available(why)) lint = std::make_unique<CppLinter>();
            if (lint)
            {
                lint->Update(text);
                for (const CppLinter::Diag& d : lint->Diags()) m_codeAssist.diags.push_back({ d.line, d.error, d.text });
            }
        }
        return Glass::CodeEditor(id, text, size, lang, m_mono, markLine, scrollToMark, &m_codeAssist);
    }
    if (m_mono) ImGui::PushFont(m_mono);
    const bool changed = ImGui::InputTextMultiline(id, &text, size, ImGuiInputTextFlags_AllowTabInput);
    if (m_mono) ImGui::PopFont();
    return changed;
}

std::string App::CodeHoverTip(const std::string& line, int col)
{
    // Find HOOK("...") / Original("...") and read the literal as the compiler does (\" and \\ escapes).
    size_t key = std::string::npos, at = 0;
    for (const char* k : { "HOOK(\"", "Original(\"" })
        if ((key = line.find(k)) != std::string::npos)
        {
            at = key + strlen(k);
            break;
        }
    if (key == std::string::npos) return {};
    std::string expr;
    size_t end = at;
    for (; end < line.size() && line[end] != '"'; end++)
    {
        if (line[end] == '\\' && end + 1 < line.size()) end++;
        expr += line[end];
    }
    if (end >= line.size()) return {};
    // A hovered column counts only over the HOOK("...") itself, so other names on the line keep their help.
    const size_t close = line.find(')', end);
    if (col >= 0 && ((size_t)col < key || (size_t)col > (close == std::string::npos ? end : close))) return {};

    // The same line a moment ago: reuse the answer (this runs every frame while hovering).
    const double now = ImGui::GetTime();
    if (line == m_hoverLine && now - m_hoverAt < 1.0) return m_hoverTip;
    m_hoverLine = line;
    m_hoverAt = now;
    m_hoverTip.clear();
    if (!m_proc.IsOpen()) return m_hoverTip = expr + "\nAttach to a process to see the code there.";
    uint64_t address = 0;
    std::string why;
    if (!CppResolveHook(expr, address, &why))
        return m_hoverTip = expr + "\nDoesn't resolve to an address in this process" + (why.empty() ? "." : ": " + why);

    uint8_t buf[96] = {};
    const size_t got = m_proc.Read(address, buf, sizeof(buf));
    if (const Detour* d = m_detours.Find(address)) // the game's bytes, not our jump
        memcpy(buf, d->original.data(), std::min(d->original.size(), sizeof(buf)));
    m_hoverTip = expr + "   " + ToHex(address) + (m_detours.Find(address) ? "   (hooked)" : "") + "\n";
    ZydisDecoder dec = MakeDecoder(m_proc.Is64());
    const ZydisFormatter fmt = MakeFormatter();
    size_t off = 0;
    for (int n = 0; n < 8 && off < got; n++)
    {
        ZydisDecodedInstruction ins;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, buf + off, got - off, &ins, ops))) break;
        m_hoverTip += "\n  " + m_proc.Symbolize(address + off) + "   " + FormatInsn(fmt, ins, ops, address + off);
        off += ins.length;
        if (ins.meta.category == ZYDIS_CATEGORY_RET) break;
    }
    if (got == 0) m_hoverTip += "\n  (can't read memory there)";
    return m_hoverTip;
}

bool App::EndIfNoProcess(const char* icon, const char* hint)
{
    if (m_proc.IsOpen()) return false;
    if (Glass::EmptyState(icon, "No process", hint, ICON_LINK "  Attach to process")) m_openPicker = true;
    ImGui::End();
    return true;
}

void App::CppCompile()
{
    if (m_cpp->Busy()) return;
    CppSaveSource();
    if (m_cppActive >= 0 && m_cppActive < (int)m_cppTabs.size()) m_cpp->SetName(m_cppTabs[m_cppActive].name);
    std::string err;
    if (!m_cpp->StartCompile(m_cppSource, err))
    {
        m_cppLog += "[" + err + "]\n";
        m_cppScrollLog = true;
        return;
    }
    m_cppErrorLine = 0;
    m_cppLog += "[compiling to check...]\n";
    m_cppScrollLog = true;
}

void App::CppRun()
{
    std::string err;
    if (m_cpp->StartRun(m_cppRunArgs, err)) m_cppRunPending = true;
    else
    {
        m_cppLog += "[" + err + "]\n";
        m_cppScrollLog = true;
    }
}

void App::CppPoll()
{
    // A HOOK whose detour was removed elsewhere (Detours tab) is forgotten, for every tab (not only
    // the one on screen): otherwise closing or rebuilding this tab later would remove whatever
    // detour sits at that address by then.
    m_cppHooked.erase(std::remove_if(m_cppHooked.begin(), m_cppHooked.end(),
                                     [&](uint64_t e) { return !m_detours.Find(e); }),
                      m_cppHooked.end());
    bool ok = false;
    std::string log;
    std::vector<uint64_t> thunks;
    if (m_cpp->FinishApply(ok, log, thunks))
    {
        if (m_cpp->CheckOnly())
        {
            m_cppErrorLine = ok ? 0 : CppHook::FirstErrorLine(log);
            m_cppScrollToError = m_cppErrorLine > 0;
            if (!log.empty()) m_cppLog += log;
            m_cppLog += ok ? "[compiled OK, no errors - F5 to apply it]\n" : "[compile failed]\n";
            if (ok && !m_cpp->DllPath().empty()) m_cppLog += "[DLL: " + m_cpp->DllPath() + "]\n";
        }
        else if (ok)
        {
            m_cppErrorLine = 0;
            // Point each HOOK's detour at its new thunk.
            int armed = 0;
            for (size_t i = 0; i < m_cppBuildSites.size(); i++)
            {
                const CppHook::Site& s = m_cppBuildSites[i];
                if (!m_detours.Find(s.address)) continue;
                const uint64_t thunk = i < thunks.size() ? thunks[i] : 0;
                m_detours.SetHookTarget(m_proc, s.address, thunk ? thunk : s.trampoline);
                if (thunk) armed++;
            }
            // Unhook the addresses whose HOOK was taken out of the code.
            for (auto it = m_cppHooked.begin(); it != m_cppHooked.end();)
            {
                bool used = false;
                for (const auto& s : m_cppBuildSites) used |= s.address == *it;
                if (used) { ++it; continue; }
                m_detours.Remove(m_proc, *it);
                it = m_cppHooked.erase(it);
            }
            m_cppAppliedSites = m_cppBuildSites;
            m_cppAppliedSource = m_cppBuildSource;
            if (!log.empty()) m_cppLog += log; // warnings
            m_cppLog += "[build " + std::to_string(m_cpp->LoadGen()) + " is live" +
                        (armed ? ", " + std::to_string(armed) + (armed == 1 ? " HOOK active" : " HOOKs active") : std::string()) +
                        "]\n";
            if (!m_cpp->DllPath().empty()) m_cppLog += "[DLL: " + m_cpp->DllPath() + "]\n";
            Log("Script build " + std::to_string(m_cpp->LoadGen()) + " applied.");
        }
        else
        {
            m_cppErrorLine = CppHook::FirstErrorLine(log);
            m_cppScrollToError = m_cppErrorLine > 0;
            m_cppLog += log + "[build failed]\n";
            Log("Script build failed.");
        }
        m_cppScrollLog = true;
    }
    if (m_cpp->Attached())
    {
        const size_t before = m_cppLog.size();
        m_cpp->DrainOutput(m_cppLog);
        if (m_cppLog.size() != before) m_cppScrollLog = true;
    }
    if (m_cppRunPending && !m_cpp->Running()) m_cppRunPending = false;
    // Keep the output bounded: a chatty HOOK can print thousands of lines a second.
    TrimLog(m_cppLog, 512u << 10, 384u << 10);
    if (m_cppSaveAt != 0 && ImGui::GetTime() >= m_cppSaveAt) CppSaveSource();
}

void App::DrawBuiltDllButton(const std::string& dll, const char* noDllTip)
{
    ImGui::PushID(dll.c_str());
    if (ImGui::Button(ICON_OPEN "  DLL")) ImGui::OpenPopup("##dll");
    ImGui::SetItemTooltip("%s", dll.empty() ? ("The folder the built DLLs go to (%APPDATA%\\x90\\builds).\n" + std::string(noDllTip)).c_str()
                                            : ("The last good build, to use outside x90 too:\n" + dll).c_str());
    if (ImGui::BeginPopup("##dll"))
    {
        static std::string s_err; // the last key change that couldn't be written, for this popup
        ImGui::TextDisabled("%s", dll.empty() ? "No build yet." : dll.c_str());
        if (ImGui::Button(ICON_OPEN "  Show in folder")) { ShowBuiltDll(dll); ImGui::CloseCurrentPopup(); }
        ImGui::Separator();
        ImGui::AlignTextToFramePadding();
        ImGui::TextUnformatted("In-game menu key");
        ImGui::SameLine();
        ImGui::SetNextItemWidth(Px(110));
        if (MenuKeyCombo("##dllkey", m_dllMenuKey))
        {
            s_err.clear();
            if (!dll.empty() && GetFileAttributesA(dll.c_str()) != INVALID_FILE_ATTRIBUTES &&
                !CppHook::SetDllMenuKey(dll, m_dllMenuKey))
                s_err = "Couldn't change the DLL: it's loaded in a game (unload it first), or it was built before this setting.";
        }
        ImGui::TextDisabled("When another tool loads the DLL (no x90), this key shows its Checkbox / Slider menu\n"
                            "in the game. Changing it updates the DLL now; no rebuild needed.");
        if (!s_err.empty()) ErrorText("%s", s_err.c_str());
        ImGui::EndPopup();
    }
    ImGui::PopID();
}

// Explorer at a built script DLL (selected), or at the builds folder when there's none yet.
void App::ShowBuiltDll(const std::string& dll)
{
    if (!dll.empty() && GetFileAttributesA(dll.c_str()) != INVALID_FILE_ATTRIBUTES)
    {
        const std::string args = "/select,\"" + dll + "\"";
        ShellExecuteA(nullptr, "open", "explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
        return;
    }
    const std::string root = CppHook::BuildsRoot();
    CreateDirectoryA(root.c_str(), nullptr);
    ShellExecuteA(nullptr, "open", root.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

// No C++ compiler: set up the built-in one (license, then the one-time download with its progress), or
// where to get Visual Studio's. Shared by the C++ Hooks window and the cheat table's C++ entries.
void App::DrawCompilerSetup()
{
    if (toolchain::Ready())
    {
        ImGui::TextColored(ImVec4(0.55f, 0.85f, 0.6f, 1.0f), ICON_CHECK "  The C++ compiler is set up.");
        return;
    }
    const toolchain::Status st = toolchain::GetStatus();
    if (st.working)
    {
        ImGui::TextUnformatted("Setting up the C++ compiler:");
        ImGui::SameLine();
        ImGui::TextDisabled("%s", st.stage.c_str());
        char overlay[64] = "";
        float frac = -1.0f * (float)ImGui::GetTime(); // no byte count for this stage: indeterminate
        if (st.total)
        {
            frac = (float)((double)st.done / (double)st.total);
            snprintf(overlay, sizeof(overlay), "%llu / %llu MB", (unsigned long long)(st.done >> 20),
                     (unsigned long long)(st.total >> 20));
        }
        ImGui::ProgressBar(frac, ImVec2(-Px(90), 0), overlay);
        ImGui::SameLine();
        if (ImGui::Button("Cancel")) toolchain::Cancel();
        return;
    }
    ImGui::TextWrapped("No C++ compiler yet. x90 can set up its own: the clang compiler (from x90's GitHub) plus "
                       "Microsoft's C++ runtime and Windows SDK (from Microsoft), a one-time download of about %d MB "
                       "(about %d MB on disk, in %%APPDATA%%\\x90\\toolchain). Nothing is installed and no admin "
                       "rights are needed.", toolchain::kDownloadMB, toolchain::kDiskMB);
    ImGui::TextUnformatted("Those files come under Microsoft's license:");
    ImGui::SameLine();
    ImGui::TextLinkOpenURL("Visual Studio Build Tools license", toolchain::kLicenseUrl);
    if (st.failed)
    {
        ImGui::PushStyleColor(ImGuiCol_Text, kColErr);
        ImGui::TextWrapped(ICON_WARNING "  %s", st.error.c_str());
        ImGui::PopStyleColor();
    }
    if (ImGui::Button(st.failed ? ICON_REFRESH "  Accept and try again" : ICON_CHECK "  Accept and set up"))
        toolchain::StartSetup();
    ImGui::SetItemTooltip("Agree to the license above and download the files (they're checked against Microsoft's checksums).");
    ImGui::SameLine();
    ImGui::TextDisabled("or");
    ImGui::SameLine();
    ImGui::TextLinkOpenURL("install Visual Studio Build Tools", CppHook::kBuildToolsUrl);
}

void App::DrawCppHooks()
{
    CppLoadSource();

    if (!Glass::BeginPanel(kWinCppHook, &m_showCppHook, ImVec2(Px(720), Px(680)))) return;

    if (EndIfNoProcess(ICON_CODE, "Attach to a 64-bit process to hook and run C++ in it.")) return;

    std::string whyNot;
    if (!m_cpp->Available(whyNot) && CppHook::Searching())
        ImGui::TextDisabled("%s", whyNot.c_str());
    else if (!whyNot.empty())
    {
        DrawCompilerSetup();
        ImGui::Separator();
    }

    DrawCppTabBar();

    // A HOOK whose detour was removed elsewhere (Detours tab) is re-hooked by the next apply.
    m_cppHooked.erase(std::remove_if(m_cppHooked.begin(), m_cppHooked.end(),
                                     [&](uint64_t e) { return !m_detours.Find(e); }),
                      m_cppHooked.end());

    const bool busy = m_cpp->Busy();
    const bool loaded = m_cpp->Loaded() && m_cpp->LoadGen() > 0;
    const bool dirty = loaded && m_cppSource != m_cppAppliedSource;

    // Shortcuts while this window (or the editor in it) has focus.
    if (ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows))
    {
        if (ImGui::IsKeyPressed(ImGuiKey_F5, false) || ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_S)) CppApply();
        if (ImGui::IsKeyPressed(ImGuiKey_F7, false)) CppCompile();
        if (ImGui::IsKeyPressed(ImGuiKey_F6, false) && loaded && !busy) CppRun();
        if (ImGui::IsKeyPressed(ImGuiKey_F1, false)) OpenHookGuide();
    }

    // --- Toolbar: build, run, status ---
    ImGui::BeginDisabled(busy);
    if (ImGui::Button(ICON_CHECK "  Compile")) CppCompile();
    ImGui::SetItemTooltip("Compile only, to check for errors: nothing changes in the game (F7).");
    ImGui::SameLine();
    if (Glass::AccentButton(ICON_REFRESH "  Compile & Apply")) CppApply();
    ImGui::EndDisabled();
    ImGui::SetItemTooltip("Compile the code, hook every HOOK(\"...\") address in it, and hot-swap it into the\n"
                          "target (F5 or Ctrl+S). HOOKs you delete from the code are unhooked.");
    ImGui::SameLine();
    ImGui::BeginDisabled(!loaded || busy || m_cppRunPending);
    if (ImGui::Button(ICON_PLAY "  Run")) CppRun();
    ImGui::EndDisabled();
    ImGui::SetItemTooltip("Run main once, with the params on the right as argv[1], argv[2], ... (F6).\n"
                          "Code written with OnRun(args) instead gets them as one string.");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(Px(200));
    ImGui::InputTextWithHint("##cppargs", "params for main", m_cppRunArgs, sizeof(m_cppRunArgs));
    ImGui::SameLine();
    ImGui::AlignTextToFramePadding();
    if (busy)
    {
        static const char* dots[] = { "", ".", "..", "..." };
        ImGui::TextColored(kColAccent, "%s%s", m_cpp->Stage(), dots[(int)(ImGui::GetTime() * 3) % 4]);
    }
    else if (m_cppRunPending) ImGui::TextColored(kColAccent, ICON_PLAY "  Running...");
    else if (m_cppErrorLine) ErrorText("Error on line %d", m_cppErrorLine);
    else if (dirty) ImGui::TextColored(kColChanged, ICON_EDIT "  Edited - F5 to apply");
    else if (loaded) ImGui::TextColored(kColOk, ICON_SHIELD_FILL "  Build %u live", m_cpp->LoadGen());
    else ImGui::TextDisabled("Not built yet");

    // --- Insert a HOOK for an address ---
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Hook address");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(Px(240));
    const bool insertEnter = ImGui::InputTextWithHint("##cppentry", "game.exe+1A2B30", m_cppEntry, sizeof(m_cppEntry),
                                                      ImGuiInputTextFlags_EnterReturnsTrue);
    uint64_t entry = 0;
    const bool haveEntry = EvaluateAddress(m_proc, m_cppEntry, entry);
    ImGui::SameLine();
    ImGui::BeginDisabled(!haveEntry);
    if ((ImGui::Button(ICON_ADD "  Insert HOOK") || insertEnter) && haveEntry)
    {
        // Typed as a bare address? Write it as module+offset, so the code still works after a restart.
        std::string expr = Trim(m_cppEntry);
        if (expr.find_first_not_of("0123456789abcdefABCDEFxX") == std::string::npos) expr = m_proc.Symbolize(entry);
        CppInsertHook(entry, expr);
    }
    ImGui::EndDisabled();
    ImGui::SetItemTooltip("Add a HOOK(\"...\") { } block for this address to the end of the code,\n"
                          "with the instruction there and the memory it uses filled in.");
    ImGui::SameLine();
    if (ImGui::Button(ICON_CODE "  New")) ImGui::OpenPopup("##cppnew");
    ImGui::SetItemTooltip("Start over from the example code.");
    if (ImGui::BeginPopup("##cppnew"))
    {
        ImGui::TextUnformatted("Replace all the code with the example?");
        if (ImGui::Button("Replace"))
        {
            m_cppSource = CppStarter();
            m_cppErrorLine = 0;
            m_cppSaveAt = ImGui::GetTime() + 0.5;
            ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (ImGui::Button("Cancel")) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
    ImGui::SameLine();
    {
        // The built DLL, kept in %APPDATA%\x90\builds\<tab name>: open its folder with it selected.
        DrawBuiltDllButton(m_cpp->DllPath(), "Each script's last good build is kept there as <tab name>.dll.");
    }
    ImGui::SameLine();
    if (ImGui::Button(ICON_HELP "  Guide")) OpenHookGuide();
    ImGui::SetItemTooltip("Everything you can write in a hook: HOOK, ctx, Mem, Print, Watch, recipes,\n"
                          "and what each error means (F1).");

    // --- The HOOKs in the code, and how each is doing ---
    std::vector<CppHook::HookDecl> decls;
    std::string parseErr;
    if (!CppHook::ParseHooks(m_cppSource, decls, parseErr))
        ErrorText("%s", parseErr.c_str());
    else if (decls.empty())
        ImGui::TextDisabled("No HOOKs yet: type an address above and press Insert HOOK. main works without any.");
    for (size_t i = 0; i < decls.size(); i++)
    {
        const CppHook::HookDecl& d = decls[i];
        ImGui::PushID((int)i);
        uint64_t a = 0;
        std::string err;
        const bool pendingAob = CppIsAobHook(d.expr) && !CppAobSearched(d.expr) && m_proc.IsOpen();
        const bool resolved = CppResolveHook(d.expr, a, &err, CppAobNever);
        int live = -1; // index in the running build
        for (size_t k = 0; k < m_cppAppliedSites.size(); k++)
            if (m_cppAppliedSites[k].expr == d.expr && m_cppAppliedSites[k].address == a && m_detours.Find(a)) live = (int)k;
        if (!loaded) live = -1;

        ImGui::TextColored(pendingAob ? kColChanged : !resolved ? kColErr : live >= 0 ? kColOk : kColChanged, ICON_SHIELD_FILL);
        ImGui::SameLine();
        if (m_mono) ImGui::PushFont(m_mono);
        ImGui::Text("HOOK(\"%s\")", d.expr.c_str());
        if (m_mono) ImGui::PopFont();
        ImGui::SameLine();
        ImGui::TextDisabled("line %d", d.line);
        ImGui::SameLine();
        if (pendingAob) ImGui::TextColored(kColChanged, "AOB pattern - F5 searches for it");
        else if (!resolved) ImGui::TextColored(kColErr, "can't find it%s%s", err.empty() ? "" : ": ", err.c_str());
        else
        {
            const std::string insn = CppInsnText(a);
            if (m_mono) ImGui::PushFont(m_mono);
            ImGui::TextUnformatted(insn.empty() ? "?" : insn.c_str());
            if (m_mono) ImGui::PopFont();
            ImGui::SetItemTooltip("%s", m_proc.Symbolize(a).c_str());
            ImGui::SameLine();
            if (live >= 0) ImGui::TextDisabled("%lld hits", (long long)m_cpp->Hits(live));
            else ImGui::TextColored(kColChanged, "F5 to hook");
        }
        ImGui::PopID();
    }

    ImGui::Separator();

    // --- Editor (top) and output (bottom) ---
    // The output's height is the user's: drag the bar between the editor and the output.
    const float splitH = Px(7);
    const float avail = ImGui::GetContentRegionAvail().y;
    const float chrome = ImGui::GetFrameHeightWithSpacing() + splitH + ImGui::GetStyle().ItemSpacing.y;
    float outBody = std::min(Px((float)m_cppOutPx), std::max(Px(40), avail - chrome - Px(100)));
    const float outH = m_cppOutputOut ? 0.f : outBody + chrome;
    float editH = avail - outH;
    if (editH < Px(100)) editH = Px(100);
    const bool edited = CodeBox("##cppeditor", m_cppSource, ImVec2(-FLT_MIN, editH), 0, m_cppErrorLine, m_cppScrollToError);
    m_cppScrollToError = false;
    if (edited) m_cppSaveAt = ImGui::GetTime() + 1.0;
    if (!m_cppOutputOut)
    {
        const ImVec2 p = ImGui::GetCursorScreenPos();
        const float w = ImGui::GetContentRegionAvail().x;
        ImGui::InvisibleButton("##cppsplit", ImVec2(w, splitH));
        const bool hot = ImGui::IsItemHovered() || ImGui::IsItemActive();
        if (hot) ImGui::SetMouseCursor(ImGuiMouseCursor_ResizeNS);
        if (ImGui::IsItemActive() && ImGui::GetIO().MouseDelta.y != 0.f)
            m_cppOutPx = ImClamp((int)(m_cppOutPx - ImGui::GetIO().MouseDelta.y / Px(1)), 40, 3000);
        const float y = IM_ROUND(p.y + splitH * 0.5f);
        ImGui::GetWindowDrawList()->AddLine(ImVec2(p.x + w * 0.42f, y), ImVec2(p.x + w * 0.58f, y),
                                            ImGui::GetColorU32(hot ? ImGuiCol_Text : ImGuiCol_TextDisabled, hot ? 0.9f : 0.5f), Px(2));
        ImGui::SetItemTooltip("Drag to resize the output");
    }

    DrawCppWatches(*m_cpp);
    if (!m_cppOutputOut) DrawCppOutput();

    ImGui::End();
}

void App::DrawCppTabBar()
{
    if (!ImGui::BeginTabBar("##cpptabs", ImGuiTabBarFlags_AutoSelectNewTabs | ImGuiTabBarFlags_FittingPolicyScroll |
                                             ImGuiTabBarFlags_TabListPopupButton))
        return;
    const int sel = m_cppSelectTab == -2 ? m_cppActive : m_cppSelectTab;
    m_cppSelectTab = -1;
    const bool canClose = m_cppTabs.size() > 1;
    int pick = -1, rename = -1, close = -1;
    bool created = false;
    for (int i = 0; i < (int)m_cppTabs.size(); i++)
    {
        const CppTab& t = m_cppTabs[i];
        const std::string label = t.name + "###cpptab" + std::to_string(t.uid);
        bool open = true;
        if (ImGui::BeginTabItem(label.c_str(), canClose ? &open : nullptr, sel == i ? ImGuiTabItemFlags_SetSelected : 0))
        {
            pick = i;
            ImGui::EndTabItem();
        }
        if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) rename = i;
        ImGui::SetItemTooltip("%s\nDouble-click to rename. Each tab is its own DLL with its own HOOKs and output.",
                              t.file.c_str());
        if (ImGui::BeginPopupContextItem())
        {
            if (ImGui::MenuItem(ICON_EDIT "  Rename")) rename = i;
            if (ImGui::MenuItem(ICON_ADD "  New tab")) created = true;
            ImGui::Separator();
            if (ImGui::MenuItem(ICON_DELETE "  Close", nullptr, false, canClose)) close = i;
            ImGui::EndPopup();
        }
        if (!open) close = i;
    }
    if (ImGui::TabItemButton(ICON_ADD, ImGuiTabItemFlags_Trailing | ImGuiTabItemFlags_NoTooltip)) created = true;
    ImGui::SetItemTooltip("New tab: separate code, HOOKs and output");
    ImGui::EndTabBar();

    if (created)
    {
        // "Hooks 2", "Hooks 3", ... the first number no tab has.
        std::string name;
        for (int n = (int)m_cppTabs.size() + 1;; n++)
        {
            name = "Hooks " + std::to_string(n);
            bool used = false;
            for (const auto& t : m_cppTabs) used |= t.name == name;
            if (!used) break;
        }
        CppNewTab(name);
    }
    // While a selection is being forced the old tab still reports selected for a frame: ignore it.
    else if (sel < 0 && pick >= 0 && pick != m_cppActive) CppSwitchTab(pick);

    if (rename >= 0)
    {
        m_cppRenameTab = rename;
        snprintf(m_cppRenameBuf, sizeof(m_cppRenameBuf), "%s", m_cppTabs[rename].name.c_str());
        ImGui::OpenPopup("##cpprename");
    }
    if (close >= 0)
    {
        m_cppCloseTab = close;
        ImGui::OpenPopup("##cppclose");
    }
    if (ImGui::BeginPopup("##cpprename"))
    {
        if (m_cppRenameTab < 0 || m_cppRenameTab >= (int)m_cppTabs.size()) ImGui::CloseCurrentPopup();
        else
        {
            ImGui::TextUnformatted("Tab name");
            if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
            ImGui::SetNextItemWidth(Px(200));
            const bool enter = ImGui::InputText("##name", m_cppRenameBuf, sizeof(m_cppRenameBuf),
                                                ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_AutoSelectAll);
            ImGui::SameLine();
            if (ImGui::Button("OK") || enter)
            {
                std::string n = Trim(m_cppRenameBuf);
                n.erase(std::remove(n.begin(), n.end(), '#'), n.end()); // '#' would change the tab's id
                if (!n.empty()) m_cppTabs[m_cppRenameTab].name = n;
                ImGui::CloseCurrentPopup();
            }
        }
        ImGui::EndPopup();
    }
    if (ImGui::BeginPopup("##cppclose"))
    {
        if (m_cppCloseTab < 0 || m_cppCloseTab >= (int)m_cppTabs.size()) ImGui::CloseCurrentPopup();
        else
        {
            ImGui::Text("Close \"%s\"?", m_cppTabs[m_cppCloseTab].name.c_str());
            ImGui::TextDisabled("Its HOOKs are unhooked, its DLL is unloaded and its code (%s) is deleted.",
                                m_cppTabs[m_cppCloseTab].file.c_str());
            if (Glass::AccentButton(ICON_DELETE "  Close tab"))
            {
                CppCloseTab(m_cppCloseTab);
                m_cppCloseTab = -1;
                ImGui::CloseCurrentPopup();
            }
            ImGui::SameLine();
            if (ImGui::Button("Cancel")) ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }
}

void App::DrawCppOutputWindow()
{
    Glass::PrepareWindow(kWinCppOutput);
    ImGui::SetNextWindowSize(ImVec2(Px(620), Px(280)), ImGuiCond_FirstUseEver);
    std::string title = ICON_LOG "  C++ Output";
    if (m_cppTabs.size() > 1 && m_cppActive < (int)m_cppTabs.size()) title += " - " + m_cppTabs[m_cppActive].name;
    title += "###C++ Output";
    bool open = true;
    if (ImGui::Begin(title.c_str(), &open)) DrawCppOutput();
    ImGui::End();
    if (!open) m_cppOutputOut = false; // closing it puts the output back in Scripts
}

void App::DrawCppOutput()
{
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("Output");
    ImGui::SameLine();
    if (ImGui::SmallButton("Clear")) m_cppLog.clear();
    ImGui::SameLine();
    if (ImGui::SmallButton("Copy")) ImGui::SetClipboardText(m_cppLog.c_str());
    ImGui::SameLine();
    if (!m_cppOutputOut)
    {
        if (ImGui::SmallButton(ICON_FORWARD "  Pop out")) m_cppOutputOut = true;
        ImGui::SetItemTooltip("Show the output in its own window: drag it anywhere, dock it, or out of x90");
    }
    else
    {
        if (ImGui::SmallButton(ICON_BACK "  Put back")) m_cppOutputOut = false;
        ImGui::SetItemTooltip("Back under the editor in Scripts");
    }

    ImGui::BeginChild("##cppout", ImVec2(-FLT_MIN, -FLT_MIN), ImGuiChildFlags_Borders, ImGuiWindowFlags_HorizontalScrollbar);
    if (m_mono) ImGui::PushFont(m_mono);
    // Split once per frame into line offsets; the clipper only draws what is visible.
    static std::vector<std::pair<size_t, size_t>> lines;
    lines.clear();
    for (size_t s = 0; s < m_cppLog.size();)
    {
        size_t nl = m_cppLog.find('\n', s);
        size_t e = nl == std::string::npos ? m_cppLog.size() : nl;
        lines.push_back({ s, e });
        s = e + 1;
    }
    ImGuiListClipper clip;
    clip.Begin((int)lines.size());
    while (clip.Step())
        for (int i = clip.DisplayStart; i < clip.DisplayEnd; i++)
        {
            const char* b = m_cppLog.c_str() + lines[i].first;
            const char* e = m_cppLog.c_str() + lines[i].second;
            const std::string_view v(b, e - b);
            ImVec4 col = ImGui::GetStyleColorVec4(ImGuiCol_Text);
            // Compiler / linker messages ("x.cpp(12): error C2065", "fatal error LNK1104") and our own
            // failure notes are red; "[compiled OK, no errors ...]" is not an error.
            if (v.find(": error") != std::string_view::npos || v.find("fatal error") != std::string_view::npos ||
                v.find(" failed]") != std::string_view::npos)
                col = kColErr;
            else if (v.find(": warning") != std::string_view::npos) col = kColChanged;
            else if (v.rfind("[compiled OK", 0) == 0) col = kColOk;
            else if (!v.empty() && v[0] == '[') col = ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled);
            ImGui::PushStyleColor(ImGuiCol_Text, col);
            ImGui::TextUnformatted(b, e);
            ImGui::PopStyleColor();
        }
    if (m_cppScrollLog)
    {
        ImGui::SetScrollHereY(1.0f);
        m_cppScrollLog = false;
    }
    if (m_mono) ImGui::PopFont();
    ImGui::EndChild();
}

void App::DrawCppWatches(const CppHook& hook)
{
    const auto watches = hook.Watches();
    if (watches.empty()) return;
    const float rowH = ImGui::GetTextLineHeightWithSpacing();
    const float h = rowH * (float)(std::min<size_t>(watches.size(), 6) + 1) + Px(6);
    if (!ImGui::BeginTable("##watches", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV,
                           ImVec2(-FLT_MIN, h)))
        return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Watch", ImGuiTableColumnFlags_WidthStretch, 1.0f);
    ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch, 1.4f);
    ImGui::TableSetupColumn("Updates", ImGuiTableColumnFlags_WidthFixed, Px(80));
    ImGui::TableHeadersRow();
    for (size_t i = 0; i < watches.size(); i++)
    {
        const auto& w = watches[i];
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        ImGui::PushID((int)i);
        ImGui::Selectable(w.name.c_str(), false, ImGuiSelectableFlags_SpanAllColumns);
        if (ImGui::BeginPopupContextItem("##wctx"))
        {
            if (ImGui::MenuItem(ICON_COPY "  Copy value")) ImGui::SetClipboardText(w.text.c_str());
            // A pointer, or an integer that is a readable address: the usual address tools.
            uint8_t probe = 0;
            if ((w.type == 5 || w.type == 2 || w.type == 1) && w.bits && m_proc.ReadExact(w.bits, &probe, 1))
            {
                ImGui::Separator();
                if (ImGui::MenuItem(ICON_ADD "  Add to address list")) AddWatch(w.bits, ValueType::Int32, 4);
                DrawAddressTools(w.bits, ValueType::Int32, 4);
                if (IsCodeAddress(w.bits)) DrawCodeTools(w.bits);
            }
            ImGui::EndPopup();
        }
        ImGui::TableNextColumn();
        if (m_mono) ImGui::PushFont(m_mono);
        ImGui::TextUnformatted(w.type == 5 ? m_proc.Symbolize(w.bits).c_str() : w.text.c_str());
        ImGui::TableNextColumn();
        ImGui::TextDisabled("%llu", (unsigned long long)w.updates);
        if (m_mono) ImGui::PopFont();
        ImGui::PopID();
    }
    ImGui::EndTable();
}

int App::RecommendCaveBytes() const
{
    const size_t jsz = m_proc.Is64() ? 14 : 5; // bytes stolen for the entry jump

    size_t idx = (size_t)-1;
    for (size_t i = 0; i < m_instructions.size(); i++)
        if (m_instructions[i].address == m_selectedInsn) { idx = i; break; }
    if (idx == (size_t)-1) return 32;

    // How many whole instructions get stolen (and thus relocated) into the cave.
    size_t stolen = 0;
    for (size_t i = idx; i < m_instructions.size() && stolen < jsz; i++)
        stolen += m_instructions[i].bytes.size();
    if (stolen < jsz) stolen = jsz;

    // Free room for your own code: enough to reproduce the stolen logic plus headroom,
    // rounded up to 16 so the number stays tidy.
    size_t rec = stolen + 32;
    rec = (rec + 15) & ~size_t(15);
    return (int)rec;
}

void App::DrawDetours()
{
    if (!m_proc.IsOpen())
    {
        ImGui::TextDisabled("Attach to a process first.");
        return;
    }

    // Install controls operate on the instruction selected in the Disassembly tab.
    const InstructionRow* sel = nullptr;
    for (const auto& r : m_instructions)
        if (r.address == m_selectedInsn) sel = &r;

    // Pre-fill the cave's free-byte count with a size suggestion when the selection
    // changes; the user can still override it with the stepper afterwards.
    if (sel && m_caveRecForInsn != sel->address)
    {
        m_caveUserBytes = RecommendCaveBytes();
        m_caveRecForInsn = sel->address;
    }

    ImGui::TextDisabled("A detour redirects a function's entry. Pick the entry in the Disassembly tab.");
    if (sel)
    {
        if (m_mono) ImGui::PushFont(m_mono);
        ImGui::TextColored(kColAccent, "entry %s", m_proc.Symbolize(sel->address).c_str());
        ImGui::SameLine();
        ImGui::TextUnformatted(sel->text.c_str());
        if (m_mono) ImGui::PopFont();

        bool already = m_detours.Find(sel->address) != nullptr;
        ImGui::BeginDisabled(already);

        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("redirect to");
        ImGui::SameLine();
        ImGui::SetNextItemWidth(Px(200));
        if (m_focusDetourTarget && !already)
        {
            ImGui::SetKeyboardFocusHere();
            m_focusDetourTarget = false;
        }
        ImGui::InputText("##dtarget", m_detourTarget, sizeof(m_detourTarget));
        ImGui::SetItemTooltip("Address expression, e.g. game.exe+1F00 or another function.");
        ImGui::SameLine();
        if (ImGui::Button("Redirect"))
        {
            uint64_t target = 0;
            std::string e;
            if (!EvaluateAddress(m_proc, m_detourTarget, target, &e)) m_detourStatus = "Target: " + e;
            else if (!m_detours.Redirect(m_proc, sel->address, target, e)) m_detourStatus = e;
            else
            {
                m_detourStatus = "Redirected " + m_proc.Symbolize(sel->address) + " to " + m_proc.Symbolize(target);
                Log(m_detourStatus);
                RunDecompile();
            }
        }

        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("or trampoline cave with");
        ImGui::SameLine();
        ImGui::SetNextItemWidth(StepperWidth(50));
        ImGui::InputInt("##cavebytes", &m_caveUserBytes);
        if (m_caveUserBytes < 0) m_caveUserBytes = 0;
        if (m_caveUserBytes > 4096) m_caveUserBytes = 4096;
        ImGui::SameLine();
        int rec = RecommendCaveBytes();
        ImGui::TextDisabled("free bytes (rec %d)", rec);
        if (m_caveUserBytes != rec)
        {
            ImGui::SameLine();
            if (ImGui::SmallButton("Reset")) m_caveUserBytes = rec;
        }
        ImGui::SameLine();
        if (ImGui::Button("Install cave"))
        {
            std::string e;
            if (!m_detours.InstallTrampoline(m_proc, sel->address, (size_t)m_caveUserBytes, e)) m_detourStatus = e;
            else
            {
                const Detour* d = m_detours.Find(sel->address);
                m_detourStatus = "Cave at " + ToHex(d ? d->cave : 0) + " - original runs; edit the cave to add code.";
                Log("Installed trampoline on " + m_proc.Symbolize(sel->address));
                RunDecompile();
            }
        }
        ImGui::SetItemTooltip("Allocates a code cave: [original instructions][your free bytes][jump back].\n"
                              "If the stolen code ends in a jmp/ret, the free bytes go just before it so\n"
                              "they still run. Your code runs AFTER the original, so a store you write wins.\n"
                              "Free bytes defaults to a size for this instruction; raise it if you need more.");
        ImGui::EndDisabled();
        if (already) ImGui::TextDisabled("This entry is already detoured - see the list below.");
    }
    else ImGui::TextDisabled("No instruction selected.");

    if (!m_detourStatus.empty()) ImGui::TextColored(kColAccent, "%s", m_detourStatus.c_str());

    ImGui::Separator();
    if (m_detours.Empty())
    {
        ImGui::TextDisabled("No detours installed.");
        return;
    }

    if (ImGui::Button("Disable all")) { m_detours.RestoreAll(m_proc); RunDecompile(); }
    ImGui::SameLine();
    if (ImGui::Button("Remove all"))
    {
        std::vector<uint64_t> es;
        for (const auto& d : m_detours.All()) es.push_back(d.entry);
        for (uint64_t e : es) m_detours.Remove(m_proc, e);
        RunDecompile();
    }

    ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV;
    if (ImGui::BeginTable("##detours", 5, tf))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("On", ImGuiTableColumnFlags_WidthFixed, Px(30));
        ImGui::TableSetupColumn("Entry", ImGuiTableColumnFlags_WidthFixed, Px(170));
        ImGui::TableSetupColumn("Kind", ImGuiTableColumnFlags_WidthFixed, Px(90));
        ImGui::TableSetupColumn("Target / cave", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed,
                                SmallButtonWidth("Edit cave") + ImGui::GetStyle().ItemSpacing.x + SmallButtonWidth("Remove"));
        ImGui::TableHeadersRow();

        uint64_t toRemove = 0;
        bool remove = false;
        for (const auto& d : m_detours.All())
        {
            ImGui::TableNextRow();
            ImGui::PushID((void*)(uintptr_t)d.entry);
            ImGui::TableNextColumn();
            bool on = d.enabled;
            if (ImGui::Checkbox("##on", &on)) m_detours.SetEnabled(m_proc, d.entry, on);
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(d.location.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(d.kind.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(m_proc.Symbolize(d.target).c_str());
            ImGui::TableNextColumn();
            if (d.cave)
            {
                if (ImGui::SmallButton("Edit cave"))
                {
                    // Land on the first byte of the cave - the original (stolen) instructions -
                    // so you see the function first, with your free bytes below them.
                    ShowDisasm(d.cave);
                }
                ImGui::SetItemTooltip("Jumps to the cave's free bytes (the highlighted NOP block) in the Memory View.\n"
                                      "Type hex there to add your code; the stolen instructions run right after it.");
                ImGui::SameLine();
            }
            if (ImGui::SmallButton("Remove")) { toRemove = d.entry; remove = true; }
            ImGui::PopID();
        }
        ImGui::EndTable();
        if (remove) { m_detours.Remove(m_proc, toRemove); RunDecompile(); }
    }

    // Reference: the instructions each cave stole from its entry, so you can rebuild the
    // original behaviour in the cave (or just see what you're replacing) while you edit.
    bool anyCave = false;
    for (const auto& d : m_detours.All())
        if (d.cave) { anyCave = true; break; }
    if (anyCave)
    {
        ImGui::Spacing();
        if (ImGui::CollapsingHeader("Original code (before cave)", ImGuiTreeNodeFlags_DefaultOpen))
        {
            ImGui::TextDisabled("What the entry ran before the detour. Your cave's free bytes start as NOPs -\n"
                                "write your new version here, using this as the reference.");
            for (const auto& d : m_detours.All())
            {
                if (!d.cave) continue;
                ImGui::PushID((void*)(uintptr_t)d.entry);
                ImGui::SeparatorText(m_proc.Symbolize(d.entry).c_str());

                std::vector<InstructionRow> rows;
                DisassembleBytes(d.original, d.entry, m_proc.Is64(), rows);
                if (m_mono) ImGui::PushFont(m_mono);
                for (const auto& r : rows)
                {
                    std::string hex = BytesToHex(r.bytes.data(), r.bytes.size());
                    ImGui::TextDisabled("%-18s %-21s ", m_proc.Symbolize(r.address).c_str(), hex.c_str());
                    ImGui::SameLine(0, 0);
                    Syntax::Instruction(r.text.c_str());
                }
                if (m_mono) ImGui::PopFont();

                if (ImGui::SmallButton("Copy original bytes"))
                    ImGui::SetClipboardText(BytesToHex(d.original.data(), d.original.size()).c_str());
                ImGui::SameLine();
                ImGui::TextDisabled("cave %s  |  %zu free bytes", ToHex(d.cave).c_str(), d.caveUserSize);

                // Set the immediate (e.g. the +25) to any value, even one too big for the original
                // width - it's re-encoded wider and written into the cave's free bytes.
                ImGui::AlignTextToFramePadding();
                ImGui::TextDisabled("set value");
                ImGui::SameLine();
                ImGui::SetNextItemWidth(Px(120));
                ImGui::InputText("##caveimm", m_caveImmInput, sizeof(m_caveImmInput));
                ImGui::SetItemTooltip("Hex by default (3E8 = 1000); prefix 0n for decimal.");
                ImGui::SameLine();
                if (ImGui::SmallButton("Apply"))
                {
                    const char* s = m_caveImmInput;
                    uint64_t v = 0;
                    if (s[0] == '0' && (s[1] == 'n' || s[1] == 'N')) v = strtoull(s + 2, nullptr, 10);
                    else if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) v = strtoull(s + 2, nullptr, 16);
                    else v = strtoull(s, nullptr, 16);
                    std::string e;
                    if (!m_detours.SetCaveImmediate(m_proc, d.entry, v, e)) m_detourStatus = e;
                    else { m_detourStatus = "Cave at " + ToHex(d.cave) + " now uses value " + ToHex(v); Log(m_detourStatus); }
                }
                ImGui::PopID();
            }
        }
    }
}

void App::DrawCalculator()
{
    ImGui::SetNextWindowSize(ImVec2(Px(440), Px(330)), ImGuiCond_FirstUseEver);
    if (!Glass::BeginPanel(kWinCalc, &m_showCalc)) return;

    ImGui::Checkbox("Hex input", &m_calcHex);
    ImGui::SameLine();
    ImGui::TextDisabled(m_calcHex ? "typing 1C = 0x1C; prefix with 0n for decimal" : "typing 28 = decimal; prefix 0x for hex");

    // Parse A/B honouring the hex-input toggle. 0x forces hex, 0n forces decimal, '-' negates.
    auto parse = [&](const char* s, uint64_t& v) -> bool {
        std::string t = s;
        size_t a = t.find_first_not_of(" \t");
        if (a == std::string::npos) return false;
        t = t.substr(a, t.find_last_not_of(" \t") - a + 1);
        bool neg = t[0] == '-';
        if (neg) t = t.substr(1);
        int base = m_calcHex ? 16 : 10;
        if (t.rfind("0x", 0) == 0 || t.rfind("0X", 0) == 0) { base = 16; t = t.substr(2); }
        else if (t.rfind("0n", 0) == 0 || t.rfind("0N", 0) == 0) { base = 10; t = t.substr(2); }
        if (t.empty()) return false;
        char* end = nullptr;
        errno = 0;
        unsigned long long u = strtoull(t.c_str(), &end, base);
        if (end == t.c_str() || *end != '\0' || errno != 0) return false;
        v = neg ? (uint64_t)(-(int64_t)u) : u;
        return true;
    };

    ImGui::SetNextItemWidth(Px(170));
    ImGui::InputText("A", m_calcA, sizeof(m_calcA));
    const char* ops[] = { "A + B", "A - B", "A * B", "A / B", "A AND B", "A OR B", "A XOR B", "A << B", "A >> B", "~A" };
    ImGui::SetNextItemWidth(Px(120));
    ImGui::Combo("op", &m_calcOp, ops, IM_ARRAYSIZE(ops));
    bool unary = m_calcOp == 9;
    ImGui::BeginDisabled(unary);
    ImGui::SetNextItemWidth(Px(170));
    ImGui::InputText("B", m_calcB, sizeof(m_calcB));
    ImGui::EndDisabled();

    uint64_t a = 0, b = 0;
    bool okA = parse(m_calcA, a);
    bool okB = unary ? true : parse(m_calcB, b);
    ImGui::Separator();
    if (!okA || !okB)
    {
        ImGui::TextColored(kColErr, "Enter valid numbers.");
        ImGui::End();
        return;
    }

    uint64_t r = 0;
    switch (m_calcOp)
    {
    case 0: r = a + b; break;
    case 1: r = a - b; break;
    case 2: r = a * b; break;
    case 3:
        if (b == 0) { ImGui::TextColored(kColErr, "Divide by zero."); ImGui::End(); return; }
        r = a / b;
        break;
    case 4: r = a & b; break;
    case 5: r = a | b; break;
    case 6: r = a ^ b; break;
    case 7: r = a << (b & 63); break;
    case 8: r = a >> (b & 63); break;
    case 9: r = ~a; break;
    }

    // Smallest natural width that holds the result, for the little-endian byte view.
    int width = 1;
    if (r > 0xFFFFFFFFull) width = 8;
    else if (r > 0xFFFFull) width = 4;
    else if (r > 0xFFull) width = 2;

    // Label | value | Copy, with every Copy button lined up on the right edge.
    const float copyW = ImGui::CalcTextSize("Copy").x + ImGui::GetStyle().FramePadding.x * 2;
    auto row = [&](const char* label, const std::string& value) {
        ImGui::TextDisabled("%-10s", label);
        ImGui::SameLine();
        ImGui::TextUnformatted(value.c_str());
        ImGui::SameLine(std::max(ImGui::GetCursorPosX(), ImGui::GetContentRegionMax().x - copyW));
        ImGui::SmallButton((std::string("Copy##") + label).c_str());
        if (ImGui::IsItemClicked()) ImGui::SetClipboardText(value.c_str());
    };

    char hexs[32];
    snprintf(hexs, sizeof(hexs), "0x%llX", (unsigned long long)r);
    std::string bytesLE;
    for (int i = 0; i < width; i++)
    {
        char bb[4];
        snprintf(bb, sizeof(bb), "%02X ", (unsigned)((r >> (i * 8)) & 0xFF));
        bytesLE += bb;
    }
    if (!bytesLE.empty()) bytesLE.pop_back();

    std::string bin;
    int topBit = 0;
    for (int i = 63; i >= 0; i--)
        if (r & (1ull << i)) { topBit = i; break; }
    for (int i = topBit; i >= 0; i--)
    {
        bin += (r & (1ull << i)) ? '1' : '0';
        if (i && i % 4 == 0) bin += ' ';
    }
    if (bin.empty()) bin = "0";

    if (m_mono) ImGui::PushFont(m_mono);
    row("hex", hexs);
    row("unsigned", std::to_string((unsigned long long)r));
    row("signed", std::to_string((long long)r));
    row("bytes LE", bytesLE);
    row("binary", bin);
    if (m_mono) ImGui::PopFont();

    ImGui::End();
}

void App::OpenPointerScan(uint64_t target, const int64_t* knownLastOffset)
{
    m_showPtrScan = true;
    snprintf(m_ptrTarget, sizeof(m_ptrTarget), "%llX", (unsigned long long)target);
    m_ptrOpts.target = target;
    if (knownLastOffset)
    {
        // Only the last offset is known from the instruction; the levels above it are open.
        m_ptrUseEnds = true;
        snprintf(m_ptrEnds, sizeof(m_ptrEnds), "%s", FormatEndOffsets(EndOffsets{ *knownLastOffset }).c_str());
    }
    else m_ptrUseEnds = false;
    ImGui::SetWindowFocus(kWinPtrScan);
}

void App::DrawPointerScanFrom(uint64_t target, const TraceHit& h)
{
    if (!h.hasFieldOffset) return;
    char label[96];
    snprintf(label, sizeof(label), ICON_POINTER "  Pointer scan, last offset %s0x%llX", h.fieldOffset < 0 ? "-" : "+",
             (unsigned long long)(h.fieldOffset < 0 ? -h.fieldOffset : h.fieldOffset));
    if (ImGui::MenuItem(label)) OpenPointerScan(target, &h.fieldOffset);
    ImGui::SetItemTooltip("The instruction reaches the value as [register %s 0x%llX], so the register held the start of\n"
                          "a structure. Every pointer path must end with this offset, which makes the scan much faster.",
                          h.fieldOffset < 0 ? "-" : "+",
                          (unsigned long long)(h.fieldOffset < 0 ? -h.fieldOffset : h.fieldOffset));
}

// Thousands separators for the pointer scan's counts.
static std::string PtrCount(double n)
{
    if (n >= 1e15) { char b[32]; snprintf(b, sizeof(b), "%.2e", n); return b; }
    std::string s = std::to_string((unsigned long long)(n + 0.5));
    for (int i = (int)s.size() - 3; i > 0; i -= 3) s.insert((size_t)i, ",");
    return s;
}

std::string App::PointerScanSummary() const
{
    const PointerScanStats& st = m_ptrScan.Stats();
    std::string s = PtrCount((double)m_ptrScan.Results().size()) + (m_ptrScan.Results().size() == 1 ? " path" : " paths");
    if (st.truncatedResults)
        s += st.mapsCompared ? " (the first ones; about " + PtrCount(st.totalPaths) + " before the map check)"
                             : " (the first of about " + PtrCount(st.totalPaths) + ")";
    if (!m_ptrScan.Ends().empty()) s += " ending ..." + FormatEndOffsets(m_ptrScan.Ends());
    if (st.mapsCompared)
        s += st.mapsCompared == 1 ? " that also work in the pointer map"
                                  : " that also work in all " + std::to_string(st.mapsCompared) + " pointer maps";
    s += ", " + std::to_string(st.depthReached) + " levels, " + PtrCount((double)st.mapSize) + " pointers, " +
         std::to_string((int)m_ptrScan.LastDurationMs()) + " ms";
    if (st.droppedLive) s += "; " + PtrCount((double)st.droppedLive) + " changed while scanning and were dropped";
    if (st.truncatedNodes) s += "; stopped at level " + std::to_string(st.depthReached) + " (search too large)";
    return s;
}

void App::PointerRescan()
{
    std::string err;
    // With "ends with" ticked, a rescan also narrows the list to that ending (e.g. paths loaded from a
    // file, or a scan made before the ending was known).
    EndOffsets ends;
    if (m_ptrUseEnds && !ParseEndOffsets(m_ptrEnds, ends, err))
    {
        m_ptrStatus = "Bad path ending: " + err;
        return;
    }
    const std::string endsWhat = ends.empty() ? std::string() : " and end with " + FormatEndOffsets(ends);
    if (m_ptrRescanBy == 0)
    {
        uint64_t nt = 0;
        if (!EvaluateAddress(m_proc, m_ptrNewTarget, nt, &err))
        {
            m_ptrStatus = "Bad new address: " + err;
            return;
        }
        m_ptrRescanWhat = "still reach " + ToHex(nt) + endsWhat;
        if (!m_ptrScan.StartRescanAddress(m_proc, nt, err, ends)) m_ptrStatus = err;
        else m_ptrStatus = "Checking paths...";
        return;
    }
    const ValueType t = m_ptrValueType;
    const size_t size = ValueTypeSize(t);
    const ParsedValue pv = ParseValue(t, m_ptrValue, false);
    if (!IsNumeric(t) || !size || size > 8 || !pv.ok || pv.bytes.size() < size)
    {
        m_ptrStatus = std::string("Not a valid ") + ValueTypeName(t) + ": " + m_ptrValue;
        return;
    }
    // Captured by value: this runs on the rescan's worker threads.
    const double want = NumericAsDouble(t, pv.bytes.data());
    const double tol = pv.floatTolerance;
    uint8_t bytes[8] = {};
    memcpy(bytes, pv.bytes.data(), size);
    std::array<uint8_t, 8> wantBytes;
    memcpy(wantBytes.data(), bytes, 8);
    auto keep = [t, size, want, tol, wantBytes](const Process& p, uint64_t a) {
        uint8_t buf[8] = {};
        if (!p.ReadExact(a, buf, size)) return false;
        if (IsFloat(t)) return std::fabs(NumericAsDouble(t, buf) - want) <= tol;
        return memcmp(buf, wantBytes.data(), size) == 0;
    };
    m_ptrRescanWhat = std::string("lead to the value ") + m_ptrValue + endsWhat;
    if (!m_ptrScan.StartRescan(m_proc, keep, err, 0, ends)) m_ptrStatus = err;
    else m_ptrStatus = "Checking paths...";
}

// Pointer maps (Cheat Engine's pointermaps): save one in each run of the game, add them here, and scans
// (or a check of the current list) keep only the paths that also lead to the value in every map.
void App::DrawPointerMaps(bool busy, bool attached)
{
    auto fileName = [](const std::wstring& p) {
        const size_t s = p.find_last_of(L"\\/");
        return WideToUtf8((s == std::wstring::npos ? p : p.substr(s + 1)).c_str());
    };
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Pointer maps");
    ImGui::SameLine();
    ImGui::BeginDisabled(busy || !attached);
    if (ImGui::Button(ICON_SAVE " Save map"))
    {
        uint64_t target = 0;
        std::string err;
        std::wstring path;
        if (!EvaluateAddress(m_proc, m_ptrTarget, target, &err)) m_ptrStatus = "Type the value's address in Target first: " + err;
        else if (PickFile(m_hwnd, true, L"Pointer maps (*.x90pm)\0*.x90pm\0", L"x90pm", path))
        {
            PointerScanOptions o;
            o.skipCode = m_ptrSkipCode;
            o.includeMapped = m_ptrIncludeMapped;
            o.pauseTarget = m_ptrPause;
            if (!m_ptrScan.StartSaveMap(m_proc, target, o, path, err)) m_ptrStatus = err;
            else m_ptrStatus.clear();
        }
    }
    ImGui::EndDisabled();
    ImGui::SetItemTooltip("Save every pointer in the game right now, with the value's address (Target), as a\n"
                          "pointer map. Do this once in each run of the game (restart it in between and find the\n"
                          "value's new address each time). Then add the maps here: a scan keeps only the paths\n"
                          "that also lead to the value in every map, which weeds out the junk paths that a\n"
                          "single run can't tell from the real one.");
    ImGui::SameLine();
    ImGui::BeginDisabled(busy);
    if (ImGui::Button(ICON_ADD " Add map"))
    {
        std::wstring path;
        if (PickFile(m_hwnd, false, L"Pointer maps (*.x90pm)\0*.x90pm\0All files\0*.*\0", L"x90pm", path))
        {
            PtrMapFile mf;
            std::string err;
            mf.path = path;
            bool dup = false;
            for (const PtrMapFile& o : m_ptrMaps) dup |= _wcsicmp(o.path.c_str(), path.c_str()) == 0;
            if (dup) m_ptrStatus = "That map is already in the list";
            else if (!PointerMap::ReadInfo(path, mf.info, err)) m_ptrStatus = "Could not add the map: " + err;
            else if (attached && mf.info.pointerSize != m_proc.PointerSize())
                m_ptrStatus = "That map is from a " + std::string(mf.info.pointerSize == 8 ? "64" : "32") + "-bit game";
            else
            {
                m_ptrMaps.push_back(std::move(mf));
                m_ptrStatus.clear();
            }
        }
    }
    ImGui::SetItemTooltip("Add a pointer map saved in an earlier run of the game.");
    if (!m_ptrMaps.empty())
    {
        ImGui::SameLine();
        ImGui::Checkbox("use in scans", &m_ptrUseMaps);
        ImGui::SetItemTooltip("Scans keep only the paths that also lead to the value in every map below.\n"
                              "Checked link by link while the paths are collected, so it is fast and the\n"
                              "result limit only counts paths that pass.");
        ImGui::SameLine();
        ImGui::BeginDisabled(m_ptrScan.Results().empty());
        if (ImGui::Button("Keep the paths that work in them"))
        {
            std::vector<std::wstring> paths;
            for (const PtrMapFile& mf : m_ptrMaps) paths.push_back(mf.path);
            std::string err;
            m_ptrRescanWhat = "also work in " + std::string(paths.size() == 1 ? "the pointer map" : "every pointer map");
            if (!m_ptrScan.StartCompareMaps(paths, err)) m_ptrStatus = err;
            else m_ptrStatus = "Checking paths...";
        }
        ImGui::SetItemTooltip("Check the paths in the list (a scan, or ones loaded from a file) against the maps,\n"
                              "and keep the ones that lead to the value in every map. No game needed.");
        ImGui::EndDisabled();
    }
    ImGui::EndDisabled();

    int remove = -1;
    for (int i = 0; i < (int)m_ptrMaps.size(); i++)
    {
        const PtrMapFile& mf = m_ptrMaps[i];
        ImGui::PushID(i);
        ImGui::Indent(Px(12));
        ImGui::BeginDisabled(busy);
        if (ImGui::SmallButton(ICON_DELETE)) remove = i;
        ImGui::EndDisabled();
        ImGui::SetItemTooltip("Remove this map from the list (the file stays)");
        ImGui::SameLine();
        ImGui::TextUnformatted(fileName(mf.path).c_str());
        ImGui::SetItemTooltip("%s", WideToUtf8(mf.path.c_str()).c_str());
        ImGui::SameLine();
        ImGui::TextDisabled("%s, value at %s, %s pointers", mf.info.process.c_str(), ToHex(mf.info.target).c_str(),
                            PtrCount((double)mf.info.pointers).c_str());
        ImGui::Unindent(Px(12));
        ImGui::PopID();
    }
    if (remove >= 0) m_ptrMaps.erase(m_ptrMaps.begin() + remove);
}

void App::DrawPointerScan()
{
    ImGui::SetNextWindowSize(ImVec2(Px(760), Px(520)), ImGuiCond_FirstUseEver);
    if (!Glass::BeginPanel(kWinPtrScan, &m_showPtrScan)) return;

    const bool busy = m_ptrScan.Busy();
    const bool attached = m_proc.IsOpen();
    // Room for the "ends with" checkbox (box, inner gap, label) plus a gap, so the inputs line up after it.
    const ImGuiStyle& style = ImGui::GetStyle();
    const float labelW = ImGui::GetFrameHeight() + style.ItemInnerSpacing.x + ImGui::CalcTextSize("ends with").x +
                         style.ItemSpacing.x * 2 + style.WindowPadding.x;

    ImGui::TextDisabled("Finds pointer paths (module+offset -> ... -> address) that survive a restart of the game.");
    ImGui::Spacing();

    ImGui::BeginDisabled(busy);
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Target");
    ImGui::SameLine(labelW);
    ImGui::SetNextItemWidth(Px(220));
    ImGui::InputTextWithHint("##ptrtarget", "address or expression", m_ptrTarget, sizeof(m_ptrTarget));
    ImGui::SetItemTooltip("The address to find paths to: hex, or an expression like [game.exe+1F00]+18.");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(Px(90));
    if (ImGui::BeginCombo("##ptrvtype", ValueTypeName(m_ptrValueType)))
    {
        for (int t = (int)ValueType::Int8; t <= (int)ValueType::Double; t++)
            if (ImGui::Selectable(ValueTypeName((ValueType)t), (int)m_ptrValueType == t))
            {
                m_ptrValueType = (ValueType)t;
                m_ptrViewDirty = true;
            }
        ImGui::EndCombo();
    }
    ImGui::SetItemTooltip("The value's type: for the Value column, rescans by value, and entries added to the list.");

    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Max depth");
    ImGui::SameLine(labelW);
    ImGui::SetNextItemWidth(Px(120));
    ImGui::SliderInt("##ptrdepth", &m_ptrMaxDepth, 1, 16, "%d levels", ImGuiSliderFlags_AlwaysClamp);
    ImGui::SetItemTooltip("Pointer reads per path. Each level multiplies the work: 4 to 6 finds most game values.");
    ImGui::SameLine();
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("max offset");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(Px(90));
    ImGui::InputText("##ptrmaxoff", m_ptrMaxOffset, sizeof(m_ptrMaxOffset), ImGuiInputTextFlags_CharsHexadecimal);
    ImGui::SetItemTooltip("Largest offset (hex) added at each level: about the size of the biggest structure.");
    ImGui::SameLine();
    ImGui::Checkbox("negative offsets", &m_ptrAllowNeg);
    ImGui::SetItemTooltip("Also offsets down to -max offset, for pointers into the middle of an object.");

    ImGui::Checkbox("ends with", &m_ptrUseEnds);
    ImGui::SetItemTooltip("Only paths ending with these offsets, as Cheat Engine's \"pointers must end with\n"
                          "specific offsets\". The last one is known from \"find out what writes to this address\"\n"
                          "(the offset in the instruction's [register + offset]); the ones before it from tracing\n"
                          "further back. Each given offset prunes a whole level of the search: much faster, far\n"
                          "fewer junk paths. Keep still-valid applies it too.");
    ImGui::SameLine(labelW);
    ImGui::BeginDisabled(!m_ptrUseEnds);
    ImGui::SetNextItemWidth(Px(150));
    ImGui::InputTextWithHint("##ptrends", "8, ?, 18", m_ptrEnds, sizeof(m_ptrEnds));
    {
        EndOffsets ends;
        std::string e;
        const bool ok = ParseEndOffsets(m_ptrEnds, ends, e);
        if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
        {
            if (!ok) ImGui::SetTooltip("%s", e.c_str());
            else if (ends.empty()) ImGui::SetTooltip("Hex offsets in path order, last one last; ? = any offset at that level.");
            else
            {
                // Show the shape of the paths this allows: [[[base]+?]+8]+18
                std::string shape(ends.size(), '[');
                shape += "base";
                for (size_t i = ends.size(); i-- > 0;)
                    shape += "]" + (ends[i] ? (*ends[i] < 0 ? "" : std::string("+")) + FormatEndOffsets(EndOffsets{ *ends[i] }) : "+any");
                ImGui::SetTooltip("Paths shaped ...%s\n(at least %zu levels)", shape.c_str(), ends.size());
            }
        }
        if (!ok && m_ptrUseEnds)
        {
            ImGui::SameLine();
            ErrorText("?");
        }
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    {
        // The rest lives in Settings > Pointers & AOB; say what's in effect and link there.
        std::string what = "module";
        if (m_ptrThreadStacks) what += " + thread stack";
        what += " bases";
        if (!m_ptrStopAtStatic) what += ", through static slots";
        if (!m_ptrSkipCode) what += ", code pages";
        if (m_ptrIncludeMapped) what += ", mapped";
        if (m_ptrPause) what += ", game paused";
        what += ", up to " + PtrCount((double)m_ptrMaxResults);
        ImGui::TextDisabled("%s", what.c_str());
        ImGui::SameLine();
        if (ImGui::SmallButton(ICON_SETTINGS "##ptropts"))
        {
            m_settingsPage = 6;
            m_showSettings = true;
        }
        ImGui::SetItemTooltip("Pointer scan options (Settings > Pointers & AOB)");
    }
    ImGui::EndDisabled(); // busy

    ImGui::Spacing();
    ImGui::BeginDisabled(busy || !attached);
    if (ImGui::Button(ICON_SEARCH " Scan"))
    {
        uint64_t target = 0, maxOff = 0;
        EndOffsets ends;
        std::string err, endErr;
        if (!EvaluateAddress(m_proc, m_ptrTarget, target, &err)) m_ptrStatus = "Bad target: " + err;
        else if (!ParseHexU64(m_ptrMaxOffset, maxOff) || maxOff == 0 || maxOff > 0x1000000)
            m_ptrStatus = "Max offset must be a hex number from 1 to 1000000";
        else if (m_ptrUseEnds && !ParseEndOffsets(m_ptrEnds, ends, endErr))
            m_ptrStatus = "Bad path ending: " + endErr;
        else
        {
            m_ptrOpts = PointerScanOptions();
            m_ptrOpts.target = target;
            m_ptrOpts.maxDepth = ImClamp(m_ptrMaxDepth, 1, 16);
            m_ptrOpts.maxOffset = maxOff;
            m_ptrOpts.allowNegative = m_ptrAllowNeg;
            m_ptrOpts.endOffsets = ends;
            m_ptrOpts.maxResults = (size_t)std::max(1, m_ptrMaxResults);
            m_ptrOpts.threadStacks = m_ptrThreadStacks;
            m_ptrOpts.stackThreads = m_ptrStackThreads;
            m_ptrOpts.stackSize = (uint64_t)std::max(0x10, m_ptrStackSize);
            m_ptrOpts.stopAtStatic = m_ptrStopAtStatic;
            m_ptrOpts.skipCode = m_ptrSkipCode;
            m_ptrOpts.includeMapped = m_ptrIncludeMapped;
            m_ptrOpts.pauseTarget = m_ptrPause;
            if (m_ptrUseMaps)
                for (const PtrMapFile& mf : m_ptrMaps) m_ptrOpts.compareMaps.push_back(mf.path);
            if (!m_ptrScan.Start(m_proc, m_ptrOpts, err)) m_ptrStatus = err;
            else m_ptrStatus.clear();
        }
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::BeginDisabled(busy);
    if (ImGui::Button(ICON_OPEN " Load"))
    {
        std::wstring path;
        std::string err;
        if (PickFile(m_hwnd, false, L"Pointer paths (*.x90p)\0*.x90p\0All files\0*.*\0", L"x90p", path))
        {
            m_ptrStatus = m_ptrScan.Load(path, err)
                              ? PtrCount((double)m_ptrScan.Results().size()) + " paths loaded: Keep still-valid checks them"
                              : "Could not load: " + err;
            if (err.empty() && !m_ptrScan.Ends().empty())
            {
                // The paths were scanned with an ending: show it, so a new scan or a rescan keeps it.
                m_ptrUseEnds = true;
                snprintf(m_ptrEnds, sizeof(m_ptrEnds), "%s", FormatEndOffsets(m_ptrScan.Ends()).c_str());
            }
        }
    }
    ImGui::SetItemTooltip("Open pointer paths saved earlier, to check which still work after a restart.");
    ImGui::SameLine();
    ImGui::BeginDisabled(m_ptrScan.Results().empty());
    if (ImGui::Button(ICON_SAVE " Save"))
    {
        std::wstring path;
        std::string err;
        if (PickFile(m_hwnd, true, L"Pointer paths (*.x90p)\0*.x90p\0", L"x90p", path))
            m_ptrStatus = m_ptrScan.Save(path, err) ? "Saved " + PtrCount((double)m_ptrScan.Results().size()) + " paths"
                                                    : "Could not save: " + err;
    }
    ImGui::SetItemTooltip("Keep these paths in a file: after the game (or x90) restarts, Load them and\n"
                          "Keep still-valid to see which ones survived.");
    ImGui::EndDisabled();
    ImGui::EndDisabled();
    if (busy)
    {
        ImGui::SameLine();
        const std::string phase = m_ptrScan.Phase();
        char overlay[96];
        snprintf(overlay, sizeof(overlay), "%s  %.0f%%", phase.c_str(), m_ptrScan.Progress() * 100.f);
        ImGui::ProgressBar(m_ptrScan.Progress(), ImVec2(-Px(80), 0), overlay);
        ImGui::SameLine();
        if (ImGui::Button("Cancel", ImVec2(-FLT_MIN, 0))) m_ptrScan.Cancel();
    }
    if (!attached && !busy) ImGui::TextDisabled("Attach to a process first (Ctrl+O).");
    if (!m_ptrStatus.empty() && !busy)
    {
        const std::string& e = m_ptrScan.LastError();
        ImGui::PushTextWrapPos(0.0f); // long summaries wrap instead of running off a narrow window
        if (!e.empty() && m_ptrStatus == e) ErrorText("%s", m_ptrStatus.c_str());
        else ImGui::TextDisabled("%s", m_ptrStatus.c_str());
        ImGui::PopTextWrapPos();
    }
    DrawPointerMaps(busy, attached);

    const auto& results = m_ptrScan.Results();

    // Keep the selection / display-order arrays in step with the current results.
    bool resultsChanged = false;
    auto syncToResults = [&] {
        m_ptrSelected.assign(results.size(), 0);
        m_ptrOrder.resize(results.size());
        for (int i = 0; i < (int)results.size(); i++) m_ptrOrder[i] = i;
        m_ptrAnchor = -1;
        m_ptrSeenGen = m_ptrScan.Generation();
        resultsChanged = true;
    };
    if (m_ptrSeenGen != m_ptrScan.Generation() || m_ptrSelected.size() != results.size() ||
        m_ptrOrder.size() != results.size())
        syncToResults();

    auto addWatchFor = [&](const PointerChain& ch) {
        WatchEntry e;
        e.expression = ch.Expression();
        e.type = m_ptrValueType;
        e.description = "Pointer";
        m_watches.push_back(std::move(e));
    };
    auto selectedCount = [&]() {
        int n = 0;
        for (char c : m_ptrSelected) n += c ? 1 : 0;
        return n;
    };

    ImGui::Separator();
    ImGui::TextColored(kColAccent, "%s %s", PtrCount((double)results.size()).c_str(), results.size() == 1 ? "path" : "paths");
    if (ImGui::IsItemHovered() && m_ptrScan.Stats().mapSize)
    {
        const PointerScanStats& st = m_ptrScan.Stats();
        std::string tip = "Pointers in the snapshot: " + PtrCount((double)st.mapSize) + " (" + HumanSize(st.bytesRead) + " read" +
                          (st.paused ? ", game paused" : "") + ")\n";
        for (size_t k = 0; k < st.levelNodes.size(); k++)
            tip += "Slots " + std::to_string(k + 1) + (k ? " reads" : " read") + " away from the target: " +
                   PtrCount((double)st.levelNodes[k]) + "\n";
        tip += "Paths within the limits: about " + PtrCount(st.totalPaths);
        if (st.threadStacks) tip += "\nThread stacks used as bases: " + std::to_string(st.threadStacks);
        ImGui::SetTooltip("%s", tip.c_str());
    }
    if (m_ptrScan.LastTarget())
    {
        ImGui::SameLine();
        ImGui::TextDisabled("to %s", ToHex(m_ptrScan.LastTarget()).c_str());
    }

    // Rescan after a restart: keep only paths that still reach the value, by its new address or by what
    // it holds (then nobody has to find the new address first).
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("After a restart, keep the paths that reach");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(Px(110));
    ImGui::Combo("##rescanby", &m_ptrRescanBy, "the address\0a value\0");
    ImGui::SameLine();
    if (m_ptrRescanBy == 0)
    {
        ImGui::SetNextItemWidth(Px(170));
        ImGui::InputTextWithHint("##newtarget", "new address", m_ptrNewTarget, sizeof(m_ptrNewTarget));
    }
    else
    {
        ImGui::SetNextItemWidth(Px(110));
        ImGui::InputTextWithHint("##ptrvalue", "value now", m_ptrValue, sizeof(m_ptrValue));
        ImGui::SameLine();
        ImGui::TextDisabled("(%s)", ValueTypeName(m_ptrValueType));
    }
    ImGui::SameLine();
    ImGui::BeginDisabled(results.empty() || !attached || busy);
    if (ImGui::Button("Keep still-valid")) PointerRescan();
    ImGui::EndDisabled();
    ImGui::SetItemTooltip(m_ptrRescanBy == 0
                              ? "After the game restarts, attach again, find the value's new address, type it here,\n"
                                "and keep only the paths that still reach it (and, with \"ends with\" ticked, end that way)."
                              : "After the game restarts, attach again, type what the value is right now (e.g. your\n"
                                "health), and keep only the paths that end on it. Change the value in the game and\n"
                                "do it again to weed out the ones that matched by chance.");

    // Selection toolbar.
    int selN = selectedCount();
    ImGui::BeginDisabled(selN == 0);
    if (ImGui::Button(selN > 1 ? "Add selected to list" : "Add to list"))
        for (size_t ri = 0; ri < results.size(); ri++) if (m_ptrSelected[ri]) addWatchFor(results[ri]);
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::BeginDisabled(results.empty());
    if (ImGui::Button("Select all")) std::fill(m_ptrSelected.begin(), m_ptrSelected.end(), (char)1);
    ImGui::SameLine();
    if (ImGui::Button("Clear")) { std::fill(m_ptrSelected.begin(), m_ptrSelected.end(), (char)0); m_ptrAnchor = -1; }
    ImGui::SameLine();
    if (ImGui::Button("Re-sort")) m_ptrViewDirty = true;
    ImGui::SetItemTooltip("Click a column header to sort by it. Sorting by Value uses the values at that moment;\n"
                          "this sorts again by what the paths lead to now.");
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::TextDisabled("%d selected  -  shift/ctrl-click to multi-select", selN);

    if (ImGui::BeginTable("##ptrres", 4,
                          ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg |
                          ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Sortable | ImGuiTableFlags_SortTristate))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Base", ImGuiTableColumnFlags_WidthFixed, Px(190), 0);
        ImGui::TableSetupColumn("Path", ImGuiTableColumnFlags_WidthStretch | ImGuiTableColumnFlags_DefaultSort, 0, 1);
        ImGui::TableSetupColumn("Points to", ImGuiTableColumnFlags_WidthFixed, Px(130), 2);
        ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_PreferSortDescending,
                                Px(100), 3);
        ImGui::TableHeadersRow();

        // (Re)sort the display order when the user clicks a header or the results change.
        if (ImGuiTableSortSpecs* specs = ImGui::TableGetSortSpecs())
        {
            if (specs->SpecsDirty || resultsChanged || m_ptrViewDirty)
            {
                const int col = specs->SpecsCount > 0 ? specs->Specs[0].ColumnUserID : -1;
                const bool asc = specs->SpecsCount == 0 || specs->Specs[0].SortDirection != ImGuiSortDirection_Descending;
                m_ptrViewDirty = false;

                // Sorting by value: read where every path leads now, once (a snapshot; values that change
                // later don't move rows until the next sort). Paths that are broken or don't read sort last.
                std::vector<double> vals;
                std::vector<char> has;
                if (col == 3)
                {
                    const size_t n = results.size();
                    const ValueType vt = m_ptrValueType;
                    const size_t vs = ValueTypeSize(vt);
                    vals.assign(n, 0.0);
                    has.assign(n, 0);
                    if (attached && vs && vs <= 8 && n)
                    {
                        const unsigned nt = std::clamp(std::thread::hardware_concurrency(), 1u, 16u);
                        const size_t per = (n + nt - 1) / nt;
                        std::vector<std::thread> workers;
                        for (size_t lo = 0; lo < n; lo += per)
                            workers.emplace_back([&, lo] {
                                const size_t hi = std::min(n, lo + per);
                                for (size_t i = lo; i < hi; i++)
                                {
                                    uint64_t a = 0;
                                    uint8_t b[8] = {};
                                    if (!PointerScanner::Resolve(m_proc, results[i], a) || !m_proc.ReadExact(a, b, vs)) continue;
                                    const double v = NumericAsDouble(vt, b);
                                    if (v == v) { vals[i] = v; has[i] = 1; } // NaN sorts with the unreadable ones
                                }
                            });
                        for (std::thread& w : workers) w.join();
                    }
                }
                auto baseLess = [](const PointerChain& x, const PointerChain& y) {
                    if (x.kind != y.kind) return x.kind < y.kind;
                    if (x.kind == PointerChain::Base::Module && x.module != y.module)
                        return _stricmp(x.module.c_str(), y.module.c_str()) < 0;
                    if (x.kind == PointerChain::Base::ThreadStack && x.thread != y.thread) return x.thread < y.thread;
                    if (x.kind == PointerChain::Base::Absolute) return x.base < y.base;
                    return x.baseOffset < y.baseOffset;
                };
                auto pathLess = [&](const PointerChain& x, const PointerChain& y) {
                    if (x.offsets.size() != y.offsets.size()) return x.offsets.size() < y.offsets.size();
                    if (baseLess(x, y)) return true;
                    if (baseLess(y, x)) return false;
                    return x.offsets < y.offsets;
                };
                auto cmp = [&](const PointerChain& x, const PointerChain& y) {
                    if (col == 0) return baseLess(x, y) || (!baseLess(y, x) && pathLess(x, y));
                    if (col == 2) return x.resolved < y.resolved;
                    return pathLess(x, y);
                };
                if (col == 3)
                    std::stable_sort(m_ptrOrder.begin(), m_ptrOrder.end(), [&](int a, int b) {
                        if (has[a] != has[b]) return has[a] > has[b]; // unreadable last either way
                        if (has[a] && vals[a] != vals[b]) return asc ? vals[a] < vals[b] : vals[a] > vals[b];
                        return pathLess(results[a], results[b]); // equal values: shortest path first
                    });
                else if (col >= 0) // no sort column = the scan's own order (shortest first)
                    std::stable_sort(m_ptrOrder.begin(), m_ptrOrder.end(), [&](int a, int b) {
                        return asc ? cmp(results[a], results[b]) : cmp(results[b], results[a]);
                    });
                else
                    for (int i = 0; i < (int)m_ptrOrder.size(); i++) m_ptrOrder[i] = i;
                specs->SpecsDirty = false;
            }
        }

        const size_t vsize = ValueTypeSize(m_ptrValueType);
        if (m_mono) ImGui::PushFont(m_mono);
        ImGuiListClipper clip;
        clip.Begin((int)m_ptrOrder.size());
        while (clip.Step())
        {
            for (int d = clip.DisplayStart; d < clip.DisplayEnd; d++)
            {
                const int ri = m_ptrOrder[d];
                const PointerChain& ch = results[ri];
                ImGui::TableNextRow();
                ImGui::PushID(ri);

                // Where the path leads right now (visible rows only): the live check the list shows.
                uint64_t live = 0;
                const bool liveOk = attached && PointerScanner::Resolve(m_proc, ch, live);

                ImGui::TableNextColumn();
                const std::string baseText = ch.BaseText();
                if (ch.Static()) ImGui::PushStyleColor(ImGuiCol_Text, kColOk);
                const bool sel = m_ptrSelected[ri] != 0;
                // Render for visuals/hover only; drive selection from IsItemClicked so Ctrl/Shift
                // clicks register reliably (Selectable's return value can swallow modified clicks).
                ImGui::Selectable(baseText.c_str(), sel, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap);
                if (ch.Static()) ImGui::PopStyleColor();

                if (ImGui::IsItemClicked(ImGuiMouseButton_Left))
                {
                    ImGuiIO& io = ImGui::GetIO();
                    if (io.KeyShift && m_ptrAnchor >= 0 && m_ptrAnchor < (int)m_ptrOrder.size())
                    {
                        const int a = std::min(m_ptrAnchor, d), b = std::max(m_ptrAnchor, d);
                        if (!io.KeyCtrl) std::fill(m_ptrSelected.begin(), m_ptrSelected.end(), (char)0);
                        for (int k = a; k <= b; k++) m_ptrSelected[m_ptrOrder[k]] = 1;
                    }
                    else if (io.KeyCtrl)
                    {
                        m_ptrSelected[ri] = m_ptrSelected[ri] ? 0 : 1;
                        m_ptrAnchor = d;
                    }
                    else
                    {
                        std::fill(m_ptrSelected.begin(), m_ptrSelected.end(), (char)0);
                        m_ptrSelected[ri] = 1;
                        m_ptrAnchor = d;
                    }
                }
                if (ImGui::IsItemClicked(ImGuiMouseButton_Right) && !sel)
                {
                    std::fill(m_ptrSelected.begin(), m_ptrSelected.end(), (char)0);
                    m_ptrSelected[ri] = 1;
                    m_ptrAnchor = d;
                }
                if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) addWatchFor(ch);
                const std::string expr = ch.Expression();
                if (ImGui::BeginPopupContextItem("##pctx"))
                {
                    const int sc = selectedCount();
                    if (ImGui::MenuItem(sc > 1 ? "Add selected to address list" : "Add to address list"))
                    {
                        if (sc > 1) { for (size_t k = 0; k < results.size(); k++) if (m_ptrSelected[k]) addWatchFor(results[k]); }
                        else addWatchFor(ch);
                    }
                    if (ImGui::MenuItem(ICON_PIN "  Add to cheat table"))
                    {
                        auto addCtFor = [&](const PointerChain& c) {
                            CtEntry e;
                            e.id = m_table.nextId++;
                            e.kind = CtKind::Value;
                            e.name = c.kind == PointerChain::Base::Module ? c.module : c.BaseText();
                            e.address = c.Expression();
                            e.type = m_ptrValueType;
                            m_table.entries.push_back(std::move(e));
                            m_table.dirty = true;
                        };
                        if (sc > 1) { for (size_t k = 0; k < results.size(); k++) if (m_ptrSelected[k]) addCtFor(results[k]); }
                        else addCtFor(ch);
                        if (m_table.game.empty() && attached) m_table.game = m_proc.Name();
                    }
                    if (ImGui::MenuItem(ICON_COPY "  Copy path")) ImGui::SetClipboardText(expr.c_str());
                    if (ImGui::MenuItem(ICON_SEARCH "  Scan for paths to where this leads", nullptr, false, liveOk && !busy))
                        OpenPointerScan(live);
                    ImGui::Separator();
                    if (liveOk) DrawAddressTools(live, m_ptrValueType, (int)vsize);
                    ImGui::EndPopup();
                }

                ImGui::TableNextColumn();
                Syntax::Expression(expr.c_str());

                ImGui::TableNextColumn();
                if (liveOk)
                {
                    // Green: still where the scan / last rescan found it. Red: it leads somewhere else now.
                    const bool same = !ch.resolved || live == ch.resolved;
                    ImGui::TextColored(same ? ImGui::GetStyleColorVec4(ImGuiCol_Text) : kColChanged, "%s", ToHex(live).c_str());
                    if (!same) ImGui::SetItemTooltip("Was %s at the scan / last rescan", ToHex(ch.resolved).c_str());
                }
                else if (!attached) ImGui::TextDisabled(ch.resolved ? ToHex(ch.resolved).c_str() : "-");
                else ImGui::TextColored(kColErr, "broken");

                ImGui::TableNextColumn();
                uint8_t vb[8] = {};
                if (liveOk && vsize && vsize <= 8 && m_proc.ReadExact(live, vb, vsize))
                    ImGui::TextUnformatted(FormatValue(m_ptrValueType, vb, vsize, false).c_str());
                else ImGui::TextDisabled("?");

                ImGui::PopID();
            }
        }
        if (m_mono) ImGui::PopFont();
        ImGui::EndTable();
    }

    ImGui::End();
}

// ---------------------------------------------------------------------------
// AOB scan: pattern search, signature maker, signature list

AobScanOptions App::AobOptions() const
{
    AobScanOptions o;
    o.executableOnly = m_aobExecOnly;
    o.writableOnly = m_aobWritableOnly;
    o.includeMapped = m_aobIncludeMapped;
    if (m_aobScope > 0 && m_aobScope <= (int)m_aobModules.size())
    {
        const ModuleInfo& m = m_aobModules[m_aobScope - 1];
        o.start = m.base;
        o.end = m.base + m.size;
    }
    return o;
}

void App::StartAobScan()
{
    AobPattern p;
    std::string err;
    if (!p.Parse(m_aobPattern, err) || !m_aob.Start(m_proc, p, AobOptions(), err)) m_aobStatus = err;
    else m_aobStatus.clear();
    m_aobNearCancel = true;
    if (m_aobNearJob.valid()) m_aobNearJob.wait();
    m_aobNearJob = {};
    m_aobNear.clear();
    m_aobNearDone = false;
    m_aobNearAuto = false;
    m_aobFixEntry = 0; // a new search is no longer about the table's signature (OpenAobRefind sets it after)
}

void App::OpenAobRefind(const std::string& pattern, const std::string& module, int entryId, const std::string& name)
{
    m_aobModules = m_proc.Modules();
    m_aobScope = 0;
    for (size_t k = 0; k < m_aobModules.size(); k++)
        if (!module.empty() && _stricmp(m_aobModules[k].name.c_str(), module.c_str()) == 0) m_aobScope = (int)k + 1;
    m_aobExecOnly = true;
    m_aobWritableOnly = false;
    OpenAobScan(pattern, true);
    m_aobFixEntry = entryId;
    m_aobFixName = name;
    m_aobNearAuto = true;
}

void App::StartAobNear()
{
    AobPattern p;
    std::string err;
    if (!p.Parse(m_aobPattern, err)) { m_aobStatus = err; return; }
    m_aobNear.clear();
    m_aobNearDone = false;
    m_aobNearPattern = p;
    m_aobNearCancel = false;
    const AobScanOptions o = AobOptions();
    m_aobNearJob = std::async(std::launch::async, [this, p, o] { return AobFindSimilar(m_proc, p, o, 50, 60, &m_aobNearCancel); });
}

void App::DrawAobNear()
{
    // Copies: "Search with the changes wildcarded" below starts a scan that clears m_aobNear.
    const AobPattern pat = m_aobNearPattern;
    CtEntry* fix = m_aobFixEntry ? FindEntry(m_table.entries, m_aobFixEntry) : nullptr;
    if (m_aobNear.empty())
    {
        Glass::EmptyState(ICON_SEARCH, "Nothing close",
                          "No place in the chosen memory matches even 60% of the pattern. Try All memory, or make a new "
                          "signature from the code you find by other means.");
        return;
    }
    ImGui::TextColored(kColAccent, ICON_SEARCH " %zu closest match%s", m_aobNear.size(), m_aobNear.size() == 1 ? "" : "es");
    ImGui::SameLine();
    ImGui::TextDisabled(fix ? "- right-click one to update \"%s\" in %s" : "- changed bytes in red; right-click for a new signature",
                        m_aobFixName.c_str(), fix ? fix->name.c_str() : "");

    // Puts a pattern into the cheat table script being repaired.
    auto updateScript = [&](const std::string& newPattern) {
        if (!fix) return;
        if (ReplaceScriptAob(fix->script, m_aobFixName, newPattern))
        {
            m_table.dirty = true;
            fix->status.clear();
            Log("Cheat table: " + fix->name + ": " + m_aobFixName + " now uses " + newPattern);
        }
        else Log("Cheat table: could not find the aobscan line for " + m_aobFixName + " in " + fix->name);
    };

    const ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV |
                               ImGuiTableFlags_Resizable;
    if (!ImGui::BeginTable("##aobnear", 4, tf)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthStretch, 1.0f);
    ImGui::TableSetupColumn("Match", ImGuiTableColumnFlags_WidthFixed, Px(70));
    ImGui::TableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthStretch, 1.6f);
    ImGui::TableSetupColumn("Instruction", ImGuiTableColumnFlags_WidthStretch, 1.4f);
    ImGui::TableHeadersRow();
    if (m_mono) ImGui::PushFont(m_mono);
    const float space = ImGui::CalcTextSize(" ").x;
    for (int i = 0; i < (int)m_aobNear.size(); i++)
    {
        const AobNearMatch m = m_aobNear[i];
        ImGui::TableNextRow();
        ImGui::TableNextColumn();
        ImGui::PushID(i);
        if (ImGui::Selectable(m_proc.Symbolize(m.address).c_str(), false,
                              ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick) &&
            ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left))
            ShowDisasm(m.address);
        ImGui::SetItemTooltip("Double-click to open in the Memory View's disassembly");
        if (ImGui::BeginPopupContextItem("##nearctx"))
        {
            if (m_mono) ImGui::PopFont();
            const AobPattern merged = AobWildcardDiffs(pat, m);
            if (fix)
            {
                if (ImGui::MenuItem(ICON_FLASH "  Update the script with a new signature here", nullptr, false,
                                    !m.shifted || pat.resultOffset == 0))
                {
                    // The script's symbol is the pattern's '|' offset into the match, so the new one starts there.
                    const SigMakerResult sig = MakeSignature(m_proc, m.address + pat.resultOffset, m_sigOpts);
                    if (sig.ok && sig.unique) updateScript(sig.pattern.ToIda());
                    else Log("Signature maker: " + (sig.error.empty() ? std::string("no unique signature here") : sig.error));
                }
                ImGui::SetItemTooltip("Builds a fresh signature at this address and puts it in place of\n"
                                      "the old one in the %s line.", m_aobFixName.c_str());
                if (ImGui::MenuItem(ICON_EDIT "  Update the script with the old pattern, changes wildcarded", nullptr, false,
                                    !m.shifted))
                {
                    AobScanOptions o = AobOptions();
                    const size_t n = AobFind(m_proc, merged, o, 2).size();
                    if (n == 1) updateScript(merged.ToIda());
                    else Log("Signature: with the changes wildcarded the pattern matches " + std::to_string(n) +
                             " places; use a new signature instead.");
                }
                ImGui::Separator();
            }
            if (ImGui::MenuItem(ICON_CHIP "  Disassemble here")) ShowDisasm(m.address);
            if (ImGui::MenuItem(ICON_EDIT "  Make a new signature here")) OpenSigMaker(m.address);
            if (ImGui::MenuItem(ICON_SEARCH "  Search with the changes wildcarded", nullptr, false, !m.shifted))
            {
                snprintf(m_aobPattern, sizeof(m_aobPattern), "%s", merged.ToIda().c_str());
                StartAobScan();
            }
            if (ImGui::MenuItem(ICON_COPY "  Copy the pattern with the changes wildcarded", nullptr, false, !m.shifted))
                ImGui::SetClipboardText(merged.ToIda().c_str());
            if (m.shifted) ImGui::TextDisabled("Bytes were inserted or removed here: make a new signature.");
            DrawCodeTools(m.address);
            ImGui::EndPopup();
            if (m_mono) ImGui::PushFont(m_mono);
        }
        ImGui::PopID();

        ImGui::TableNextColumn();
        ImGui::TextColored(m.similarity >= 85 ? kColOk : kColAccent, "%d%%%s", m.similarity, m.shifted ? " ~" : "");
        if (m.shifted) ImGui::SetItemTooltip("Some bytes were inserted or removed");

        // The bytes there: changed ones in red, the pattern's wildcards dimmed.
        ImGui::TableNextColumn();
        uint8_t bytes[24] = {};
        const size_t show = std::min<size_t>(pat.Size(), sizeof(bytes));
        const size_t got = m_proc.Read(m.address, bytes, show);
        for (size_t k = 0; k < show; k++)
        {
            if (k) ImGui::SameLine(0, space);
            char hx[4];
            snprintf(hx, sizeof(hx), "%02X", bytes[k]);
            if (k >= got) ImGui::TextDisabled("??");
            else if (k < m.differs.size() && m.differs[k]) ImGui::TextColored(kColErr, "%s", hx);
            else if (pat.mask[k] != 0xFF) ImGui::TextDisabled("%s", hx);
            else ImGui::TextUnformatted(hx);
        }
        if (pat.Size() > show)
        {
            ImGui::SameLine(0, space);
            ImGui::TextDisabled("...");
        }

        ImGui::TableNextColumn();
        const AobInsn insn = AobDecode(m_proc, m.address);
        if (insn.ok) Syntax::Instruction(insn.text.c_str());
        else ImGui::TextDisabled("(not code)");
    }
    if (m_mono) ImGui::PopFont();
    ImGui::EndTable();
}

void App::OpenAobScan(const std::string& pattern, bool run)
{
    snprintf(m_aobPattern, sizeof(m_aobPattern), "%s", pattern.c_str());
    m_showAob = true;
    m_aobTabRequest = 0;
    ImGui::SetWindowFocus(kWinAob);
    if (run && m_proc.IsOpen() && !m_aob.Busy()) StartAobScan();
}

void App::BrowseMemory(uint64_t address)
{
    m_hex.GoTo(address);
    OpenWindow(m_showHex, kWinHex);
}

void App::ShowDisasm(uint64_t address)
{
    m_hex.FocusDisasm(address);
    OpenWindow(m_showHex, kWinHex);
}

void App::OpenWindow(bool& show, const char* window)
{
    show = true;
    if (m_start) m_startOpened = window;
    m_start = false;
    ImGui::SetWindowFocus(window);
}

void App::DrawAddressTools(uint64_t address, ValueType type, int size, bool browse)
{
    if (browse && ImGui::MenuItem(ICON_CHIP "  Browse memory here")) BrowseMemory(address);
    if (ImGui::MenuItem(ICON_LAYERS "  Dissect structure here")) OpenStructure(address);
    if (ImGui::MenuItem(ICON_CHART "  Graph this value")) OpenGraph(address, type);
    if (ImGui::MenuItem(ICON_POINTER "  Pointer scan for this address")) OpenPointerScan(address);
    if (size > 0)
    {
        const int n = std::min(size, 8);
        if (ImGui::MenuItem(ICON_EDIT "  Find out what writes to this address")) StartTrace(address, n, TraceKind::Writes);
        if (ImGui::MenuItem(ICON_EYE "  Find out what accesses this address")) StartTrace(address, n, TraceKind::Accesses);
        if (ImGui::MenuItem(ICON_BREAKPOINT "  Break when this is written")) AddDataBreak(address, n, true);
        if (ImGui::MenuItem(ICON_BREAKPOINT "  Break when this is accessed")) AddDataBreak(address, n, false);
    }
}

bool App::IsCodeAddress(uint64_t address) const
{
    RegionInfo region;
    return m_proc.IsOpen() && m_proc.QueryRegion(address, region) && IsExecutable(region.protect);
}

void App::DrawCodeTools(uint64_t address, const char* text, uint64_t function, bool inMemoryView, bool showNav)
{
    if (!IsCodeAddress(address)) return;
    if (!inMemoryView && ImGui::MenuItem(m_bp.Attached() && m_bp.HasBreakpoint(address) ? ICON_BREAKPOINT "  Remove breakpoint" : ICON_BREAKPOINT "  Breakpoint"))
        ToggleBreakpoint(address);
    if (ImGui::MenuItem(ICON_SEARCH "  Find out what addresses this accesses")) StartTrace(address, 1, TraceKind::Instruction);
    if (text && *text && ImGui::MenuItem(ICON_HELP "  Explain this instruction")) OpenOpcodes(text);
    if (ImGui::MenuItem(ICON_PAGE "  Decompile function here")) StartDecompile(function ? function : address);
    if (ImGui::MenuItem(ICON_FLASH "  Make AOB signature here")) OpenSigMaker(address);
    uint64_t home = 0, first = 0, last = 0;
    if (inMemoryView && m_hex.CodeRange(home, first, last) && address >= first && address <= last)
    {
        // Instructions picked with click + shift-click: one pattern over all of them, and the offset from
        // where it's found back to the first one clicked.
        const AobInsn end = AobDecode(m_proc, last);
        if (ImGui::MenuItem(ICON_FLASH "  Make AOB signature from the picked instructions", nullptr, false, end.ok))
            OpenSigMaker(first, home, last + end.length);
        ImGui::SetItemTooltip("Covers %s to %s, and gives the offset from each match back to %s\n"
                              "(the instruction clicked first).",
                              m_proc.Symbolize(first).c_str(), m_proc.Symbolize(last).c_str(), m_proc.Symbolize(home).c_str());
    }
    DrawDetourMenu(address);
    if (inMemoryView || !showNav) return;
    ImGui::Separator();
    if (ImGui::MenuItem(ICON_CHIP "  Show in Memory View")) ShowDisasm(address);
    if (ImGui::MenuItem(ICON_COPY "  Copy address")) ImGui::SetClipboardText(ToHex(address).c_str());
    if (ImGui::MenuItem(ICON_COPY "  Copy as module+offset")) ImGui::SetClipboardText(m_proc.Symbolize(address).c_str());
}

void App::OpenSigMaker(uint64_t address, uint64_t home, uint64_t coverUntil)
{
    snprintf(m_sigAddress, sizeof(m_sigAddress), "%s", m_proc.Symbolize(home ? home : address).c_str());
    m_showAob = true;
    m_aobTabRequest = 1;
    ImGui::SetWindowFocus(kWinAob);
    auto t0 = std::chrono::steady_clock::now();
    m_sigResult = MakeSignature(m_proc, address, m_sigOpts, coverUntil);
    m_sigMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    m_sigAt = address;
    m_sigHome = home > address ? home : 0; // home == address: the plain case, offset 0
    m_sigHave = true;
}

void App::DrawAobScan()
{
    ImGui::SetNextWindowSize(ImVec2(Px(900), Px(580)), ImGuiCond_FirstUseEver);
    if (!Glass::BeginPanel(kWinAob, &m_showAob)) return;
    if (EndIfNoProcess(ICON_FLASH, "Attach to a process to search its memory for byte patterns.")) return;
    // A tab asked for while the tabs draw (a button inside one) applies next frame, so only clear the one used.
    const int tabRequest = m_aobTabRequest;
    if (ImGui::BeginTabBar("##aobtabs"))
    {
        auto tab = [&](const char* label, int idx) {
            return ImGui::BeginTabItem(label, nullptr, tabRequest == idx ? ImGuiTabItemFlags_SetSelected : 0);
        };
        if (tab(ICON_SEARCH "  Scan", 0))
        {
            DrawAobScanTab();
            ImGui::EndTabItem();
        }
        if (tab(ICON_EDIT "  Signature maker", 1))
        {
            DrawSigMakerTab();
            ImGui::EndTabItem();
        }
        if (tab(ICON_LIST "  Signature list", 2))
        {
            DrawSigListTab();
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    if (m_aobTabRequest == tabRequest) m_aobTabRequest = -1;
    ImGui::End();
}

void App::DrawAobScanTab()
{
    const bool busy = m_aob.Busy();
    AobPattern parsed;
    std::string perr;
    const bool valid = m_aobPattern[0] && parsed.Parse(m_aobPattern, perr);

    // Pattern + Scan.
    const float btnW = Px(112);
    ImGui::SetNextItemWidth(-btnW - ImGui::GetStyle().ItemSpacing.x);
    if (m_mono) ImGui::PushFont(m_mono);
    bool enter = ImGui::InputTextWithHint("##aobpat", "48 8B 05 ?? ?? ?? ??   or   \\x48\\x8B\\x05 xxx", m_aobPattern,
                                          sizeof(m_aobPattern), ImGuiInputTextFlags_EnterReturnsTrue);
    if (m_mono) ImGui::PopFont();
    ImGui::SameLine();
    if (busy)
    {
        if (ImGui::Button(ICON_STOP "  Cancel", ImVec2(btnW, 0))) m_aob.Cancel();
    }
    else
    {
        ImGui::BeginDisabled(!valid);
        if (Glass::AccentButton(ICON_SEARCH "  Scan", ImVec2(btnW, 0)) || (enter && valid)) StartAobScan();
        ImGui::EndDisabled();
    }

    // What the pattern parsed to.
    if (!m_aobPattern[0])
        ImGui::TextDisabled("?? any byte   4? / ?8 half a byte   | where results point   \\x48\\x8B + xx? mask also works");
    else if (!valid) ErrorText("%s", perr.c_str());
    else
    {
        const int wild = (int)parsed.Size() - parsed.SolidBytes();
        ImGui::TextDisabled("%zu bytes, %d with wildcards", parsed.Size(), wild);
        if (parsed.resultOffset)
        {
            ImGui::SameLine();
            ImGui::TextDisabled("- results point %d bytes in", parsed.resultOffset);
        }
        if (strstr(m_aobPattern, "\\x") || strstr(m_aobPattern, "\\X"))
        {
            ImGui::SameLine();
            if (m_mono) ImGui::PushFont(m_mono);
            ImGui::TextColored(kColAccent, "%s", parsed.ToIda().c_str());
            if (m_mono) ImGui::PopFont();
        }
    }

    // Where to look.
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("In");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(Px(230));
    const bool scoped = m_aobScope > 0 && m_aobScope <= (int)m_aobModules.size();
    if (ImGui::BeginCombo("##aobscope", scoped ? m_aobModules[m_aobScope - 1].name.c_str() : "All memory"))
    {
        if (ImGui::IsWindowAppearing())
        {
            // Refresh the module list, keeping the current choice by name.
            std::string keep = scoped ? m_aobModules[m_aobScope - 1].name : "";
            m_aobModules = m_proc.Modules();
            m_aobScope = 0;
            for (size_t k = 0; k < m_aobModules.size(); k++)
                if (m_aobModules[k].name == keep) m_aobScope = (int)k + 1;
        }
        if (ImGui::Selectable("All memory", m_aobScope == 0)) m_aobScope = 0;
        ImGui::Separator();
        for (size_t k = 0; k < m_aobModules.size(); k++)
            if (ImGui::Selectable(m_aobModules[k].name.c_str(), m_aobScope == (int)k + 1)) m_aobScope = (int)k + 1;
        ImGui::EndCombo();
    }
    ImGui::SameLine();
    ImGui::Checkbox("Executable only", &m_aobExecOnly);
    ImGui::SetItemTooltip("Search code only - where signatures normally live. Turn off to search data too.");
    ImGui::SameLine();
    ImGui::Checkbox("Writable only", &m_aobWritableOnly);
    ImGui::SameLine();
    ImGui::Checkbox("Mapped", &m_aobIncludeMapped);
    ImGui::SetItemTooltip("Also search file mappings and shared sections");

    // Status.
    const auto& res = m_aob.Results();
    const AobPattern& pat = m_aob.Pattern();
    const bool scanned = !pat.Empty();
    if (busy)
    {
        char overlay[48];
        snprintf(overlay, sizeof(overlay), "Searching %.0f%%", m_aob.Progress() * 100.f);
        ImGui::ProgressBar(m_aob.Progress(), ImVec2(-FLT_MIN, 0), overlay);
        return;
    }
    if (!m_aobStatus.empty()) ErrorText("%s", m_aobStatus.c_str());
    else if (scanned)
    {
        ImGui::TextColored(res.size() == 1 ? kColOk : kColAccent, "%zu%s %s", res.size(), m_aob.Truncated() ? "+" : "",
                           res.size() == 1 ? "match (unique)" : "matches");
        ImGui::SameLine();
        ImGui::TextDisabled("in %.0f ms, %s searched", m_aob.LastDurationMs(), HumanSize(m_aob.BytesScanned()).c_str());
        if (m_aob.Truncated())
        {
            ImGui::SameLine();
            ImGui::TextColored(kColChanged, "- stopped at the result limit");
        }
        if (!m_aob.LastError().empty())
        {
            ImGui::SameLine();
            ImGui::TextDisabled("(%s)", m_aob.LastError().c_str());
        }
    }

    // A pattern that matches nothing: look for the closest places (a signature broken by an update).
    if (m_aobNearJob.valid() && m_aobNearJob.wait_for(std::chrono::seconds(0)) == std::future_status::ready)
    {
        m_aobNear = m_aobNearJob.get();
        m_aobNearDone = true;
    }
    if (scanned && res.empty() && m_aobNearAuto && !m_aobNearJob.valid())
    {
        m_aobNearAuto = false;
        StartAobNear();
    }
    if (scanned && !res.empty()) m_aobNearAuto = false;
    if (scanned && !res.empty() && m_aobFixEntry)
    {
        ImGui::TextColored(kColOk, ICON_INFO " \"%s\" still matches here, so the script's signature is fine.", m_aobFixName.c_str());
    }
    if (res.empty() && m_aobNearJob.valid())
    {
        ImGui::TextDisabled("Looking for the closest matches...");
        if (ImGui::Button(ICON_STOP "  Cancel")) m_aobNearCancel = true;
        return;
    }
    if (res.empty() && m_aobNearDone)
    {
        DrawAobNear();
        return;
    }
    if (res.empty())
    {
        if (scanned)
        {
            if (Glass::EmptyState(ICON_SEARCH, "No matches",
                                  "Nothing in the chosen memory matches. If the game was updated, look for the closest "
                                  "places: changed bytes and a few inserted or removed ones are tolerated.",
                                  ICON_SEARCH "  Find the closest matches"))
                StartAobNear();
        }
        else
            Glass::EmptyState(ICON_FLASH, "Find code by its bytes",
                              "Type a pattern and press Enter. To make one that survives updates, right-click an "
                              "instruction and choose Make AOB signature here.");
        return;
    }

    // Selection actions.
    m_aobSel.Resize(res.size());
    auto copySelected = [&](bool symbolic) {
        std::string text;
        m_aobSel.ForEach([&](size_t k) { text += (symbolic ? m_proc.Symbolize(res[k]) : ToHex(res[k])) + "\n"; });
        ImGui::SetClipboardText(text.c_str());
    };
    auto addSelected = [&] {
        size_t n = 0;
        m_aobSel.ForEach([&](size_t k) {
            if (n++ < 5000) AddWatch(res[k], ValueType::ByteArray, (int)std::max<size_t>(pat.Size(), 8));
        });
    };
    if (ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows) && !ImGui::GetIO().WantTextInput)
    {
        const bool ctrl = ImGui::GetIO().KeyCtrl;
        if (ctrl && ImGui::IsKeyPressed(ImGuiKey_A, false)) m_aobSel.SelectAll();
        if (ctrl && ImGui::IsKeyPressed(ImGuiKey_C, false) && m_aobSel.Count()) copySelected(true);
        if (ImGui::IsKeyPressed(ImGuiKey_Escape, false)) m_aobSel.Clear();
    }

    ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV |
                         ImGuiTableFlags_Resizable;
    if (ImGui::BeginTable("##aobres", 4, tf))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthStretch, 1.4f);
        ImGui::TableSetupColumn("Instruction", ImGuiTableColumnFlags_WidthStretch, 1.5f);
        ImGui::TableSetupColumn("Target", ImGuiTableColumnFlags_WidthStretch, 0.9f);
        ImGui::TableHeadersRow();

        if (m_mono) ImGui::PushFont(m_mono);
        const float space = ImGui::CalcTextSize(" ").x;
        ImGuiListClipper clipper;
        clipper.Begin((int)res.size());
        while (clipper.Step())
        {
            for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; i++)
            {
                const uint64_t a = res[i];
                const uint64_t start = a - (uint64_t)(int64_t)pat.resultOffset;
                const AobInsn insn = AobDecode(m_proc, start);
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::PushID(i);
                ModuleInfo mod;
                const bool isStatic = m_proc.ModuleFromAddress(a, mod);
                if (isStatic) ImGui::PushStyleColor(ImGuiCol_Text, kColOk);
                if (ImGui::Selectable(m_proc.Symbolize(a).c_str(), m_aobSel.Get(i),
                                      ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick))
                {
                    if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left))
                        ShowDisasm(start);
                    else m_aobSel.Click(i);
                }
                if (isStatic) ImGui::PopStyleColor();
                ImGui::SetItemTooltip("Double-click to open in the Memory View's disassembly");
                if (ImGui::IsItemClicked(ImGuiMouseButton_Right)) m_aobSel.SelectForContextMenu(i);
                if (ImGui::BeginPopupContextItem("##aobctx"))
                {
                    if (m_mono) ImGui::PopFont();
                    const size_t n = m_aobSel.Count();
                    if (ImGui::MenuItem(ICON_CHIP "  Disassemble here")) ShowDisasm(start);
                    if (ImGui::MenuItem(ICON_GRID "  View bytes here"))
                    {
                        *m_hex.DisasmSetting() = false; // the hex bytes, not the instructions
                        BrowseMemory(a);
                    }
                    if (ImGui::MenuItem(ICON_FORWARD "  Follow target", nullptr, false, insn.hasTarget))
                        BrowseMemory(insn.target);
                    DrawCodeTools(start, nullptr, 0, false, false); // its Show in Memory View / Copy are above
                    ImGui::Separator();
                    if (ImGui::MenuItem(n > 1 ? (ICON_ADD "  Add " + std::to_string(n) + " selected to address list").c_str()
                                              : ICON_ADD "  Add to address list"))
                        addSelected();
                    if (ImGui::MenuItem(n > 1 ? ICON_COPY "  Copy selected addresses" : ICON_COPY "  Copy address", "Ctrl+C"))
                        copySelected(true);
                    if (ImGui::MenuItem(ICON_COPY "  Copy as raw address")) copySelected(false);
                    if (ImGui::MenuItem(ICON_COPY "  Copy target", nullptr, false, insn.hasTarget))
                        ImGui::SetClipboardText(ToHex(insn.target).c_str());
                    ImGui::Separator();
                    if (ImGui::MenuItem("Select all", "Ctrl+A")) m_aobSel.SelectAll();
                    ImGui::EndPopup();
                    if (m_mono) ImGui::PushFont(m_mono);
                }
                ImGui::PopID();

                // The matched bytes; the pattern's wildcard positions are dimmed.
                ImGui::TableNextColumn();
                uint8_t bytes[24] = {};
                const size_t show = std::min<size_t>(pat.Size(), sizeof(bytes));
                const size_t got = m_proc.Read(start, bytes, show);
                for (size_t k = 0; k < show; k++)
                {
                    if (k) ImGui::SameLine(0, space);
                    char hx[4];
                    snprintf(hx, sizeof(hx), "%02X", bytes[k]);
                    if (k >= got) ImGui::TextDisabled("??");
                    else if (pat.mask[k] != 0xFF) ImGui::TextDisabled("%s", hx);
                    else ImGui::TextUnformatted(hx);
                }
                if (pat.Size() > show)
                {
                    ImGui::SameLine(0, space);
                    ImGui::TextDisabled("...");
                }

                ImGui::TableNextColumn();
                if (insn.ok) Syntax::Instruction(insn.text.c_str());
                else ImGui::TextDisabled("(not code)");

                ImGui::TableNextColumn();
                if (insn.hasTarget) ImGui::TextUnformatted(m_proc.Symbolize(insn.target).c_str());
                else ImGui::TextDisabled("-");
            }
        }
        if (m_mono) ImGui::PopFont();
        ImGui::EndTable();
    }
}

void App::DrawSigMakerTab()
{
    ImGui::TextDisabled("Builds the shortest byte pattern that finds this code again after the program restarts or updates.");

    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Address");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(Px(280));
    if (m_mono) ImGui::PushFont(m_mono);
    bool enter = ImGui::InputTextWithHint("##sigaddr", "game.exe+1F00", m_sigAddress, sizeof(m_sigAddress),
                                          ImGuiInputTextFlags_EnterReturnsTrue);
    if (m_mono) ImGui::PopFont();
    ImGui::SameLine();
    if (Glass::AccentButton(ICON_FLASH "  Generate") || enter)
    {
        uint64_t a = 0;
        std::string err;
        if (EvaluateAddress(m_proc, m_sigAddress, a, &err)) OpenSigMaker(a);
        else
        {
            m_sigResult = SigMakerResult();
            m_sigResult.error = "Address: " + err;
            m_sigHave = true;
        }
    }

    ImGui::Checkbox("Wildcard relative addresses", &m_sigOpts.wildcardRelative);
    ImGui::SetItemTooltip("Call/jump targets, RIP-relative operands and absolute pointers into modules.\n"
                          "These change whenever the code moves, so leave this on.");
    ImGui::SameLine();
    ImGui::Checkbox("Also 32-bit offsets and constants", &m_sigOpts.wildcardWide);
    ImGui::SetItemTooltip("Wildcards large struct offsets and immediates too. Survives more updates but\n"
                          "needs more bytes to be unique.");
    ImGui::Checkbox("Unique across all executable memory", &m_sigOpts.wholeProcess);
    ImGui::SetItemTooltip("Off: unique within the module the address belongs to (what you normally want).");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(StepperWidth(40));
    ImGui::InputInt("Max bytes", &m_sigOpts.maxBytes, 8, 32);
    m_sigOpts.maxBytes = std::clamp(m_sigOpts.maxBytes, 8, 512);
    ImGui::Separator();

    if (!m_sigHave)
    {
        Glass::EmptyState(ICON_EDIT, "Make a signature",
                          "Right-click an instruction in the Memory View, the Disassembly tab or a scan result and "
                          "choose Make AOB signature here - or type an address above.");
        return;
    }
    const SigMakerResult& r = m_sigResult;
    if (!r.ok)
    {
        ErrorText("%s", r.error.c_str());
        return;
    }

    const AobPattern& p = r.pattern;
    const int wild = (int)p.Size() - p.SolidBytes();
    if (r.unique) ImGui::TextColored(kColOk, ICON_SHIELD_FILL " Unique in %s", r.scope.c_str());
    else ImGui::TextColored(kColChanged, ICON_WARNING " %s", r.error.c_str());
    ImGui::SameLine();
    ImGui::TextDisabled("%zu bytes, %d instructions, %d wildcarded, %.0f ms", p.Size(), r.instructions, wild, m_sigMs);

    // Copyable forms.
    std::string ida = p.ToIda(), code = p.ToCodeBytes(), mask = p.ToCodeMask();
    auto field = [&](const char* label, std::string& value, const char* id) {
        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("%s", label);
        ImGui::SameLine(Px(70));
        ImGui::SetNextItemWidth(-Px(80));
        if (m_mono) ImGui::PushFont(m_mono);
        ImGui::InputText(id, &value, ImGuiInputTextFlags_ReadOnly);
        if (m_mono) ImGui::PopFont();
        ImGui::SameLine();
        ImGui::PushID(id);
        if (ImGui::Button(ICON_COPY " Copy", ImVec2(-FLT_MIN, 0))) ImGui::SetClipboardText(value.c_str());
        ImGui::PopID();
    };
    field("Pattern", ida, "##sigida");
    field("Bytes", code, "##sigcode");
    field("Mask", mask, "##sigmask");

    // Picked range: the instruction clicked first isn't where the pattern starts.
    const int homeOff = m_sigHome ? (int)(m_sigHome - m_sigAt) : 0;
    std::string homeIda = ida;
    if (homeOff > 0 && homeOff <= (int)p.Size())
    {
        AobPattern hp = p;
        hp.resultOffset = homeOff;
        homeIda = hp.ToIda();
        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("Offset");
        ImGui::SameLine(Px(70));
        if (m_mono) ImGui::PushFont(m_mono);
        ImGui::TextColored(kColAccent, "result + 0x%X", homeOff);
        if (m_mono) ImGui::PopFont();
        ImGui::SameLine();
        ImGui::TextDisabled("= %s (the instruction clicked first; the pattern starts %d bytes before it)",
                            m_proc.Symbolize(m_sigHome).c_str(), homeOff);
        field("With |", homeIda, "##sighome");
        ImGui::SetItemTooltip("The same pattern with a '|' at the home instruction: scans (and aobscan) using it\n"
                              "give the home address directly, no offset to add.");
    }

    if (Glass::AccentButton(ICON_SEARCH "  Scan for it")) OpenAobScan(homeIda, true);
    ImGui::SameLine();
    if (ImGui::Button(ICON_ADD "  Add to signature list"))
    {
        SigEntry e;
        e.name = m_proc.Symbolize(m_sigHome ? m_sigHome : m_sigAt);
        e.pattern = homeIda;
        m_sigList.push_back(e);
        m_aobTabRequest = 2;
    }
    ImGui::SameLine();
    {
        // HOOK("aob:game.exe:pattern"): found again by its bytes on every F5, so it survives game updates.
        const uint64_t home = m_sigHome ? m_sigHome : m_sigAt;
        std::string module;
        for (const ModuleInfo& m : m_proc.Modules())
            if (home >= m.base && home < m.base + m.size) module = m.name;
        ImGui::BeginDisabled(!r.unique || !m_proc.Is64());
        if (ImGui::Button(ICON_CODE "  Hook with C++"))
        {
            const std::string expr = "aob:" + (module.empty() ? std::string() : module + ":") + homeIda;
            OpenWindow(m_showCppHook, kWinCppHook);
            CppHookInOwnTab(home, expr);
        }
        ImGui::EndDisabled();
        ImGui::SetItemTooltip("A C++ HOOK at the %s, found by this pattern instead of a fixed\n"
                              "address: x90 searches for it on every F5, so the hook keeps working after the\n"
                              "game updates (as long as the pattern still matches).",
                              m_sigHome ? "home instruction" : "instruction");
    }
    ImGui::Spacing();

    // The instructions the pattern covers, with wildcarded bytes dimmed.
    ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV;
    if (ImGui::BeginTable("##siginsns", 3, tf))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthStretch, 0.8f);
        ImGui::TableSetupColumn("Pattern bytes", ImGuiTableColumnFlags_WidthStretch, 1.2f);
        ImGui::TableSetupColumn("Instruction", ImGuiTableColumnFlags_WidthStretch, 1.4f);
        ImGui::TableHeadersRow();
        if (m_mono) ImGui::PushFont(m_mono);
        const float space = ImGui::CalcTextSize(" ").x;
        uint64_t at = m_sigAt;
        size_t pos = 0;
        for (int n = 0; n < r.instructions && pos < p.Size(); n++)
        {
            AobInsn insn = AobDecode(m_proc, at);
            if (!insn.ok || insn.length <= 0) break;
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            if (m_sigHome && at == m_sigHome) ImGui::TextColored(kColAccent, "home > %s", m_proc.Symbolize(at).c_str());
            else ImGui::TextDisabled("%s", m_proc.Symbolize(at).c_str());
            ImGui::TableNextColumn();
            for (int k = 0; k < insn.length && pos < p.Size(); k++, pos++)
            {
                if (k) ImGui::SameLine(0, space);
                if (p.mask[pos] == 0xFF) ImGui::Text("%02X", p.bytes[pos]);
                else ImGui::TextDisabled("??");
            }
            ImGui::TableNextColumn();
            Syntax::Instruction(insn.text.c_str());
            at += insn.length;
        }
        if (m_mono) ImGui::PopFont();
        ImGui::EndTable();
    }
}

void App::DrawSigListTab()
{
    auto scanOne = [&](SigEntry& e) {
        AobPattern p;
        e.scanned = true;
        e.matches = 0;
        e.first = 0;
        e.error.clear(); // Parse only writes it on failure; a fixed pattern must not keep the old error
        if (!p.Parse(e.pattern, e.error)) return;
        auto hits = AobFind(m_proc, p, AobOptions(), 1000);
        e.matches = hits.size();
        e.first = hits.empty() ? 0 : hits.front();
    };

    // New entry row.
    ImGui::SetNextItemWidth(Px(170));
    ImGui::InputTextWithHint("##signame", "Name", m_sigNewName, sizeof(m_sigNewName));
    ImGui::SameLine();
    const float addW = Px(90);
    ImGui::SetNextItemWidth(-addW - ImGui::GetStyle().ItemSpacing.x);
    if (m_mono) ImGui::PushFont(m_mono);
    bool enter = ImGui::InputTextWithHint("##sigpat", "Pattern, e.g. 48 8B 05 ?? ?? ?? ??", m_sigNewPattern,
                                          sizeof(m_sigNewPattern), ImGuiInputTextFlags_EnterReturnsTrue);
    if (m_mono) ImGui::PopFont();
    ImGui::SameLine();
    if ((ImGui::Button(ICON_ADD " Add", ImVec2(addW, 0)) || enter) && m_sigNewPattern[0])
    {
        SigEntry e;
        e.name = m_sigNewName[0] ? m_sigNewName : "Signature " + std::to_string(m_sigList.size() + 1);
        e.pattern = m_sigNewPattern;
        m_sigList.push_back(e);
        m_sigNewName[0] = m_sigNewPattern[0] = 0;
    }

    ImGui::BeginDisabled(m_sigList.empty());
    if (Glass::AccentButton(ICON_PLAY "  Scan all"))
        for (auto& e : m_sigList) scanOne(e);
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (ImGui::Button("Load...")) LoadSigList();
    ImGui::SameLine();
    ImGui::BeginDisabled(m_sigList.empty());
    if (ImGui::Button("Save...")) SaveSigList();
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::TextDisabled("%zu signatures - searched with the Scan tab's memory options", m_sigList.size());

    if (m_sigList.empty())
    {
        Glass::EmptyState(ICON_LIST, "No signatures yet",
                          "Add patterns here or from the Signature maker, then save the list. After the program "
                          "updates, load it and Scan all to find everything again.");
        return;
    }

    int remove = -1;
    ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV |
                         ImGuiTableFlags_Resizable;
    if (ImGui::BeginTable("##siglist", 5, tf))
    {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch, 0.8f);
        ImGui::TableSetupColumn("Pattern", ImGuiTableColumnFlags_WidthStretch, 2.0f);
        ImGui::TableSetupColumn("Matches", ImGuiTableColumnFlags_WidthFixed, Px(80));
        ImGui::TableSetupColumn("First match", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed,
                                SmallButtonWidth("Scan") + ImGui::GetStyle().ItemSpacing.x + SmallButtonWidth(ICON_DELETE));
        ImGui::TableHeadersRow();
        for (int i = 0; i < (int)m_sigList.size(); i++)
        {
            SigEntry& e = m_sigList[i];
            ImGui::PushID(i);
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::SetNextItemWidth(-FLT_MIN);
            ImGui::InputText("##n", &e.name);
            ImGui::TableNextColumn();
            ImGui::SetNextItemWidth(-FLT_MIN);
            if (m_mono) ImGui::PushFont(m_mono);
            if (ImGui::InputText("##p", &e.pattern)) e.scanned = false;
            if (m_mono) ImGui::PopFont();

            ImGui::TableNextColumn();
            ImGui::AlignTextToFramePadding();
            if (!e.scanned) ImGui::TextDisabled("-");
            else if (!e.error.empty())
            {
                ImGui::TextColored(kColErr, "error");
                ImGui::SetItemTooltip("%s", e.error.c_str());
            }
            else if (e.matches == 0) ImGui::TextColored(kColErr, "none");
            else if (e.matches == 1) ImGui::TextColored(kColOk, "unique");
            else ImGui::TextColored(kColChanged, "%zu%s", e.matches, e.matches >= 1000 ? "+" : "");

            ImGui::TableNextColumn();
            if (e.scanned && e.matches)
            {
                if (m_mono) ImGui::PushFont(m_mono);
                if (ImGui::Selectable(m_proc.Symbolize(e.first).c_str()))
                    ShowDisasm(e.first);
                if (m_mono) ImGui::PopFont();
                ImGui::SetItemTooltip("Open in the Memory View's disassembly");
            }

            ImGui::TableNextColumn();
            if (ImGui::SmallButton("Scan")) scanOne(e);
            ImGui::SameLine();
            if (ImGui::SmallButton(ICON_DELETE)) remove = i;
            ImGui::SetItemTooltip("Remove from the list");
            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    if (remove >= 0) m_sigList.erase(m_sigList.begin() + remove);
}

// Signature lists are plain text: one "name = pattern" per line, # starts a comment.
void App::SaveSigList()
{
    std::wstring path = L"signatures.sig";
    if (!PickFile(m_hwnd, true, L"Signature list (*.sig)\0*.sig\0Text files\0*.txt\0All files\0*.*\0", L"sig", path))
        return;
    std::string text = "# x90 signatures: name = pattern\n";
    for (const auto& e : m_sigList)
    {
        std::string n = e.name;
        std::replace(n.begin(), n.end(), '=', '-');
        text += n + " = " + e.pattern + "\n";
    }
    if (!WriteTextFile(path, text))
    {
        Log("Could not write the signature list");
        return;
    }
    Log("Saved " + std::to_string(m_sigList.size()) + " signatures");
}

void App::LoadSigList()
{
    std::wstring path;
    if (!PickFile(m_hwnd, false, L"Signature list (*.sig)\0*.sig\0Text files\0*.txt\0All files\0*.*\0", L"sig", path))
        return;
    std::ifstream f(path, std::ios::binary);
    if (!f)
    {
        Log("Could not open the signature list");
        return;
    }
    auto trim = [](std::string s) {
        size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
        return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
    };
    size_t added = 0;
    std::string line;
    while (std::getline(f, line))
    {
        line = trim(line);
        if (line.empty() || line[0] == '#') continue;
        SigEntry e;
        size_t eq = line.find('=');
        if (eq == std::string::npos) e.pattern = line;
        else
        {
            e.name = trim(line.substr(0, eq));
            e.pattern = trim(line.substr(eq + 1));
        }
        if (e.name.empty()) e.name = "Signature " + std::to_string(m_sigList.size() + 1);
        if (e.pattern.empty()) continue;
        m_sigList.push_back(e);
        added++;
    }
    Log("Loaded " + std::to_string(added) + " signatures");
}

void App::DumpMemory(uint64_t base, uint64_t size, const std::string& suggestedName)
{
    std::wstring path = Utf8ToWide(suggestedName);
    for (auto& c : path)
        if (c == L'"' || c == L':' || c == L'\\' || c == L'/') c = L'_';
    if (!PickFile(m_hwnd, true, L"Binary (*.bin)\0*.bin\0All files\0*.*\0", L"bin", path)) return;
    FILE* f = _wfopen(path.c_str(), L"wb");
    if (!f)
    {
        Log("Could not open dump file");
        return;
    }
    std::vector<uint8_t> buf(1 << 20);
    uint64_t readTotal = 0;
    bool written = true;
    for (uint64_t off = 0; off < size && written; off += buf.size())
    {
        size_t n = (size_t)std::min<uint64_t>(buf.size(), size - off);
        readTotal += m_proc.Read(base + off, buf.data(), n);
        written = fwrite(buf.data(), 1, n, f) == n;
    }
    written = fclose(f) == 0 && written;
    if (!written)
    {
        Log("Could not write the dump file (disk full?)");
        return;
    }
    Log("Dumped " + HumanSize(size) + " from " + ToHex(base) + " (" + HumanSize(readTotal) + " readable)");
}
