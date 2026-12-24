#pragma once
#include "code/decompiler.h"
#include "app/appshell.h"
#include "code/detour.h"
#include "code/embedded.h"
#include "code/cpphook.h"
#include "code/opcodes.h"
#include "code/overlay.h"
#include "code/netsniff.h"
#include "code/speedhack.h"
#include "code/unitydump.h"
#include "ui/hexview.h"
#include "ui/glass.h"
#include "code/patches.h"
#include "scan/aobscan.h"
#include "scan/pointerscan.h"
#include "scan/strrefs.h"
#include "core/target.h"
#include "scan/scanner.h"
#include "ui/selection.h"
#include "code/tracer.h"
#include "code/breakdbg.h"
#include "code/vehtracer.h"
#include "code/codefilter.h"
#include "core/values.h"
#include "app/structs.h"
#include "app/cheattable.h"

#include <atomic>
#include <future>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <mutex>
#include <thread>
#include <string>
#include <unordered_map>
#include <vector>

struct ImFont;

// A global hotkey (hotkeys.cpp).
struct Hotkey
{
    int vk = 0;                    // virtual key, 0 = not set
    bool ctrl = false, shift = false, alt = false;
    int action = 0;                // HotkeyAction in hotkeys.cpp
    std::string target;            // address-list expression, or patch address (hex)
    std::string value;             // value to write / speed
    bool enabled = true;
    bool down = false;             // runtime: held at the last poll
};

// A value shown live: remembers what it was, so a change can light up its cell for a moment.
struct LiveValue
{
    uint64_t key = 0, hash = 0; // where and as what it was read, and the bytes
    double changed = -1e9;      // ImGui time of the last change
    double woke = -1e9;         // ImGui time of the last change after a while without any
    int frame = -1;             // last frame it was shown
    void Update(uint64_t readKey, const void* bytes, size_t size); // call each frame with the bytes read
};

struct WatchEntry
{
    std::string description = "No description";
    std::string expression;
    ValueType type = ValueType::Int32;
    int length = 32;          // for strings / byte arrays
    bool hex = false;
    bool frozen = false;
    std::vector<uint8_t> frozenBytes;
    std::vector<NamedValue> names; // named values ("1" = On): shown instead of the number, picked from a list

    // Runtime
    uint64_t address = 0;
    bool resolved = false;
    std::string error;
    bool selected = false; // row selection in the address list; follows the entry when sorted
    uint64_t resolveTag = 0; // nonzero while "Find pointer path" runs for this entry (survives sort/delete of others)
    LiveValue live;
};

// One "find out what writes/accesses this address" tab in the Debugger window. Stopping frees the
// breakpoint slot but keeps the tab and its results; closing the tab discards it.
struct TraceWindow
{
    int id = 0;            // unique per tab (stable ImGui id; slots get reused)
    int slot = -1;         // breakpoint slot while running, -1 once stopped
    TraceKind kind = TraceKind::Writes;
    uint64_t address = 0;
    int size = 4;
    std::string label;
    bool open = true;
    bool stopRequested = false;
    std::vector<TraceHit> frozen; // results captured when the trace was stopped
    uint64_t selected = 0; // instruction address of the selected row (Instruction: the data address)
    std::string insText;   // TraceKind::Instruction: the traced instruction
    bool Running() const { return slot >= 0; }
};

class App : public AppShell
{
    friend class MasterApp; // x90 master shares the docs lookup and the menu-key picker
public:
    void Init(void* hwnd, ImFont* uiFont, ImFont* monoFont) override;
    void Frame() override;
    bool WantsQuit() const override { return m_quit; }
    // Exit asked for (menu, close button, Alt+F4): asks first when the cheat table has unsaved changes.
    void RequestQuit() override;
    // Every pass of the message loop, drawn or not: global hotkeys, and freezes while minimized.
    void Background() override;
    void FlushPendingSaves() override; // on exit: writes the debounced saves (C++ tabs, structs, hotkeys) now

private:
    void DrawMenuBar();
    void DrawStatusBar();
    void DrawProcessPicker();
    void DrawScanner();
    void DrawResults();
    void DrawAddressList();
    void DrawRegions();
    void DrawModules();
    void DrawLog();
    void DrawAbout();
    void DrawEditValuePopup();
    void DrawTraceWindows();
    void StartTrace(uint64_t address, int size, TraceKind kind);
    void DrawInstructionTrace(TraceWindow& t, const std::vector<TraceHit>& hits); // one Instruction tab's body
    bool m_ptrUseEnds = false;     // pointer scan: paths must end with m_ptrEnds
    char m_ptrEnds[128] = "";      // path order, e.g. "8, ?, 18" (see ParseEndOffsets); rescans use it too
    void DrawDecompile();
    void DrawCalculator();
    void DrawOpcodes();
    void DrawPointerScan();
    // knownLastOffset: the offset the writing instruction uses (from a trace) - becomes the path ending.
    void OpenPointerScan(uint64_t target, const int64_t* knownLastOffset = nullptr);
    void DrawPointerScanFrom(uint64_t target, const TraceHit& h); // trace-row menu item when h has an offset
    void OpenOpcodes(const std::string& query); // Opcodes window searching for `query`
    void OpcodeGo(int index);                    // open an entry, remembering where we were (Back)
    void DrawOpcodeEntry(const OpcodeRef& e);
    void DrawOpcodeTryIt(const OpcodeRef& e);    // live assemble / decode with a byte-by-byte breakdown
    void DrawOpcodeFlagsLab(const OpcodeRef& e); // run an op on numbers: result, flags, jumps taken
    void DrawOpcodeForms(const OpcodeRef& e);    // every encoded form (downloaded docs only)
    void PollDocs();                             // per frame: start / swap in the downloaded docs
    void DocsBar(const std::string& route);      // docs status line + Check for updates / Open in browser
    void DocLinks(const std::vector<DocLink>& see);
    void DrawHookGuide();                        // the C++ Hooks guide (F1 in the C++ Hooks window)
    void OpenHookGuide(const std::string& query = "");
    void DrawDetourMenu(uint64_t address);   // right-click "Detour this function" items
    void OpenDetours(uint64_t entry);        // Decompile window, Detours tab, entry selected
    void InstallCaveAt(uint64_t entry);      // one-click trampoline with the recommended size
    void DrawCppHooks();                     // the "C++ Hooks" window: compile, inject, run live C++
    void DrawCompilerSetup();                // no compiler: set up the built-in one, or get Build Tools
    void ShowBuiltDll(const std::string& dll); // Explorer at a script's built DLL (or the builds folder)
    // The "DLL" button by a script: its built DLL's folder, and the in-game menu key baked into it.
    void DrawBuiltDllButton(const std::string& dll, const char* noDllTip);
    static const char* MenuKeyName(int vk);
    static bool MenuKeyCombo(const char* id, int& vk); // true when changed
    void OpenCppHooks(uint64_t entry);       // open it with a HOOK at `entry` added to the code
    void DrawAobScan();
    void DrawAobScanTab();
    void DrawSigMakerTab();
    void DrawSigListTab();
    void StartAobScan();
    AobScanOptions AobOptions() const;
    void OpenAobScan(const std::string& pattern, bool run); // show the AOB window with a pattern
    // A signature that stopped matching: scan for it and, when nothing matches, list the closest
    // places. `entryId` != 0: the cheat table script it came from, offered a one-click update.
    void OpenAobRefind(const std::string& pattern, const std::string& module, int entryId, const std::string& name);
    void StartAobNear();
    void DrawAobNear();
    // "Make AOB signature here". With home: the pattern covers [address, coverUntil) (instructions picked with
    // shift-click) and home - address is the offset from a match back to the first instruction clicked.
    void OpenSigMaker(uint64_t address, uint64_t home = 0, uint64_t coverUntil = 0);
    void SaveSigList();
    void LoadSigList();
    void StartDecompile(uint64_t address);
    void RunDecompile();
    void DrawDisasm();
    void DrawPatchPanel(const InstructionRow& row);
    void DrawActivePatches();
    void DrawDetours();
    int RecommendCaveBytes() const; // free-byte suggestion sized to the selected instruction
    void SetupDefaultLayout(unsigned int dockId);

    void Attach(DWORD pid);
    void Detach();
    void UpdateWatches();
    void AddWatch(uint64_t address, ValueType type, int length = 32);
    // Keeps the expression as written (pointer paths, module+offset), not the address it resolves to.
    void AddWatchExpr(const std::string& expression, const std::string& description, ValueType type, int length,
                      bool hex = false);
    void DumpMemory(uint64_t base, uint64_t size, const std::string& suggestedName);
    void Log(const std::string& msg);
    std::string AddrText(uint64_t a) const;

    void* m_hwnd = nullptr;
    ImFont* m_mono = nullptr;
    bool m_quit = false;
    bool m_quitAsk = false;                // "save the cheat table?" before exiting
    void DrawQuitPrompt();
    bool m_layoutInit = false;
    bool m_forceLayout = false;
    int m_startTabFrames = 20;          // first frames: switch the bottom dock from the Log to the Address List
    bool m_elevated = false;

    Process m_proc;
    Scanner m_scanner;
    HexView m_hex;

    // Windows
    bool m_showScanner = true, m_showResults = true, m_showHex = true, m_showWatch = true;
    bool m_showRegions = true, m_showModules = true, m_showLog = true, m_showAbout = false;
    bool m_openPicker = false;

    // Process picker
    std::vector<ProcessInfo> m_procList;
    char m_procFilter[128] = "";
    bool m_hideInaccessible = true;
    bool m_procAppsOnly = true;                      // attach list: only processes with a window
    std::map<std::string, ImTextureID> m_procIcons;  // exe path (+ "|" for the large one) -> its icon (0 = has none)
    ImTextureID ProcIcon(const std::string& path, bool large = false); // from m_procIcons, loaded the first time
    bool HasProcIcon(const std::string& path, bool large) const { return m_procIcons.count(large ? path + "|" : path) != 0; }

    // Start screen (startview.cpp): shown in place of the docked panels until a process is attached
    bool m_start = false;
    bool m_startOnLaunch = true;                     // setting
    float m_startAge = 0.f;                          // seconds on screen
    uint64_t m_startPanels = 0;                      // OpenPanelBits() when it came up
    uint64_t m_startPoll = 0;                        // last time the list was asked for
    bool m_startFocus = false, m_startListed = false;
    const char* m_startOpened = nullptr;             // the tool that took its place: to be focused once the panels are up
    char m_startFilter[128] = "";
    std::future<std::vector<ProcessInfo>> m_startJob;
    std::vector<ProcessInfo> m_startList;            // programs with a window
    std::vector<std::string> m_recentProcs;          // exe names attached to before, newest first (saved)
    void ShowStart();
    void DrawStart();
    void PollStartList();
    uint64_t OpenPanelBits() const;
    int RecentRank(const std::string& name) const;   // place in m_recentProcs, INT_MAX if not there
    void RememberProcess(const std::string& name);
    void OpenMaster();                               // x90 master, as a new process

    // Scanner UI
    ScanOptions m_opts;
    char m_value1[512] = "";
    char m_value2[512] = "";
    char m_rangeStart[32] = "0";
    char m_rangeEnd[32] = "7FFFFFFFFFFF";
    std::string m_scanError;

    // Results
    RowSelection m_resSel;   // scan results (Ctrl/Shift multi-select)
    std::vector<uint64_t> m_scanCounts;                  // results after scan #1, #2, ... (drawn as bars)
    std::unordered_map<uint64_t, LiveValue> m_resLive;   // by address, the rows on screen
    int m_watchAnchor = -1;  // address list: last clicked row, for Shift ranges

    // Address list
    std::vector<WatchEntry> m_watches;
    int m_editWatch = -1;
    char m_editBuf[512] = "";
    bool m_openEditPopup = false;

    // Pointer-path resolve for watch entries (background scan).
    PointerScanner m_watchPtrScan;
    uint64_t m_watchResolveTag = 0;  // resolveTag of the watch entry being resolved (0 = none)
    uint64_t m_watchResolveNext = 0;
    int WatchResolveIndex() const;   // index of that entry now, -1 if none / it was removed
    void WatchResolveDone();         // stop/forget the resolve scan
    bool m_watchResolveToTable = false; // send result to cheat table instead of updating expression
    void WatchResolvePointer(int idx, bool toTable);
    void WatchPollResolve();

    // Regions / modules
    std::vector<RegionInfo> m_regions;
    char m_regionFilter[64] = "";
    bool m_regionsCommittedOnly = true;
    double m_regionsRefreshed = -100;
    char m_moduleFilter[64] = "";

    struct LogEntry
    {
        std::string time; // "HH:MM:SS" (of the latest repeat)
        std::string msg;
        int kind = 0;     // LogKind in app.cpp: picks the icon and colour
        int count = 1;    // the same message logged this many times in a row
    };
    std::vector<LogEntry> m_log;
    char m_logFilter[128] = "";
    bool m_logErrorsOnly = false;
    bool m_logScroll = false;

    // Access tracing (hardware breakpoints). Two interchangeable backends: the Windows debugger and
    // the injected VEH debugger; m_debuggerMode picks which Dbg() returns.
    AccessTracer m_tracer;
    VehTracer m_veh;
    // Code breakpoints that stop the game (int3 + stepping): the Breakpoints window.
    BreakDebugger m_bp;
    bool m_showBreak = false;
    bool m_breakFocused = false;
    uint64_t m_bpSeenStops = 0;
    std::string m_bpError;
    int m_bpEditReg = -1;
    bool m_bpEditFocus = false;
    char m_bpEditBuf[64] = "";
    void DrawBreakpoints();
    void DrawBreakpointList(const std::vector<BreakDebugger::Info>& bps, bool paused, uint64_t ip);
    void DrawBreakpointLog();
    void DebuggerKeys();
    void ToggleBreakpoint(uint64_t a);
    void AddDataBreak(uint64_t address, int size, bool write); // "break when written / accessed"
    struct BpEdit // a breakpoint's condition / logged value being typed
    {
        bool init = false;
        char cond[256] = "";
        char value[256] = "";
        std::string error;
    };
    std::map<std::string, BpEdit> m_bpEdits;
    int m_bpTab = -1; // a tab to bring forward next frame (0 registers, 1 breakpoints)
    bool m_bpLogFollow = true;
    uint64_t m_bpLogSeen = 0;

    // Symbols window: search the debug symbols by name.
    bool m_showSymbols = false;
    bool m_symFocus = false;
    char m_symText[160] = "";
    int m_symModule = 0; // 0 = all, else LoadedModules()[i - 1]
    bool m_symCodeOnly = false;
    double m_symChangedAt = 0;
    std::string m_symQuery;
    DWORD m_symPid = 0;
    std::future<std::vector<SymbolTable::Found>> m_symFuture;
    std::vector<SymbolTable::Found> m_symResults;
    bool m_symTruncated = false, m_symTruncNext = false;
    void DrawSymbols();
    void OpenSymbols(const std::string& text = "");
    std::string CodeName(uint64_t a); // mod!Function+x where there's a symbol, else module+offset
    int m_debuggerMode = 0; // 0 = Windows debugger, 1 = VEH (injected)
    bool m_symbolsOn = true;       // debug symbols (PDBs, exports) for the attached game
    bool m_symbolsDownload = true; // ... including Windows' own PDBs from Microsoft's symbol server
    void StartSymbols();
    ITracer* Dbg() { return m_debuggerMode == 1 ? (ITracer*)&m_veh : (ITracer*)&m_tracer; }
    std::vector<TraceWindow> m_traces;
    int m_nextTraceId = 1;
    int m_traceFocus = 0;   // select this tab id on the next frame
    // Traces started from a menu inside the Debugger's tab loop wait here: appending to m_traces
    // while that loop walks it would invalidate the loop's references.
    std::vector<TraceWindow> m_tracesPending;
    bool m_drawingTraces = false;
    bool CanSwitchDebugger() const;     // no trace/graph holds a breakpoint in the current backend
    bool StartTraceSlot(TraceWindow& t); // (re)arm a breakpoint for a tab; false + log on failure
    void StopTrace(TraceWindow& t);

    // Decompile view
    bool m_showDecompile = false;
    char m_decompileExpr[256] = "";
    std::string m_decompileText;
    std::string m_decompileError;
    uint64_t m_decompileEntry = 0;
    std::vector<InstructionRow> m_instructions;
    int m_instructionsGen = 0; // bumped by RunDecompile: loops over m_instructions stop when it changes
    uint64_t m_selectedInsn = 0;
    bool m_scrollToSelected = false;
    char m_newImm[64] = "";
    char m_newBytes[128] = "";
    std::string m_patchStatus;
    PatchManager m_patchmgr;

    // Detours
    DetourManager m_detours;
    char m_detourTarget[256] = "";
    int m_caveUserBytes = 32;
    uint64_t m_caveRecForInsn = 0; // which instruction m_caveUserBytes was auto-sized for
    char m_caveImmInput[32] = "";  // new value to write into a cave's immediate instruction
    std::string m_detourStatus;
    int m_decompileTabRequest = -1;  // select this Decompile tab on the next frame (3 = Detours)
    bool m_focusDetourTarget = false; // put the cursor in "redirect to" when the Detours tab opens

    // C++ Hooks: compile typed C++ to a DLL, inject it, and run it live at the HOOK()s it declares.
    // Each tab has its own hook DLL, code file and output. The tab being worked on (shown, or polled)
    // has its state in the m_cpp* members below; CppSwap trades them with its CppTab slot.
    std::unique_ptr<CppHook> m_cpp = std::make_unique<CppHook>();
    struct CppTab
    {
        std::string name;                  // shown on the tab
        std::string file;                  // file name in %APPDATA%\x90
        uint32_t uid = 0;                  // stable ImGui id
        // Swapped with the m_cpp* members while this tab is current.
        std::unique_ptr<CppHook> hook;
        char entry[256] = "";
        std::vector<uint64_t> hooked;
        std::vector<CppHook::Site> appliedSites, buildSites;
        std::string appliedSource, buildSource, source, log;
        int errorLine = 0;
        bool scrollToError = false, scrollLog = false, runPending = false, init = false;
        double saveAt = 0;
        char runArgs[512] = "";
    };
    std::vector<CppTab> m_cppTabs;
    int m_cppActive = 0;                   // tab shown in the window
    int m_cppCur = 0;                      // tab whose state is in the m_cpp* members right now
    uint32_t m_cppNextUid = 1;
    uint32_t m_cppNextChannel = 0x50000001; // channels for tabs whose file isn't hooks[-N].cpp (see CppTabChannel)
    bool m_cppChannelsSet = false;
    uint32_t CppTabChannel(const CppTab& t);
    void CppAdopt(CppHook& h, std::vector<uint64_t>& owned, std::vector<CppHook::Site>* applied);
    void CppReconnect(); // on attach: take over scripts (and the overlay) an earlier x90 left running
    int m_cppSelectTab = -2;               // select this tab in the tab bar next frame (-2: the active one)
    int m_cppCloseTab = -1;                // tab waiting for "close?" confirmation
    int m_cppRenameTab = -1;               // tab being renamed
    char m_cppRenameBuf[64] = "";
    bool m_cppOutputOut = false;           // output shown in its own (dockable) window
    int m_cppOutPx = 150;                  // height of the output under the editor (unscaled pixels; drag to resize)
    std::string m_cppIncludeDirs, m_cppLibDirs, m_cppLibs; // extra build folders/libraries (';'-separated)
    int m_dllMenuKey = 0x2D;        // the in-game menu's key in built script DLLs, when loaded without x90 (Insert)
    bool m_cppSmallDll = false;     // Settings > C++ Hooks: build with /MD (small, needs the VC++ runtime in the game)
    bool m_cppWarnings = true;      // Settings > C++ Hooks: compile with /W3 (on) or /W0 (off)
    bool m_cppLiveCheck = true;     // Settings > C++ Hooks: check the code in the background while typing
    bool m_cppGenHeaders = true;    // Settings > C++ Hooks: keep x90_structs.h / x90_table.h up to date
    void CppSwap(CppTab& t);
    void CppWithTab(int i, const std::function<void()>& fn); // run fn with tab i's state current
    void CppEnsureTabs();
    void CppSwitchTab(int i);
    int CppNewTab(const std::string& name);
    void CppCloseTab(int i);
    void CppPollAll();
    std::wstring CppTabPath(const CppTab& t) const;
    void DrawCppTabBar();
    void DrawCppOutput();                  // the output list, in whichever window it lives
    void DrawCppOutputWindow();
    bool m_showCppHook = false;
    bool m_showScriptGui = false;
    void DrawScriptGui();                  // overlayview.cpp
    // Every loaded C++ script (C++ Hooks tabs, cheat-table scripts) with its shared block, for the Script
    // GUI window and the in-game menu.
    struct ScriptSource { std::string name; uint32_t channel = 0; cpphookipc::Block* blk = nullptr; };
    std::vector<ScriptSource> ScriptSources();
    char m_cppEntry[256] = "";            // address/expression for Insert HOOK
    std::vector<uint64_t> m_cppHooked;     // detours this window installed (one per HOOK it has applied)
    std::vector<CppHook::Site> m_cppAppliedSites; // the HOOKs of the build that is running
    std::string m_cppAppliedSource;        // the source of the build that is running
    int m_cppErrorLine = 0;               // first compile error's line, marked in the editor
    bool m_cppScrollToError = false;
    bool m_cppScrollLog = false;           // new output arrived: keep the output pinned to the bottom
    bool m_cppRunPending = false;          // Run pressed; waiting for OnRun to finish
    double m_cppSaveAt = 0;                // when to write the editor to disk (debounced), 0 = saved
    void CppApply();                       // start Compile & Apply
    void CppCompile();                     // compile only, to check for errors (F7)
    // The code editor every C++ / asm box uses: highlighted (Glass::CodeEditor) unless colouring is off.
    bool CodeBox(const char* id, std::string& text, const ImVec2& size, int lang, int markLine = 0,
                 bool scrollToMark = false);
    Glass::CodeAssist m_codeAssist;        // C++ boxes: module names to complete, HOOK line hover
    std::map<std::string, std::unique_ptr<CppLinter>> m_linters; // background error check, per C++ box
    static std::string CodeDoc(const std::string& name); // the hook docs' summary for an API name
    // Ctrl+click on a name from a header: a read-only view of the header around its declaration.
    struct HeaderPeek { bool open = false; std::string path, text; int line = 0, first = 1; bool scroll = false; };
    HeaderPeek m_peek;
    void OpenHeaderPeek(const std::string& path, int line);
    void DrawHeaderPeek();
    // %APPDATA%\x90\include\x90_structs.h and x90_table.h, rewritten when the structures or table change.
    void UpdateGeneratedHeaders();
    double m_genHeadersAt = 0;
    std::string m_genStructs, m_genTable;  // what was last written
    double m_codeAssistAt = -1;            // when its module names were last refreshed
    std::string m_hoverLine, m_hoverTip;   // the last hovered line and its tooltip
    double m_hoverAt = 0;
    std::string CodeHoverTip(const std::string& line, int col); // what a HOOK("...") / Original("...") line points at
    // Inside a window that needs a process: when there is none, draws the "No process" state (with an
    // Attach button), ends the window and returns true - the caller just returns.
    bool EndIfNoProcess(const char* icon, const char* hint);
    void CppRun();
    void CppSaveSource();
    void CppPoll();                        // every frame: collect build results and live output
    std::vector<CppHook::Site> m_cppBuildSites; // what the in-flight build was started with
    std::string m_cppBuildSource;
    std::string m_cppSource;              // the code editor contents
    std::string m_cppLog;             // build + run output
    char m_cppRunArgs[512] = "";      // params passed to OnRun
    bool m_cppInit = false;           // seeded the editor with the starter template yet?
    bool m_cppHighlight = true;       // colour the editor
    // "Hook with C++ here": what the new HOOK is filled with (0 the function decompiled, 1 its arguments
    // and watches, 2 a basic example, 3 nothing) and whether each hooked function gets its own tab.
    int m_cppHookStyle = 0;
    bool m_cppHookOwnTab = true;
    std::string CppStarter() const;   // the example shown in a fresh editor
    void CppLoadSource();             // load the saved editor contents once (or the starter)
    void DrawCppWatches(const CppHook& hook); // the build's Watch() values, if it set any
    // A ready-to-edit HOOK("expr") { ... } block for the instruction at `address`.
    std::string CppHookSnippet(uint64_t address, const std::string& expr) const;
    void CppInsertHook(uint64_t address, const std::string& expr); // append a snippet unless that HOOK exists
    void CppHookInOwnTab(uint64_t address, const std::string& expr); // the same, in a tab of its own
    void OpenCppHooksByAob(uint64_t entry); // a HOOK("aob:module:pattern") for `entry` (by address if no unique pattern)
    // Detours every HOOK("...") in `source` (reusing the ones in `owned`, adding new ones to it) and
    // returns them as build sites, in order. On failure nothing new stays installed.
    bool CppPrepareSites(const std::string& source, const char* kind, std::vector<uint64_t>& owned,
                         std::vector<CppHook::Site>& sites, std::string& error);
    // The instruction at `address` as text, read from before any detour patched it.
    std::string CppInsnText(uint64_t address) const;
    // Where a HOOK("...") goes: an address expression, or "aob:[module:]pattern" found by scanning
    // (the pattern's '|' marks the hooked instruction). Scans are cached per text and process:
    // CppAobNever only uses the cache, CppAobIfNew scans text it hasn't seen, CppAobRescan always
    // scans (F5). A pattern whose bytes our own detour replaced keeps its cached address.
    enum CppAobMode { CppAobNever, CppAobIfNew, CppAobRescan };
    bool CppResolveHook(const std::string& expr, uint64_t& address, std::string* error = nullptr,
                        CppAobMode mode = CppAobIfNew);
    static bool CppIsAobHook(const std::string& expr);
    bool CppAobSearched(const std::string& expr) const; // has CppResolveHook scanned for this text yet?
    struct CppAobResult { DWORD pid = 0; uint64_t address = 0; std::string error; };
    std::map<std::string, CppAobResult> m_cppAob;

    // Structure dissector (structview.cpp)
    void DrawStructures();
    void OpenStructure(uint64_t address);                    // dissect `address` in a (new) tab
    void LoadStructsOnce();                                  // structs.txt, before anything adds a tab
    // Shared right-click groups, so every window offers the same actions with the same labels.
    // Data: browse, dissect, graph, pointer scan, find what writes / accesses (size > 0).
    void DrawAddressTools(uint64_t address, ValueType type, int size, bool browse = true);
    // Code: decompile, hook with C++, make AOB signature.
    // Every right-click menu on an instruction: trace, explain, decompile, signature, hooks and
    // detours, show, copy. Draws nothing unless `address` is code. `function`: what Decompile opens
    // (default: the address itself); inMemoryView leaves out what that view's own menu already has.
    void DrawCodeTools(uint64_t address, const char* text = nullptr, uint64_t function = 0, bool inMemoryView = false,
                       bool showNav = true); // showNav: the trailing Show in Memory View / Copy items
    bool IsCodeAddress(uint64_t address) const;
    void BrowseMemory(uint64_t address); // Memory View bytes at `address`, shown and focused
    void ShowDisasm(uint64_t address);   // Memory View disassembly at `address`, shown and focused
    void OpenWindow(bool& show, const char* window); // open + focus a tool window
    void StructRows(StructDef& s, std::vector<StructField>& fields, const std::vector<uint64_t>& bases, int depth,
                    const std::string& path);
    std::string CachedRtti(uint64_t obj);
    std::vector<StructDef> m_structs;
    int m_structNextId = 1;
    int m_structFocus = 0;        // select this tab id on the next frame
    bool m_showStructs = false;
    bool m_structsLoaded = false;
    double m_structSaveAt = 0;    // debounced save of structs.txt
    struct StructEditReq { int id = 0; std::string path; uint32_t offset = 0; int inst = 0; int mode = 0; } m_structEdit; // mode 1 value, 2 rename
    struct StructTypeReq { int id = 0; std::string path; uint32_t offset = 0; FieldKind kind = FieldKind::Hex8; bool set = false; } m_structPending;
    struct StructToggleReq { int id = 0; std::string key, path; uint32_t offset = 0; } m_structToggle;
    struct StructMoreReq { int id = 0; std::string path; } m_structMore; // show more of a pointed-to object
    // New tabs asked for from a row's menu: added after the tab loop, which holds references into m_structs.
    bool m_structDrawing = false;
    std::vector<std::pair<uint64_t, bool>> m_structOpenQueue; // address, always a new tab
    void NewStructTab(uint64_t address);
    void StructFlushSave(); // writes structs.txt if a debounced save is pending
    char m_structBuf[256] = "";
    bool m_structOpenEdit = false;
    std::map<uint64_t, std::string> m_rttiCache;
    double m_rttiCacheTime = 0;
    // Ctrl+F in the Structures window: per tab, a value search through the struct and the objects
    // its pointers lead to.
    struct StructFind
    {
        bool open = false, focus = false, scroll = false;
        std::string query, ran;        // box text, and what the hits are for (query + mode + depth)
        int mode = 0;                  // FindMode
        int depth = 1;                 // pointer levels to follow
        std::vector<StructHit> hits;   // in table order
        int cur = -1;
        int nodes = 0;                 // objects searched
        double at = 0;                 // last run
        double editedAt = 0;           // query, mode or depth last changed
        std::map<std::string, std::vector<std::pair<uint32_t, int>>> byPath; // path -> (offset, hit index)
    };
    std::map<int, StructFind> m_structFind;
    StructFind* m_structFindDraw = nullptr;       // the current tab's, while its rows draw
    std::string m_structNewAddr;                  // empty-state address box
    bool ResolveStructPath(const StructDef& s, size_t inst, const std::string& path, uint64_t& out);
    void ReflowStructFields(StructDef& s, const std::string& path, uint32_t minSize = 0);
    void OpenStructPath(StructDef& s, const std::string& path); // expand every pointer on the way to `path`
    void RunStructFind(StructDef& s, StructFind& f);
    void DrawStructFind(StructDef& s, StructFind& f);
    void DrawStructHeader(StructDef& s, const std::vector<uint64_t>& bases);

    // Value graph (graph.cpp)
    void DrawGraph();
    void OpenGraph(uint64_t address, ValueType type);
    void SampleGraphs();          // every loop pass (Background): sample each plotted value
    struct GraphSeries
    {
        uint64_t address = 0;
        ValueType type = ValueType::Int32;
        std::string label;
        std::vector<float> t, v;  // sample time (s) and value
        bool visible = true;
        int color = 0;            // categorical slot, kept for the series' whole life
        // Write history: a writes trace on the value; every write shows as a tick on the time axis.
        int traceSlot = -1;
        struct Writer { uint64_t address = 0; std::string text; uint64_t count = 0; };
        std::vector<Writer> writers;           // in the order first seen ("W1", "W2", ...)
        struct Mark { float t; int writer; uint32_t times; };
        std::vector<Mark> marks;               // writes per sample, oldest first
    };
    void GraphTrackWriters(GraphSeries& g, bool on);
    void GraphPollWriters(GraphSeries& g, float now);
    std::vector<GraphSeries> m_graphs;
    char m_graphAddr[128] = "";
    ValueType m_graphType = ValueType::Int32;
    bool m_showGraph = false;
    bool m_graphPaused = false;
    float m_graphWindow = 10.0f;  // seconds shown
    double m_graphLastSample = 0;
    float m_graphRate = 60.0f;    // samples per second

    // Speedhack (speedview.cpp)
    void DrawSpeedhack();
    bool SetGameSpeed(double speed); // installs the clock hooks on first use
    SpeedHack m_speed;
    bool m_showSpeed = false;
    float m_speedUi = 1.0f;

    // In-game FPS / stats overlay (overlayview.cpp)
    void DrawOverlay();
    void PushOverlaySettings();
    OverlayHost m_overlay;
    bool m_showOverlay = false;
    int m_ovlShow = (int)overlayipc::kShowDefault; // overlayipc::Show bits
    int m_ovlCorner = 0;                           // overlayipc::Corner
    int m_ovlScalePct = 100;
    int m_ovlOpacity = 170;                        // background, 0..255
    bool m_ovlOnlyFocused = true;
    bool m_ovlHidden = false;                      // this session only
    // The agent serves two things; it stays in the game while either is wanted (this session).
    bool m_ovlStats = false;                       // the FPS panel
    bool m_ovlMenu = false;                        // the in-game Script GUI menu
    int m_ovlMenuKey = 0x2D;                       // VK_INSERT: shows / hides the menu in the game
    void TickOverlay();                            // every frame: follow the agent, push settings
    bool StartOverlayAgent();                      // inject (or reconnect); logs why not

    // Packet sniffer (netview.cpp)
    void DrawPackets();
    void TickPackets(); // every frame: follow the agent, push settings, collect packets
    bool NetMatches(const NetPacket& p, const std::vector<std::string>& words);
    NetSniffer m_net;
    HostNames m_netNames;
    Resender m_netResend;
    bool m_showPackets = false;
    bool m_netPaused = false;
    bool m_netTls = true;    // record Schannel plaintext
    bool m_netRaw = true;    // record socket data
    int m_netSnapKb = 64;    // most KB kept per packet
    char m_netFilter[160] = {};
    int m_netDir = 0;        // 0 all, 1 sent, 2 received
    bool m_netEvents = true; // show connects / closes
    bool m_netOnlyTls = false;
    bool m_netFollow = true; // keep the newest packet in view
    uint64_t m_netSel = 0;   // NetPacket::id
    std::vector<uint32_t> m_netView; // filtered rows: indices into m_net.Packets()
    size_t m_netViewDone = 0;        // packets looked at so far
    std::string m_netViewKey;        // the filter the view was built for
    uint64_t m_netViewFirst = 0;     // id of the first packet then (changes when old ones are dropped)
    uint64_t m_netResendFor = 0;     // packet the Resend fields were filled for
    int m_netProto = 0;              // Resender::Proto
    char m_netHost[256] = {};
    int m_netPort = 0;
    bool m_netVerify = false;
    float m_netDetailH = 300.f;      // height of the selected-packet pane (unscaled px, splitter)
    float m_netRateSent[60] = {}, m_netRateRecv[60] = {}; // bytes/s, one sample per 0.5 s (30 s)
    int m_netRateAt = 0;             // next sample slot
    uint64_t m_netRateTick = 0, m_netRateLastSent = 0, m_netRateLastRecv = 0;

    // Unity classes (unityview.cpp)
    void DrawUnity();
    void DissectUnityInstance(const UnityClass& c, uint64_t address);
    void StopUnityFind();
    UnityDumper m_unity;
    bool m_showUnity = false;
    char m_unityFilter[128] = "";
    bool m_unityFilterFields = false;  // filter also matches field names
    int m_unitySel = -1;               // selected class (index into the dump)
    std::vector<int> m_unityView;      // filtered, sorted class indices
    const void* m_unityViewDump = nullptr;
    std::future<std::vector<uint64_t>> m_unityFind; // "Find instances" running in the background
    std::atomic<bool> m_unityFindCancel{ false };
    std::vector<uint64_t> m_unityInstances;
    uint64_t m_unityInstFor = 0;       // class the instances belong to

    // String references (stringsview.cpp)
    void DrawStrings();
    void OpenStrings(const std::string& module); // show the window for `module` ("" = keep)
    StrRefScanner m_strScan;
    StrScanOptions m_strOpts;
    bool m_showStrings = false;
    std::string m_strModule;           // module to scan (main module by default)
    char m_strFilter[256] = "";
    bool m_strMatchCase = false;
    bool m_strOnlyRefs = true;
    int m_strSel = -1;                 // selected string (index into the result)
    std::vector<int> m_strView;        // filtered string indices
    const void* m_strViewFor = nullptr;

    // Code filter (codefilterview.cpp)
    void DrawCodeFilter();
    CodeFilter m_codeFilter;
    bool m_showCodeFilter = false;
    std::string m_cfModule;            // module to filter (main module by default)

    // Global hotkeys (hotkeys.cpp)
    void DrawHotkeys();
    void PollHotkeys();
    void RunHotkey(const Hotkey& h);
    void SaveHotkeys();
    bool SetWatchFrozen(WatchEntry& w, bool on);
    bool WriteWatch(WatchEntry& w, const std::string& text);
    std::vector<Hotkey> m_hotkeys;
    bool m_showHotkeys = false;
    bool m_hotkeysLoaded = false;
    int m_hkCapture = -1;              // row waiting for its key combination
    bool m_hkCaptureArmed = false;     // all keys were released since capture started
    double m_hkSaveAt = 0;             // debounced save while a value is being typed
    uint64_t m_lastFrameTick = 0;
    uint64_t m_lastBackgroundWatch = 0;

    // Cheat tables (tableview.cpp)
    void DrawTable();
    void TableRows(std::vector<CtEntry>& v, int depth);
    void TableEditor(CtEntry& e);
    void TableScriptBody(CtEntry& e, bool window); // toolbar, code editor and output of a script entry
    void TableCompileCheck(CtEntry& e);     // compile a C++ script without switching it on
    std::vector<int> m_tableScriptWins;     // script entries open in their own editor window
    int m_tableScriptFocus = 0;             // bring this one's editor window to the front
    void TableOpenScript(int id);
    void DrawScriptEditors();
    void TableSetActive(CtEntry& e, bool on);
    void TablePoll();                       // every frame: script jobs, C++ builds and their output
    void TableStartAsmJob(CtEntry& e, int mode); // CtJob::Mode on a worker thread
    void TableFinishAsmJob(CtEntry& e, bool wait); // take a finished (or, with wait, any) job's result
    void TableFreeze();                     // with UpdateWatches: frozen value entries
    void TableDeactivateAll(bool processAlive);
    void TableOpenFile();     // .x90t, or a legacy .mtbl address table (imported as value entries)
    void TableRequestOpen();  // Open... with the "discard changes?" check
    void TableAddWatches(bool selectedOnly); // address list entries -> value entries
    bool TableSave(bool saveAs);
    bool TableLoadPath(const std::wstring& path); // open a cheat table file (logs and returns false if it can't)
    void TableRemember();                    // the attached game's table is now this one (m_gameTables)
    void TableAutoLoad();                    // on attach: open the game's remembered table, if the setting is on
    bool m_tableAutoLoad = true;             // Settings > General: open each game's table when attaching
    std::map<std::string, std::string> m_gameTables; // lower-case exe name -> cheat table last used with it
    void TableAdd(CtKind kind, int nearId);
    // Memory View right-click: a ready-to-switch-on asm detour at `address` (AOB, cave, the stolen
    // instructions copied over, jump back) added to the table and opened in its editor.
    void TableAddDetourScript(uint64_t address);
    void TableAddNopScript(uint64_t address);    // asm entry that NOPs the instruction (switchable, survives updates)
    std::string TableFindLine(uint64_t address);  // "aobscan(INJECT, ...)" or a fixed define(INJECT, ...)
    void TableAddScript(const std::string& name, std::string script); // new asm entry, selected and shown
    // Trace / decompiler buttons for one instruction: NOP it in place (Patches), or as a cheat-table
    // script, or a detour script.
    void DrawInstructionActions(uint64_t address, const std::vector<uint8_t>& bytes, const std::string& text);
    CheatTable m_table;
    void TableCheckSignatures();                 // starts the check on a worker thread
    void DrawSignatureHealth();                  // header line + details popup
    bool TableHealSignature(SigHealth& h);       // new signature at h's closest match, written into its script
    std::future<std::vector<SigHealth>> m_sigCheckJob;
    std::vector<SigHealth> m_sigHealth;          // last check (this session)
    int m_tableGen = 0;     // bumped when another table is loaded / a new one started
    int m_sigCheckGen = 0;  // m_tableGen when m_sigCheckJob started: a check of an old table is dropped
    void TableForgetSignatureCheck() { ++m_tableGen; m_sigHealth.clear(); } // health is per table + process
    uint32_t m_sigBuildNow = 0;                  // attached game's PE timestamp (0 = unknown)
    DWORD m_sigBuildPid = 0;
    bool m_showTable = false;
    int m_tableSel = 0;                     // focused entry id (the one the editor shows)
    std::set<int> m_tableMulti;             // every selected entry id (includes m_tableSel)
    int m_tableAnchor = 0;                  // Shift+click ranges start here
    std::vector<int> m_tableVisible;        // row order as drawn (for Shift ranges)
    enum { TableBatchNone, TableBatchDelete, TableBatchDuplicate, TableBatchGroup };
    int m_tableBatch = 0;                   // batch action to run after the rows are drawn
    bool m_tableInfoOpen = false;           // open the table details popup next frame
    int m_tablePanelH = 0;                  // height of the panel under the tree (unscaled px), 0 = fit it
    int m_tableSortCol = -1;                // view sort: column (-1 = the table's own order)
    bool m_tableSortDesc = false;
    bool m_tableClearSort = false;          // drop the view sort next frame (after "Keep this order")
    std::string m_tableFilter;
    int m_tableRenameId = 0;                // entry being renamed in place
    std::string m_tableRenameBuf;
    bool m_tableRenameFocus = false;
    int m_tablePendingClick = 0;            // press on a multi-selection: select just it on release unless dragged
    enum { TableDropBefore, TableDropAfter, TableDropInto, TableDropEnd };
    struct TableMove { std::vector<int> ids; int target = 0; int mode = 0; } m_tableMove; // deferred move
    double TableValueKey(const CtEntry& e, std::string* text);
    std::vector<int> TableOrder(std::vector<CtEntry>& v);
    void TableMoveEntries(const std::vector<int>& ids, int targetId, int mode);
    std::vector<int> TableDragIds(int id);
    void TableMoveToMenu(const std::vector<int>& ids);
    void TableKeepOrder();
    void TableStartRename(int id);
    void TableExpandAll(bool open);
    bool TableIsSel(int id) const;
    void TableSelectOnly(int id);
    void TableSelClick(int id);
    std::vector<int> TableTopSelected();
    void TableDeleteEntry(int id);
    void TableDeleteSelected();
    void TableDuplicateSelected();
    void TableGroupSelected();
    void TableCopySelected();
    void TablePaste();
    void TableToggleSelected();
    void TableSelectedToWatches();
    void TableKeyboard();
    void TableBatchMenu();
    void TableBatchPanel();
    void TableRunBatch();
    int m_tableCapture = 0;                 // entry waiting for its hotkey (PollHotkeys)
    std::string m_tableListing;             // asm Check output for the selected entry
    int m_tableListingFor = 0;
    struct TableOp { int op = 0; int id = 0; CtKind kind = CtKind::Value; } m_tableOp; // deferred tree edit
    // Tree inserts requested while TableRows walks the entries (paste, a NOP/detour script from a
    // row's menu) run after it, so the loop's entry references stay valid.
    bool m_tableInRows = false;
    std::vector<std::function<void()>> m_tableAfterRows;
    bool TableDeferInsert(std::function<void()> f)
    {
        if (!m_tableInRows) return false;
        m_tableAfterRows.push_back(std::move(f));
        return true;
    }
    int m_tableConfirm = 0;                 // 1 new, 2 open: waiting on "discard changes?"
    int m_tableEditId = 0;                  // value entry being edited in the popup
    char m_tableEditBuf[256] = "";
    bool m_tableOpenEdit = false;

    // Pointer scan
    PointerScanner m_ptrScan;
    PointerScanOptions m_ptrOpts;
    bool m_showPtrScan = false;
    char m_ptrTarget[64] = "";
    char m_ptrMaxOffset[16] = "1000";
    int m_ptrMaxDepth = 5;
    bool m_ptrAllowNeg = false;
    int m_ptrMaxResults = 100000;
    bool m_ptrThreadStacks = false; // THREADSTACKn bases too
    int m_ptrStackThreads = 4;
    int m_ptrStackSize = 0x1000;    // bytes below each stack top that count as a base
    bool m_ptrStopAtStatic = true;
    bool m_ptrSkipCode = true;
    bool m_ptrIncludeMapped = false;
    bool m_ptrPause = false;        // suspend the game while its memory is read
    uint64_t m_ptrSeenGen = ~0ull;  // m_ptrScan.Generation() the selection / order arrays belong to
    char m_ptrNewTarget[64] = "";   // "rescan after restart" target
    int m_ptrRescanBy = 0;          // 0: the value's new address, 1: the value it holds
    ValueType m_ptrValueType = ValueType::Int32;
    char m_ptrValue[64] = "";
    void PointerRescan();           // keep the paths that still reach the address / value above
    std::string m_ptrRescanWhat;    // "reach 1A2B" / "end on 100", for the status when the rescan finishes
    std::string PointerScanSummary() const;
    std::string m_ptrStatus;
    std::vector<char> m_ptrSelected; // per-result selection flag (index-aligned to results)
    std::vector<int> m_ptrOrder;     // display order (sorted) into results
    int m_ptrAnchor = -1;            // last-clicked display row, for shift-range select
    bool m_ptrViewDirty = false;     // re-sort on the next frame (value type changed, Refresh clicked)
    // Pointer maps from earlier runs of the game (Cheat Engine's "compare with pointermaps").
    struct PtrMapFile { std::wstring path; PointerMapInfo info; };
    std::vector<PtrMapFile> m_ptrMaps;
    bool m_ptrUseMaps = true;        // new scans keep only paths that work in every map
    void DrawPointerMaps(bool busy, bool attached);

    // AOB (array of bytes) scan, signature maker and signature list
    AobScanner m_aob;
    bool m_showAob = false;
    int m_aobTabRequest = -1;            // switch to this tab on the next frame
    char m_aobPattern[2048] = "";
    int m_aobScope = 0;                  // 0 = all memory, otherwise index+1 into m_aobModules
    std::vector<ModuleInfo> m_aobModules;
    bool m_aobExecOnly = true;
    bool m_aobWritableOnly = false;
    bool m_aobIncludeMapped = false;
    RowSelection m_aobSel;
    std::string m_aobStatus;
    std::future<std::vector<AobNearMatch>> m_aobNearJob; // closest matches for a broken pattern
    std::atomic<bool> m_aobNearCancel{ false };
    std::vector<AobNearMatch> m_aobNear;
    AobPattern m_aobNearPattern;         // the pattern m_aobNear was searched for
    bool m_aobNearDone = false;
    bool m_aobNearAuto = false;          // start the near search if the pending scan finds nothing
    int m_aobFixEntry = 0;               // cheat table entry whose signature is being re-found
    std::string m_aobFixName;            // ... the aobscan symbol
    char m_sigAddress[128] = "";
    SigMakerOptions m_sigOpts;
    SigMakerResult m_sigResult;
    bool m_sigHave = false;
    uint64_t m_sigAt = 0;                // address the current signature was made for
    uint64_t m_sigHome = 0;              // picked range: the first instruction clicked (0 = m_sigAt)
    double m_sigMs = 0;
    struct SigEntry
    {
        std::string name;
        std::string pattern;
        bool scanned = false;
        size_t matches = 0;
        uint64_t first = 0;
        std::string error;
    };
    std::vector<SigEntry> m_sigList;
    char m_sigNewName[64] = "";
    char m_sigNewPattern[1024] = "";

    // DLL injection: load user-picked DLLs into the target process
    struct InjectedDll
    {
        enum State { Loaded, Unloaded, Failed, Injecting, Unloading };
        std::wstring path;
        std::string name;       // display: filename only
        std::string folder;     // display: the folder it came from
        State state = Failed;
        std::string error;
        std::string when;       // time of the last inject / unload
        InjectMethod method = InjectMethod::Auto; // which method was used (Auto resolves to actual)
        bool found = false;     // it was in the game already, this x90 didn't put it there
        bool canForce = false;  // unloading was refused because it isn't safe: "Unload anyway" is offered
    };
    std::vector<InjectedDll> m_injected;
    std::vector<std::wstring> m_everInjected; // this session's, to recognise them when attaching again
    double m_nextInjectedCheck = 0;
    void CheckInjected();                   // compares the list with what the game really has loaded
    InjectedDll& InjectedEntry(const std::wstring& path); // found, or added
    bool m_showInjected = false;
    InjectMethod m_injectMethod = InjectMethod::Auto; // user's chosen default method
    struct InjectResult
    {
        std::wstring path;
        unsigned long pid = 0; // the game it was for
        bool ok = false;
        bool unload = false;
        bool already = false;  // inject: it was loaded, nothing was done
        bool canForce = false; // unload: refused, but could be forced
        std::string error;
        InjectMethod method = InjectMethod::Auto;
        std::string when, logMsg;
    };
    std::mutex m_injectResultMutex;
    std::vector<InjectResult> m_injectResults;
    void DrainInjectResults();
    void InjectUserDll();                   // open the file picker and inject
    void InjectPath(const std::wstring& path); // inject (or re-inject) one DLL using the global method
    void InjectPath(const std::wstring& path, InjectMethod method); // inject with a specific method
    void UnloadInjected(InjectedDll& d, bool force = false);
    void DrawInjected();
    void DrawInjectMethodCombo(float width);
    void DrawInjectMenu(); // Tools menu entry
    void DrawInjectMethodMenu();
    std::vector<std::wstring> m_savedDlls; // quick-access DLL paths, kept in config.ini
    bool IsSavedDll(const std::wstring& path) const;
    void ToggleSavedDll(const std::wstring& path);

    // Settings kept in config.ini ([X90][Settings]).
    void RegisterSettings();
    // Options saved to the ini: each one a key and a bool or int member (ints kept in [lo, hi]).
    struct SavedSetting
    {
        const char* key;
        bool* b;
        int* i;
        int lo, hi;
    };
    std::vector<SavedSetting> SettingsTable();
    uint64_t SettingsHash();
    uint64_t m_settingsHash = 0;
    void CheckSettingsChanged(); // marks the ini dirty when any saved option changed
    bool m_autoReattach = false;   // re-attach when the attached game exits and starts again
    int m_reattachDelayMs = 1500;  // wait this long after it starts before attaching
    int m_injectTimeoutSec = 30;   // give up on an injection after this long
    int m_uiZoom = 100;            // percent, on top of the monitor's DPI scale
    int m_accent = 0;              // Glass::kAccents
    bool m_iconColors = true;      // icons in menus, tabs and buttons in colour (Glass::SetIconColors)
    bool m_smoothScroll = true;    // wheel notches glide (Glass::SmoothWheel)
    bool m_motion = true;          // animations (Glass::SetMotion)
    bool m_showSettings = false;
    int m_settingsPage = 0;
    void DrawSettings();
    std::string m_reattachName;    // exe waiting to come back ("" = not waiting)
    uint64_t m_reattachPoll = 0;   // last time the process list was checked
    DWORD m_reattachSeenPid = 0;   // the new process, once found
    DWORD m_reattachOldPid = 0;    // the copy that exited (may linger in the process list briefly)
    std::string m_lastProcName;    // exe last attached to (saved): x90 waits for it at startup too
    bool m_startupReattach = false; // that startup check has run
    DWORD FindReattachTarget();    // newest live process named m_reattachName, 0 if none
    uint64_t m_reattachSeenAt = 0; // when it was found (attach after it has had time to start)
    void PollReattach();
    void DrawSettingsMenu();

    // Hex calculator
    bool m_showCalc = false;
    bool m_showOpcodes = false;
    char m_opcSearch[128] = "";
    int m_opcCategory = 0;        // 0 = all, otherwise index+1 into OpcodeCategories()
    int m_opcSelected = 0;        // index into OpcodeReference()
    bool m_opcPickBest = false;   // select the top hit after the search changes
    bool m_opcFocusSearch = false;
    bool m_opcScrollList = false;   // bring the selection into view in the list
    std::vector<int> m_opcBack, m_opcForward;
    char m_opcTry[160] = "";        // Try it box
    int m_opcTryFor = -1;           // entry it was filled for (-2: filled by OpenOpcodes)
    int m_opcLabOp = 0, m_opcLabFor = -1, m_opcLabBits = 32;
    bool m_opcLabCarry = false;
    char m_opcLabA[32] = "5";
    char m_opcLabB[32] = "7";
    char m_opcFormFilter[64] = "";  // Encoded forms filter
    bool m_showHookGuide = false;
    char m_hgSearch[128] = "";
    int m_hgCategory = 0;
    int m_hgSelected = 0;
    bool m_hgPickBest = false;
    bool m_calcHex = true;
    int m_calcOp = 0;
    char m_calcA[40] = "0";
    char m_calcB[40] = "0";
};
