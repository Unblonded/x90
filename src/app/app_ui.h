#pragma once
// Window titles and status colours shared by the App's source files (app.cpp and the tool windows).
#include "ui/glass.h"
#include "ui/icons.h"
#include "imgui.h"
#include "core/values.h"

#include <cstdint>
#include <cstdarg>
#include <cstdio>
#include <string>
#include <vector>

// Icon + label; the ### part is the stable window ID used by the layout and the .ini.
inline const char* const kWinScanner = ICON_SEARCH "  Scanner###Scanner";
inline const char* const kWinResults = ICON_LIST "  Scan Results###Scan Results";
inline const char* const kWinHex = ICON_CHIP "  Memory View###Memory View";
inline const char* const kWinWatch = ICON_STAR "  Address List###Address List";
inline const char* const kWinRegions = ICON_GRID "  Memory Regions###Memory Regions";
inline const char* const kWinModules = ICON_PUZZLE "  Modules###Modules";
inline const char* const kWinLog = ICON_LOG "  Log###Log";
inline const char* const kWinDecompile = ICON_PAGE "  Decompile###Decompile";
inline const char* const kWinAob = ICON_FINGERPRINT "  AOB Scan###AOB Scan";
inline const char* const kWinOpcodes = ICON_BOOKS "  Opcodes###Opcodes";
inline const char* const kWinCppHook = ICON_CODE "  Scripts###C++ Hooks";
inline const char* const kWinCppOutput = ICON_LOG "  C++ Output###C++ Output";
inline const char* const kWinHookGuide = ICON_HELP "  Scripting Guide###C++ Hooks Guide";
inline const char* const kWinDebugger = ICON_PULSE "  Debugger###Debugger";
inline const char* const kWinBreak = ICON_BREAKPOINT "  Breakpoints###Breakpoints";
inline const char* const kWinSymbols = ICON_LIST "  Symbols###Symbols";
inline const char* const kWinStruct = ICON_LAYERS "  Structures###Structures";
inline const char* const kWinSpeed = ICON_SPEED "  Speedhack###Speedhack";
inline const char* const kWinOverlay = ICON_MONITOR "  FPS Overlay###FPS Overlay";
inline const char* const kWinPackets = ICON_LINK "  Packets###Packets";
inline const char* const kWinGraph = ICON_CHART "  Value Graph###Value Graph";
inline const char* const kWinUnity = ICON_PACKAGE "  Unity Classes###Unity Classes";
inline const char* const kWinStrings = ICON_TEXT "  String References###String References";
inline const char* const kWinHotkeys = ICON_KEYBOARD "  Hotkeys###Hotkeys";
inline const char* const kWinCalc = ICON_CALC "  Calculator###Calculator";
inline const char* const kWinPtrScan = ICON_POINTER "  Pointer Scan###Pointer scan";
inline const char* const kWinTable = ICON_PIN "  Cheat Table###Cheat Table";
inline const char* const kWinCodeFilter = ICON_FILTER "  Code Filter###Code Filter";
inline const char* const kWinInject = ICON_NEEDLE "  DLL Injection###Injected DLLs";
inline const char* const kWinScriptGui = ICON_SLIDERS "  Script GUI###Script GUI";

// Status colours keep a hint of hue so they stay readable, but are desaturated to sit in the
// monochrome palette.
inline const ImVec4 kColErr(0.90f, 0.58f, 0.58f, 1.0f);
// A warning line in the error colour: icon + text (printf-style).
inline void ErrorText(const char* fmt, ...) IM_FMTARGS(1);
inline void ErrorText(const char* fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    ImGui::TextColored(kColErr, ICON_WARNING "  %s", buf);
}
inline const ImVec4 kColOk(0.70f, 0.82f, 0.74f, 1.0f);
inline const ImVec4 kColChanged(0.92f, 0.64f, 0.58f, 1.0f);
inline const ImVec4 kColAccent = Glass::kAccentHi;

inline std::string HumanSize(uint64_t b)
{
    char buf[64];
    if (b >= (1ull << 30)) snprintf(buf, sizeof(buf), "%.2f GB", b / (double)(1ull << 30));
    else if (b >= (1ull << 20)) snprintf(buf, sizeof(buf), "%.2f MB", b / (double)(1ull << 20));
    else if (b >= (1ull << 10)) snprintf(buf, sizeof(buf), "%.1f KB", b / (double)(1ull << 10));
    else snprintf(buf, sizeof(buf), "%llu B", (unsigned long long)b);
    return buf;
}

// Open / save dialogs (app.cpp). `path` is the suggested name in, the chosen file out.
bool PickFile(void* owner, bool save, const wchar_t* filter, const wchar_t* defExt, std::wstring& path);

// Named values (tableview.cpp), shared by the address list and the cheat table.
// The rows of value + name with Add / remove; true when something changed.
bool NamedValuesEditor(ValueType t, std::vector<NamedValue>& names);
// One row per name to click; `current` is the value now there. True (and `out` set) on a pick.
bool NamedValuesPicker(ValueType t, const std::vector<NamedValue>& names, const ParsedValue& current, ParsedValue& out);
