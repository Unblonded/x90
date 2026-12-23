#pragma once
#include "imgui.h"
#include "code/headerindex.h"

#include <functional>
#include <memory>
#include <string>
#include <vector>

// The look: a near-black glass field with every panel as a rounded card on top of it. Text boxes are
// darker than their card, buttons lighter, and one accent colour marks what is active or comes next.
namespace Glass
{
// Text drawn on top of the accent colour.
inline const ImVec4 kInk(0.045f, 0.050f, 0.063f, 1.0f);
// The accent colour in three strengths. Written by SetAccent only.
inline ImVec4 kAccent(0.36f, 0.62f, 1.00f, 1.0f);
inline ImVec4 kAccentHi(0.58f, 0.75f, 1.00f, 1.0f);  // lighter: accent-coloured text
inline ImVec4 kAccentDeep(0.26f, 0.45f, 0.72f, 1.0f); // darker: pressed

// Accent presets (Settings > Appearance). The last one is grey: no colour at all.
struct AccentPreset
{
    const char* name;
    ImVec4 color;
};
inline const AccentPreset kAccents[] = {
    { "Azure", ImVec4(0.36f, 0.62f, 1.00f, 1.f) }, { "Violet", ImVec4(0.61f, 0.53f, 1.00f, 1.f) },
    { "Mint", ImVec4(0.28f, 0.83f, 0.64f, 1.f) },  { "Amber", ImVec4(0.96f, 0.70f, 0.30f, 1.f) },
    { "Rose", ImVec4(0.97f, 0.45f, 0.56f, 1.f) },  { "Mono", ImVec4(0.86f, 0.86f, 0.87f, 1.f) },
};
inline constexpr int kAccentCount = 6, kAccentMono = 5;
// Switches the whole interface to a preset. Cheap when it is already the current one: call it every frame.
void SetAccent(int preset);
// The theme's colours for the current accent (sizes are main.cpp's ApplyTheme).
void ApplyPalette(ImGuiStyle& style);

// Icons mixed into plain text ("ICON_SAVE  Save") are drawn in a colour of their own (on by default,
// never with the Mono accent). Text in any other colour keeps its icon in that colour.
void SetIconColors(bool on);
// The colour that goes with an icon (icons.h).
ImU32 IconColor(const char* icon);

// Motion: hover fades, sliding tabs, windows easing in (on by default).
void SetMotion(bool on);
// True while something is still moving, so the main loop keeps drawing at full rate.
bool Animating();
// An eased copy of `target`, kept under `id` in the current window. It starts out at the target, and
// jumps the last `eps`.
float Animate(const char* id, float target, float rate = 12.f, float eps = 0.01f);
// 0..1, following `on` smoothly: for hover effects on hand-drawn items. Starts at 0.
float Fade(ImGuiID id, bool on, float rate = 16.f);
// 0..1 for something that appeared `age` seconds ago and comes in over `length`, after `delay`. 1 without motion.
float Reveal(float age, float delay, float length);

// A short message sliding in at the bottom right of the main window, gone after a few seconds.
void Toast(const char* icon, const std::string& title, const std::string& text, const ImVec4& color);
// Call once per frame, after DecorateWindows.
void DrawToasts();

// Soft radial falloff: `col` at the centre easing out to transparent at `radius`.
void Glow(ImDrawList* dl, ImVec2 center, float radius, ImVec4 col);

// Per-monitor DPI. Fonts are rasterised once at the highest DPI of any monitor (`atlasDpi`) and the
// style is designed at the main window's DPI; call after ApplyTheme and the font setup.
void InitDpi(float mainDpi, float atlasDpi);
// Call right before ImGui::Begin(name). Scales style and fonts to the monitor the window was on last
// frame, so a panel dragged to a screen with a different DPI keeps the same physical size. A window
// floating over other panes (not docked) also gets a near-opaque background; docked panes keep the glass.
void PrepareWindow(const char* name);
// PrepareWindow + a first-use size + Begin. False when the window is collapsed or hidden: it has
// already been ended then, so the caller just returns. Otherwise the caller calls ImGui::End().
bool BeginPanel(const char* name, bool* open, const ImVec2& firstSize = ImVec2(0, 0), ImGuiWindowFlags flags = 0);
// Panels kept in front of the main window when popped out (right-click a panel's title bar or tab
// > Keep on top of x90). Keyed by the window's ### id; the app saves the list with its settings.
const std::vector<std::string>& OnTopPanels();
void SetOnTopPanels(const std::vector<std::string>& ids);
// Back to the main window's scale, for things not tied to one window (modal popups, end of frame).
void PrepareMain();
// Extra zoom the user picked (1 = none), on top of the per-monitor DPI scale.
void SetUserZoom(float zoom);
// Smooth scrolling: wheel notches glide over a few frames in every window (on by default).
void SetSmoothScroll(bool on);
// Call once per frame after the platform backend's NewFrame, before ImGui::NewFrame().
void SmoothWheel();
// A font's pixel size at the current scale (use instead of font->FontSize).
float FontPx(const ImFont* font);

// Call once per frame before any windows are submitted.
void DrawBackdrop();
// The dockspace: fills the main window between the title and status bars, with a margin around the cards.
// With `instead`, that is drawn in its place, and the docked panels (not submitted meanwhile) keep their layout.
ImGuiID DockSpace(const std::function<void()>& instead = nullptr);
// Call after every window has been submitted, before ImGui::Render().
void DecorateWindows();

// Extra faces loaded next to the regular UI font. Any of them may be null (fallback: current font).
struct Fonts
{
    ImFont* bold = nullptr;      // semibold UI text, icons merged
    ImFont* title = nullptr;     // larger semibold for headings
    ImFont* iconLarge = nullptr; // Segoe Fluent Icons alone, for empty-state art
};
Fonts& GetFonts();

// The brand mark (same design as res/app.ico): "90" (the x86 NOP) and a block caret on a charcoal
// tile, `size` square. Pass the monospace font.
void AsmLogo(ImDrawList* dl, ImVec2 p0, float size, ImFont* mono);

// Filled button in the accent colour, for a panel's primary action. Honours BeginDisabled().
bool AccentButton(const char* label, const ImVec2& size = ImVec2(0, 0));

// A small rounded tag in line with text: `text` in `col` on a faint fill of the same colour.
void Badge(const char* text, const ImVec4& col);
// A keyboard shortcut drawn as a key cap, in line with text.
void KeyCap(const char* text);

// One side of a two-or-more-way switch: lit while `on`. Place the parts with SameLine(0, 0).
bool SegmentedButton(const char* label, bool on);

// Centred placeholder for a panel with nothing to show: icon badge, title, hint and an
// optional button (in the accent colour when `primary`). Fills the remaining content region; returns true
// when clicked.
bool EmptyState(const char* icon, const char* title, const char* hint, const char* action = nullptr, bool primary = true);

// "Save / Discard / Cancel" row for an unsaved-changes prompt (inside a popup). Closes the popup on a
// choice and returns it; Esc counts as Cancel.
enum class UnsavedChoice { None, Save, Discard, Cancel };
UnsavedChoice UnsavedButtons(const char* saveLabel = "Save", const char* discardLabel = "Discard");

// A scrolling, syntax-highlighted code editor. Draws coloured text under a transparent text box
// (so the colouring tracks what you type) and draws its own caret. lang 0 = C++, 1 = Intel asm.
// Pass the monospace font. Returns true the frame the text changed.
// markLine (1-based, 0 = none) gets a red band, e.g. a compile error; scrollToMark brings it into view.
// C++ gets a completion list while typing (Tab / Enter to insert, Esc to close). Esc never throws
// away what was typed. `assist` adds words to complete and a tooltip for the line under the mouse.
// While typing in a call, the function's parameters show above the caret; hovering a name shows its
// declaration (and the docs for the memhook API); Ctrl+click goes to it; errors from the background
// check (`diags`) are underlined.
struct CodeDiag
{
    int line = 0;       // 1-based
    bool error = true;  // false: a warning
    std::string text;
};
struct CodeAssist
{
    std::vector<std::string> names;                          // extra words, e.g. the game's module names
    // Tooltip for a hovered line ("" = none). col is the hovered column; -1 asks for the line as a whole.
    // A tip for a hovered column wins over the declaration of the word there.
    std::function<std::string(const std::string& line, int col)> hover;
    std::shared_ptr<const HeaderIndex::Data> headers;          // what the code's #includes declare (HeaderIndex)
    std::string headerStatus;                                  // HeaderIndex::Status(), shown under the list
    std::function<std::string(const std::string& name)> doc;  // documentation for an API name ("" = none)
    std::function<void(const std::string& path, int line)> openHeader; // Ctrl+click on a name from a header
    std::vector<CodeDiag> diags;                               // problems found by the background check
};
bool CodeEditor(const char* id, std::string& text, const ImVec2& size, int lang, ImFont* mono, int markLine = 0,
                bool scrollToMark = false, const CodeAssist* assist = nullptr);
// Puts the caret of the editor drawn with this `id` on `line` (1-based) and scrolls there, next time it's drawn.
void CodeEditorGoTo(const char* id, int line);
// Where the caret was the last time that editor had the keyboard (1-based). False if it never had it.
bool CodeEditorCaret(const char* id, int& line, int& column);

// The custom title bar (the main menu bar doubles as the window caption). The UI writes this
// each frame, in screen pixels; the window procedure reads it to answer WM_NCHITTEST.
struct Caption
{
    ImVec2 barMin, barMax;      // whole bar
    ImVec2 maxMin, maxMax;      // maximize button (HTMAXBUTTON, for Windows 11 snap layouts)
    ImVector<ImVec4> solid;     // interactive spans that must stay client area (x0, y0, x1, y1)
    bool blocked = false;       // a popup is open or another window covers the bar: clicks go to the UI
};
Caption& GetCaption();
// 0 = client, 1 = caption (drag), 2 = maximize button.
int HitTestCaption(float x, float y);
} // namespace Glass
