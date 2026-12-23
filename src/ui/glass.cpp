#include "ui/glass.h"

#include "ui/icons.h"
#include "ui/syntax.h"
#include "imgui_internal.h"
#include "misc/cpp/imgui_stdlib.h"
namespace ImStb
{
#include "imstb_textedit.h" // STB_TexteditState, for the double-click selection fix in CodeEditor
}

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <string>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace
{
ImU32 Col(ImVec4 c, float a) { c.w = a; return ImGui::ColorConvertFloat4ToU32(c); }

// Horizontal hairline that fades in from the left and out to the right.
void SpecularLine(ImDrawList* dl, float x0, float x1, float y, ImU32 mid)
{
    const ImU32 clear = mid & ~IM_COL32_A_MASK;
    float q = (x1 - x0) * 0.22f;
    dl->AddRectFilledMultiColor(ImVec2(x0, y), ImVec2(x0 + q, y + 1), clear, mid, mid, clear);
    dl->AddRectFilled(ImVec2(x0 + q, y), ImVec2(x1 - q, y + 1), mid);
    dl->AddRectFilledMultiColor(ImVec2(x1 - q, y), ImVec2(x1, y + 1), mid, clear, clear, mid);
}

// Soft outer halo around a rounded rect: concentric outlines fading out over `spread` pixels.
void Halo(ImDrawList* dl, ImVec2 p0, ImVec2 p1, float rounding, ImVec4 col, float spread)
{
    const int steps = 8;
    for (int i = 1; i <= steps; i++)
    {
        float t = (float)i / steps, d = spread * t;
        float a = col.w * (1.f - t) * (1.f - t);
        dl->AddRect(ImVec2(p0.x - d, p0.y - d), ImVec2(p1.x + d, p1.y + d), Col(col, a), rounding + d, 0,
                    spread / steps + 0.5f);
    }
}

ImU32 Mix(ImU32 a, ImU32 b, float t)
{
    return ImGui::ColorConvertFloat4ToU32(ImLerp(ImGui::ColorConvertU32ToFloat4(a), ImGui::ColorConvertU32ToFloat4(b), t));
}

// A card's outline: a hairline all round (going to the accent colour as `focus` nears 1), with a little
// light catching its top edge.
void DecoratePane(ImDrawList* dl, ImVec2 p0, ImVec2 p1, float rounding, float focus)
{
    dl->PushClipRect(p0, p1, false);
    const ImVec2 a(p0.x + 0.5f, p0.y + 0.5f), b(p1.x - 0.5f, p1.y - 0.5f);
    dl->AddRect(a, b, Mix(IM_COL32(255, 255, 255, 18), Col(Glass::kAccent, 0.38f), focus), rounding);
    const float inset = ImMax(rounding, 1.f);
    SpecularLine(dl, p0.x + inset, p1.x - inset, p0.y + 0.5f, Mix(IM_COL32(255, 255, 255, 30), Col(Glass::kAccentHi, 0.60f), focus));
    dl->PopClipRect();
}

// A soft shadow around a floating window, so it lifts off whatever is under it. Only drawn outside the
// window's own rect, so it can go in at the end of the window's draw list.
void Shadow(ImDrawList* dl, ImVec2 p0, ImVec2 p1, float rounding, ImVec2 clip0, ImVec2 clip1)
{
    dl->PushClipRect(clip0, clip1, false);
    Halo(dl, p0, p1, rounding, ImVec4(0, 0, 0, 0.42f), ImGui::GetFontSize() * 1.1f);
    dl->PopClipRect();
}

// Icon colours. 0 = the accent colour.
constexpr ImU32 kHueBlue = IM_COL32(106, 174, 255, 255);
constexpr ImU32 kHuePurple = IM_COL32(184, 148, 252, 255);
constexpr ImU32 kHueGold = IM_COL32(240, 194, 100, 255);
constexpr ImU32 kHueGreen = IM_COL32(98, 208, 142, 255);
constexpr ImU32 kHueRed = IM_COL32(246, 116, 112, 255);
constexpr ImU32 kHueOrange = IM_COL32(246, 160, 92, 255);
constexpr ImU32 kHueTeal = IM_COL32(80, 208, 198, 255);
constexpr ImU32 kHueGrey = IM_COL32(158, 167, 184, 255);

unsigned int IconCp(const char* icon)
{
    unsigned int c = 0;
    ImTextCharFromUtf8(&c, icon, nullptr);
    return c;
}

// One meaning per colour: gold for things you keep, green to start or add, red to stop or remove, orange
// for changes and warnings, teal for the game's memory and tools that act on it, purple for lists and views.
const std::unordered_map<unsigned int, ImU32>& IconHues()
{
    static const std::unordered_map<unsigned int, ImU32> hues = [] {
        std::unordered_map<unsigned int, ImU32> m;
        auto put = [&m](ImU32 col, std::initializer_list<const char*> icons) {
            for (const char* i : icons) m[IconCp(i)] = col;
        };
        put(0, { ICON_SEARCH, ICON_LINK, ICON_FORWARD });
        put(kHueBlue, { ICON_CODE, ICON_SAVE, ICON_LAYERS, ICON_ARROW_UP, ICON_ARROW_DOWN, ICON_INFO, ICON_CALC });
        put(kHuePurple, { ICON_LIST, ICON_PUZZLE, ICON_PAGE, ICON_EYE, ICON_BOOKS, ICON_TEXT, ICON_PACKAGE });
        put(kHueGold, { ICON_STAR, ICON_PIN, ICON_FOLDER, ICON_FOLDER_OPEN, ICON_OPEN, ICON_BOOKMARK, ICON_KEYBOARD });
        put(kHueGreen, { ICON_PLAY, ICON_CHECK, ICON_ADD, ICON_GRID, ICON_SHIELD_FILL });
        put(kHueRed, { ICON_DELETE, ICON_STOP, ICON_ERROR, ICON_BREAKPOINT });
        put(kHueOrange, { ICON_REFRESH, ICON_UNDO, ICON_EDIT, ICON_FLASH, ICON_WARNING, ICON_PULSE, ICON_PAUSE });
        put(kHueTeal, { ICON_CHIP, ICON_NEEDLE, ICON_MONITOR, ICON_SLIDERS, ICON_GLOBE, ICON_SPEED, ICON_CHART, ICON_POINTER,
                        ICON_FINGERPRINT, ICON_FILTER });
        put(kHueGrey, { ICON_SETTINGS, ICON_COPY, ICON_LOG, ICON_DOC, ICON_HELP, ICON_LOCK, ICON_SHIELD });
        return m;
    }();
    return hues;
}

int g_accent = 0;
bool g_iconColors = true;
ImU32 g_textRgb = 0; // the theme's text colour, without its alpha

// ImGuiLook::IconTint: only text in the theme's plain colour gets coloured icons.
ImU32 TintIcon(unsigned int cp, ImU32 col)
{
    if (!g_iconColors || g_accent == Glass::kAccentMono || (col & ~IM_COL32_A_MASK) != g_textRgb) return col;
    const auto it = IconHues().find(cp);
    if (it == IconHues().end()) return col;
    const ImU32 hue = it->second ? it->second : ImGui::ColorConvertFloat4ToU32(Glass::kAccent);
    return (hue & ~IM_COL32_A_MASK) | (col & IM_COL32_A_MASK);
}
} // namespace

namespace Glass
{
void Glow(ImDrawList* dl, ImVec2 center, float radius, ImVec4 col)
{
    // A centre vertex plus concentric rings; alpha follows an inverted smoothstep.
    const int seg = 64, rings = 6;
    const int vtxCount = 1 + rings * seg;
    const int idxCount = seg * 3 + (rings - 1) * seg * 6;
    dl->PrimReserve(idxCount, vtxCount);
    const ImVec2 uv = dl->_Data->TexUvWhitePixel;
    const ImDrawIdx base = (ImDrawIdx)dl->_VtxCurrentIdx;

    dl->PrimWriteVtx(center, uv, ImGui::ColorConvertFloat4ToU32(col));
    for (int r = 1; r <= rings; r++)
    {
        float t = (float)r / rings;
        float a = col.w * (1.f - t * t * (3.f - 2.f * t));
        ImU32 c = Col(col, a);
        for (int i = 0; i < seg; i++)
        {
            float ang = IM_PI * 2.f * i / seg;
            dl->PrimWriteVtx(ImVec2(center.x + cosf(ang) * radius * t, center.y + sinf(ang) * radius * t), uv, c);
        }
    }
    for (int i = 0; i < seg; i++)
    {
        int j = (i + 1) % seg;
        dl->PrimWriteIdx(base);
        dl->PrimWriteIdx((ImDrawIdx)(base + 1 + i));
        dl->PrimWriteIdx((ImDrawIdx)(base + 1 + j));
    }
    for (int r = 0; r < rings - 1; r++)
    {
        ImDrawIdx in = (ImDrawIdx)(base + 1 + r * seg), out = (ImDrawIdx)(in + seg);
        for (int i = 0; i < seg; i++)
        {
            int j = (i + 1) % seg;
            dl->PrimWriteIdx((ImDrawIdx)(in + i));
            dl->PrimWriteIdx((ImDrawIdx)(out + i));
            dl->PrimWriteIdx((ImDrawIdx)(out + j));
            dl->PrimWriteIdx((ImDrawIdx)(in + i));
            dl->PrimWriteIdx((ImDrawIdx)(out + j));
            dl->PrimWriteIdx((ImDrawIdx)(in + j));
        }
    }
}

void ApplyPalette(ImGuiStyle& s)
{
    // Surfaces are a cool charcoal; with the grey accent they are neutral too.
    const bool mono = g_accent == kAccentMono;
    auto rgb = [mono](int r, int g, int b, float a = 1.f) {
        if (mono) r = g = b = (r + g + b) / 3;
        return ImVec4(r / 255.f, g / 255.f, b / 255.f, a);
    };
    auto white = [](float a) { return ImVec4(1, 1, 1, a); };
    auto A = [](ImVec4 col, float a) { col.w = a; return col; };
    const ImVec4 none(0, 0, 0, 0), accent = kAccent, hi = kAccentHi;
    const ImVec4 pane = rgb(20, 22, 27, 0.96f), head = rgb(26, 28, 35, 0.96f);

    ImVec4* c = s.Colors;
    c[ImGuiCol_Text] = rgb(229, 232, 239);
    c[ImGuiCol_TextDisabled] = rgb(133, 140, 155);
    c[ImGuiCol_WindowBg] = pane;
    c[ImGuiCol_ChildBg] = none;
    c[ImGuiCol_PopupBg] = rgb(28, 30, 38, 0.985f);
    c[ImGuiCol_Border] = white(0.085f);
    c[ImGuiCol_BorderShadow] = none;
    c[ImGuiCol_FrameBg] = rgb(12, 13, 17, 0.90f);          // text boxes sit in the card
    c[ImGuiCol_FrameBgHovered] = rgb(16, 18, 23, 0.95f);
    c[ImGuiCol_FrameBgActive] = rgb(13, 14, 18, 1.f);
    c[ImGuiCol_TitleBg] = head;
    c[ImGuiCol_TitleBgActive] = head;
    c[ImGuiCol_TitleBgCollapsed] = A(head, 0.80f);
    c[ImGuiCol_MenuBarBg] = none;
    c[ImGuiCol_ScrollbarBg] = none;
    c[ImGuiCol_ScrollbarGrab] = white(0.13f);
    c[ImGuiCol_ScrollbarGrabHovered] = white(0.24f);
    c[ImGuiCol_ScrollbarGrabActive] = A(accent, 0.75f);
    c[ImGuiCol_CheckMark] = accent;
    c[ImGuiCol_SliderGrab] = accent;
    c[ImGuiCol_SliderGrabActive] = hi;
    c[ImGuiCol_Button] = white(0.072f);                    // buttons stand on it
    c[ImGuiCol_ButtonHovered] = white(0.125f);
    c[ImGuiCol_ButtonActive] = white(0.18f);
    c[ImGuiCol_Header] = A(accent, 0.20f);
    c[ImGuiCol_HeaderHovered] = A(accent, 0.15f);
    c[ImGuiCol_HeaderActive] = A(accent, 0.28f);
    c[ImGuiCol_Separator] = white(0.085f);
    c[ImGuiCol_SeparatorHovered] = A(accent, 0.70f);
    c[ImGuiCol_SeparatorActive] = accent;
    c[ImGuiCol_ResizeGrip] = none;
    c[ImGuiCol_ResizeGripHovered] = A(accent, 0.50f);
    c[ImGuiCol_ResizeGripActive] = A(accent, 0.80f);
    c[ImGuiCol_Tab] = none;
    c[ImGuiCol_TabHovered] = white(0.075f);
    c[ImGuiCol_TabSelected] = A(accent, 0.20f);
    c[ImGuiCol_TabSelectedOverline] = none;
    c[ImGuiCol_TabDimmed] = none;
    c[ImGuiCol_TabDimmedSelected] = white(0.075f);
    c[ImGuiCol_TabDimmedSelectedOverline] = none;
    c[ImGuiCol_DockingPreview] = A(accent, 0.35f);
    c[ImGuiCol_DockingEmptyBg] = none;
    c[ImGuiCol_TableHeaderBg] = white(0.040f);
    c[ImGuiCol_TableBorderStrong] = white(0.075f);
    c[ImGuiCol_TableBorderLight] = white(0.032f);
    c[ImGuiCol_TableRowBg] = none;
    c[ImGuiCol_TableRowBgAlt] = white(0.018f);
    c[ImGuiCol_TextLink] = hi;
    c[ImGuiCol_TextSelectedBg] = A(accent, 0.35f);
    c[ImGuiCol_DragDropTarget] = hi;
    c[ImGuiCol_PlotHistogram] = accent;
    c[ImGuiCol_PlotHistogramHovered] = hi;
    c[ImGuiCol_PlotLines] = hi;
    c[ImGuiCol_NavCursor] = A(accent, 0.80f);
    c[ImGuiCol_NavWindowingHighlight] = hi;
    c[ImGuiCol_NavWindowingDimBg] = ImVec4(0, 0, 0, 0.50f);
    c[ImGuiCol_ModalWindowDimBg] = ImVec4(0, 0, 0, 0.42f);

    g_textRgb = ImGui::ColorConvertFloat4ToU32(c[ImGuiCol_Text]) & ~IM_COL32_A_MASK;
    GImGuiLook.On = true;
    GImGuiLook.Ink = ImGui::ColorConvertFloat4ToU32(kInk);
    GImGuiLook.IconTint = TintIcon;
}

void SetIconColors(bool on)
{
    g_iconColors = on;
}

ImU32 IconColor(const char* icon)
{
    const auto it = IconHues().find(IconCp(icon));
    if (it == IconHues().end()) return kHueGrey;
    return it->second ? it->second : ImGui::ColorConvertFloat4ToU32(kAccent);
}

static void DrawBackdrop(ImGuiViewport* vp)
{
    // One flat, dark wash over the acrylic: no gradient, so nothing to band and nothing that moves.
    const bool mono = g_accent == kAccentMono;
    ImGui::GetBackgroundDrawList(vp)->AddRectFilled(vp->Pos, ImVec2(vp->Pos.x + vp->Size.x, vp->Pos.y + vp->Size.y),
                                                    mono ? IM_COL32(8, 8, 9, 200) : IM_COL32(7, 8, 12, 200));
}

ImGuiID DockSpace(const std::function<void()>& instead)
{
    // DockSpaceOverViewport with a margin round it. The window has to keep that function's name: the
    // dockspace's id comes from it, and saved layouts are stored under that id.
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    const float gap = ImGui::GetStyle().DockingSeparatorSize;
    ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x + gap, vp->WorkPos.y));
    ImGui::SetNextWindowSize(ImVec2(vp->WorkSize.x - gap * 2, vp->WorkSize.y));
    ImGui::SetNextWindowViewport(vp->ID);
    const ImGuiWindowFlags flags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoResize |
                                   ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoDocking | ImGuiWindowFlags_NoBringToFrontOnFocus |
                                   ImGuiWindowFlags_NoNavFocus;
    char name[40];
    ImFormatString(name, sizeof(name), "WindowOverViewport_%08X", vp->ID);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0.f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0.f, 0.f));
    ImGui::PushStyleColor(ImGuiCol_WindowBg, ImVec4(0, 0, 0, 0)); // the backdrop shows between the cards
    ImGui::Begin(name, nullptr, flags);
    ImGui::PopStyleVar(3);
    const ImGuiID id = ImGui::GetID("DockSpace");
    // Tabs carry their own close buttons; the per-pane X would just duplicate them.
    const int keep = instead ? (int)ImGuiDockNodeFlags_KeepAliveOnly : 0;
    ImGui::DockSpace(id, ImVec2(0.f, 0.f), (ImGuiDockNodeFlags)((int)ImGuiDockNodeFlags_NoCloseButton | keep));
    ImGui::PopStyleColor();
    if (instead) instead();
    ImGui::End();
    return id;
}

void DrawBackdrop()
{
    // Every viewport, so panels dragged out into their own OS windows keep the look.
    for (ImGuiViewport* vp : ImGui::GetPlatformIO().Viewports) DrawBackdrop(vp);
}

void SetMotion(bool on) { GImGuiLook.Motion = on; }

static double g_animUntil = 0; // something outside LookAnim is moving until then (ImGui time)

bool Animating()
{
    const ImGuiContext* g = GImGui;
    return g && (GImGuiLook.MovingFrame >= g->FrameCount - 1 || g->Time < g_animUntil);
}

float Animate(const char* id, float target, float rate, float eps) { return LookAnim(ImGui::GetID(id), target, rate, false, eps); }
float Fade(ImGuiID id, bool on, float rate) { return LookAnim(ImHashStr("##fade", 0, id), on ? 1.f : 0.f, rate, true); }

float Reveal(float age, float delay, float length)
{
    if (!GImGuiLook.Motion) return 1.f;
    const float left = 1.f - ImSaturate((age - delay) / length);
    if (left > 0.f) g_animUntil = ImMax(g_animUntil, GImGui->Time + 0.1);
    return 1.f - left * left * left;
}

// A window that just came up eases in: menus drop into place, dialogs and panels grow the last few percent,
// a docked pane's contents rise when its tab is picked. Done on the finished vertices, so no window has to
// know about it. `w` is the root window; what its child windows drew moves with it.
static void EaseIn(ImGuiWindow* w)
{
    struct Seen
    {
        int frame = -2;
        float age = 0.f;
    };
    static std::unordered_map<ImGuiID, Seen> seen;
    ImGuiContext& g = *GImGui;
    Seen& s = seen[w->ID];
    if (s.frame < g.FrameCount - 1) s.age = 0.f;
    else s.age += ImMin(g.IO.DeltaTime, 1.f / 30.f);
    s.frame = g.FrameCount;

    const bool tooltip = (w->Flags & ImGuiWindowFlags_Tooltip) != 0, modal = (w->Flags & ImGuiWindowFlags_Modal) != 0;
    const bool menu = !modal && (w->Flags & ImGuiWindowFlags_Popup) != 0, docked = w->DockIsActive;
    const float length = tooltip ? 0.10f : menu ? 0.13f : 0.18f;
    if (!GImGuiLook.Motion || s.age >= length) return;
    g_animUntil = g.Time + 0.1;
    const float left = 1.f - s.age / length, t = 1.f - left * left * left; // fast, then settling

    const float em = g.FontSize;
    const float dy = docked ? (1.f - t) * em * 0.45f : menu ? (t - 1.f) * em * 0.45f : 0.f;
    const float scale = docked || menu || tooltip ? 1.f : 0.965f + 0.035f * t;
    const ImVec2 mid(w->Pos.x + w->Size.x * 0.5f, w->Pos.y + w->Size.y * 0.5f);
    auto move = [&](ImVec2 p) { return ImVec2(mid.x + (p.x - mid.x) * scale, mid.y + (p.y - mid.y) * scale + dy); };
    for (ImGuiWindow* c : g.Windows)
    {
        if (!c->Active || c->Hidden || c->RootWindow != w) continue;
        for (ImDrawVert& v : c->DrawList->VtxBuffer)
        {
            v.pos = move(v.pos);
            const ImU32 a = (ImU32)((float)((v.col >> IM_COL32_A_SHIFT) & 0xFF) * t + 0.5f);
            v.col = (v.col & ~IM_COL32_A_MASK) | (a << IM_COL32_A_SHIFT);
        }
        for (ImDrawCmd& cmd : c->DrawList->CmdBuffer)
        {
            const ImVec2 a = move(ImVec2(cmd.ClipRect.x, cmd.ClipRect.y)), b = move(ImVec2(cmd.ClipRect.z, cmd.ClipRect.w));
            // A docked pane's contents must not leave their card on the way.
            cmd.ClipRect = docked ? ImVec4(ImMax(a.x, w->Pos.x), ImMax(a.y, w->Pos.y), ImMin(b.x, w->Pos.x + w->Size.x), ImMin(b.y, w->Pos.y + w->Size.y))
                                  : ImVec4(a.x, a.y, b.x, b.y);
            if (cmd.ClipRect.z < cmd.ClipRect.x) cmd.ClipRect.z = cmd.ClipRect.x;
            if (cmd.ClipRect.w < cmd.ClipRect.y) cmd.ClipRect.w = cmd.ClipRect.y;
        }
    }
}

namespace
{
struct ToastItem
{
    const char* icon;
    std::string title, text;
    ImVec4 color;
    float age = 0.f;
    float slot = -1.f; // eased position in the stack, 0 = lowest
};
std::vector<ToastItem> g_toasts;
} // namespace

void Toast(const char* icon, const std::string& title, const std::string& text, const ImVec4& color)
{
    if (g_toasts.size() >= 4) g_toasts.erase(g_toasts.begin());
    g_toasts.push_back({ icon, title, text, color });
}

void DrawToasts()
{
    if (g_toasts.empty()) return;
    constexpr float kIn = 0.22f, kOut = 0.25f, kStay = 3.6f;
    ImGuiContext& g = *GImGui;
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImDrawList* dl = ImGui::GetForegroundDrawList(const_cast<ImGuiViewport*>(vp));
    ImFont *font = ImGui::GetFont(), *bold = GetFonts().bold ? GetFonts().bold : font;
    const float em = g.FontSize, dt = ImMin(g.IO.DeltaTime, 1.f / 20.f);
    const float h = IM_ROUND(em * 3.3f), gap = IM_ROUND(em * 0.5f), margin = em * 1.1f, wMax = em * 24.f;
    g_animUntil = ImMax(g_animUntil, g.Time + 0.1);
    int slot = (int)g_toasts.size() - 1;
    for (ToastItem& t : g_toasts)
    {
        t.age += dt;
        if (t.slot < 0.f) t.slot = (float)slot;
        t.slot += ((float)slot - t.slot) * (1.f - expf(-dt * 14.f));
        slot--;
        float in = GImGuiLook.Motion ? ImSaturate(t.age / kIn) : 1.f, out = ImSaturate((t.age - kStay) / kOut);
        in = 1.f - (1.f - in) * (1.f - in) * (1.f - in);
        const float alpha = in * (1.f - out);
        const float titleW = bold->CalcTextSizeA(em, FLT_MAX, 0.f, t.title.c_str()).x, textW = font->CalcTextSizeA(em, FLT_MAX, 0.f, t.text.c_str()).x;
        const float w = ImMin(IM_ROUND(em * 4.2f + ImMax(titleW, textW)), wMax);
        const ImVec2 p1(vp->WorkPos.x + vp->WorkSize.x - margin + (1.f - in) * em * 2.5f, vp->WorkPos.y + vp->WorkSize.y - margin - t.slot * (h + gap));
        const ImVec2 p0(p1.x - w, p1.y - h);
        const float r = em * 0.6f;
        auto col = [&](ImVec4 c) { c.w *= alpha; return ImGui::ColorConvertFloat4ToU32(c); };
        Halo(dl, p0, p1, r, ImVec4(0, 0, 0, 0.40f * alpha), em * 1.1f);
        dl->AddRectFilled(p0, p1, col(ImVec4(0.105f, 0.112f, 0.137f, 0.98f)), r);
        dl->AddRectFilled(p0, p1, col(ImVec4(t.color.x, t.color.y, t.color.z, 0.07f)), r);
        dl->AddRect(p0, p1, col(ImVec4(t.color.x, t.color.y, t.color.z, 0.34f)), r);
        const ImVec2 mid(p0.x + em * 1.7f, (p0.y + p1.y) * 0.5f);
        dl->AddCircleFilled(mid, em * 0.95f, col(ImVec4(t.color.x, t.color.y, t.color.z, 0.16f)));
        const ImVec2 is = font->CalcTextSizeA(em, FLT_MAX, 0.f, t.icon);
        dl->AddText(font, em, ImVec2(IM_ROUND(mid.x - is.x * 0.5f), IM_ROUND(mid.y - is.y * 0.5f)), col(t.color), t.icon);
        const ImVec4 clip(p0.x, p0.y, p1.x - em * 0.7f, p1.y);
        const float x = p0.x + em * 3.2f, ty = t.text.empty() ? mid.y - em * 0.5f : mid.y - em * 1.08f;
        dl->AddText(bold, em, ImVec2(x, ty), col(g.Style.Colors[ImGuiCol_Text]), t.title.c_str(), nullptr, 0.f, &clip);
        dl->AddText(font, em, ImVec2(x, mid.y + em * 0.08f), col(g.Style.Colors[ImGuiCol_TextDisabled]), t.text.c_str(), nullptr, 0.f, &clip);
    }
    g_toasts.erase(std::remove_if(g_toasts.begin(), g_toasts.end(), [&](const ToastItem& t) { return t.age >= kStay + kOut; }), g_toasts.end());
}

void DecorateWindows()
{
    ImGuiContext& g = *GImGui;
    ImGuiWindow* focusedRoot = g.NavWindow ? g.NavWindow->RootWindowDockTree : nullptr;
    const ImGuiViewport* mainVp = ImGui::GetMainViewport();
    for (ImGuiWindow* w : g.Windows)
    {
        if (!w->Active || w->Hidden || (w->Flags & ImGuiWindowFlags_NoBackground)) continue;
        if (strncmp(w->Name, "WindowOverViewport_", 19) == 0) continue; // the transparent dockspace host
        if (!strcmp(w->Name, "##MainMenuBar") || !strcmp(w->Name, "##toolbar") || !strcmp(w->Name, "##statusbar")) continue; // part of the backdrop
        const ImVec2 p1(w->Pos.x + w->Size.x, w->Pos.y + w->Size.y);

        if (w->DockIsActive && w->DockNode)
        {
            // A docked window and its tab bar form one card: decorate the node once.
            ImGuiDockNode* n = w->DockNode;
            if (n->VisibleWindow != w) continue;
            const bool focused = g.NavWindow && g.NavWindow->RootWindow == w;
            const float focus = LookAnim(ImHashStr("##focus", 0, n->ID), focused ? 1.f : 0.f, 14.f, false);
            if (w->Viewport == mainVp) EaseIn(w); // its contents only: the card around them stays put
            const bool card = ImGui::DockNodeGetRootNode(n)->IsDockSpace(); // else part of a floating group
            DecoratePane(w->DrawList, n->Pos, ImVec2(n->Pos.x + n->Size.x, n->Pos.y + n->Size.y),
                         card ? g.Style.WindowRounding : 0.f, focus);
        }
        else if (!(w->Flags & ImGuiWindowFlags_ChildWindow) || (w->Flags & ImGuiWindowFlags_Popup))
        {
            if (w->Viewport == mainVp)
                Shadow(w->DrawList, w->Pos, p1, w->WindowRounding, mainVp->Pos,
                       ImVec2(mainVp->Pos.x + mainVp->Size.x, mainVp->Pos.y + mainVp->Size.y));
            const bool plain = (w->Flags & (ImGuiWindowFlags_Popup | ImGuiWindowFlags_Tooltip)) != 0;
            DecoratePane(w->DrawList, w->Pos, p1, w->WindowRounding,
                         plain ? 0.f : LookAnim(ImHashStr("##focus", 0, w->ID), w == focusedRoot ? 1.f : 0.f, 14.f, false));
            if (w->Viewport == mainVp && w->RootWindow == w) EaseIn(w);
        }
    }
}

namespace
{
ImGuiStyle g_baseStyle;     // the theme at the main window's DPI
float g_mainDpi = 1.f;      // DPI the style was built for
float g_fontBase = 1.f;     // FontGlobalScale that shows fonts at g_mainDpi (mainDpi / atlasDpi)
float g_scale = 1.f;        // scale currently applied, relative to g_mainDpi
float g_userZoom = 1.f;     // the user's zoom (Settings > Appearance)
bool g_dpiReady = false;

void ApplyScale(float s)
{
    s *= g_userZoom;
    if (!g_dpiReady || fabsf(s - g_scale) < 0.01f) return;
    g_scale = s;
    ImGuiStyle& st = ImGui::GetStyle();
    st = g_baseStyle;
    if (s != 1.f) st.ScaleAllSizes(s);
    ImGui::GetIO().FontGlobalScale = g_fontBase * s;
    ImGui::SetCurrentFont(ImGui::GetFont()); // recompute the current font size with the new scale
}

float ViewportScale(const ImGuiViewport* vp)
{
    return vp && vp->DpiScale > 0.f ? vp->DpiScale / g_mainDpi : 1.f;
}
} // namespace

void SetAccent(int preset)
{
    preset = ImClamp(preset, 0, kAccentCount - 1);
    static int applied = -1;
    if (preset == applied) return;
    applied = g_accent = preset;
    const ImVec4 c = kAccents[preset].color;
    auto mix = [&c](float to, float t) { return ImVec4(ImLerp(c.x, to, t), ImLerp(c.y, to, t), ImLerp(c.z, to, t), 1.f); };
    kAccent = c;
    kAccentHi = mix(1.f, preset == kAccentMono ? 0.78f : 0.34f);
    kAccentDeep = mix(0.f, 0.28f);
    ApplyPalette(ImGui::GetStyle());
    if (g_dpiReady) ApplyPalette(g_baseStyle); // what ApplyScale starts from
}

void InitDpi(float mainDpi, float atlasDpi)
{
    g_baseStyle = ImGui::GetStyle();
    g_mainDpi = mainDpi > 0.f ? mainDpi : 1.f;
    g_fontBase = atlasDpi > 0.f ? mainDpi / atlasDpi : 1.f;
    g_scale = 1.f;
    ImGui::GetIO().FontGlobalScale = g_fontBase;
    g_dpiReady = true;
}

namespace
{
std::vector<std::string> g_onTop; // ### ids of the panels kept in front of the main window

std::string PanelId(const char* name)
{
    const char* hash = strstr(name, "###");
    return hash ? std::string(hash + 3) : std::string(name);
}

bool IsOnTop(const std::string& id)
{
    return std::find(g_onTop.begin(), g_onTop.end(), id) != g_onTop.end();
}

// Right-click on the panel's title bar (or its tab when docked): window options.
void PanelMenu(const std::string& id)
{
    ImGuiContext& g = *GImGui;
    ImGuiWindow* w = g.CurrentWindow;
    const bool docked = w->DockIsActive;
    if (!docked && (w->Flags & ImGuiWindowFlags_NoTitleBar)) return;
    const ImRect bar = docked ? w->DC.DockTabItemRect : w->TitleBarRect();
    const bool overThis = g.HoveredWindow && (g.HoveredWindow == w || (docked && w->DockNode && g.HoveredWindow == w->DockNode->HostWindow));
    if (overThis && g.MouseViewport == w->Viewport && ImGui::IsMouseReleased(ImGuiMouseButton_Right) &&
        ImGui::IsMouseHoveringRect(bar.Min, bar.Max, false) && !ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopupId))
        ImGui::OpenPopup("##x90panelmenu");
    if (ImGui::BeginPopup("##x90panelmenu"))
    {
        const bool on = IsOnTop(id);
        if (ImGui::MenuItem("Keep on top of x90", nullptr, on))
        {
            if (on) g_onTop.erase(std::find(g_onTop.begin(), g_onTop.end(), id));
            else g_onTop.push_back(id);
        }
        ImGui::TextDisabled(w->Viewport == ImGui::GetMainViewport() ? "Applies once the panel is dragged out of x90"
                                                                    : "Stays in front of the main window");
        ImGui::EndPopup();
    }
}
} // namespace

const std::vector<std::string>& OnTopPanels()
{
    return g_onTop;
}

void SetOnTopPanels(const std::vector<std::string>& ids)
{
    g_onTop = ids;
}

bool BeginPanel(const char* name, bool* open, const ImVec2& firstSize, ImGuiWindowFlags flags)
{
    PrepareWindow(name);
    if (firstSize.x > 0.f) ImGui::SetNextWindowSize(firstSize, ImGuiCond_FirstUseEver);
    // A panel opened for the first time (nothing saved for it): cascade from the main window's
    // corner, so several new ones don't land exactly on top of each other.
    if (!ImGui::FindWindowByName(name) && !ImGui::FindWindowSettingsByID(ImHashStr(name)))
    {
        static int cascade = 0;
        const ImGuiViewport* vp = ImGui::GetMainViewport();
        const float step = ImGui::GetFrameHeight() * 1.4f, n = (float)(cascade++ % 8);
        ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x + vp->WorkSize.x * 0.08f + n * step, vp->WorkPos.y + vp->WorkSize.y * 0.08f + n * step),
                                ImGuiCond_FirstUseEver);
    }
    // Popped out, an "on top" panel's OS window is owned by the main window, so it stays in front of it.
    const std::string id = PanelId(name);
    ImGuiWindowClass wc;
    wc.ParentViewportId = IsOnTop(id) ? ImGui::GetMainViewport()->ID : 0;
    ImGui::SetNextWindowClass(&wc);
    const bool visible = ImGui::Begin(name, open, flags);
    PanelMenu(id);
    if (visible) return true;
    ImGui::End();
    return false;
}

UnsavedChoice UnsavedButtons(const char* saveLabel, const char* discardLabel)
{
    UnsavedChoice c = UnsavedChoice::None;
    if (AccentButton(saveLabel)) c = UnsavedChoice::Save;
    ImGui::SameLine();
    if (ImGui::Button(discardLabel)) c = UnsavedChoice::Discard;
    ImGui::SameLine();
    if (ImGui::Button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape, false)) c = UnsavedChoice::Cancel;
    if (c != UnsavedChoice::None) ImGui::CloseCurrentPopup();
    return c;
}

void PrepareWindow(const char* name)
{
    // Last frame's viewport and dock state; a window not created yet takes the main window's.
    ImGuiWindow* w = ImGui::FindWindowByName(name);
    ApplyScale(ViewportScale(w && w->Viewport ? w->Viewport : ImGui::GetMainViewport()));
    if (!w || !w->DockIsActive) ImGui::SetNextWindowBgAlpha(0.99f);
}

void SetUserZoom(float zoom)
{
    g_userZoom = zoom < 0.5f ? 0.5f : zoom > 3.f ? 3.f : zoom;
}

static bool g_smoothScroll = true;

void SetSmoothScroll(bool on)
{
    g_smoothScroll = on;
}

void SmoothWheel()
{
    // Whole wheel notches (a classic mouse) are taken out of this frame's input and handed back a
    // piece per frame, easing out over ~0.12 s, so every scrolling window glides instead of jumping.
    // Fractional deltas (touchpads, free-spinning wheels) are already smooth and pass straight through.
    static ImVec2 pending(0.f, 0.f);
    static ImVec2 notchMouse(0.f, 0.f); // where the mouse was at the last notch
    ImGuiContext& g = *GImGui;
    ImGuiIO& io = g.IO;
    bool flush = !g_smoothScroll;
    if (g_smoothScroll)
    {
        for (int i = 0; i < g.InputEventsQueue.Size;)
        {
            const ImGuiInputEvent& e = g.InputEventsQueue[i];
            const float x = e.MouseWheel.WheelX, y = e.MouseWheel.WheelY;
            const bool notch = e.Type == ImGuiInputEventType_MouseWheel && e.MouseWheel.MouseSource == ImGuiMouseSource_Mouse &&
                               x == std::floor(x) && y == std::floor(y);
            if (!notch)
            {
                i++;
                continue;
            }
            // Turning the wheel the other way drops what is left of the glide.
            if (x * pending.x < 0.f) pending.x = 0.f;
            if (y * pending.y < 0.f) pending.y = 0.f;
            pending.x += x;
            pending.y += y;
            notchMouse = io.MousePos;
            g.InputEventsQueue.erase(g.InputEventsQueue.Data + i);
        }
    }
    if (pending.x == 0.f && pending.y == 0.f) return;

    // The mouse moved on mid-glide (the user is pointing at something now): land the scroll at once,
    // so the content stops sliding under the pointer and hovering is steady.
    const ImVec2 mouse = io.MousePos;
    if (ImGui::IsMousePosValid(&mouse) && ImGui::IsMousePosValid(&notchMouse) &&
        ImLengthSqr(ImVec2(mouse.x - notchMouse.x, mouse.y - notchMouse.y)) > 6.f * 6.f)
        flush = true;
    // Any button press also ends the glide: a click goes where the content is now going to be.
    for (int b = 0; b < ImGuiMouseButton_COUNT; b++) flush |= io.MouseDown[b];

    // A short ease-out (~0.12 s to settle): smooth to the eye, quick enough to feel direct.
    const float dt = io.DeltaTime > 0.f ? ImMin(io.DeltaTime, 0.1f) : 1.f / 60.f;
    const float k = flush ? 1.f : 1.f - std::exp(-dt / 0.03f);
    ImVec2 step(pending.x * k, pending.y * k);
    if (std::fabs(pending.x - step.x) < 0.02f) step.x = pending.x;
    if (std::fabs(pending.y - step.y) < 0.02f) step.y = pending.y;
    pending.x -= step.x;
    pending.y -= step.y;
    if (step.x != 0.f || step.y != 0.f) io.AddMouseWheelEvent(step.x, step.y);
}

void PrepareMain()
{
    ApplyScale(ViewportScale(ImGui::GetMainViewport()));
}

float FontPx(const ImFont* font)
{
    return font->FontSize * ImGui::GetIO().FontGlobalScale;
}

Fonts& GetFonts()
{
    static Fonts fonts;
    return fonts;
}

void AsmLogo(ImDrawList* dl, ImVec2 p0, float s, ImFont* mono)
{
    const ImVec2 p1(p0.x + s, p0.y + s);
    const float r = s * 0.22f;
    dl->AddRectFilled(p0, p1, IM_COL32(24, 26, 32, 255), r);
    dl->AddRect(p0, p1, Col(kAccent, 0.55f), r);

    // "90" - the x86 NOP - with a block caret, centred.
    ImFont* font = mono ? mono : ImGui::GetFont();
    const float fs = IM_ROUND(s * 0.56f);
    const char* text = "90";
    ImVec2 ts = font->CalcTextSizeA(fs, FLT_MAX, 0.f, text);
    const float caretW = ImMax(2.f, IM_ROUND(s * 0.11f)), gap = ImMax(1.f, IM_ROUND(s * 0.04f));
    const float x = IM_ROUND(p0.x + (s - (ts.x + gap + caretW)) * 0.5f);
    const float y = IM_ROUND(p0.y + (s - ts.y) * 0.5f);
    dl->AddText(font, fs, ImVec2(x, y), IM_COL32(238, 238, 238, 255), text);
    // The caret spans the digits' cap height (about 60% of the line, centred).
    const float capH = ts.y * 0.62f, cy = IM_ROUND(y + (ts.y - capH) * 0.5f);
    dl->AddRectFilled(ImVec2(x + ts.x + gap, cy), ImVec2(x + ts.x + gap + caretW, cy + IM_ROUND(capH)),
                      ImGui::ColorConvertFloat4ToU32(kAccent));
}

bool SegmentedButton(const char* label, bool on)
{
    const ImVec4 lit(kAccent.x, kAccent.y, kAccent.z, 0.26f);
    const float t = LookAnim(ImHashStr("##lit", 0, ImGui::GetID(label)), on ? 1.f : 0.f, 18.f, false);
    ImGui::PushStyleColor(ImGuiCol_Button, ImLerp(ImGui::GetStyleColorVec4(ImGuiCol_Button), lit, t));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImLerp(ImGui::GetStyleColorVec4(ImGuiCol_ButtonHovered), lit, t));
    ImGui::PushStyleColor(ImGuiCol_Text, ImLerp(ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled), ImGui::GetStyleColorVec4(ImGuiCol_Text), t));
    const bool pressed = ImGui::Button(label);
    ImGui::PopStyleColor(3);
    return pressed;
}

bool AccentButton(const char* label, const ImVec2& sizeArg)
{
    ImGuiContext& g = *GImGui;
    const ImGuiStyle& st = ImGui::GetStyle();
    ImFont* bold = GetFonts().bold;
    if (bold) ImGui::PushFont(bold);

    // The fill is drawn under the button, so work out its rect and state up front.
    ImVec2 labelSize = ImGui::CalcTextSize(label, nullptr, true);
    ImVec2 size = ImGui::CalcItemSize(sizeArg, labelSize.x + st.FramePadding.x * 2, labelSize.y + st.FramePadding.y * 2);
    ImVec2 p0 = ImGui::GetCursorScreenPos(), p1(p0.x + size.x, p0.y + size.y);
    const bool disabled = (g.CurrentItemFlags & ImGuiItemFlags_Disabled) != 0;
    const bool hovered = !disabled && ImGui::IsWindowHovered() && ImGui::IsMouseHoveringRect(p0, p1);
    const bool held = hovered && ImGui::IsMouseDown(ImGuiMouseButton_Left);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float r = st.FrameRounding;
    if (disabled)
    {
        const bool none = ImGui::Button(label, size);
        if (bold) ImGui::PopFont();
        return none;
    }
    const float lit = Fade(ImGui::GetID(label), hovered, hovered ? 22.f : 12.f);
    if (lit > 0.f) Halo(dl, p0, p1, r, ImVec4(kAccent.x, kAccent.y, kAccent.z, 0.22f * lit), ImGui::GetFontSize() * 0.55f);
    // A slight top-to-bottom shade and a light top edge, so it reads as raised.
    const ImVec4 fill = held ? kAccentDeep : ImLerp(kAccent, kAccentHi, 0.45f * lit);
    const int v0 = dl->VtxBuffer.Size;
    dl->AddRectFilled(p0, p1, ImGui::GetColorU32(fill), r);
    ImGui::ShadeVertsLinearColorGradientKeepAlpha(dl, v0, dl->VtxBuffer.Size, p0, ImVec2(p0.x, p1.y),
                                                  ImGui::ColorConvertFloat4ToU32(ImLerp(fill, ImVec4(1, 1, 1, 1), 0.10f)),
                                                  ImGui::ColorConvertFloat4ToU32(ImLerp(fill, ImVec4(0, 0, 0, 1), 0.10f)));
    dl->AddLine(ImVec2(p0.x + r, p0.y + 0.5f), ImVec2(p1.x - r, p0.y + 0.5f), ImGui::GetColorU32(ImVec4(1, 1, 1, 0.35f)));

    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleColor(ImGuiCol_Text, kInk);
    bool pressed = ImGui::Button(label, size);
    ImGui::PopStyleColor(5);
    if (bold) ImGui::PopFont();
    return pressed;
}

static void Tag(const char* text, ImU32 textCol, ImU32 fill, ImU32 border, float padX, float rounding)
{
    // Laid out like text (so it lines up with what is next to it); the shape reaches a little past the line.
    ImGuiWindow* w = ImGui::GetCurrentWindow();
    if (w->SkipItems) return;
    const ImVec2 ts = ImGui::CalcTextSize(text);
    const ImVec2 pos(w->DC.CursorPos.x, w->DC.CursorPos.y + w->DC.CurrLineTextBaseOffset);
    const ImRect bb(pos, ImVec2(pos.x + ts.x + padX * 2, pos.y + ts.y));
    ImGui::ItemSize(bb.GetSize(), 0.f);
    if (!ImGui::ItemAdd(bb, 0)) return;
    const float over = IM_ROUND(ts.y * 0.08f);
    const ImVec2 p0(bb.Min.x, bb.Min.y - over), p1(bb.Max.x, bb.Max.y + over);
    w->DrawList->AddRectFilled(p0, p1, fill, rounding);
    if (border & IM_COL32_A_MASK) w->DrawList->AddRect(p0, p1, border, rounding);
    w->DrawList->AddText(ImVec2(pos.x + padX, pos.y), textCol, text);
}

void Badge(const char* text, const ImVec4& col)
{
    const float em = ImGui::GetFontSize();
    Tag(text, ImGui::GetColorU32(col), ImGui::GetColorU32(ImVec4(col.x, col.y, col.z, col.w * 0.15f)), 0, em * 0.5f, em * 0.35f);
}

void KeyCap(const char* text)
{
    const float em = ImGui::GetFontSize();
    Tag(text, ImGui::GetColorU32(ImGuiCol_TextDisabled), ImGui::GetColorU32(ImVec4(1, 1, 1, 0.05f)),
        ImGui::GetColorU32(ImVec4(1, 1, 1, 0.12f)), em * 0.4f, em * 0.28f);
}

bool EmptyState(const char* icon, const char* title, const char* hint, const char* action, bool primary)
{
    const Fonts& f = GetFonts();
    ImFont* titleFont = f.title ? f.title : ImGui::GetFont();
    ImFont* iconFont = f.iconLarge ? f.iconLarge : ImGui::GetFont();
    const float em = ImGui::GetFontSize();
    const ImVec2 avail = ImGui::GetContentRegionAvail();
    const ImVec2 origin = ImGui::GetCursorScreenPos();

    const float badge = IM_ROUND(em * 3.7f);
    const float wrap = ImMin(avail.x - em * 2, em * 26);
    ImVec2 titleSize = titleFont->CalcTextSizeA(FontPx(titleFont), FLT_MAX, 0, title);
    ImVec2 hintSize = ImGui::CalcTextSize(hint, nullptr, false, wrap);
    float actionH = action ? ImGui::GetFrameHeight() + em * 1.2f : 0.f;
    float total = badge + em * 1.0f + titleSize.y + em * 0.5f + hintSize.y + actionH;
    float y = origin.y + ImMax(em, (avail.y - total) * 0.45f);
    const float cx = origin.x + avail.x * 0.5f;

    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 c(cx, y + badge * 0.5f);
    // The icon on a tile in the accent colour.
    const ImVec2 t0(IM_ROUND(c.x - badge * 0.5f), IM_ROUND(c.y - badge * 0.5f)), t1(t0.x + badge, t0.y + badge);
    const float tr = badge * 0.27f, iconPx = badge * 0.50f;
    dl->AddRectFilled(t0, t1, Col(kAccent, 0.11f), tr);
    dl->AddRect(t0, t1, Col(kAccent, 0.26f), tr);
    ImVec2 iconSize = iconFont->CalcTextSizeA(iconPx, FLT_MAX, 0, icon);
    dl->AddText(iconFont, iconPx, ImVec2(c.x - iconSize.x * 0.5f, c.y - iconSize.y * 0.5f), Col(kAccentHi, 1.f), icon);
    y += badge + em * 1.0f;

    dl->AddText(titleFont, FontPx(titleFont), ImVec2(cx - titleSize.x * 0.5f, y), ImGui::GetColorU32(ImGuiCol_Text), title);
    y += titleSize.y + em * 0.5f;

    // Hint lines centred individually.
    ImFont* font = ImGui::GetFont();
    const char* end = hint + strlen(hint);
    for (const char* s = hint; s < end;)
    {
        const char* nl = (const char*)memchr(s, '\n', (size_t)(end - s));
        const char* stop = nl ? nl : end;
        const char* e = font->CalcWordWrapPositionA(em / font->FontSize, s, stop, wrap);
        if (e == s && e < stop) e++; // a panel too narrow for even one character
        const float w = font->CalcTextSizeA(em, FLT_MAX, 0.f, s, e).x;
        dl->AddText(ImVec2(IM_ROUND(cx - w * 0.5f), y), ImGui::GetColorU32(ImGuiCol_TextDisabled), s, e);
        y += em;
        s = e;
        while (s < stop && *s == ' ') s++;
        if (s == nl) s++;
    }

    bool clicked = false;
    if (action)
    {
        y += em * 1.2f;
        ImFont* bold = f.bold ? f.bold : ImGui::GetFont();
        float w = bold->CalcTextSizeA(em, FLT_MAX, 0, action).x + ImGui::GetStyle().FramePadding.x * 4;
        ImGui::SetCursorScreenPos(ImVec2(cx - w * 0.5f, y));
        clicked = primary ? AccentButton(action, ImVec2(w, 0)) : ImGui::Button(action, ImVec2(w, 0));
    }
    // Claim the rest of the region so the window's content size stays put.
    ImGui::SetCursorScreenPos(origin);
    ImGui::Dummy(ImVec2(avail.x, ImMax(avail.y, total)));
    return clicked;
}

Caption& GetCaption()
{
    static Caption caption;
    return caption;
}

int HitTestCaption(float x, float y)
{
    const Caption& c = GetCaption();
    if (x < c.barMin.x || x >= c.barMax.x || y < c.barMin.y || y >= c.barMax.y) return 0;
    if (x >= c.maxMin.x && x < c.maxMax.x && y >= c.maxMin.y && y < c.maxMax.y) return 2;
    if (c.blocked) return 0;
    for (const ImVec4& r : c.solid)
        if (x >= r.x && x < r.z && y >= r.y && y < r.w) return 0;
    return 1;
}

namespace
{
bool IsWordChar(char c) { return isalnum((unsigned char)c) || c == '_'; }

// The completion list. Only one editor has the keyboard at a time, so one list is enough.
struct Completion
{
    ImGuiID id = 0;       // editor it belongs to
    bool open = false;
    int sel = 0;
    int wordStart = -1;   // start of the word being completed
    int dismissedAt = -1; // Esc closed the list for the word starting here
    int cur = -1;         // caret when the list was last updated: moving it closes the list
    std::vector<Syntax::CodeWord> items;
};
Completion g_comp;

// Snippets: Tab / Enter on the word puts in the code. $0 is where the caret goes; new lines get the
// current line's indentation.
struct Snippet
{
    const char* trigger;
    const char* body;
    const char* about;
};
const Snippet kSnippets[] = {
    { "hook", "HOOK(\"$0\") {\n    \n}", "HOOK(\"address\") { ... }" },
    { "memhook", "#include \"memhook.h\"\nusing namespace memhook;\n$0", "#include \"memhook.h\" + using namespace" },
    { "main", "int main(int argc, char** argv)\n{\n    $0\n    return 0;\n}", "int main(int argc, char** argv) { ... }" },
    { "onrun", "void OnRun(const char* args)\n{\n    $0\n}", "void OnRun(const char* args) { ... }" },
    { "onenable", "void OnEnable()\n{\n    $0\n}", "void OnEnable() { ... }" },
    { "ondisable", "void OnDisable()\n{\n    $0\n}", "void OnDisable() { ... }" },
    { "aob", "uint64_t addr = Aob(\"$0\", \"game.exe\");", "find a byte pattern" },
    { "ptr", "uint64_t p = Ptr(Module(\"game.exe\") + 0x$0, 0x0);", "follow a pointer chain" },
    { "mem", "Mem<int>($0)", "game memory as a variable" },
    { "keep", "static int& value = Keep<int>(\"$0\");", "a variable that survives rebuilds" },
    { "fn", "auto fn = Fn<int(int)>($0);", "call a function in the game" },
    { "print", "Print(\"$0\\n\");", "text in the output" },
    { "watch", "Watch(\"$0\", value);", "a live value in the Watch table" },
    { "forr", "for (int i = 0; i < $0; i++)\n{\n    \n}", "for (int i = 0; i < n; i++) { ... }" },
    { "newthread", "CreateThread(nullptr, 0, [](LPVOID) -> DWORD {\n    $0\n    return 0;\n}, nullptr, 0, nullptr);",
      "run code on a thread of its own" },
    { "pstruct", "#pragma pack(push, 1)\nstruct $0\n{\n    \n};\n#pragma pack(pop)", "a packed struct for game memory" },
};

// A header / code symbol as a completion entry.
Syntax::CodeWord WordOf(const HeaderIndex::Symbol& s)
{
    using K = HeaderIndex::Kind;
    Syntax::CodeWord w{ s.name, s.name, s.detail, Syntax::WordKind::Name, s.file };
    switch (s.kind)
    {
    case K::Function:
    case K::Method: w.kind = Syntax::WordKind::Function; w.insert += "("; break;
    case K::Macro:
        if (s.detail.size() > 8 + s.name.size() && s.detail[8 + s.name.size()] == '(')
        {
            w.kind = Syntax::WordKind::Function;
            w.insert += "(";
        }
        break;
    case K::Type: w.kind = Syntax::WordKind::Type; break;
    case K::Field: w.kind = Syntax::WordKind::Member; break;
    default: break;
    }
    return w;
}

// What the code being edited declares itself (its structs' members, typedefs), re-read when it changes.
const HeaderIndex::FileResult& ParsedCode(const std::string& text)
{
    static std::string last;
    static HeaderIndex::FileResult parsed;
    static bool once = false;
    if (!once || text != last)
    {
        parsed = HeaderIndex::FileResult{};
        HeaderIndex::ParseSource(text, parsed, false, "");
        last = text;
        once = true;
    }
    return parsed;
}

std::vector<Syntax::CodeWord> Candidates(const std::string& text, int wordStart, int cur, const CodeAssist* assist)
{
    std::vector<Syntax::CodeWord> out;
    std::unordered_set<std::string> have;
    const std::string prefix = text.substr(wordStart, cur - wordStart);
    auto consider = [&](const Syntax::CodeWord& w, bool exactOk = false) { // exactOk: snippets still show once typed out
        if (w.text.size() < prefix.size() || (w.text.size() == prefix.size() && !exactOk) ||
            _strnicmp(w.text.c_str(), prefix.c_str(), prefix.size()) != 0) return;
        if (!have.insert(w.text).second) return;
        out.push_back(w);
    };
    auto finish = [&](size_t cap) {
        // Exact-case matches first, then the rest, each in the order found.
        std::stable_sort(out.begin(), out.end(), [&](const Syntax::CodeWord& x, const Syntax::CodeWord& y) {
            const bool ex = x.text.compare(0, prefix.size(), prefix) == 0, ey = y.text.compare(0, prefix.size(), prefix) == 0;
            return ex && !ey;
        });
        if (out.size() > cap) out.resize(cap);
        return out;
    };
    // After `ctx.`: the registers and what a HOOK can do with them.
    const bool afterCtx = wordStart >= 4 && text.compare(wordStart - 4, 4, "ctx.") == 0 &&
                          (wordStart == 4 || !IsWordChar(text[wordStart - 5]));
    if (afterCtx)
    {
        for (const auto& w : Syntax::CtxMembers()) consider(w);
        return out;
    }
    if (!prefix.empty() && isdigit((unsigned char)prefix[0])) return out;
    const HeaderIndex::Data* headers = assist ? assist->headers.get() : nullptr;
    const auto qualifier = [&](int end) { // "std::chrono" before the `::` that ends at `end`
        int a = end;
        while (a > 1)
        {
            int b = a;
            while (b > 0 && IsWordChar(text[b - 1])) b--;
            if (b == a) break;
            a = b;
            if (a > 1 && text[a - 1] == ':' && text[a - 2] == ':') a -= 2;
            else break;
        }
        while (a < end && text[a] == ':') a++;
        return text.substr(a, end - a);
    };

    // After `.` / `->`: the members of what's before it, when its type can be worked out
    // ("POINT p; p." / "auto* e = (Entity*)base; e->"), from the headers and the code's own structs.
    int dot = wordStart;
    while (dot > 0 && (text[dot - 1] == ' ' || text[dot - 1] == '\t')) dot--;
    const bool member = dot > 0 && (text[dot - 1] == '.' || (dot > 1 && text[dot - 1] == '>' && text[dot - 2] == '-'));
    const bool scope = dot > 1 && text[dot - 1] == ':' && text[dot - 2] == ':';
    if (member || scope)
    {
        const HeaderIndex::FileResult& code = ParsedCode(text);
        const int end = dot - (text[dot - 1] == '.' ? 1 : 2);
        std::string type;
        if (member) type = HeaderIndex::ExpressionType(text, end, headers, &code);
        else
        {
            int a = end;
            while (a > 0 && IsWordChar(text[a - 1])) a--;
            type = text.substr(a, end - a); // Enum:: / Struct::
        }
        if (const std::vector<HeaderIndex::Symbol>* ms = type.empty() ? nullptr : HeaderIndex::MembersOf(type, headers, &code))
        {
            for (const HeaderIndex::Symbol& s : *ms)
                if (!scope || s.kind == HeaderIndex::Kind::Constant || s.kind == HeaderIndex::Kind::Method) consider(WordOf(s));
            return finish(400);
        }
        if (member) return out; // a member of something we know nothing about
        // std:: / std::chrono:: and other namespaces: what's declared in them
        if (headers)
        {
            auto it = headers->scopes.find(qualifier(end));
            if (it != headers->scopes.end())
            {
                for (size_t k : it->second) consider(WordOf(headers->symbols[k]));
                return finish(400);
            }
        }
        if (prefix.empty()) return out;
    }
    else if (prefix.size() < 2) return out;

    for (const Snippet& s : kSnippets) consider({ s.trigger, s.body, std::string("snippet  ") + s.about, Syntax::WordKind::Keyword }, true);
    for (const auto& w : Syntax::CppWords()) consider(w);
    if (assist)
        for (const auto& n : assist->names) consider({ n, n, "module", Syntax::WordKind::Name });
    // The code's own functions, types and globals, with their signatures.
    for (const HeaderIndex::Symbol& s : ParsedCode(text).symbols)
    {
        Syntax::CodeWord w = WordOf(s);
        w.source.clear();
        consider(w);
    }
    // Names already in the code.
    for (size_t i = 0; i < text.size();)
    {
        if (!IsWordChar(text[i]) || isdigit((unsigned char)text[i]) || (i > 0 && IsWordChar(text[i - 1]))) { i++; continue; }
        size_t j = i;
        while (j < text.size() && IsWordChar(text[j])) j++;
        if ((int)i != wordStart && j - i >= 3)
        {
            const std::string w = text.substr(i, j - i);
            consider({ w, w, "", Syntax::WordKind::Name });
        }
        i = j;
    }
    // Everything the #included headers declare (<windows.h>, your own .h files ...).
    if (headers)
    {
        const auto range = headers->PrefixRange(prefix);
        for (size_t k = range.first, n = 0; k < range.second && n < 400; k++, n++) consider(WordOf(headers->symbols[k]));
    }
    return finish(400);
}

// ------------------------------------------------------------------------- declarations and calls

// Byte offset of the character under screen point `m` (laid out like the text box), or -1 off the text.
int OffsetAt(const std::string& text, ImVec2 origin, float lh, ImVec2 m)
{
    const int row = (int)floorf((m.y - origin.y) / lh);
    if (row < 0 || m.x < origin.x) return -1;
    int at = 0;
    for (int r = 0; r < row; at++)
    {
        if (at >= (int)text.size()) return -1;
        if (text[at] == '\n') r++;
    }
    float x = origin.x;
    while (at < (int)text.size() && text[at] != '\n')
    {
        x += ImGui::GetFont()->CalcTextSizeA(ImGui::GetFontSize(), FLT_MAX, 0.f, text.c_str() + at, text.c_str() + at + 1).x;
        if (m.x < x) return at;
        at++;
    }
    return -1;
}

// The word around byte `at`: [a, b). False when there's none.
bool WordAround(const std::string& text, int at, int& a, int& b)
{
    if (at < 0 || at >= (int)text.size() || !IsWordChar(text[at])) return false;
    a = b = at;
    while (a > 0 && IsWordChar(text[a - 1])) a--;
    while (b < (int)text.size() && IsWordChar(text[b])) b++;
    return !isdigit((unsigned char)text[a]);
}

std::string TrimWs(const std::string& s)
{
    size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
}

// What a name stands for.
struct Decl
{
    std::string text;   // the declaration ("HWND WINAPI CreateWindowExW(DWORD dwExStyle, ...)")
    std::string via;    // "MessageBox -> MessageBoxW", "member of Entity"
    std::string where;  // "winuser.h:1234", "line 12"
    std::string doc;    // documentation (the memhook API)
    std::string path;   // the header it's in (Ctrl+click opens it)
    int line = 0;       // its line in `path`, or in the code itself when inCode
    bool inCode = false;
};

// What the name text[a, b) refers to: a member after `.` / `->` / `::`, the memhook API, something the
// code declares, or something from its #includes.
bool DeclarationAt(const std::string& text, int a, int b, const CodeAssist* assist, Decl& out)
{
    if (a >= b) return false;
    const std::string word = text.substr(a, b - a);
    const HeaderIndex::Data* headers = assist ? assist->headers.get() : nullptr;
    const HeaderIndex::FileResult& code = ParsedCode(text);
    auto fromSymbol = [&](const HeaderIndex::Symbol& s) {
        out.text = s.detail.empty() ? s.name : s.detail;
        out.line = s.line;
        if (s.fileIndex >= 0 && headers && s.fileIndex < (int)headers->paths.size())
        {
            out.path = headers->paths[s.fileIndex];
            out.where = s.file + ":" + std::to_string(s.line);
        }
        else
        {
            out.inCode = s.line > 0;
            out.where = s.line > 0 ? "line " + std::to_string(s.line) : "";
        }
        if (!s.scope.empty()) out.where += (out.where.empty() ? "" : "   ") + std::string("namespace ") + s.scope;
        return true;
    };
    auto apiDoc = [&](const std::string& name, const std::string& fallback) {
        std::string d = assist && assist->doc ? assist->doc(name) : std::string();
        return d.empty() ? fallback : d;
    };

    int p = a;
    while (p > 0 && (text[p - 1] == ' ' || text[p - 1] == '\t')) p--;
    const bool dot = p > 0 && text[p - 1] == '.';
    const bool arrow = p > 1 && text[p - 1] == '>' && text[p - 2] == '-';
    const bool scope = p > 1 && text[p - 1] == ':' && text[p - 2] == ':';
    if (dot || arrow || scope)
    {
        const int e = p - (dot ? 1 : 2);
        int s0 = e;
        while (s0 > 0 && IsWordChar(text[s0 - 1])) s0--;
        const std::string lhs = text.substr(s0, e - s0);
        if (dot && lhs == "ctx" && (s0 == 0 || !IsWordChar(text[s0 - 1])))
            for (const auto& w : Syntax::CtxMembers())
                if (w.text == word)
                {
                    out.text = "ctx." + word;
                    out.doc = apiDoc("ctx." + word, w.detail);
                    out.where = "memhook.h";
                    return true;
                }
        const std::string type = scope ? lhs : HeaderIndex::ExpressionType(text, e, headers, &code);
        if (const HeaderIndex::Symbol* m = type.empty() ? nullptr : HeaderIndex::MemberOf(type, word, headers, &code))
        {
            fromSymbol(*m);
            out.via = "member of " + type;
            return true;
        }
        if (!scope) return false;
    }
    for (const auto& w : Syntax::CppWords())
        if (w.text == word && w.kind == Syntax::WordKind::Function)
        {
            const size_t gap = w.detail.find("  ");
            out.text = w.detail.substr(0, gap);
            out.doc = apiDoc(word, gap == std::string::npos ? std::string() : TrimWs(w.detail.substr(gap)));
            out.where = "memhook.h";
            return true;
        }
    std::string via;
    if (const HeaderIndex::Symbol* s = HeaderIndex::Lookup(word, headers, &code, &via))
    {
        fromSymbol(*s);
        out.via = via;
        return true;
    }
    return false;
}

// The call the caret is in: the called name text[nameA, nameB) and the argument being typed (0-based).
bool CallAt(const std::string& text, int cur, int& nameA, int& nameB, int& arg)
{
    struct Open { int at; char c; int commas; };
    std::vector<Open> st;
    int start = cur > 6000 ? cur - 6000 : 0;
    while (start > 0 && start < cur && text[start - 1] != '\n') start++;
    for (int i = start; i < cur; i++)
    {
        const char c = text[i];
        if (c == '/' && i + 1 < cur && text[i + 1] == '/')
        {
            while (i < cur && text[i] != '\n') i++;
            if (i >= cur) return false;
            continue;
        }
        if (c == '/' && i + 1 < cur && text[i + 1] == '*')
        {
            const size_t e = text.find("*/", i + 2);
            if (e == std::string::npos || (int)e + 1 >= cur) return false;
            i = (int)e + 1;
            continue;
        }
        if (c == '"' || c == '\'')
        {
            int j = i + 1;
            while (j < cur && text[j] != c && text[j] != '\n') j += text[j] == '\\' ? 2 : 1;
            if (j >= cur) break; // the caret is in a string argument
            i = j;
            continue;
        }
        if (c == '(' || c == '[' || c == '{') st.push_back({ i, c, 0 });
        else if (c == ')' || c == ']' || c == '}') { if (!st.empty()) st.pop_back(); }
        else if (c == ';') { while (!st.empty() && st.back().c != '{' && st.back().c != '(') st.pop_back(); }
        else if (c == ',' && !st.empty()) st.back().commas++;
    }
    if (st.empty() || st.back().c != '(') return false;
    arg = st.back().commas;
    int p = st.back().at;
    while (p > 0 && (text[p - 1] == ' ' || text[p - 1] == '\t')) p--;
    if (p > 0 && text[p - 1] == '>') // Mem<int>(  Fn<int(int)>(
    {
        int d = 0;
        for (p--; p >= 0; p--)
        {
            if (text[p] == '>') d++;
            else if (text[p] == '<' && --d == 0) break;
        }
        if (p < 0) return false;
    }
    nameB = p;
    nameA = p;
    while (nameA > 0 && IsWordChar(text[nameA - 1])) nameA--;
    if (nameA == nameB || isdigit((unsigned char)text[nameA])) return false;
    const std::string name = text.substr(nameA, nameB - nameA);
    for (const char* k : { "if", "for", "while", "switch", "return", "sizeof", "catch", "alignof", "decltype", "static_assert" })
        if (name == k) return false;
    return true;
}

// A declaration split around its parameter list, for showing which parameter is being typed.
bool SplitParams(const std::string& decl, const std::string& name, std::string& head, std::vector<std::string>& params, std::string& tail)
{
    params.clear();
    size_t at = std::string::npos;
    for (size_t p = decl.find(name); p != std::string::npos; p = decl.find(name, p + 1))
    {
        const size_t e = p + name.size();
        if ((p > 0 && IsWordChar(decl[p - 1])) || (e < decl.size() && IsWordChar(decl[e]))) continue;
        if (e < decl.size() && (decl[e] == '(' || decl[e] == '<')) { at = e; break; }
    }
    if (at == std::string::npos) return false;
    if (decl[at] == '<')
    {
        int d = 0;
        for (; at < decl.size(); at++)
        {
            if (decl[at] == '<') d++;
            else if (decl[at] == '>' && --d == 0) { at++; break; }
        }
        if (at >= decl.size() || decl[at] != '(') return false;
    }
    int depth = 0;
    size_t close = std::string::npos;
    std::string cur;
    for (size_t k = at + 1; k < decl.size(); k++)
    {
        const char c = decl[k];
        if (c == '(' || c == '<' || c == '[' || c == '{') depth++;
        else if (c == ')' || c == '>' || c == ']' || c == '}')
        {
            if (depth == 0 && c == ')') { close = k; break; }
            depth--;
        }
        if (c == ',' && depth == 0)
        {
            params.push_back(TrimWs(cur));
            cur.clear();
            continue;
        }
        cur += c;
    }
    if (!TrimWs(cur).empty() || !params.empty()) params.push_back(TrimWs(cur));
    if (params.size() == 1 && params[0] == "void") params.clear();
    head = decl.substr(0, at + 1);
    tail = close == std::string::npos ? std::string() : decl.substr(close);
    return true;
}

// Ctrl+click on a name declared in the code itself: the caret goes there once the mouse is let go.
struct GotoRequest
{
    ImGuiID id = 0;
    int pos = -1;
};
GotoRequest g_goto;
struct GotoLineRequest { std::string id; int line = 0; };
GotoLineRequest g_gotoLine;                              // CodeEditorGoTo
std::unordered_map<std::string, std::pair<int, int>> g_carets; // CodeEditorCaret: editor id -> line, column
float g_mouseStill = 0.f; // seconds the mouse has rested (hover tooltips wait a moment)

// Line commands, like other code editors. They work on every line the selection touches (or the caret's).
enum LineOp
{
    OpNone, OpCopyLine, OpCutLine, OpDuplicate, OpDeleteLine, OpMoveUp, OpMoveDown, OpComment,
    OpIndent, OpOutdent, OpLineBelow, OpLineAbove
};

void ApplyLineOp(ImGuiInputTextCallbackData* d, int op)
{
    const int len = d->BufTextLen;
    const char* b = d->Buf;
    const int s0 = d->HasSelection() ? ImMin(d->SelectionStart, d->SelectionEnd) : d->CursorPos;
    const int s1 = d->HasSelection() ? ImMax(d->SelectionStart, d->SelectionEnd) : d->CursorPos;
    auto lineStart = [&](int i) { while (i > 0 && b[i - 1] != '\n') i--; return i; };
    auto lineEnd = [&](int i) { while (i < len && b[i] != '\n') i++; return i; };
    const int bs = lineStart(s0);
    // A selection that ends at the start of a line doesn't take that line along.
    const int be = lineEnd(s1 > s0 && b[s1 - 1] == '\n' ? s1 - 1 : s1);
    const std::string block(b + bs, b + be);
    // Caret and selection relative to the block, to put them back after it moves.
    const int rc = d->CursorPos - bs, ra = d->SelectionStart - bs, rb = d->SelectionEnd - bs;
    auto replace = [&](int at, int n, const std::string& with) {
        if (n > 0) d->DeleteChars(at, n);
        if (!with.empty()) d->InsertChars(at, with.c_str());
    };
    auto place = [&](int base) {
        d->CursorPos = base + rc;
        d->SelectionStart = base + ra;
        d->SelectionEnd = base + rb;
    };
    switch (op)
    {
    case OpCopyLine:
        ImGui::SetClipboardText((block + "\n").c_str());
        break;
    case OpCutLine:
    case OpDeleteLine:
    {
        if (op == OpCutLine) ImGui::SetClipboardText((block + "\n").c_str());
        int caret = bs;
        if (be < len) replace(bs, be + 1 - bs, "");      // the lines and their newline
        else if (bs > 0)
        {
            caret = lineStart(bs - 1);                       // the last line: take the newline before it
            replace(bs - 1, be - bs + 1, "");
        }
        else replace(bs, be - bs, "");
        d->CursorPos = d->SelectionStart = d->SelectionEnd = caret;
        break;
    }
    case OpDuplicate:
        replace(be, 0, "\n" + block);
        place(be + 1);                                       // onto the copy, like other editors
        break;
    case OpMoveUp:
    {
        if (bs == 0) break;
        const int ps = lineStart(bs - 1);
        const std::string prev(b + ps, b + bs - 1);
        replace(ps, be - ps, block + "\n" + prev);
        place(ps);
        break;
    }
    case OpMoveDown:
    {
        if (be >= len) break;
        const int ne = lineEnd(be + 1);
        const std::string next(b + be + 1, b + ne);
        replace(bs, ne - bs, next + "\n" + block);
        place(bs + (int)next.size() + 1);
        break;
    }
    case OpComment:
    {
        // Comment out every line with `// ` at the smallest indent, or take it off if they all have it.
        std::vector<std::string> lines;
        for (size_t i = 0, j; i <= block.size(); i = j + 1)
        {
            j = block.find('\n', i);
            if (j == std::string::npos) j = block.size();
            lines.push_back(block.substr(i, j - i));
        }
        size_t indent = std::string::npos;
        bool all = true, any = false;
        for (const std::string& l : lines)
        {
            const size_t t = l.find_first_not_of(" \t");
            if (t == std::string::npos) continue;
            any = true;
            indent = ImMin(indent, t);
            all &= l.compare(t, 2, "//") == 0;
        }
        if (!any) break;
        std::string out;
        for (size_t k = 0; k < lines.size(); k++)
        {
            std::string l = lines[k];
            const size_t t = l.find_first_not_of(" \t");
            if (t != std::string::npos)
            {
                if (all) l.erase(t, l.compare(t, 3, "// ") == 0 ? 3 : 2);
                else l.insert(indent, "// ");
            }
            out += l;
            if (k + 1 < lines.size()) out += '\n';
        }
        replace(bs, be - bs, out);
        const int delta = (int)out.size() - (int)block.size();
        if (s1 > s0) // a selection: keep the whole block selected
        {
            d->SelectionStart = bs;
            d->SelectionEnd = d->CursorPos = bs + (int)out.size();
        }
        else d->CursorPos = d->SelectionStart = d->SelectionEnd = ImClamp(bs + rc + delta, bs, bs + (int)out.size());
        break;
    }
    case OpIndent:
    case OpOutdent:
    {
        // Tab / Shift+Tab on a selection: every line one level in or out (a tab or four spaces).
        const bool tabs = !block.empty() && block[0] == '\t';
        std::string out;
        int firstDelta = 0;
        for (size_t i = 0, j, k = 0; i <= block.size(); i = j + 1, k++)
        {
            j = block.find('\n', i);
            if (j == std::string::npos) j = block.size();
            std::string l = block.substr(i, j - i);
            int delta = 0;
            if (op == OpIndent)
            {
                if (l.find_first_not_of(" \t") != std::string::npos) l.insert(0, tabs ? "\t" : "    "), delta = tabs ? 1 : 4;
            }
            else if (!l.empty() && l[0] == '\t') l.erase(0, 1), delta = -1;
            else
            {
                size_t n = 0;
                while (n < 4 && n < l.size() && l[n] == ' ') n++;
                l.erase(0, n);
                delta = -(int)n;
            }
            if (k == 0) firstDelta = delta;
            out += l;
            if (j < block.size()) out += '\n';
        }
        replace(bs, be - bs, out);
        if (s1 > s0)
        {
            d->SelectionStart = bs;
            d->SelectionEnd = d->CursorPos = bs + (int)out.size();
        }
        else d->CursorPos = d->SelectionStart = d->SelectionEnd = ImClamp(bs + rc + firstDelta, bs, bs + (int)out.size());
        break;
    }
    case OpLineBelow:
    case OpLineAbove:
    {
        // Ctrl+Enter / Ctrl+Shift+Enter: a new line under / over this one at its indentation, wherever the caret is.
        const int ls = lineStart(d->CursorPos), le = lineEnd(d->CursorPos);
        int e = ls;
        while (e < le && (b[e] == ' ' || b[e] == '\t')) e++;
        const std::string indent(b + ls, b + e);
        if (op == OpLineBelow)
        {
            replace(le, 0, "\n" + indent);
            d->CursorPos = le + 1 + (int)indent.size();
        }
        else
        {
            replace(ls, 0, indent + "\n");
            d->CursorPos = ls + (int)indent.size();
        }
        d->SelectionStart = d->SelectionEnd = d->CursorPos;
        break;
    }
    default: break;
    }
}

// --- find / replace / go to line ---------------------------------------------

// The find bar of one editor (keyed by the editor's id), kept between frames.
struct FindState
{
    bool open = false, replace = false, gotoLine = false;
    bool focus = false;              // put the keyboard in the bar's first field next frame
    bool focusRepl = false;          // ... or in the replace field
    bool matchCase = false, word = false;
    std::string query, repl, line;
    std::string lastQuery;
    bool lastCase = false, lastWord = false;
    int current = -1;                // which match is the current one
    int anchor = 0;                  // where searching starts from (the caret when the bar opened)
    int caret = 0;                   // the caret when the bar opened
    int scrollTo = -1;               // byte offset to bring into view
    bool backToEditor = false;       // hand the keyboard back to the editor ...
    int selectA = -1, selectB = -1;  // ... selecting this
    int frames = 0;
    std::string status;              // "Replaced 4"
};
std::unordered_map<ImGuiID, FindState> g_find;

// Where `q` occurs in `t` (non-overlapping), optionally case-sensitive / as a whole word.
std::vector<int> FindAll(const std::string& t, const std::string& q, bool matchCase, bool word)
{
    std::vector<int> r;
    if (q.empty() || q.size() > t.size()) return r;
    const size_t n = q.size();
    auto low = [](char c) { return (char)tolower((unsigned char)c); };
    for (size_t i = 0; i + n <= t.size() && r.size() < 50000; i++)
    {
        bool ok = true;
        for (size_t k = 0; k < n && ok; k++) ok = matchCase ? t[i + k] == q[k] : low(t[i + k]) == low(q[k]);
        if (!ok) continue;
        if (word && ((i > 0 && IsWordChar(t[i - 1])) || (i + n < t.size() && IsWordChar(t[i + n])))) continue;
        r.push_back((int)i);
        i += n - 1;
    }
    return r;
}

// Boxes the matches on screen (rows between yMin and yMax), the current one brighter.
void DrawMatches(ImDrawList* dl, const std::string& text, ImVec2 origin, float lh, const std::vector<int>& at, int len, int current,
                 float yMin, float yMax, ImU32 fill, ImU32 currentFill, ImU32 currentEdge)
{
    int row = 0, ls = 0, p = 0;
    for (size_t k = 0; k < at.size(); k++)
    {
        const int a = at[k];
        for (; p < a; p++)
            if (text[p] == '\n') row++, ls = p + 1;
        const float y = origin.y + row * lh;
        if (y > yMax) break;
        if (y + lh < yMin) continue;
        const float xa = ImGui::GetFont()->CalcTextSizeA(ImGui::GetFontSize(), FLT_MAX, 0.f, text.c_str() + ls, text.c_str() + a).x;
        const float xb = ImGui::GetFont()->CalcTextSizeA(ImGui::GetFontSize(), FLT_MAX, 0.f, text.c_str() + ls, text.c_str() + a + len).x;
        const ImVec2 p0(origin.x + xa, y), p1(origin.x + ImMax(xb, xa + 2.f), y + lh);
        const bool cur = (int)k == current;
        dl->AddRectFilled(p0, p1, cur ? currentFill : fill, 2.f);
        if (cur) dl->AddRect(p0, p1, currentEdge, 2.f);
    }
}

void PosOf(const std::string& text, int pos, int& row, float& x);

// Brings byte `pos` into view in the current (editor) child window.
void ScrollToPos(const std::string& text, int pos, float lh, float gutterW)
{
    int row;
    float x;
    PosOf(text, pos, row, x);
    const float y = row * lh, h = ImGui::GetWindowHeight();
    if (y < ImGui::GetScrollY() || y + lh * 2.f > ImGui::GetScrollY() + h) ImGui::SetScrollY(ImMax(0.f, y - h * 0.35f));
    const float w = ImGui::GetWindowWidth() - gutterW;
    if (x < ImGui::GetScrollX() || x > ImGui::GetScrollX() + w * 0.9f) ImGui::SetScrollX(ImMax(0.f, x - w * 0.3f));
}

// A right-click menu choice, carried out once the editor has the keyboard again (the menu took it).
enum MenuAct { ActNone, ActUndo, ActRedo, ActCut, ActCopy, ActPaste, ActDelete, ActSelectAll, ActLine };
struct MenuRequest
{
    ImGuiID id = 0;
    int act = ActNone;
    int lineOp = OpNone;
    int frames = 0;
};
MenuRequest g_menuReq;

// The bracket at or just before `cur` and its partner (by counting; strings aren't skipped).
bool MatchBracket(const std::string& t, int cur, int& a, int& b)
{
    auto opening = [](char c) { return c == '(' || c == '[' || c == '{'; };
    auto closing = [](char c) { return c == ')' || c == ']' || c == '}'; };
    int at = -1;
    if (cur < (int)t.size() && (opening(t[cur]) || closing(t[cur]))) at = cur;
    else if (cur > 0 && (opening(t[cur - 1]) || closing(t[cur - 1]))) at = cur - 1;
    if (at < 0) return false;
    const char c = t[at];
    const char want = c == '(' ? ')' : c == '[' ? ']' : c == '{' ? '}' : c == ')' ? '(' : c == ']' ? '[' : '{';
    const int dir = opening(c) ? 1 : -1;
    int depth = 0;
    for (int i = at, n = 0; i >= 0 && i < (int)t.size() && n < 200000; i += dir, n++)
    {
        if (t[i] == c) depth++;
        else if (t[i] == want && --depth == 0)
        {
            a = at;
            b = i;
            return true;
        }
    }
    return false;
}

// Row and x offset of byte `pos` (x measured exactly, like the text box lays it out).
void PosOf(const std::string& text, int pos, int& row, float& x)
{
    row = 0;
    int lineStart = 0;
    for (int i = 0; i < pos; i++)
        if (text[i] == '\n')
        {
            row++;
            lineStart = i + 1;
        }
    x = ImGui::GetFont()->CalcTextSizeA(ImGui::GetFontSize(), FLT_MAX, 0.f, text.c_str() + lineStart, text.c_str() + pos).x;
}
} // namespace

void CodeEditorGoTo(const char* id, int line) { g_gotoLine = { id, line }; }

bool CodeEditorCaret(const char* id, int& line, int& column)
{
    auto it = g_carets.find(id);
    if (it == g_carets.end()) return false;
    line = it->second.first;
    column = it->second.second;
    return true;
}

bool CodeEditor(const char* id, std::string& text, const ImVec2& size, int lang, ImFont* mono, int markLine,
                bool scrollToMark, const CodeAssist* assist)
{
    bool changed = false;

    // Find / replace / go-to-line bar above the code (Ctrl+F, Ctrl+H, Ctrl+G).
    const ImGuiID findKey = ImGui::GetID(id);
    FindState& fs = g_find[findKey];
    std::vector<int> found;
    ImVec2 boxSize = size;
    if (fs.open)
    {
        const float barTop = ImGui::GetCursorPosY();
        const float em = ImGui::GetFontSize();
        ImGui::PushID("##findbar");
        const ImGuiID qId = ImGui::GetID("##q"), rId = ImGui::GetID("##r"), lId = ImGui::GetID("##line");
        const ImGuiID act = ImGui::GetActiveID();
        const bool barActive = act == qId || act == rId || act == lId;
        auto close = [&](int selA, int selB) {
            fs.open = false;
            fs.backToEditor = true;
            fs.frames = 0;
            // Nothing to land on: the caret goes back where it was when the bar opened.
            fs.selectA = selA >= 0 ? selA : fs.caret;
            fs.selectB = selA >= 0 ? selB : fs.caret;
        };
        if (barActive && ImGui::IsKeyPressed(ImGuiKey_Escape, false))
        {
            ImGui::SetKeyOwner(ImGuiKey_Escape, ImGuiKeyOwner_Any, ImGuiInputFlags_LockThisFrame);
            found = FindAll(text, fs.query, fs.matchCase, fs.word);
            if (!fs.gotoLine && fs.current >= 0 && fs.current < (int)found.size())
                close(found[fs.current], found[fs.current] + (int)fs.query.size());
            else close(-1, -1);
        }
        // Tab / Shift+Tab move between the find and replace fields (not through the buttons between them).
        if (fs.open && !fs.gotoLine && fs.replace && (act == qId || act == rId) && ImGui::IsKeyPressed(ImGuiKey_Tab, false))
        {
            ImGui::SetKeyOwner(ImGuiKey_Tab, ImGuiKeyOwner_Any, ImGuiInputFlags_LockThisFrame);
            if (act == qId) fs.focusRepl = true;
            else fs.focus = true;
        }
        if (fs.open && fs.gotoLine)
        {
            int lines = 1;
            for (char c : text) lines += c == '\n';
            ImGui::AlignTextToFramePadding();
            ImGui::TextUnformatted("Go to line");
            ImGui::SameLine();
            if (fs.focus) ImGui::SetKeyboardFocusHere(), fs.focus = false;
            ImGui::SetNextItemWidth(em * 6.f);
            const bool enter = ImGui::InputText("##line", &fs.line, ImGuiInputTextFlags_CharsDecimal | ImGuiInputTextFlags_EnterReturnsTrue);
            ImGui::SameLine();
            ImGui::TextDisabled("of %d", lines);
            ImGui::SameLine();
            if (enter || ImGui::Button("Go"))
            {
                const int want = ImClamp(atoi(fs.line.c_str()), 1, lines);
                int pos = 0;
                for (int l = 1; l < want && pos < (int)text.size(); pos++)
                    if (text[pos] == '\n') l++;
                fs.scrollTo = pos;
                close(pos, pos);
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("x")) close(-1, -1);
        }
        else if (fs.open)
        {
            if (fs.focus) ImGui::SetKeyboardFocusHere(), fs.focus = false;
            ImGui::SetNextItemWidth(em * 16.f);
            const bool enter = ImGui::InputTextWithHint("##q", "Find", &fs.query, ImGuiInputTextFlags_EnterReturnsTrue);
            ImGui::SameLine();
            if (SegmentedButton("Aa", fs.matchCase)) fs.matchCase = !fs.matchCase;
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Match case");
            ImGui::SameLine(0.f, 2.f);
            if (SegmentedButton("ab|", fs.word)) fs.word = !fs.word;
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Whole word");
            found = FindAll(text, fs.query, fs.matchCase, fs.word);
            const int n = (int)found.size();
            // The query changed: the first match from where the search started.
            if (fs.query != fs.lastQuery || fs.matchCase != fs.lastCase || fs.word != fs.lastWord)
            {
                fs.lastQuery = fs.query, fs.lastCase = fs.matchCase, fs.lastWord = fs.word;
                fs.current = -1;
                for (int k = 0; k < n && fs.current < 0; k++)
                    if (found[k] >= fs.anchor) fs.current = k;
                if (fs.current < 0 && n) fs.current = 0;
                if (fs.current >= 0) fs.scrollTo = found[fs.current];
                fs.status.clear();
            }
            if (fs.current >= n) fs.current = n ? n - 1 : -1;
            auto step = [&](int dir) {
                if (!n) return;
                fs.current = fs.current < 0 ? 0 : (fs.current + dir + n) % n;
                fs.scrollTo = found[fs.current];
                fs.anchor = found[fs.current];
            };
            if (enter)
            {
                step(ImGui::GetIO().KeyShift ? -1 : 1);
                fs.focus = true; // Enter leaves the field: keep typing in it
            }
            if (barActive && ImGui::IsKeyPressed(ImGuiKey_F3, true)) step(ImGui::GetIO().KeyShift ? -1 : 1);
            ImGui::SameLine();
            if (ImGui::ArrowButton("##prev", ImGuiDir_Up)) step(-1);
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Previous (Shift+Enter, Shift+F3)");
            ImGui::SameLine(0.f, 2.f);
            if (ImGui::ArrowButton("##next", ImGuiDir_Down)) step(1);
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Next (Enter, F3)");
            ImGui::SameLine();
            if (fs.query.empty() || (!n && !fs.status.empty())) ImGui::TextDisabled("%s", fs.status.c_str());
            else if (!n) ImGui::TextColored(ImVec4(0.95f, 0.55f, 0.5f, 1.f), "No results");
            else ImGui::TextDisabled("%d of %d%s", fs.current + 1, n, n >= 50000 ? "+" : "");
            ImGui::SameLine();
            if (SegmentedButton("Replace##toggle", fs.replace)) fs.replace = !fs.replace;
            ImGui::SameLine();
            if (ImGui::SmallButton("x")) close(fs.current >= 0 && fs.current < n ? found[fs.current] : -1,
                                               fs.current >= 0 && fs.current < n ? found[fs.current] + (int)fs.query.size() : -1);
            if (fs.open && fs.replace)
            {
                if (fs.focusRepl) ImGui::SetKeyboardFocusHere(), fs.focusRepl = false;
                ImGui::SetNextItemWidth(em * 16.f);
                const bool renter = ImGui::InputTextWithHint("##r", "Replace with", &fs.repl, ImGuiInputTextFlags_EnterReturnsTrue);
                ImGui::SameLine();
                const bool one = ImGui::Button("Replace##one") || renter;
                ImGui::SameLine();
                const bool all = ImGui::Button("All");
                if (one && fs.current >= 0 && fs.current < n)
                {
                    const int at = found[fs.current];
                    text.replace((size_t)at, fs.query.size(), fs.repl);
                    changed = true;
                    // On to the next match after what was put in.
                    found = FindAll(text, fs.query, fs.matchCase, fs.word);
                    fs.anchor = at + (int)fs.repl.size();
                    fs.current = -1;
                    for (int k = 0; k < (int)found.size() && fs.current < 0; k++)
                        if (found[k] >= fs.anchor) fs.current = k;
                    if (fs.current < 0 && !found.empty()) fs.current = 0;
                    if (fs.current >= 0) fs.scrollTo = found[fs.current];
                    if (renter) fs.focusRepl = true; // Enter left the field: keep it for the next one
                }
                if (all && !found.empty())
                {
                    for (int k = (int)found.size() - 1; k >= 0; k--) text.replace((size_t)found[k], fs.query.size(), fs.repl);
                    fs.status = "Replaced " + std::to_string(found.size());
                    changed = true;
                    found = FindAll(text, fs.query, fs.matchCase, fs.word);
                    fs.current = found.empty() ? -1 : 0;
                    fs.lastQuery = fs.query;
                }
            }
        }
        ImGui::PopID();
        const float barH = ImGui::GetCursorPosY() - barTop;
        if (boxSize.y > 0.f) boxSize.y = ImMax(em * 4.f, boxSize.y - barH);
    }

    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(6, 4));
    ImGui::BeginChild(id, boxSize, ImGuiChildFlags_Borders, ImGuiWindowFlags_HorizontalScrollbar);
    if (mono) ImGui::PushFont(mono);

    const float lh = ImGui::GetTextLineHeight();
    const float digitW = ImGui::GetFont()->CalcTextSizeA(ImGui::GetFontSize(), FLT_MAX, 0.f, "0").x;
    int lineCount = 1;
    for (char c : text) lineCount += c == '\n';
    int digits = 1;
    for (int n = lineCount; n >= 10; n /= 10) digits++;
    const float gutterW = digitW * (float)(digits < 3 ? 3 : digits) + digitW * 2.f; // line numbers + a gap

    ImVec2 origin = ImGui::GetCursorScreenPos();
    origin.x += gutterW;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImGuiID editId = ImGui::GetID("##edit");
    const bool wasActive = ImGui::GetActiveID() == editId;
    int curBefore = -1;
    if (wasActive)
        if (ImGuiInputTextState* st = ImGui::GetInputTextState(editId))
            curBefore = ImClamp(st->GetCursorPos(), 0, (int)text.size());
    // Where the caret is, for CodeEditorCaret (a status bar's Ln / Col).
    if (curBefore >= 0)
    {
        int ln = 1, ls = 0;
        for (int i = 0; i < curBefore; i++)
            if (text[i] == '\n') { ln++; ls = i + 1; }
        g_carets[id] = { ln, curBefore - ls + 1 };
    }
    // A go-to asked for from outside (CodeEditorGoTo): focus the box; the caret moves once it's active.
    if (g_gotoLine.line > 0 && g_gotoLine.id == id)
    {
        int pos = 0;
        for (int l = 1; l < g_gotoLine.line && pos < (int)text.size(); pos++)
            if (text[pos] == '\n') l++;
        g_goto = { editId, pos };
        if (!wasActive) ImGui::ActivateItemByID(editId);
        g_gotoLine = {};
    }

    const float x0 = ImGui::GetWindowPos().x, x1 = x0 + ImGui::GetWindowWidth() + ImGui::GetScrollMaxX();
    // The line being edited, faintly.
    if (wasActive && curBefore >= 0)
    {
        int row;
        float cx;
        PosOf(text, curBefore, row, cx);
        dl->AddRectFilled(ImVec2(x0, origin.y + row * lh), ImVec2(x1, origin.y + (row + 1) * lh), IM_COL32(255, 255, 255, 10));
    }
    if (markLine > 0)
    {
        const float y = origin.y + (markLine - 1) * lh;
        dl->AddRectFilled(ImVec2(x0, y), ImVec2(x1, y + lh), IM_COL32(220, 80, 80, 48));
        dl->AddRectFilled(ImVec2(x0, y), ImVec2(x0 + 3, y + lh), IM_COL32(235, 110, 110, 220));
        if (scrollToMark)
        {
            const float rel = (markLine - 1) * lh;
            ImGui::SetScrollY(ImMax(0.0f, rel - ImGui::GetWindowHeight() * 0.35f));
        }
    }
    {
        const float yMin = ImGui::GetWindowPos().y, yMax = yMin + ImGui::GetWindowHeight();
        if (fs.open && !fs.gotoLine && !found.empty())
            DrawMatches(dl, text, origin, lh, found, (int)fs.query.size(), fs.current, yMin, yMax, IM_COL32(230, 180, 60, 60),
                        IM_COL32(240, 160, 40, 120), IM_COL32(250, 190, 80, 230));
        else if (wasActive && curBefore >= 0 && lang == 0)
        {
            // The other uses of the name at the caret, faintly.
            int a, b;
            const int at = curBefore < (int)text.size() && IsWordChar(text[curBefore]) ? curBefore : curBefore - 1;
            if (at >= 0 && WordAround(text, at, a, b) && b - a >= 2 && !isdigit((unsigned char)text[a]))
            {
                const std::vector<int> uses = FindAll(text, text.substr(a, b - a), true, true);
                if (uses.size() >= 2 && uses.size() < 2000)
                    DrawMatches(dl, text, origin, lh, uses, b - a, -1, yMin, yMax, IM_COL32(255, 255, 255, 26), 0, 0);
            }
        }
    }
    ImVec2 content = (lang == 1) ? Syntax::DrawAsmCode(dl, origin, text.c_str())
                                 : Syntax::DrawCppCode(dl, origin, text.c_str());

    // Problems from the background check: a wavy underline under the line (red error, amber warning).
    std::unordered_map<int, bool> diagLines; // line -> has an error
    if (assist && !assist->diags.empty())
    {
        for (const CodeDiag& dg : assist->diags)
            if (dg.line >= 1 && dg.line <= lineCount) diagLines[dg.line] |= dg.error;
        int line = 1;
        for (size_t at = 0; at <= text.size() && !diagLines.empty();)
        {
            size_t e = text.find('\n', at);
            if (e == std::string::npos) e = text.size();
            auto it = diagLines.find(line);
            if (it != diagLines.end())
            {
                size_t a = at;
                while (a < e && (text[a] == ' ' || text[a] == '\t')) a++;
                const float xa = ImGui::GetFont()->CalcTextSizeA(ImGui::GetFontSize(), FLT_MAX, 0.f, text.c_str() + at, text.c_str() + a).x;
                float xb = ImGui::GetFont()->CalcTextSizeA(ImGui::GetFontSize(), FLT_MAX, 0.f, text.c_str() + at, text.c_str() + e).x;
                if (xb < xa + digitW * 2.f) xb = xa + digitW * 2.f;
                const ImU32 col = it->second ? IM_COL32(240, 90, 90, 235) : IM_COL32(230, 180, 70, 235);
                const float y = origin.y + line * lh - 2.f;
                ImVec2 prev(origin.x + xa, y);
                for (float x = xa + 2.f; ; x += 2.f)
                {
                    const float cx = ImMin(x, xb);
                    const ImVec2 pt(origin.x + cx, y + (((int)((x - xa) / 2.f)) % 2 ? -1.5f : 0.5f));
                    dl->AddLine(prev, pt, col, 1.f);
                    prev = pt;
                    if (cx >= xb) break;
                }
            }
            if (e >= text.size()) break;
            at = e + 1;
            line++;
        }
    }

    float availX = ImGui::GetContentRegionAvail().x - gutterW;
    float availY = ImGui::GetContentRegionAvail().y;
    float w = ImMax(content.x + 24.0f, availX);
    float h = ImMax(content.y, availY);

    // Keys the completion list and Esc take before the text box sees them. Esc would otherwise
    // revert everything typed since the editor was clicked: it closes the list, or leaves the editor.
    // Only the editor being typed in owns the list (another one drawn the same frame leaves it alone).
    if (wasActive && g_comp.id != editId)
    {
        g_comp = Completion{};
        g_comp.id = editId;
    }
    const bool listOpen = lang == 0 && wasActive && g_comp.id == editId && g_comp.open && !g_comp.items.empty();
    bool escPressed = false, accept = false, nav = false;
    if (wasActive && ImGui::IsKeyPressed(ImGuiKey_Escape, false))
    {
        escPressed = true;
        ImGui::SetKeyOwner(ImGuiKey_Escape, ImGuiKeyOwner_Any, ImGuiInputFlags_LockThisFrame);
    }
    if (listOpen)
    {
        const int n = (int)g_comp.items.size();
        if (ImGui::IsKeyPressed(ImGuiKey_Tab, false))
        {
            accept = true;
            ImGui::SetKeyOwner(ImGuiKey_Tab, ImGuiKeyOwner_Any, ImGuiInputFlags_LockThisFrame);
        }
        if (ImGui::IsKeyPressed(ImGuiKey_Enter, false) || ImGui::IsKeyPressed(ImGuiKey_KeypadEnter, false)) accept = true;
        if (ImGui::IsKeyPressed(ImGuiKey_UpArrow)) { g_comp.sel = (g_comp.sel + n - 1) % n; nav = true; }
        if (ImGui::IsKeyPressed(ImGuiKey_DownArrow)) { g_comp.sel = (g_comp.sel + 1) % n; nav = true; }
    }
    // Editor keys ImGui's text box doesn't have (or does differently): Ctrl+X / Ctrl+C with nothing selected
    // cut / copy the line instead of the whole text, Ctrl+D duplicates, Ctrl+Shift+K deletes, Alt+Up/Down
    // move, Ctrl+/ comments. The key is taken from the text box so it doesn't act on it as well.
    int lineOp = OpNone;
    const ImGuiIO& kio = ImGui::GetIO();
    const ImGuiInputTextState* pre = wasActive ? ImGui::GetInputTextState(editId) : nullptr;
    const bool preSel = pre && pre->HasSelection();
    // The text box still sees some keys (it re-claims Up / Down every frame), so a line command puts the
    // caret and selection back to where they were before it runs.
    int preCur = -1, preA = -1, preB = -1;
    if (pre)
    {
        preCur = ImClamp(pre->Stb->cursor, 0, (int)text.size());
        preA = ImClamp(pre->Stb->select_start, 0, (int)text.size());
        preB = ImClamp(pre->Stb->select_end, 0, (int)text.size());
    }
    ImGuiKey takenKey = ImGuiKey_None; // hidden from the text box this frame (it re-claims some keys, e.g. Enter)
    auto take = [&](ImGuiKey k, bool repeat, int op) {
        if (lineOp == OpNone && ImGui::IsKeyPressed(k, repeat))
        {
            lineOp = op;
            takenKey = k;
            ImGui::SetKeyOwner(k, ImGuiKeyOwner_Any, ImGuiInputFlags_LockThisFrame);
        }
    };
    if (wasActive)
    {
        // Alt belongs to the editor while typing (Alt+Up/Down), not to ImGui's Alt-to-menu navigation, which
        // could otherwise take the keyboard away after an Alt combo.
        ImGui::SetKeyOwner(ImGuiMod_Alt, editId);
        if (kio.KeyCtrl && !kio.KeyShift && !kio.KeyAlt)
        {
            if (!preSel) take(ImGuiKey_X, false, OpCutLine);
            if (!preSel) take(ImGuiKey_C, false, OpCopyLine);
            take(ImGuiKey_D, true, OpDuplicate);
            take(ImGuiKey_Slash, false, OpComment);
            take(ImGuiKey_KeypadDivide, false, OpComment);
        }
        if (kio.KeyCtrl && kio.KeyShift && !kio.KeyAlt) take(ImGuiKey_K, false, OpDeleteLine);
        if (kio.KeyAlt && !kio.KeyCtrl && !kio.KeyShift)
        {
            take(ImGuiKey_UpArrow, true, OpMoveUp);
            take(ImGuiKey_DownArrow, true, OpMoveDown);
        }
        if (!listOpen)
        {
            // Tab with lines selected indents them (instead of replacing them with a tab); Shift+Tab outdents.
            const bool multi = preSel && text.find('\n', (size_t)ImMin(preA, preB)) < (size_t)ImMax(preA, preB);
            if (!kio.KeyCtrl && !kio.KeyAlt && kio.KeyShift) take(ImGuiKey_Tab, true, OpOutdent);
            if (!kio.KeyCtrl && !kio.KeyAlt && !kio.KeyShift && multi) take(ImGuiKey_Tab, true, OpIndent);
            if (kio.KeyCtrl && !kio.KeyAlt)
            {
                take(ImGuiKey_Enter, true, kio.KeyShift ? OpLineAbove : OpLineBelow);
                take(ImGuiKey_KeypadEnter, true, kio.KeyShift ? OpLineAbove : OpLineBelow);
            }
        }
    }

    // Find: Ctrl+F / Ctrl+H (replace) / Ctrl+G (go to line) open the bar above, F3 / Shift+F3 jump between
    // matches from the caret. What's selected (or the name at the caret) is what's looked for.
    int selA = -1, selB = -1; // select this in the text box this frame
    auto openFind = [&](bool replace, bool gotoLine) {
        std::string seed;
        if (preSel)
        {
            const int a = ImMin(preA, preB), b = ImMax(preA, preB);
            seed = text.substr((size_t)a, (size_t)(b - a));
            if (seed.find('\n') != std::string::npos || seed.size() > 200) seed.clear();
        }
        else if (preCur >= 0)
        {
            int a, b;
            const int at = preCur < (int)text.size() && IsWordChar(text[preCur]) ? preCur : preCur - 1;
            if (at >= 0 && WordAround(text, at, a, b)) seed = text.substr((size_t)a, (size_t)(b - a));
        }
        if (!gotoLine && !seed.empty()) fs.query = seed;
        fs.open = true;
        fs.replace = replace;
        fs.gotoLine = gotoLine;
        fs.focus = true;
        fs.backToEditor = false;
        fs.anchor = preSel ? ImMin(preA, preB) : ImMax(preCur, 0);
        fs.caret = ImMax(preCur, 0);
        fs.lastCase = !fs.matchCase; // look again from the anchor
        fs.line.clear();
        fs.status.clear();
    };
    if (wasActive)
    {
        if (kio.KeyCtrl && !kio.KeyAlt && !kio.KeyShift)
            for (auto [key, rep, go] : { std::tuple{ ImGuiKey_F, false, false }, std::tuple{ ImGuiKey_H, true, false },
                                         std::tuple{ ImGuiKey_G, false, true } })
                if (ImGui::IsKeyPressed(key, false))
                {
                    ImGui::SetKeyOwner(key, ImGuiKeyOwner_Any, ImGuiInputFlags_LockThisFrame);
                    openFind(rep, go);
                }
        if (!kio.KeyCtrl && !kio.KeyAlt && ImGui::IsKeyPressed(ImGuiKey_F3, true) && !fs.query.empty())
        {
            ImGui::SetKeyOwner(ImGuiKey_F3, ImGuiKeyOwner_Any, ImGuiInputFlags_LockThisFrame);
            const std::vector<int> all = fs.open && !fs.gotoLine ? found : FindAll(text, fs.query, fs.matchCase, fs.word);
            const int n = (int)all.size();
            if (n)
            {
                const bool back = kio.KeyShift;
                const int from = back ? (preSel ? ImMin(preA, preB) : preCur) : (preSel ? ImMax(preA, preB) : preCur);
                int k = -1;
                if (back)
                {
                    for (int i = n - 1; i >= 0 && k < 0; i--)
                        if (all[i] < from) k = i;
                    if (k < 0) k = n - 1;
                }
                else
                {
                    for (int i = 0; i < n && k < 0; i++)
                        if (all[i] >= from) k = i;
                    if (k < 0) k = 0;
                }
                selA = all[k];
                selB = selA + (int)fs.query.size();
                fs.current = k;
                fs.anchor = selA;
                fs.scrollTo = selA;
            }
        }
    }
    // Back from the bar (Esc, Go, close): the keyboard returns to the text, on the match / line.
    if (fs.backToEditor)
    {
        if (!wasActive)
        {
            if (fs.frames++ == 0)
            {
                ImGui::FocusWindow(ImGui::GetCurrentWindow());
                GImGui->NavNextActivateId = editId;
                GImGui->NavNextActivateFlags = ImGuiActivateFlags_PreferInput | ImGuiActivateFlags_TryToPreserveState;
            }
            else if (fs.frames > 10) fs.backToEditor = false;
        }
        else
        {
            selA = fs.selectA;
            selB = fs.selectB;
            fs.backToEditor = false;
        }
    }
    if (fs.scrollTo >= 0)
    {
        ScrollToPos(text, ImClamp(fs.scrollTo, 0, (int)text.size()), lh, gutterW);
        fs.scrollTo = -1;
    }
    // A right-click menu choice: get the keyboard back first, then do it like the key would.
    if (g_menuReq.id == editId && g_menuReq.act != ActNone)
    {
        if (!wasActive)
        {
            if (g_menuReq.frames++ == 0)
            {
                ImGui::FocusWindow(ImGui::GetCurrentWindow());
                GImGui->NavNextActivateId = editId;
                GImGui->NavNextActivateFlags = ImGuiActivateFlags_PreferInput | ImGuiActivateFlags_TryToPreserveState;
            }
            else if (g_menuReq.frames > 10) g_menuReq = MenuRequest{}; // it didn't come back: drop it
        }
        else
        {
            ImGuiIO& io = ImGui::GetIO();
            auto press = [&](ImGuiKey k, bool ctrl) {
                if (ctrl) io.AddKeyEvent(ImGuiMod_Ctrl, true);
                io.AddKeyEvent(k, true);
                io.AddKeyEvent(k, false);
                if (ctrl) io.AddKeyEvent(ImGuiMod_Ctrl, false);
            };
            switch (g_menuReq.act)
            {
            case ActUndo: press(ImGuiKey_Z, true); break;
            case ActRedo: press(ImGuiKey_Y, true); break;
            case ActCut: if (preSel) press(ImGuiKey_X, true); else lineOp = OpCutLine; break;
            case ActCopy: if (preSel) press(ImGuiKey_C, true); else lineOp = OpCopyLine; break;
            case ActPaste: press(ImGuiKey_V, true); break;
            case ActDelete: press(ImGuiKey_Delete, false); break;
            case ActSelectAll: press(ImGuiKey_A, true); break;
            case ActLine: lineOp = g_menuReq.lineOp; break;
            default: break;
            }
            g_menuReq = MenuRequest{};
        }
    }
    bool typedWord = false, typedDot = false;
    for (ImWchar c : ImGui::GetIO().InputQueueCharacters)
    {
        typedWord |= c < 128 && IsWordChar((char)c);
        typedDot |= c == '.' || c == '>' || c == ':'; // member / scope access (Candidates checks for -> and ::)
    }

    // Ctrl + mouse over a name that can be looked up: underline it; a click goes to its declaration (a
    // header opens through assist->openHeader, a name declared in this code moves the caret there).
    g_mouseStill = (kio.MouseDelta.x == 0.f && kio.MouseDelta.y == 0.f) ? g_mouseStill + kio.DeltaTime : 0.f;
    if (lang == 0 && assist && kio.KeyCtrl && !kio.KeyShift && !kio.KeyAlt && ImGui::IsWindowHovered(ImGuiHoveredFlags_ChildWindows))
    {
        int a, b;
        Decl d;
        if (WordAround(text, OffsetAt(text, origin, lh, kio.MousePos), a, b) && DeclarationAt(text, a, b, assist, d) &&
            ((!d.path.empty() && assist->openHeader) || d.inCode))
        {
            int row;
            float xa, xb;
            PosOf(text, a, row, xa);
            PosOf(text, b, row, xb);
            const float y = origin.y + (row + 1) * lh - 1.f;
            dl->AddLine(ImVec2(origin.x + xa, y), ImVec2(origin.x + xb, y), ImGui::GetColorU32(ImGuiCol_Text, 0.8f), 1.f);
            ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
            if (ImGui::IsMouseClicked(ImGuiMouseButton_Left))
            {
                if (!d.path.empty()) assist->openHeader(d.path, d.line);
                else
                {
                    int pos = 0;
                    for (int l = 1; l < d.line && pos < (int)text.size(); pos++)
                        if (text[pos] == '\n') l++;
                    g_goto = { editId, pos };
                }
            }
        }
    }
    const bool gotoNow = g_goto.id == editId && wasActive && !ImGui::IsMouseDown(ImGuiMouseButton_Left);
    const int gotoPos = gotoNow ? ImClamp(g_goto.pos, 0, (int)text.size()) : -1;
    if (gotoNow)
    {
        g_goto = GotoRequest{};
        int row;
        float gx;
        PosOf(text, gotoPos, row, gx);
        ImGui::SetScrollY(ImMax(0.0f, row * lh - ImGui::GetWindowHeight() * 0.35f));
    }

    // Transparent text box over the coloured text: editing happens here, the glyphs are invisible.
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleColor(ImGuiCol_FrameBg, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 0.0f);
    ImGui::SetCursorScreenPos(origin);
    // Auto-indent: Enter keeps the line's indentation (one level more after a `{` in C++), and a `}`
    // typed at the start of a line steps back a level. Also applies an accepted completion.
    struct Edit
    {
        bool enter, brace;
        int lang;
        bool accept, nav; // completion: insert the selected word / keep the caret while choosing
        int curBefore, wordStart;
        const std::string* insert;
        bool done;
        int lineOp;
        int preCur, preA, preB;
        int gotoPos; // Ctrl+click: put the caret here
        int selA, selB; // find: select this
    } ed{ ImGui::IsKeyPressed(ImGuiKey_Enter) || ImGui::IsKeyPressed(ImGuiKey_KeypadEnter), false, lang, accept, nav,
          curBefore, g_comp.wordStart, listOpen ? &g_comp.items[ImClamp(g_comp.sel, 0, (int)g_comp.items.size() - 1)].insert : nullptr,
          false, lineOp, preCur, preA, preB, gotoPos, selA, selB };
    for (ImWchar c : ImGui::GetIO().InputQueueCharacters) ed.brace |= c == '}';
    auto editCb = [](ImGuiInputTextCallbackData* d) -> int {
        Edit& in = *(Edit*)d->UserData;
        if (d->EventFlag != ImGuiInputTextFlags_CallbackAlways) return 0;
        if (in.gotoPos >= 0)
        {
            d->CursorPos = d->SelectionStart = d->SelectionEnd = ImMin(in.gotoPos, d->BufTextLen);
            in.gotoPos = -1;
            in.done = true;
            return 0;
        }
        if (in.selA >= 0)
        {
            d->SelectionStart = ImMin(in.selA, d->BufTextLen);
            d->SelectionEnd = d->CursorPos = ImClamp(in.selB, d->SelectionStart, d->BufTextLen);
            in.selA = -1;
            in.done = true;
            return 0;
        }
        if (in.lineOp != OpNone)
        {
            if (in.preCur >= 0 && in.preCur <= d->BufTextLen && in.preA <= d->BufTextLen && in.preB <= d->BufTextLen)
            {
                d->CursorPos = in.preCur;
                d->SelectionStart = in.preA;
                d->SelectionEnd = in.preB;
            }
            ApplyLineOp(d, in.lineOp);
            in.lineOp = OpNone; // once: the callback can run again this frame
            in.done = true;     // and the completion list closes
            return 0;
        }
        if (in.accept && in.insert && in.curBefore >= in.wordStart && in.wordStart >= 0)
        {
            // Enter already typed a newline at the caret: take it back, then swap the word for the choice.
            if (d->CursorPos > in.curBefore) d->DeleteChars(in.curBefore, d->CursorPos - in.curBefore);
            if (in.curBefore > in.wordStart) d->DeleteChars(in.wordStart, in.curBefore - in.wordStart);
            // A snippet: its new lines take this line's indentation, and the caret goes to its $0.
            std::string ins = *in.insert;
            int caret = (int)ins.size();
            if (ins.find('\n') != std::string::npos || ins.find("$0") != std::string::npos)
            {
                int ls = in.wordStart;
                while (ls > 0 && d->Buf[ls - 1] != '\n') ls--;
                int le = ls;
                while (le < in.wordStart && (d->Buf[le] == ' ' || d->Buf[le] == '\t')) le++;
                const std::string indent(d->Buf + ls, d->Buf + le);
                std::string withIndent;
                for (char c : ins)
                {
                    withIndent += c;
                    if (c == '\n') withIndent += indent;
                }
                ins.swap(withIndent);
                const size_t mark = ins.find("$0");
                if (mark != std::string::npos) ins.erase(mark, 2);
                caret = mark != std::string::npos ? (int)mark : (int)ins.size();
            }
            d->InsertChars(in.wordStart, ins.c_str());
            d->CursorPos = d->SelectionStart = d->SelectionEnd = in.wordStart + caret;
            in.done = true;
            return 0;
        }
        if (in.nav && in.curBefore >= 0)
        {
            // Up / Down moved through the list, not the text.
            d->CursorPos = d->SelectionStart = d->SelectionEnd = in.curBefore;
            return 0;
        }
        if (d->HasSelection()) return 0;
        const int cur = d->CursorPos;
        auto lineStart = [&](int i) { while (i > 0 && d->Buf[i - 1] != '\n') i--; return i; };
        if (in.enter && cur > 0 && d->Buf[cur - 1] == '\n')
        {
            // Copy the previous line's leading whitespace.
            const int prev = lineStart(cur - 1);
            int e = prev;
            while (e < cur - 1 && (d->Buf[e] == ' ' || d->Buf[e] == '\t')) e++;
            std::string ws(d->Buf + prev, d->Buf + e);
            int last = cur - 2; // last non-space character of that line
            while (last >= prev && (d->Buf[last] == ' ' || d->Buf[last] == '\t' || d->Buf[last] == '\r')) last--;
            if (in.lang != 1 && last >= prev && d->Buf[last] == '{') ws += ws.find('\t') != std::string::npos ? "\t" : "    ";
            if (!ws.empty()) d->InsertChars(cur, ws.c_str());
            // Enter between `{` and `}`: put the `}` on its own line at the outer indentation.
            const int at = d->CursorPos;
            if (in.lang != 1 && last >= prev && d->Buf[last] == '{' && at < d->BufTextLen && d->Buf[at] == '}')
            {
                const std::string outer = "\n" + std::string(d->Buf + prev, d->Buf + e);
                d->InsertChars(at, outer.c_str());
                d->CursorPos = at;
                d->SelectionStart = d->SelectionEnd = at;
            }
        }
        else if (in.brace && in.lang != 1 && cur > 0 && d->Buf[cur - 1] == '}')
        {
            // `}` typed after only whitespace: take one indent level off.
            const int ls = lineStart(cur - 1);
            bool onlyWs = true;
            for (int i = ls; i < cur - 1; i++) onlyWs &= d->Buf[i] == ' ' || d->Buf[i] == '\t';
            const int ws = cur - 1 - ls;
            if (onlyWs && ws > 0)
            {
                const int n = d->Buf[cur - 2] == '\t' ? 1 : ImMin(4, ws);
                d->DeleteChars(cur - 1 - n, n);
            }
        }
        return 0;
    };
    // A key the editor took: the text box mustn't act on it too (Ctrl+Enter would leave the box, Tab would
    // replace the selection with a tab). It sees the key as held rather than pressed, and not its character.
    ImGuiKeyData* hidden = takenKey != ImGuiKey_None ? ImGui::GetKeyData(takenKey) : nullptr;
    const float hiddenDur = hidden ? hidden->DownDuration : 0.f;
    if (hidden)
    {
        hidden->DownDuration = 0.0001f; // past the press, short of a repeat
        ImVector<ImWchar>& q = ImGui::GetIO().InputQueueCharacters;
        for (int i = q.Size - 1; i >= 0; i--)
            if (q[i] == '\n' || q[i] == '\r' || q[i] == '\t') q.erase(q.Data + i);
    }
    if (ImGui::InputTextMultiline("##edit", &text, ImVec2(w, h),
                                  ImGuiInputTextFlags_AllowTabInput | ImGuiInputTextFlags_CallbackAlways, editCb, &ed))
        changed = true;
    if (hidden) hidden->DownDuration = hiddenDur;
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(2);

    // Right-click menu, like other editors.
    if (ImGui::BeginPopupContextItem("##codectx"))
    {
        const ImGuiInputTextState* s = ImGui::GetInputTextState(editId);
        const bool sel = s && s->HasSelection();
        auto item = [&](const char* label, const char* keys, int act, int op = OpNone, bool enabled = true) {
            if (ImGui::MenuItem(label, keys, false, enabled))
            {
                g_menuReq = MenuRequest{};
                g_menuReq.id = editId;
                g_menuReq.act = act;
                g_menuReq.lineOp = op;
            }
        };
        item("Undo", "Ctrl+Z", ActUndo);
        item("Redo", "Ctrl+Y", ActRedo);
        ImGui::Separator();
        item(sel ? "Cut" : "Cut line", "Ctrl+X", ActCut);
        item(sel ? "Copy" : "Copy line", "Ctrl+C", ActCopy);
        const char* clip = ImGui::GetClipboardText();
        item("Paste", "Ctrl+V", ActPaste, OpNone, clip && *clip);
        item("Delete", "Del", ActDelete, OpNone, sel);
        item("Select all", "Ctrl+A", ActSelectAll);
        ImGui::Separator();
        item("Duplicate line", "Ctrl+D", ActLine, OpDuplicate);
        item("Delete line", "Ctrl+Shift+K", ActLine, OpDeleteLine);
        item("Move line up", "Alt+Up", ActLine, OpMoveUp);
        item("Move line down", "Alt+Down", ActLine, OpMoveDown);
        item("Toggle comment", "Ctrl+/", ActLine, OpComment);
        item("Indent", "Tab", ActLine, OpIndent);
        item("Outdent", "Shift+Tab", ActLine, OpOutdent);
        ImGui::Separator();
        if (ImGui::MenuItem("Find", "Ctrl+F")) openFind(false, false);
        if (ImGui::MenuItem("Replace", "Ctrl+H")) openFind(true, false);
        if (ImGui::MenuItem("Find next", "F3", false, !fs.query.empty()))
        {
            // Through the editor, like the key: once it has the keyboard back.
            fs.backToEditor = true;
            fs.frames = 0;
            const std::vector<int> all = FindAll(text, fs.query, fs.matchCase, fs.word);
            const int from = preSel ? ImMax(preA, preB) : ImMax(preCur, 0);
            int k = -1;
            for (int i = 0; i < (int)all.size() && k < 0; i++)
                if (all[i] >= from) k = i;
            if (k < 0 && !all.empty()) k = 0;
            fs.selectA = k >= 0 ? all[k] : -1;
            fs.selectB = k >= 0 ? all[k] + (int)fs.query.size() : -1;
            if (k >= 0) fs.scrollTo = all[k], fs.current = k;
        }
        if (ImGui::MenuItem("Go to line", "Ctrl+G")) openFind(false, true);
        ImGui::EndPopup();
    }

    // ImGui's double-click selects up to the next space, so `500;` or `(200)` came with their punctuation.
    // Select just the name or number under the mouse instead, like other editors.
    if (ImGui::IsItemActive() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left))
        if (ImGuiInputTextState* st = ImGui::GetInputTextState(ImGui::GetItemID()))
        {
            const ImVec2 m = ImGui::GetIO().MousePos;
            const int row = (int)((m.y - origin.y) / lh);
            int at = 0;
            for (int r = 0; r < row && at < (int)text.size(); at++)
                if (text[at] == '\n') r++;
            float x = origin.x;
            while (at < (int)text.size() && text[at] != '\n')
            {
                x += ImGui::GetFont()->CalcTextSizeA(ImGui::GetFontSize(), FLT_MAX, 0.f, text.c_str() + at, text.c_str() + at + 1).x;
                if (m.x < x) break;
                at++;
            }
            auto word = [&](int i) { return i >= 0 && i < (int)text.size() && IsWordChar(text[i]); };
            if (word(at))
            {
                int a = at, b = at;
                while (word(a - 1)) a--;
                while (word(b)) b++;
                st->Stb->select_start = a;
                st->Stb->select_end = st->Stb->cursor = b;
            }
        }

    const bool active = ImGui::GetActiveID() == editId;
    ImGuiInputTextState* st = active ? ImGui::GetInputTextState(editId) : nullptr;
    const int cur = st ? ImClamp(st->GetCursorPos(), 0, (int)text.size()) : -1;

    // Completion list: opens while a name is being typed, follows the word, closes when the caret leaves it.
    if (lang == 0 && st)
    {
        if (g_comp.id != editId) // just clicked into this editor
        {
            g_comp = Completion{};
            g_comp.id = editId;
        }
        int ws = cur;
        while (ws > 0 && IsWordChar(text[ws - 1])) ws--;
        if (ed.done) g_comp.open = false;
        else if (escPressed && g_comp.open)
        {
            g_comp.open = false;
            g_comp.dismissedAt = ws;
        }
        else if (ws != g_comp.dismissedAt && ((changed && (typedWord || typedDot)) || (g_comp.open && changed)))
        {
            if (ws != g_comp.wordStart || typedWord) g_comp.sel = 0;
            g_comp.items = Candidates(text, ws, cur, assist);
            g_comp.open = !g_comp.items.empty();
        }
        else if (g_comp.open && (ws != g_comp.wordStart || (!changed && cur != g_comp.cur))) g_comp.open = false;
        if (ws != g_comp.dismissedAt) g_comp.dismissedAt = -1;
        g_comp.wordStart = ws;
        g_comp.cur = cur;
        if (g_comp.open) g_comp.sel = ImClamp(g_comp.sel, 0, (int)g_comp.items.size() - 1);
    }
    else if (!active && g_comp.id == editId) g_comp.open = false;
    // Esc with no list open: leave the editor, keeping the text as it is.
    if (escPressed && !listOpen && active) ImGui::ClearActiveID();

    // Matching bracket next to the caret: box both.
    if (st)
    {
        int a, b;
        if (MatchBracket(text, cur, a, b))
            for (int at : { a, b })
            {
                int row;
                float x;
                PosOf(text, at, row, x);
                const float cw = ImGui::GetFont()->CalcTextSizeA(ImGui::GetFontSize(), FLT_MAX, 0.f, text.c_str() + at, text.c_str() + at + 1).x;
                const ImVec2 p0(origin.x + x - 1.f, origin.y + row * lh), p1(origin.x + x + cw + 1.f, origin.y + (row + 1) * lh);
                dl->AddRectFilled(p0, p1, IM_COL32(255, 255, 255, 22));
                dl->AddRect(p0, p1, IM_COL32(255, 255, 255, 90));
            }
    }

    // Line numbers in a gutter that stays put when scrolling sideways.
    int caretRow = -1;
    float caretX = 0.f;
    if (st) PosOf(text, cur, caretRow, caretX);
    {
        const ImVec2 wp = ImGui::GetWindowPos();
        const float gx0 = wp.x, gx1 = wp.x + ImGui::GetStyle().WindowPadding.x + gutterW - digitW;
        dl->AddRectFilled(ImVec2(gx0, wp.y), ImVec2(gx1, wp.y + ImGui::GetWindowHeight()),
                          ImGui::GetColorU32(ImGuiCol_WindowBg, 0.97f));
        const int first = ImMax(0, (int)((wp.y - origin.y) / lh));
        const int last = ImMin(lineCount - 1, (int)((wp.y + ImGui::GetWindowHeight() - origin.y) / lh) + 1);
        char num[16];
        for (int i = first; i <= last; i++)
        {
            snprintf(num, sizeof(num), "%d", i + 1);
            const float nw = ImGui::GetFont()->CalcTextSizeA(ImGui::GetFontSize(), FLT_MAX, 0.f, num).x;
            const bool here = i == caretRow || i + 1 == markLine;
            const auto diag = diagLines.find(i + 1);
            const ImU32 col = i + 1 == markLine        ? IM_COL32(235, 120, 120, 255)
                              : diag != diagLines.end() ? (diag->second ? IM_COL32(240, 110, 110, 255) : IM_COL32(230, 185, 80, 255))
                              : here           ? ImGui::GetColorU32(ImGuiCol_Text, 0.85f)
                                               : ImGui::GetColorU32(ImGuiCol_TextDisabled, 0.75f);
            dl->AddText(ImVec2(gx1 - digitW * 0.75f - nw, origin.y + i * lh), col, num);
        }
    }

    // Draw our own caret where the cursor is (the transparent text hides ImGui's).
    const ImVec2 caret(origin.x + caretX, origin.y + caretRow * lh);
    if (st && fmodf((float)ImGui::GetTime(), 1.0f) < 0.6f)
        dl->AddLine(caret, ImVec2(caret.x, caret.y + lh), ImGui::GetColorU32(ImGuiCol_Text));

    // Parameter hints: inside a call, the function's parameters above the caret, the one being typed lit.
    if (st && lang == 0 && assist && !escPressed)
    {
        int na, nb, arg;
        Decl d;
        std::string head, tail;
        std::vector<std::string> params;
        if (CallAt(text, cur, na, nb, arg) && DeclarationAt(text, na, nb, assist, d) &&
            SplitParams(d.text, text.substr(na, nb - na), head, params, tail))
        {
            int hi = params.empty() ? -1 : ImMin(arg, (int)params.size() - 1);
            if (arg >= (int)params.size() && !params.empty() && params.back().find("...") == std::string::npos) hi = -1;
            ImGui::SetNextWindowPos(ImVec2(caret.x, caret.y - 3.f), ImGuiCond_Always, ImVec2(0.f, 1.f));
            ImGui::SetNextWindowBgAlpha(0.96f);
            const ImGuiWindowFlags fl = ImGuiWindowFlags_Tooltip | ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_AlwaysAutoResize |
                                        ImGuiWindowFlags_NoInputs | ImGuiWindowFlags_NoNav | ImGuiWindowFlags_NoFocusOnAppearing |
                                        ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoDocking;
            if (ImGui::Begin("##x90paramhint", nullptr, fl))
            {
                size_t total = head.size() + tail.size();
                for (const std::string& p : params) total += p.size() + 2;
                const bool stacked = total > 110; // long lists: one parameter per line
                const ImVec4 dim = ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled);
                ImGui::TextColored(dim, "%s", head.c_str());
                for (int i = 0; i < (int)params.size(); i++)
                {
                    const bool last = i + 1 == (int)params.size();
                    const std::string piece = params[i] + (last ? "" : ",");
                    if (stacked) ImGui::Text("  ");
                    ImGui::SameLine(0.f, 0.f);
                    if (i == hi) ImGui::TextColored(kAccentHi, "%s", piece.c_str());
                    else ImGui::TextColored(dim, "%s", piece.c_str());
                    if (i == hi)
                    {
                        const ImVec2 r0 = ImGui::GetItemRectMin(), r1 = ImGui::GetItemRectMax();
                        ImGui::GetWindowDrawList()->AddLine(ImVec2(r0.x, r1.y), ImVec2(r1.x - (last ? 0.f : digitW), r1.y),
                                                            ImGui::GetColorU32(kAccentHi), 1.f);
                    }
                    if (!stacked && !last) { ImGui::SameLine(0.f, 0.f); ImGui::TextColored(dim, " "); ImGui::SameLine(0.f, 0.f); }
                }
                if (stacked && !tail.empty()) ImGui::TextColored(dim, "%s", tail.c_str());
                else if (!tail.empty()) { ImGui::SameLine(0.f, 0.f); ImGui::TextColored(dim, "%s", tail.c_str()); }
                if (!d.doc.empty())
                {
                    std::string first = d.doc.substr(0, d.doc.find('\n'));
                    if (first.size() > 140) first = first.substr(0, 137) + "...";
                    ImGui::TextDisabled("%s", first.c_str());
                }
            }
            ImGui::End();
        }
    }

    // The list itself, under the caret.
    if (st && g_comp.id == editId && g_comp.open && lang == 0)
    {
        ImGui::SetNextWindowPos(ImVec2(caret.x, caret.y + lh + 2.f));
        if (ImGui::BeginTooltip())
        {
            const int n = (int)g_comp.items.size();
            const int shown = ImMin(n, 9);
            const int firstItem = ImClamp(g_comp.sel - shown / 2, 0, n - shown);
            for (int i = firstItem; i < firstItem + shown; i++)
            {
                const Syntax::CodeWord& it = g_comp.items[i];
                if (i == g_comp.sel)
                {
                    const ImVec2 p = ImGui::GetCursorScreenPos();
                    ImGui::GetWindowDrawList()->AddRectFilled(ImVec2(p.x - 4.f, p.y), ImVec2(p.x + 4000.f, p.y + lh),
                                                              ImGui::GetColorU32(ImGuiCol_Header));
                }
                ImGui::TextColored(Syntax::WordColor(it.kind), "%s", it.text.c_str());
                if (!it.detail.empty())
                {
                    ImGui::SameLine(0.f, digitW * 2.f);
                    if (it.detail.size() > 90) ImGui::TextDisabled("%.87s...", it.detail.c_str());
                    else ImGui::TextDisabled("%s", it.detail.c_str());
                }
            }
            const std::string& from = g_comp.items[g_comp.sel].source;
            if (n > shown || !from.empty())
            {
                std::string line = n > shown ? std::to_string(n - shown) + " more" : "";
                if (!from.empty()) line += (line.empty() ? "" : "   ") + std::string("from ") + from;
                ImGui::TextDisabled("%s", line.c_str());
            }
            ImGui::TextDisabled("Tab / Enter insert   Up / Down choose   Esc close");
            if (assist && !assist->headerStatus.empty()) ImGui::TextDisabled("#includes: %s", assist->headerStatus.c_str());
            ImGui::EndTooltip();
        }
    }
    // Hover help, once the mouse rests: problems on the line, what the name under the mouse is (its
    // declaration, header and docs), else the line's own tip (e.g. what a HOOK's address disassembles to).
    else if (assist && lang == 0 && g_mouseStill > 0.3f && ImGui::IsWindowHovered(ImGuiHoveredFlags_ChildWindows) &&
             !ImGui::IsMouseDown(0))
    {
        const ImVec2 m = ImGui::GetIO().MousePos;
        const int row = (int)floorf((m.y - origin.y) / lh);
        if (m.x >= origin.x && row >= 0 && row < lineCount)
        {
            std::vector<const CodeDiag*> probs;
            for (const CodeDiag& dg : assist->diags)
                if (dg.line == row + 1) probs.push_back(&dg);
            const int off = OffsetAt(text, origin, lh, m);
            std::string line, tip;
            int col = -1;
            if (assist->hover)
            {
                size_t at = 0;
                for (int r = 0; r < row; r++) at = text.find('\n', at) + 1;
                const size_t end = text.find('\n', at);
                line = text.substr(at, end == std::string::npos ? std::string::npos : end - at);
                if (off >= (int)at && off <= (int)(at + line.size())) col = off - (int)at;
                if (col >= 0) tip = assist->hover(line, col); // e.g. over HOOK("..."): the code there, not the macro
            }
            int a, b;
            Decl d;
            const bool haveDecl = tip.empty() && WordAround(text, off, a, b) && DeclarationAt(text, a, b, assist, d);
            if (!haveDecl && tip.empty() && assist->hover) tip = assist->hover(line, -1);
            if (!probs.empty() || haveDecl || !tip.empty())
            {
                ImGui::BeginTooltip();
                ImGui::PushTextWrapPos(digitW * 90.f);
                for (const CodeDiag* p : probs)
                    ImGui::TextColored(p->error ? ImVec4(0.95f, 0.45f, 0.45f, 1.f) : ImVec4(0.92f, 0.75f, 0.35f, 1.f), "%s", p->text.c_str());
                if (!probs.empty() && (haveDecl || !tip.empty())) ImGui::Separator();
                if (haveDecl)
                {
                    ImGui::TextUnformatted(d.text.c_str());
                    if (!d.via.empty()) ImGui::TextDisabled("%s", d.via.c_str());
                    std::string where = d.where;
                    if ((!d.path.empty() && assist->openHeader) || d.inCode) where += (where.empty() ? "" : "   ") + std::string("Ctrl+click to go there");
                    if (!where.empty()) ImGui::TextDisabled("%s", where.c_str());
                    if (!d.doc.empty())
                    {
                        ImGui::Separator();
                        std::string doc = d.doc;
                        if (doc.size() > 900) doc = doc.substr(0, doc.rfind(' ', 897)) + " ...";
                        ImGui::TextUnformatted(doc.c_str());
                    }
                }
                else if (!tip.empty()) ImGui::TextUnformatted(tip.c_str());
                ImGui::PopTextWrapPos();
                ImGui::EndTooltip();
            }
        }
    }

    // The content-sized InputTextMultiline has no scroll of its own and swallows the wheel, so drive
    // this child's scroll ourselves when the pointer is over the editor.
    if (ImGui::IsWindowHovered(ImGuiHoveredFlags_ChildWindows))
    {
        float wheelY = ImGui::GetIO().MouseWheel;
        float wheelX = ImGui::GetIO().MouseWheelH;
        if (wheelY != 0.0f && ImGui::GetScrollMaxY() > 0.0f)
            ImGui::SetScrollY(ImClamp(ImGui::GetScrollY() - wheelY * lh * 3.0f, 0.0f, ImGui::GetScrollMaxY()));
        if (wheelX != 0.0f && ImGui::GetScrollMaxX() > 0.0f)
            ImGui::SetScrollX(ImClamp(ImGui::GetScrollX() - wheelX * lh * 3.0f, 0.0f, ImGui::GetScrollMaxX()));
    }

    if (mono) ImGui::PopFont();
    ImGui::EndChild();
    ImGui::PopStyleVar();
    return changed;
}
} // namespace Glass
