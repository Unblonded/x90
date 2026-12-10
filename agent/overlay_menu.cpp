// In-game Script GUI menu - see overlay_menu.h.
//
// The window is a borderless, resizable popup owned by the game's window, kept inside its client area (it
// remembers where you put it relative to the game and follows it). Being owned rather than topmost, it
// sits just above the game and under anything that covers the game, focused or not, like part of it.
// It never takes the focus. While it's open the game's window procedure is subclassed: mouse and keyboard
// input stops reaching the game, and keys / typed characters go to the menu instead. Releases still reach
// the game so nothing it saw pressed stays held. The hotkey (polled, only while the game is in front)
// shows and hides it.
#define NOMINMAX
#include <windows.h>
#include <windowsx.h>
#include <d3d11.h>
#include <dwmapi.h>
#include <shellscalingapi.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <vector>

#include "imgui.h"
#include "imgui_impl_dx11.h"
#include "imgui_impl_win32.h"

#include "code/overlay_ipc.h"
#include "code/scriptgui_draw.h"
#include "overlay_menu.h"

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "shcore.lib")

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

namespace menu
{
namespace
{
overlayipc::Block* g_block;
HMODULE g_self;
HWND (*g_gameWindow)();
HANDLE g_thread;
std::atomic<bool> g_quit{ false };
std::atomic<const void*> g_ownSwap{ nullptr };

HWND g_wnd;
ID3D11Device* g_dev;
ID3D11DeviceContext* g_ctx;
IDXGISwapChain* g_sc;
ID3D11RenderTargetView* g_rtv;
bool g_imgui = false;
UINT g_fontDpi = 0;          // the DPI the font atlas was built for
POINT g_offset{ 0, 0 };      // window's top-left relative to the game's client origin (physical pixels)
bool g_placed = false;       // g_offset holds a position (the user's or the default)
constexpr wchar_t kClass[] = L"x90_menu";

// ------------------------------------------------------------------ the game's window procedure
HWND g_hooked;                         // the game window whose procedure is ours
WNDPROC g_gameProc;                    // its own procedure
bool g_hookedUnicode = true;
std::atomic<bool> g_capture{ false };  // the menu is showing: input is the menu's
std::atomic<HWND> g_menuWnd{ nullptr };

bool IsRelease(UINT m)
{
    return m == WM_KEYUP || m == WM_SYSKEYUP || m == WM_LBUTTONUP || m == WM_RBUTTONUP || m == WM_MBUTTONUP ||
           m == WM_XBUTTONUP;
}

// Runs on the game's own thread.
LRESULT CALLBACK GameProc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    // The menu's hotkey is the menu's, open or closed (closing, the key is seen before capture ends).
    if ((m == WM_KEYDOWN || m == WM_SYSKEYDOWN) && g_block && g_block->menu && g_block->menuKey && wp == g_block->menuKey)
        return 0;
    if (g_capture.load(std::memory_order_relaxed))
    {
        const HWND menuWnd = g_menuWnd.load(std::memory_order_relaxed);
        const bool key = m >= WM_KEYFIRST && m <= WM_KEYLAST;
        const bool mouse = m >= WM_MOUSEFIRST && m <= WM_MOUSELAST;
        if (key || m == WM_MOUSEWHEEL || m == WM_MOUSEHWHEEL)
        {
            // The keyboard (and a wheel the game was sent) belong to the menu now.
            if (menuWnd)
            {
                WPARAM fw = wp;
                if (!g_hookedUnicode && (m == WM_CHAR || m == WM_SYSCHAR) && wp >= 0x80)
                {
                    const char c = (char)wp;
                    wchar_t wc = 0;
                    if (MultiByteToWideChar(CP_ACP, 0, &c, 1, &wc, 1) == 1) fw = wc;
                }
                PostMessageW(menuWnd, m, fw, lp);
            }
            if (!IsRelease(m)) return 0;
        }
        else if (mouse)
        {
            if (!IsRelease(m)) return 0;
        }
        else if (m == WM_INPUT)
            return DefWindowProcW(w, m, wp, lp); // raw input: cleaned up, not delivered
        else if (m == WM_SETCURSOR && LOWORD(lp) == HTCLIENT)
        {
            SetCursor(LoadCursor(nullptr, IDC_ARROW)); // games often hide it over their client area
            return TRUE;
        }
    }
    return g_hookedUnicode ? CallWindowProcW(g_gameProc, w, m, wp, lp) : CallWindowProcA(g_gameProc, w, m, wp, lp);
}

void HookGame(HWND game)
{
    g_hookedUnicode = IsWindowUnicode(game) != FALSE;
    const LONG_PTR prev = g_hookedUnicode ? SetWindowLongPtrW(game, GWLP_WNDPROC, (LONG_PTR)GameProc)
                                          : SetWindowLongPtrA(game, GWLP_WNDPROC, (LONG_PTR)GameProc);
    if (!prev) return;
    g_gameProc = (WNDPROC)prev;
    g_hooked = game;
}

// False if something subclassed the game on top of us: then our procedure has to stay (passing through).
bool UnhookGame()
{
    g_capture = false;
    if (!g_hooked) return true;
    bool ok = true;
    if (IsWindow(g_hooked))
    {
        const LONG_PTR cur = g_hookedUnicode ? GetWindowLongPtrW(g_hooked, GWLP_WNDPROC) : GetWindowLongPtrA(g_hooked, GWLP_WNDPROC);
        if (cur == (LONG_PTR)GameProc)
        {
            if (g_hookedUnicode) SetWindowLongPtrW(g_hooked, GWLP_WNDPROC, (LONG_PTR)g_gameProc);
            else SetWindowLongPtrA(g_hooked, GWLP_WNDPROC, (LONG_PTR)g_gameProc);
        }
        else ok = false;
    }
    if (ok) g_hooked = nullptr;
    return ok;
}

// ------------------------------------------------------------------ the scripts' shared blocks
struct Mapped
{
    uint32_t channel;
    HANDLE mapping;
    cpphookipc::Block* blk;
};
std::vector<Mapped> g_maps;

cpphookipc::Block* OpenScript(uint32_t channel)
{
    for (const Mapped& m : g_maps)
        if (m.channel == channel) return m.blk;
    wchar_t name[64];
    cpphookipc::MappingName(GetCurrentProcessId(), channel, name, 64);
    HANDLE h = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name);
    if (!h) return nullptr; // not built yet: tried again next frame
    auto* b = (cpphookipc::Block*)MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(cpphookipc::Block));
    if (!b)
    {
        CloseHandle(h);
        return nullptr;
    }
    g_maps.push_back({ channel, h, b });
    return b;
}

void CloseScripts()
{
    for (const Mapped& m : g_maps)
    {
        UnmapViewOfFile(m.blk);
        CloseHandle(m.mapping);
    }
    g_maps.clear();
}

// ------------------------------------------------------------------ Direct3D 11
void CreateTarget()
{
    ID3D11Texture2D* back = nullptr;
    if (SUCCEEDED(g_sc->GetBuffer(0, IID_PPV_ARGS(&back))) && back)
    {
        g_dev->CreateRenderTargetView(back, nullptr, &g_rtv);
        back->Release();
    }
}

void FreeTarget()
{
    if (g_rtv) g_rtv->Release();
    g_rtv = nullptr;
}

bool CreateDevice()
{
    HMODULE d3d11 = LoadLibraryW(L"d3d11.dll");
    auto create = d3d11 ? (PFN_D3D11_CREATE_DEVICE_AND_SWAP_CHAIN)GetProcAddress(d3d11, "D3D11CreateDeviceAndSwapChain")
                        : nullptr;
    if (!create) return false;
    DXGI_SWAP_CHAIN_DESC d{};
    d.BufferCount = 2;
    d.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    d.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    d.OutputWindow = g_wnd;
    d.SampleDesc.Count = 1;
    d.Windowed = TRUE;
    d.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    const D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0 };
    HRESULT hr = create(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, levels, 2, D3D11_SDK_VERSION, &d, &g_sc, &g_dev,
                        nullptr, &g_ctx);
    if (FAILED(hr))
        hr = create(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0, levels, 2, D3D11_SDK_VERSION, &d, &g_sc, &g_dev, nullptr, &g_ctx);
    if (FAILED(hr)) return false;
    g_ownSwap.store(g_sc); // before the first Present, so the frame counter never sees ours
    CreateTarget();
    return true;
}

void FreeDevice()
{
    FreeTarget();
    if (g_sc) g_sc->Release();
    if (g_ctx) g_ctx->Release();
    if (g_dev) g_dev->Release();
    g_sc = nullptr;
    g_ctx = nullptr;
    g_dev = nullptr;
    g_ownSwap.store(nullptr);
}

// ------------------------------------------------------------------ look (x90's own theme, trimmed)
void ApplyTheme(float scale)
{
    ImGuiStyle& s = ImGui::GetStyle();
    s = ImGuiStyle();
    ImGui::StyleColorsDark();
    s.WindowRounding = 0.f; // the window fills the menu; DWM rounds the corners
    s.ChildRounding = 6.f;
    s.FrameRounding = 5.f;
    s.PopupRounding = 7.f;
    s.ScrollbarRounding = 6.f;
    s.GrabRounding = 4.f;
    s.WindowPadding = ImVec2(14, 12);
    s.FramePadding = ImVec2(9, 3);
    s.ItemSpacing = ImVec2(9, 6);
    s.ItemInnerSpacing = ImVec2(7, 5);
    s.ScrollbarSize = 11.f;
    s.GrabMinSize = 11.f;
    s.WindowBorderSize = 0.f;
    s.FrameBorderSize = 1.f;
    s.PopupBorderSize = 1.f;
    s.SeparatorTextBorderSize = 1.f;
    s.WindowTitleAlign = ImVec2(0.0f, 0.5f);
    s.WindowMenuButtonPosition = ImGuiDir_None;

    auto rgb = [](int r, int g, int b, float a = 1.f) { return ImVec4(r / 255.f, g / 255.f, b / 255.f, a); };
    auto white = [](float a) { return ImVec4(1, 1, 1, a); };
    const ImVec4 accent(0.86f, 0.86f, 0.87f, 1.0f), accentHi(0.97f, 0.97f, 0.97f, 1.0f);
    ImVec4* c = s.Colors;
    c[ImGuiCol_Text] = rgb(232, 232, 232);
    c[ImGuiCol_TextDisabled] = rgb(128, 128, 132);
    c[ImGuiCol_WindowBg] = rgb(17, 17, 18);
    c[ImGuiCol_PopupBg] = rgb(22, 22, 23, 0.98f);
    c[ImGuiCol_Border] = white(0.08f);
    c[ImGuiCol_BorderShadow] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_FrameBg] = white(0.045f);
    c[ImGuiCol_FrameBgHovered] = white(0.075f);
    c[ImGuiCol_FrameBgActive] = white(0.10f);
    c[ImGuiCol_TitleBg] = rgb(24, 24, 26);
    c[ImGuiCol_TitleBgActive] = rgb(24, 24, 26);
    c[ImGuiCol_TitleBgCollapsed] = rgb(24, 24, 26);
    c[ImGuiCol_ScrollbarBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_ScrollbarGrab] = white(0.12f);
    c[ImGuiCol_ScrollbarGrabHovered] = white(0.22f);
    c[ImGuiCol_ScrollbarGrabActive] = white(0.40f);
    c[ImGuiCol_CheckMark] = accentHi;
    c[ImGuiCol_SliderGrab] = accent;
    c[ImGuiCol_SliderGrabActive] = accentHi;
    c[ImGuiCol_Button] = white(0.07f);
    c[ImGuiCol_ButtonHovered] = white(0.13f);
    c[ImGuiCol_ButtonActive] = white(0.18f);
    c[ImGuiCol_Header] = white(0.10f);
    c[ImGuiCol_HeaderHovered] = white(0.14f);
    c[ImGuiCol_HeaderActive] = white(0.18f);
    c[ImGuiCol_Separator] = white(0.09f);
    s.ScaleAllSizes(scale);
}

void BuildFonts(UINT dpi)
{
    const float scale = dpi / 96.0f;
    ImGuiIO& io = ImGui::GetIO();
    io.Fonts->Clear();
    ImFont* f = nullptr;
    if (GetFileAttributesW(L"C:\\Windows\\Fonts\\segoeui.ttf") != INVALID_FILE_ATTRIBUTES)
    {
        ImFontConfig cfg;
        cfg.OversampleH = 3;
        cfg.OversampleV = 2;
        cfg.RasterizerMultiply = 1.08f;
        f = io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\segoeui.ttf", 16.f * scale, &cfg);
    }
    if (!f)
    {
        ImFontConfig cfg;
        cfg.SizePixels = 13.f * scale;
        io.Fonts->AddFontDefault(&cfg);
    }
    ImGui_ImplDX11_InvalidateDeviceObjects(); // the next NewFrame rebuilds the atlas texture
    ApplyTheme(scale);
    g_fontDpi = dpi;
}

// ------------------------------------------------------------------ window
UINT MonitorDpi(HWND w)
{
    UINT x = 96, y = 96;
    if (FAILED(GetDpiForMonitor(MonitorFromWindow(w, MONITOR_DEFAULTTONEAREST), MDT_EFFECTIVE_DPI, &x, &y))) return 96;
    return x;
}

POINT GameOrigin(HWND game)
{
    POINT p{ 0, 0 };
    ClientToScreen(game, &p);
    return p;
}

// The game's client area on screen.
bool GameBounds(RECT& out)
{
    HWND game = g_gameWindow ? g_gameWindow() : nullptr;
    if (!game || !GetClientRect(game, &out)) return false;
    const POINT o = GameOrigin(game);
    OffsetRect(&out, o.x, o.y);
    return out.right > out.left && out.bottom > out.top;
}

// Moves rect r (keeping its size, shrunk if it can't fit) inside bounds.
void FitInside(RECT& r, const RECT& bounds)
{
    const int w = (std::min)((int)(r.right - r.left), (int)(bounds.right - bounds.left));
    const int h = (std::min)((int)(r.bottom - r.top), (int)(bounds.bottom - bounds.top));
    int x = (std::max)((int)bounds.left, (std::min)((int)r.left, (int)bounds.right - w));
    int y = (std::max)((int)bounds.top, (std::min)((int)r.top, (int)bounds.bottom - h));
    r = { x, y, x + w, y + h };
}

void DrawFrame();
bool g_inSizeDraw = false;
bool g_firstPlace = false; // Place is putting the window on the game for the first time
bool g_closedOnce = false; // the menu has been shown and hidden: its hotkey hint is no longer needed

void RememberPlacement()
{
    HWND game = g_gameWindow ? g_gameWindow() : nullptr;
    if (!game) return;
    RECT r;
    GetWindowRect(g_wnd, &r);
    const POINT o = GameOrigin(game);
    g_offset = { r.left - o.x, r.top - o.y };
    g_placed = true;
}

LRESULT CALLBACK WndProc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    if (g_imgui && ImGui_ImplWin32_WndProcHandler(w, m, wp, lp)) return 1;
    switch (m)
    {
    case WM_NCCALCSIZE:
        if (wp) return 0; // no frame: the client area is the whole window
        break;
    case WM_NCHITTEST:
    {
        POINT p{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
        ScreenToClient(w, &p);
        RECT r;
        GetClientRect(w, &r);
        const int edge = MulDiv(6, GetDpiForWindow(w), 96);
        const bool L = p.x < edge, R = p.x >= r.right - edge, T = p.y < edge, B = p.y >= r.bottom - edge;
        if (T && L) return HTTOPLEFT;
        if (T && R) return HTTOPRIGHT;
        if (B && L) return HTBOTTOMLEFT;
        if (B && R) return HTBOTTOMRIGHT;
        if (L) return HTLEFT;
        if (R) return HTRIGHT;
        if (T) return HTTOP;
        if (B) return HTBOTTOM;
        float title = 28.f * GetDpiForWindow(w) / 96.f;
        if (g_imgui && ImGui::GetCurrentContext() && ImGui::GetFontSize() > 0)
            title = ImGui::GetFontSize() + ImGui::GetStyle().FramePadding.y * 2;
        if (p.y < title) return HTCAPTION; // drag by the title bar
        return HTCLIENT;
    }
    case WM_MOUSEACTIVATE:
        return MA_NOACTIVATE; // a click doesn't take the keyboard from the game
    case WM_SIZE:
        if (g_sc && wp != SIZE_MINIMIZED && LOWORD(lp) && HIWORD(lp))
        {
            FreeTarget();
            g_sc->ResizeBuffers(0, LOWORD(lp), HIWORD(lp), DXGI_FORMAT_UNKNOWN, 0);
            CreateTarget();
            // While an edge is dragged Windows runs its own loop and the menu's loop doesn't draw: draw the
            // new size here, or the old frame is shown stretched to it.
            if (g_imgui && g_rtv && IsWindowVisible(w) && !g_inSizeDraw)
            {
                g_inSizeDraw = true;
                DrawFrame();
                g_inSizeDraw = false;
            }
        }
        return 0;
    case WM_MOVING:
    {
        // Dragged by its title: it stays inside the game.
        RECT bounds;
        if (GameBounds(bounds)) FitInside(*(RECT*)lp, bounds);
        return TRUE;
    }
    case WM_SIZING:
    {
        // An edge dragged: it stops at the game's edge.
        RECT bounds;
        if (GameBounds(bounds))
        {
            RECT& r = *(RECT*)lp;
            r.left = (std::max)(r.left, bounds.left);
            r.top = (std::max)(r.top, bounds.top);
            r.right = (std::min)(r.right, bounds.right);
            r.bottom = (std::min)(r.bottom, bounds.bottom);
        }
        return TRUE;
    }
    case WM_EXITSIZEMOVE:
        RememberPlacement();
        // Dragging the frame activated the menu despite WS_EX_NOACTIVATE: the game gets the focus back.
        if (GetForegroundWindow() == w)
            if (HWND game = g_gameWindow ? g_gameWindow() : nullptr) SetForegroundWindow(game);
        return 0;
    case WM_DPICHANGED:
    {
        // The first placement sets a size already worked out for the game's monitor: keep it, not the
        // suggestion scaled from wherever the window was created.
        if (g_firstPlace) return 0;
        const RECT* s = (const RECT*)lp;
        SetWindowPos(w, nullptr, s->left, s->top, s->right - s->left, s->bottom - s->top, SWP_NOZORDER | SWP_NOACTIVATE);
        return 0;
    }
    case WM_GETMINMAXINFO:
    {
        const int dpi = GetDpiForWindow(w);
        ((MINMAXINFO*)lp)->ptMinTrackSize = { MulDiv(220, dpi, 96), MulDiv(140, dpi, 96) };
        return 0;
    }
    case WM_CLOSE:
        return 0; // only the hotkey or x90 closes it
    }
    return DefWindowProcW(w, m, wp, lp);
}

bool CreateMenuWindow()
{
    WNDCLASSEXW wc{ sizeof(wc) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = g_self;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.lpszClassName = kClass;
    RegisterClassExW(&wc);
    // Owned by the game (set in Place once it's known), not topmost: above the game, under what covers it.
    g_wnd = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, kClass, L"x90 scripts",
                            WS_POPUP | WS_THICKFRAME, 0, 0, 360, 460, nullptr, nullptr, g_self, nullptr);
    if (!g_wnd) return false;
    g_menuWnd = g_wnd;
    const DWORD round = 2; // DWMWCP_ROUND
    DwmSetWindowAttribute(g_wnd, 33 /*DWMWA_WINDOW_CORNER_PREFERENCE*/, &round, sizeof(round));
    const BOOL dark = TRUE;
    DwmSetWindowAttribute(g_wnd, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark, sizeof(dark));
    return true;
}

bool Init()
{
    if (!CreateMenuWindow()) return false;
    if (!CreateDevice()) return false;
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.LogFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    ImGui_ImplWin32_Init(g_wnd);
    ImGui_ImplDX11_Init(g_dev, g_ctx);
    g_imgui = true;
    BuildFonts(GetDpiForWindow(g_wnd));
    return true;
}

void Shutdown()
{
    if (g_imgui)
    {
        ImGui_ImplDX11_Shutdown();
        ImGui_ImplWin32_Shutdown();
        ImGui::DestroyContext();
        g_imgui = false;
    }
    FreeDevice();
    g_menuWnd = nullptr;
    if (g_wnd) DestroyWindow(g_wnd);
    g_wnd = nullptr;
    UnregisterClassW(kClass, g_self);
    CloseScripts();
}

bool GameInFront()
{
    DWORD pid = 0;
    GetWindowThreadProcessId(GetForegroundWindow(), &pid);
    return pid == GetCurrentProcessId(); // the game, or this menu
}

void KeyName(uint32_t vk, char* out, int size)
{
    UINT sc = MapVirtualKeyW(vk, MAPVK_VK_TO_VSC);
    LONG lp = (LONG)(sc << 16);
    if ((vk >= VK_PRIOR && vk <= VK_DOWN) || vk == VK_INSERT || vk == VK_DELETE) lp |= 1 << 24; // extended keys
    if (!GetKeyNameTextA(lp, out, size)) _snprintf_s(out, size, _TRUNCATE, "key %u", vk);
}

// Puts the window where it belongs over the game (the default spot the first time).
// Kept inside the game's client area: a game smaller than the menu shrinks it.
void Place(HWND game)
{
    // Owned by the game: Windows keeps it right above the game in the z-order and hides it with it.
    if ((HWND)GetWindowLongPtrW(g_wnd, GWLP_HWNDPARENT) != game) SetWindowLongPtrW(g_wnd, GWLP_HWNDPARENT, (LONG_PTR)game);
    const POINT o = GameOrigin(game);
    RECT cur;
    GetWindowRect(g_wnd, &cur);
    RECT want = cur;
    const bool first = !g_placed;
    if (first)
    {
        const UINT dpi = MonitorDpi(game);
        g_offset = { MulDiv(24, dpi, 96), MulDiv(24, dpi, 96) };
        g_placed = true;
        want = { 0, 0, MulDiv(360, dpi, 96), MulDiv(460, dpi, 96) };
    }
    OffsetRect(&want, o.x + g_offset.x - want.left, o.y + g_offset.y - want.top);
    RECT bounds;
    if (GameBounds(bounds)) FitInside(want, bounds);
    if (!EqualRect(&want, &cur))
    {
        g_firstPlace = first;
        SetWindowPos(g_wnd, nullptr, want.left, want.top, want.right - want.left, want.bottom - want.top,
                     SWP_NOACTIVATE | SWP_NOZORDER);
        g_firstPlace = false;
    }
}

void DrawFrame()
{
    if (GetDpiForWindow(g_wnd) != g_fontDpi) BuildFonts(GetDpiForWindow(g_wnd));
    ImGui_ImplDX11_NewFrame();
    ImGui_ImplWin32_NewFrame();
    ImGui::NewFrame();

    const ImGuiIO& io = ImGui::GetIO();
    ImGui::SetNextWindowPos(ImVec2(0, 0));
    ImGui::SetNextWindowSize(io.DisplaySize);
    ImGui::Begin("x90 scripts###menu", nullptr,
                 ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoCollapse |
                     ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBringToFrontOnFocus);
    const overlayipc::Block& b = *g_block;
    const uint32_t n = b.sourceCount < overlayipc::kMaxMenuSources ? b.sourceCount : overlayipc::kMaxMenuSources;
    struct Shown { cpphookipc::Block* blk; uint32_t index; };
    std::vector<Shown> shown;
    for (uint32_t i = 0; i < n; i++)
        if (cpphookipc::Block* blk = OpenScript(b.sources[i].channel))
            if (scriptgui::WidgetCount(blk)) shown.push_back({ blk, i });
    for (size_t k = 0; k < shown.size(); k++)
    {
        if (shown.size() > 1)
        {
            if (k) ImGui::Spacing();
            char name[sizeof(b.sources[0].name) + 1];
            memcpy(name, (const void*)b.sources[shown[k].index].name, sizeof(b.sources[0].name));
            name[sizeof(b.sources[0].name)] = 0;
            ImGui::SeparatorText(name);
        }
        scriptgui::DrawWidgets(shown[k].blk, (int)(shown[k].index * cpphookipc::kMaxGui));
    }
    if (shown.empty())
    {
        ImGui::TextDisabled("No script has any controls yet.");
        ImGui::TextWrapped("Checkbox(), SliderInt(), Button() and the rest in a C++ script add them here.");
    }
    // The hotkey hint, until the menu has been opened and closed once (by then it's known).
    if (!g_closedOnce)
    {
        char key[64];
        KeyName(b.menuKey, key, sizeof(key));
        ImGui::Spacing();
        ImGui::TextDisabled("%s hides this menu", key);
    }
    ImGui::End();
    ImGui::Render();

    const float clear[4] = { 17 / 255.f, 17 / 255.f, 18 / 255.f, 1 };
    g_ctx->OMSetRenderTargets(1, &g_rtv, nullptr);
    g_ctx->ClearRenderTargetView(g_rtv, clear);
    ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
    g_sc->Present(1, 0);
    // Typing needs no focus change: the game's keys are forwarded here while the menu is open.
}

DWORD WINAPI Thread(LPVOID)
{
    SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    bool started = false, failed = false, keyWas = false, visible = false;
    while (!g_quit.load())
    {
        overlayipc::Block& b = *g_block;

        // The hotkey, only while the game (or this menu) is in front.
        const bool front = GameInFront();
        const bool down = b.menuKey && (GetAsyncKeyState((int)b.menuKey) & 0x8000) != 0;
        if (down && !keyWas && front && b.menu) b.menuOpen = b.menuOpen ? 0 : 1;
        keyWas = down;

        if (b.menu && !started && !failed)
        {
            started = Init();
            if (!started)
            {
                failed = true;
                b.menuError = 1;
                Shutdown();
            }
        }

        if (g_wnd)
        {
            MSG msg;
            // No TranslateMessage: the menu never has the keyboard, its keys come forwarded from the game
            // along with the characters the game's own loop already made of them.
            while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        }

        HWND game = g_gameWindow ? g_gameWindow() : nullptr;
        // Shown whether or not the game has the focus: being owned by it, it's covered with it.
        const bool want = started && b.menu && b.menuOpen && game && IsWindowVisible(game) && !IsIconic(game);
        // The game's window procedure: ours while the menu exists (follows the game picking a new window).
        if (started && game && game != g_hooked && UnhookGame()) HookGame(game);
        g_capture = want && g_hooked == game;
        if (!want)
        {
            // Closed with its key (not just the game minimized): the hint has done its job.
            if (visible && !b.menuOpen) g_closedOnce = true;
            if (visible) ShowWindow(g_wnd, SW_HIDE);
            visible = false;
            Sleep(30);
            continue;
        }
        Place(game);
        if (!visible)
        {
            ShowWindow(g_wnd, SW_SHOWNOACTIVATE);
            visible = true;
        }
        DrawFrame(); // Present(1) paces this to the monitor
    }
    g_capture = false;
    Shutdown();
    // Something subclassed the game on top of us: our procedure must stay, so the DLL must too.
    return UnhookGame() ? 0 : 1;
}
} // namespace

void Start(overlayipc::Block* block, HMODULE self, HWND (*gameWindow)())
{
    g_block = block;
    g_self = self;
    g_gameWindow = gameWindow;
    g_quit = false;
    g_thread = CreateThread(nullptr, 0, Thread, nullptr, 0, nullptr);
}

bool Stop()
{
    if (!g_thread) return true;
    g_quit = true;
    bool done = WaitForSingleObject(g_thread, 3000) == WAIT_OBJECT_0;
    DWORD code = 0;
    if (done && GetExitCodeThread(g_thread, &code) && code != 0) done = false; // the game's procedure is still ours
    CloseHandle(g_thread);
    g_thread = nullptr;
    if (done) Sleep(50); // a message already inside GameProc on the game's thread
    return done;
}

bool IsOwnSwapChain(const void* swapChain)
{
    return swapChain && swapChain == g_ownSwap.load(std::memory_order_relaxed);
}
} // namespace menu
