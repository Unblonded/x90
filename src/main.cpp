// x90 - Dear ImGui + DirectX 11 front end.
#include "app/app.h"
#include "master/master.h"

#include "imgui.h"
#include "imgui_internal.h" // ImTextCharFromUtf8
#include "imgui_impl_dx11.h"
#include "imgui_impl_win32.h"

#include "ui/glass.h"
#include "ui/icons.h"
#include "core/paths.h"
#include "code/embedded.h"

#include <d3d11.h>
#include <dcomp.h>
#include <dwmapi.h>
#include <dxgi1_2.h>
#include <windows.h>

#pragma comment(lib, "dcomp.lib")
#pragma comment(lib, "dwmapi.lib")
#include <algorithm>
#include <memory>
#include <shellapi.h>
#include <shobjidl.h>
#include <cstring>
#include <string>
#include <vector>

static ID3D11Device* g_device = nullptr;
static ID3D11DeviceContext* g_context = nullptr;
static IDXGISwapChain1* g_swapChain = nullptr;
static std::vector<HWND> g_uncloakAfterPresent; // popped-out panels hidden until their first frame
static bool g_swapChainOccluded = false;
static UINT g_resizeWidth = 0, g_resizeHeight = 0;
static ID3D11RenderTargetView* g_rtv = nullptr;

// Glass mode: a premultiplied-alpha swap chain presented through DirectComposition,
// so the Windows 11 acrylic backdrop shows through wherever the UI is translucent.
static bool g_glass = false;
static IDCompositionDevice* g_dcomp = nullptr;
static IDCompositionTarget* g_dcompTarget = nullptr;
static IDCompositionVisual* g_dcompVisual = nullptr;

template <class T> static void SafeRelease(T*& p)
{
    if (p) { p->Release(); p = nullptr; }
}

// The system backdrop attribute needs Windows 11 22H2 (build 22621).
static bool SupportsSystemBackdrop()
{
    using RtlGetVersionFn = LONG(WINAPI*)(OSVERSIONINFOW*);
    auto rtlGetVersion = (RtlGetVersionFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
    OSVERSIONINFOW v{ sizeof(v) };
    return rtlGetVersion && rtlGetVersion(&v) == 0 && v.dwBuildNumber >= 22621;
}

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

static void CreateRenderTarget()
{
    ID3D11Texture2D* back = nullptr;
    g_swapChain->GetBuffer(0, IID_PPV_ARGS(&back));
    g_device->CreateRenderTargetView(back, nullptr, &g_rtv);
    back->Release();
}

static void CleanupRenderTarget()
{
    if (g_rtv) { g_rtv->Release(); g_rtv = nullptr; }
}

static bool CreateCompositionSwapChain(HWND hWnd, IDXGIFactory2* factory, IDXGIDevice* dxgiDevice,
                                       const DXGI_SWAP_CHAIN_DESC1& desc)
{
    DXGI_SWAP_CHAIN_DESC1 sd = desc;
    sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
    sd.AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED;
    if (FAILED(factory->CreateSwapChainForComposition(g_device, &sd, nullptr, &g_swapChain))) return false;
    if (SUCCEEDED(DCompositionCreateDevice(dxgiDevice, IID_PPV_ARGS(&g_dcomp))) &&
        SUCCEEDED(g_dcomp->CreateTargetForHwnd(hWnd, TRUE, &g_dcompTarget)) &&
        SUCCEEDED(g_dcomp->CreateVisual(&g_dcompVisual)) && SUCCEEDED(g_dcompVisual->SetContent(g_swapChain)) &&
        SUCCEEDED(g_dcompTarget->SetRoot(g_dcompVisual)) && SUCCEEDED(g_dcomp->Commit()))
        return true;
    SafeRelease(g_dcompVisual);
    SafeRelease(g_dcompTarget);
    SafeRelease(g_dcomp);
    SafeRelease(g_swapChain);
    return false;
}

static bool CreateDeviceD3D(HWND hWnd, bool wantGlass)
{
    const D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0 };
    // BGRA is required by DirectComposition. Only the UI thread touches D3D and it draws very little, so
    // skip the runtime's locking and the driver's worker-thread pool (~55 threads on NVIDIA, each with
    // its own stack and scratch memory).
    const UINT flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_SINGLETHREADED |
                       D3D11_CREATE_DEVICE_PREVENT_INTERNAL_THREADING_OPTIMIZATIONS;
    D3D_FEATURE_LEVEL got;
    HRESULT hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, flags, levels, 2, D3D11_SDK_VERSION,
                                   &g_device, &got, &g_context);
    if (FAILED(hr)) // no GPU: fall back to WARP
        hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, flags, levels, 2, D3D11_SDK_VERSION, &g_device,
                               &got, &g_context);
    if (FAILED(hr)) return false;

    IDXGIDevice* dxgiDevice = nullptr;
    IDXGIAdapter* adapter = nullptr;
    IDXGIFactory2* factory = nullptr;
    g_device->QueryInterface(IID_PPV_ARGS(&dxgiDevice));
    if (dxgiDevice) dxgiDevice->GetAdapter(&adapter);
    if (adapter) adapter->GetParent(IID_PPV_ARGS(&factory));

    RECT rc;
    GetClientRect(hWnd, &rc);
    DXGI_SWAP_CHAIN_DESC1 sd{};
    sd.Width = (UINT)std::max<LONG>(1, rc.right - rc.left);
    sd.Height = (UINT)std::max<LONG>(1, rc.bottom - rc.top);
    sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    sd.SampleDesc.Count = 1;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount = 2;
    sd.Scaling = DXGI_SCALING_STRETCH;

    g_glass = factory && wantGlass && CreateCompositionSwapChain(hWnd, factory, dxgiDevice, sd);
    if (factory && !g_glass)
    {
        sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
        sd.AlphaMode = DXGI_ALPHA_MODE_IGNORE;
        factory->CreateSwapChainForHwnd(g_device, hWnd, &sd, nullptr, nullptr, &g_swapChain);
    }
    SafeRelease(factory);
    SafeRelease(adapter);
    SafeRelease(dxgiDevice);
    if (!g_swapChain) return false;
    CreateRenderTarget();
    return true;
}

static void CleanupDeviceD3D()
{
    CleanupRenderTarget();
    SafeRelease(g_dcompVisual);
    SafeRelease(g_dcompTarget);
    SafeRelease(g_dcomp);
    SafeRelease(g_swapChain);
    SafeRelease(g_context);
    SafeRelease(g_device);
}

// Small RGBA images for the UI (process icons). Declared in ui/ui.h.
ImTextureID MakeTextureRGBA(const void* pixels, int w, int h)
{
    if (!g_device || !pixels || w <= 0 || h <= 0) return ImTextureID{};
    D3D11_TEXTURE2D_DESC td{};
    td.Width = (UINT)w;
    td.Height = (UINT)h;
    td.MipLevels = 1;
    td.ArraySize = 1;
    td.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_IMMUTABLE;
    td.BindFlags = D3D11_BIND_SHADER_RESOURCE;
    D3D11_SUBRESOURCE_DATA sd{ pixels, (UINT)w * 4, 0 };
    ID3D11Texture2D* tex = nullptr;
    if (FAILED(g_device->CreateTexture2D(&td, &sd, &tex))) return ImTextureID{};
    ID3D11ShaderResourceView* srv = nullptr;
    g_device->CreateShaderResourceView(tex, nullptr, &srv);
    tex->Release();
    return (ImTextureID)srv;
}

void FreeTexture(ImTextureID id)
{
    if (id) ((ID3D11ShaderResourceView*)id)->Release();
}

// Thickness of the invisible sizing frame; also how far a maximized window overhangs the monitor.
static int FrameThickness(HWND hWnd)
{
    UINT dpi = GetDpiForWindow(hWnd);
    return GetSystemMetricsForDpi(SM_CYFRAME, dpi) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi);
}

// Set once the UI is up; RenderFrame needs them from both the main loop and WndProc.
// ICON_NEEDLE: a syringe lying on the diagonal, needle at the bottom left, in the icon font's outline
// style. Coverage of a `size` x `size` square, supersampled 4x4, written into an alpha-8 atlas.
static bool NeedleCovers(float x, float y)
{
    // u runs along the syringe from the needle tip, v across it.
    const float k = 0.70710678f, dx = x - 0.08f, dy = y - 0.92f;
    const float u = (dx - dy) * k, v = (dx + dy) * k, av = v < 0 ? -v : v;
    const float wall = 0.085f;
    if (u < 0) return false;
    if (u <= 0.30f) return av <= 0.04f * (u < 0.06f ? u / 0.06f : 1.f);   // needle, sharpened at the tip
    if (u <= 0.37f) return av <= 0.05f + (u - 0.30f);                      // hub
    if (u <= 0.86f)                                                         // barrel: outline, part filled
    {
        if (av > 0.16f) return false;
        if (u <= 0.55f || av >= 0.16f - wall || u >= 0.86f - wall) return true;
        return u >= 0.66f && u <= 0.72f && v <= -0.02f; // a measure mark
    }
    if (u <= 0.92f) return av <= 0.24f;  // finger flange
    if (u <= 1.06f) return av <= 0.04f;  // plunger rod
    if (u <= 1.12f) return av <= 0.15f;  // plunger head
    return false;
}

static void DrawNeedleGlyph(unsigned char* dst, int pitch, int size)
{
    for (int py = 0; py < size; py++)
        for (int px = 0; px < size; px++)
        {
            int hits = 0;
            for (int sy = 0; sy < 4; sy++)
                for (int sx = 0; sx < 4; sx++)
                    hits += NeedleCovers((px + (sx + 0.5f) / 4) / size, (py + (sy + 0.5f) / 4) / size);
            dst[py * pitch + px] = (unsigned char)(hits * 255 / 16);
        }
}

static AppShell* g_app = nullptr;
// x90.exe --master [project]: x90 master, the project IDE, in its own window and process.
static bool g_master = false;
static HWND g_hwnd = nullptr;
static const float* g_clear = nullptr;
static bool g_inFrame = false;    // a frame is being built (WndProc must not start another)
static bool g_inSizeMove = false; // the user is dragging the window's edge or caption
static HICON g_bigIcon = nullptr, g_smallIcon = nullptr; // x90's icon, also on popped-out panels
constexpr UINT_PTR kSizeMoveTimer = 1;
// Idle throttle: draw every vsync for a moment after any input, otherwise at kIdleFrameMs. Freezes,
// hotkeys and graph sampling run in App::Background() at their own rate either way.
constexpr uint64_t kActiveMs = 1000, kIdleFrameMs = 50;
static uint64_t g_lastInput = 0, g_lastRender = 0;

static bool IsInputMessage(UINT m)
{
    return (m >= WM_KEYFIRST && m <= WM_KEYLAST) || (m >= WM_MOUSEFIRST && m <= WM_MOUSELAST) ||
           (m >= WM_NCMOUSEMOVE && m <= WM_NCXBUTTONDBLCLK) || m == WM_MOUSELEAVE || m == WM_NCMOUSELEAVE ||
           m == WM_SIZE || m == WM_MOVE || m == WM_ACTIVATE || m == WM_SETFOCUS || m == WM_KILLFOCUS ||
           m == WM_DPICHANGED || m == WM_DROPFILES || m == WM_SHOWWINDOW || m == WM_INPUTLANGCHANGE ||
           m == WM_IME_COMPOSITION || m == WM_SETCURSOR;
}

// One frame: apply a pending resize, build the UI, present. Called by the main loop, and from WndProc
// while Windows runs its own modal loop for a drag (sizing or moving the window), which would
// otherwise freeze the last frame until the mouse is released.
static void RenderFrame()
{
    if (!g_app || g_inFrame) return;
    g_inFrame = true;
    g_lastRender = GetTickCount64();
    ImGuiIO& io = ImGui::GetIO();
    if (g_resizeWidth != 0 && g_resizeHeight != 0)
    {
        CleanupRenderTarget();
        g_swapChain->ResizeBuffers(0, g_resizeWidth, g_resizeHeight, DXGI_FORMAT_UNKNOWN, 0);
        g_resizeWidth = g_resizeHeight = 0;
        CreateRenderTarget();
    }

    ImGui_ImplDX11_NewFrame();
    // The first NewFrame builds the font atlas and uploads it to the GPU. After that the CPU copies
    // (alpha + RGBA) and the loaded .ttf files are never needed again; the glyph tables the fonts
    // draw with stay.
    static bool atlasFreed = false;
    if (!atlasFreed)
    {
        io.Fonts->ClearTexData();
        io.Fonts->ClearInputData();
        atlasFreed = true;
    }
    ImGui_ImplWin32_NewFrame();
    Glass::SmoothWheel();
    ImGui::NewFrame();

    g_app->Frame();
    if (g_app->WantsQuit()) PostMessageW(g_hwnd, WM_CLOSE, 0, 0);

    ImGui::Render();
    g_context->OMSetRenderTargets(1, &g_rtv, nullptr);
    g_context->ClearRenderTargetView(g_rtv, g_clear);
    ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());

    if (io.ConfigFlags & ImGuiConfigFlags_ViewportsEnable)
    {
        ImGui::UpdatePlatformWindows();
        ImGui::RenderPlatformWindowsDefault();
    }

    HRESULT hr = g_swapChain->Present(1, 0); // vsync
    g_swapChainOccluded = hr == DXGI_STATUS_OCCLUDED;
    g_inFrame = false;
}

static LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    // Custom caption: the client area extends to the top edge and the UI's menu bar acts as the
    // title bar. These run before ImGui so a click on the maximize button never reaches it.
    if (IsInputMessage(msg)) g_lastInput = GetTickCount64();
    switch (msg)
    {
    case WM_NCCALCSIZE:
        if (wParam)
        {
            // Keep the default side/bottom sizing frames; drop only the caption.
            auto* p = (NCCALCSIZE_PARAMS*)lParam;
            const LONG top = p->rgrc[0].top;
            LRESULT r = DefWindowProcW(hWnd, msg, wParam, lParam);
            if (r != 0) return r;
            p->rgrc[0].top = top + (IsZoomed(hWnd) ? FrameThickness(hWnd) : 0);
            return 0;
        }
        break;
    case WM_NCHITTEST:
    {
        LRESULT hit = DefWindowProcW(hWnd, msg, wParam, lParam);
        if (hit != HTCLIENT) return hit;
        POINT pt{ (short)LOWORD(lParam), (short)HIWORD(lParam) };
        RECT wr;
        GetWindowRect(hWnd, &wr);
        if (!IsZoomed(hWnd) && pt.y < wr.top + FrameThickness(hWnd) / 2)
            return pt.x < wr.left + FrameThickness(hWnd) * 2 ? HTTOPLEFT : pt.x >= wr.right - FrameThickness(hWnd) * 2 ? HTTOPRIGHT : HTTOP;
        switch (Glass::HitTestCaption((float)pt.x, (float)pt.y))
        {
        case 1: return HTCAPTION;
        case 2: return HTMAXBUTTON; // gives the Windows 11 snap-layout flyout on hover
        }
        return HTCLIENT;
    }
    case WM_NCLBUTTONDOWN:
    case WM_NCLBUTTONDBLCLK:
        if (wParam == HTMAXBUTTON) return 0; // the UI draws the button; skip the classic press loop
        break;
    case WM_NCLBUTTONUP:
        if (wParam == HTMAXBUTTON)
        {
            ShowWindow(hWnd, IsZoomed(hWnd) ? SW_RESTORE : SW_MAXIMIZE);
            return 0;
        }
        break;
    }

    if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam)) return true;
    switch (msg)
    {
    case WM_DPICHANGED:
    {
        // Moved to a monitor with a different DPI: take the size Windows suggests for it.
        const RECT* r = (const RECT*)lParam;
        SetWindowPos(hWnd, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE);
        return 0;
    }
    case WM_SIZE:
        if (wParam == SIZE_MINIMIZED)
        {
            // Nothing is drawn while minimized: hand the idle pages back to Windows. They stay on the
            // standby list and fault back in cheaply when the window is restored.
            SetProcessWorkingSetSize(GetCurrentProcess(), (SIZE_T)-1, (SIZE_T)-1);
            return 0;
        }
        g_resizeWidth = (UINT)LOWORD(lParam);
        g_resizeHeight = (UINT)HIWORD(lParam);
        // Mid-drag (or a monitor change resizing us mid-move): draw at the new size right away.
        if (g_inSizeMove && hWnd == g_hwnd) RenderFrame();
        return 0;
    case WM_ENTERSIZEMOVE:
        // Windows' drag loop blocks the main loop. A timer keeps frames (and hotkeys, freezes and
        // graph sampling) going even while the mouse is held still.
        if (hWnd == g_hwnd)
        {
            g_inSizeMove = true;
            SetTimer(hWnd, kSizeMoveTimer, USER_TIMER_MINIMUM, nullptr);
        }
        break;
    case WM_EXITSIZEMOVE:
        if (hWnd == g_hwnd)
        {
            g_inSizeMove = false;
            KillTimer(hWnd, kSizeMoveTimer);
        }
        break;
    case WM_TIMER:
        if (wParam == kSizeMoveTimer && g_inSizeMove && g_app)
        {
            g_app->Background();
            RenderFrame();
            return 0;
        }
        break;
    case WM_SYSCOMMAND:
        if ((wParam & 0xfff0) == SC_KEYMENU) return 0; // disable ALT application menu
        break;
    case WM_CLOSE:
        // Alt+F4 / taskbar close: let the app ask about an unsaved cheat table first. It posts
        // WM_CLOSE again (with WantsQuit set) once it's OK to go.
        if (g_app && !g_app->WantsQuit())
        {
            g_app->RequestQuit();
            return 0;
        }
        break;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

// Monochrome theme: near-opaque charcoal panes, hairline borders, flat inputs, tight
// rounding and a neutral grey-to-white palette with white as the only accent.
static void ApplyTheme(float scale)
{
    ImGuiStyle& s = ImGui::GetStyle();
    ImGui::StyleColorsDark();

    // Shape
    s.WindowRounding = 8.f;
    s.ChildRounding = 6.f;
    s.FrameRounding = 5.f;
    s.PopupRounding = 7.f;
    s.ScrollbarRounding = 6.f;
    s.GrabRounding = 4.f;
    s.TabRounding = 5.f;

    // Spacing
    s.WindowPadding = ImVec2(14, 12);
    s.FramePadding = ImVec2(9, 3);   // frame height = text + 6: compact checkboxes, buttons and inputs
    s.ItemSpacing = ImVec2(9, 6);
    s.ItemInnerSpacing = ImVec2(7, 5);
    s.CellPadding = ImVec2(7, 4);
    s.IndentSpacing = 22.f;
    s.ScrollbarSize = 11.f;
    s.GrabMinSize = 11.f;

    // Borders - hairlines that catch the light like a glass edge.
    s.WindowBorderSize = 1.f;
    s.ChildBorderSize = 1.f;
    s.FrameBorderSize = 1.f;
    s.PopupBorderSize = 1.f;
    s.TabBorderSize = 0.f;
    s.TabBarBorderSize = 1.f;
    s.TabBarOverlineSize = 2.f;
    s.SeparatorTextBorderSize = 1.f;
    s.DockingSeparatorSize = 3.f; // thin gaps between docked panes

    // Alignment
    s.WindowTitleAlign = ImVec2(0.0f, 0.5f);
    s.WindowMenuButtonPosition = ImGuiDir_None;
    s.ButtonTextAlign = ImVec2(0.5f, 0.5f);

    // Palette ------------------------------------------------------------
    auto rgb = [](int r, int g, int b, float a = 1.f) {
        return ImVec4(r / 255.f, g / 255.f, b / 255.f, a);
    };
    auto white = [](float a) { return ImVec4(1, 1, 1, a); };
    auto A = [](ImVec4 col, float a) { col.w = a; return col; };
    const ImVec4 tint    = rgb(17, 17, 18);     // pane colour: neutral charcoal
    const ImVec4 text    = rgb(232, 232, 232);
    const ImVec4 textDim = rgb(128, 128, 132);
    const ImVec4 accent  = Glass::kAccent;
    const ImVec4 accentHi= Glass::kAccentHi;
    const ImVec4 deep    = Glass::kAccentDeep;

    ImVec4* c = s.Colors;
    c[ImGuiCol_Text] = text;
    c[ImGuiCol_TextDisabled] = textDim;
    c[ImGuiCol_WindowBg] = A(tint, 0.90f);
    c[ImGuiCol_ChildBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_PopupBg] = rgb(22, 22, 23, 0.97f);
    c[ImGuiCol_Border] = white(0.08f);
    c[ImGuiCol_BorderShadow] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_FrameBg] = white(0.045f);
    c[ImGuiCol_FrameBgHovered] = white(0.075f);
    c[ImGuiCol_FrameBgActive] = white(0.10f);
    c[ImGuiCol_TitleBg] = A(tint, 0.60f);
    c[ImGuiCol_TitleBgActive] = A(tint, 0.80f);
    c[ImGuiCol_TitleBgCollapsed] = A(tint, 0.35f);
    c[ImGuiCol_MenuBarBg] = A(tint, 0.85f);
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
    c[ImGuiCol_SeparatorHovered] = white(0.35f);
    c[ImGuiCol_SeparatorActive] = white(0.6f);
    c[ImGuiCol_ResizeGrip] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_ResizeGripHovered] = A(accent, 0.5f);
    c[ImGuiCol_ResizeGripActive] = A(accent, 0.8f);
    c[ImGuiCol_Tab] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_TabHovered] = white(0.10f);
    c[ImGuiCol_TabSelected] = white(0.08f);
    c[ImGuiCol_TabSelectedOverline] = accentHi;
    c[ImGuiCol_TabDimmed] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_TabDimmedSelected] = white(0.05f);
    c[ImGuiCol_TabDimmedSelectedOverline] = white(0.25f);
    c[ImGuiCol_DockingPreview] = white(0.20f);
    c[ImGuiCol_DockingEmptyBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_TableHeaderBg] = white(0.04f);
    c[ImGuiCol_TableBorderStrong] = white(0.09f);
    c[ImGuiCol_TableBorderLight] = white(0.05f);
    c[ImGuiCol_TableRowBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_TableRowBgAlt] = white(0.018f);
    c[ImGuiCol_TextLink] = accentHi;
    c[ImGuiCol_TextSelectedBg] = white(0.22f);
    c[ImGuiCol_DragDropTarget] = accentHi;
    c[ImGuiCol_PlotHistogram] = accent;
    c[ImGuiCol_PlotHistogramHovered] = accentHi;
    c[ImGuiCol_PlotLines] = accentHi;
    c[ImGuiCol_NavCursor] = accent;
    c[ImGuiCol_NavWindowingHighlight] = accentHi;
    c[ImGuiCol_NavWindowingDimBg] = rgb(0, 0, 0, 0.50f);
    c[ImGuiCol_ModalWindowDimBg] = rgb(0, 0, 0, 0.50f);

    // Tab close buttons appear on hover only; keeps the tab strips calm.
    s.TabCloseButtonMinWidthSelected = 0.f;
    s.TabCloseButtonMinWidthUnselected = 0.f;

    s.ScaleAllSizes(scale);
    s.HoverStationaryDelay = 0.25f;
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int)
{
    std::wstring masterProject;
    {
        int argc = 0;
        if (LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc))
        {
            for (int i = 1; i < argc; i++)
                if (!_wcsicmp(argv[i], L"--master")) g_master = true;
                else if (g_master && masterProject.empty()) masterProject = argv[i];
            LocalFree(argv);
        }
    }
    // Its own taskbar button, apart from x90's.
    if (g_master) SetCurrentProcessExplicitAppUserModelID(L"x90.master");
    ImGui_ImplWin32_EnableDpiAwareness();
    float dpi = ImGui_ImplWin32_GetDpiScaleForMonitor(MonitorFromPoint(POINT{ 0, 0 }, MONITOR_DEFAULTTOPRIMARY));

    // App icon from res/app.rc (resource 1), at the exact sizes the shell asks for.
    HICON bigIcon = (HICON)LoadImageW(hInstance, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXICON),
                                      GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR);
    HICON smallIcon = (HICON)LoadImageW(hInstance, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON),
                                        GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR);
    g_bigIcon = bigIcon;
    g_smallIcon = smallIcon;
    WNDCLASSEXW wc{ sizeof(wc), CS_CLASSDC, WndProc, 0, 0, hInstance, bigIcon ? bigIcon : LoadIconW(nullptr, IDI_APPLICATION),
                    LoadCursorW(nullptr, IDC_ARROW), nullptr, nullptr, L"X90Class", smallIcon };
    RegisterClassExW(&wc);
    // Fit the window inside the primary monitor's work area and center it.
    RECT work{ 0, 0, 1920, 1080 };
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int workW = work.right - work.left, workH = work.bottom - work.top;
    int winW = (int)std::min(1600 * dpi, workW * 0.92f), winH = (int)std::min(950 * dpi, workH * 0.92f);
    // Without a redirection bitmap the window's pixels come only from DirectComposition.
    const bool wantGlass = SupportsSystemBackdrop();
    HWND hwnd = CreateWindowExW(wantGlass ? WS_EX_NOREDIRECTIONBITMAP : 0, wc.lpszClassName, g_master ? L"x90 master" : L"x90",
                                WS_OVERLAPPEDWINDOW, work.left + (workW - winW) / 2, work.top + (workH - winH) / 2, winW,
                                winH, nullptr, nullptr, wc.hInstance, nullptr);

    // Dark title bar that matches the interface (Windows 10 20H1+ / 11; ignored on older builds).
    BOOL darkTitle = TRUE;
    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &darkTitle, sizeof(darkTitle));
    // Rounded window corners on Windows 11.
    DWM_WINDOW_CORNER_PREFERENCE corner = DWMWCP_ROUND;
    DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &corner, sizeof(corner));
    // Re-run WM_NCCALCSIZE so the client area takes over the caption before the swap chain is sized.
    SetWindowPos(hwnd, nullptr, 0, 0, 0, 0, SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);

    if (!CreateDeviceD3D(hwnd, wantGlass))
    {
        CleanupDeviceD3D();
        UnregisterClassW(wc.lpszClassName, wc.hInstance);
        MessageBoxW(nullptr, L"Failed to create a Direct3D 11 device.", L"x90", MB_ICONERROR);
        return 1;
    }
    if (g_glass)
    {
        // Acrylic blur of whatever is behind the window, across caption and client area.
        MARGINS margins{ -1, -1, -1, -1 };
        DwmExtendFrameIntoClientArea(hwnd, &margins);
        const DWORD kSystemBackdropType = 38, kBackdropAcrylic = 3; // DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_TRANSIENTWINDOW
        DwmSetWindowAttribute(hwnd, kSystemBackdropType, &kBackdropAcrylic, sizeof(kBackdropAcrylic));
    }
    else
    {
        COLORREF captionColor = RGB(12, 12, 13);
        DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, &captionColor, sizeof(captionColor));
        COLORREF textColor = RGB(232, 232, 232);
        DwmSetWindowAttribute(hwnd, DWMWA_TEXT_COLOR, &textColor, sizeof(textColor));
    }
    ShowWindow(hwnd, SW_SHOWDEFAULT);
    UpdateWindow(hwnd);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    // Viewports let panels be dragged out of the main window into their own OS windows.
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard | ImGuiConfigFlags_DockingEnable | ImGuiConfigFlags_ViewportsEnable;
    // Each popped-out panel gets its own taskbar button, grouped under x90's: hovering the icon shows a
    // thumbnail of every window, and clicking one brings it forward.
    io.ConfigViewportsNoTaskBarIcon = false;
    // Popped-out panels aren't owned by the main window, so either can be in front (Tools menu brings one back).
    io.ConfigViewportsNoDefaultParent = true;
    // Resize windows whose monitor DPI changes (a panel dragged to another screen keeps its physical size).
    io.ConfigFlags |= ImGuiConfigFlags_DpiEnableScaleViewports;
    // Layout and settings: %APPDATA%\x90\config.ini. Older builds called it x90cfg.ini (in that
    // folder or the working directory) or memory_browser.ini: carry the newest one over once.
    static const std::string iniPath = [] {
        const std::wstring appOld = DataDir() + L"\\x90cfg.ini";
        const wchar_t* olds[] = { appOld.c_str(), L"x90cfg.ini", L"memory_browser.ini" };
        for (const wchar_t* old : olds)
            if (GetFileAttributesW(old) != INVALID_FILE_ATTRIBUTES) return DataPathUtf8(L"config.ini", old);
        return DataPathUtf8(L"config.ini");
    }();
    static const std::string masterIni = DataPathUtf8(L"master_layout.ini");
    io.IniFilename = g_master ? masterIni.c_str() : iniPath.c_str();

    ApplyTheme(dpi);

    // Fonts: Segoe UI for the interface, Cascadia Code / Consolas for addresses and hex.
    // Oversampling keeps text crisp at fractional DPI scales.
    ImFont* uiFont = nullptr;
    ImFont* monoFont = nullptr;
    // Rasterise at the highest DPI of any monitor, so text stays sharp wherever a panel is dragged;
    // Glass::InitDpi scales it back down to the main window's size.
    float atlasDpi = dpi;
    EnumDisplayMonitors(nullptr, nullptr, [](HMONITOR m, HDC, LPRECT, LPARAM p) -> BOOL {
        float& best = *(float*)p;
        best = std::max(best, ImGui_ImplWin32_GetDpiScaleForMonitor(m));
        return TRUE;
    }, (LPARAM)&atlasDpi);
    const float uiSize = 16.f * atlasDpi, monoSize = 15.f * atlasDpi;

    ImFontConfig ui;
    ui.OversampleH = 3;
    ui.OversampleV = 2;
    ui.PixelSnapH = false;
    ui.RasterizerMultiply = 1.08f; // a touch heavier so light text reads well on dark
    if (GetFileAttributesW(L"C:\\Windows\\Fonts\\segoeui.ttf") != INVALID_FILE_ATTRIBUTES)
        uiFont = io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\segoeui.ttf", uiSize, &ui);
    if (!uiFont)
    {
        ImFontConfig cfg;
        cfg.SizePixels = 13.f * atlasDpi;
        uiFont = io.Fonts->AddFontDefault(&cfg);
    }

    // Segoe Fluent Icons (Windows 11) merged into a text font, centred on the text's x-height.
    const char* iconPath = "C:\\Windows\\Fonts\\SegoeIcons.ttf";
    const bool haveIcons = GetFileAttributesA(iconPath) != INVALID_FILE_ATTRIBUTES;
    // Only the glyphs icons.h names. The whole private-use block is ~1,400 glyphs per face, which at
    // 4K oversampling made a 4096x8192 atlas (160 MB of CPU copies) for the ~40 icons in use.
    static ImVector<ImWchar> iconRanges;
    {
        static const char* const kIcons[] = {
            ICON_SEARCH, ICON_LIST, ICON_CHIP, ICON_STAR, ICON_GRID, ICON_PUZZLE, ICON_LOG, ICON_CODE,
            ICON_CALC, ICON_DOC, ICON_HELP, ICON_LINK, ICON_SHIELD, ICON_SHIELD_FILL, ICON_FORWARD, ICON_BACK,
            ICON_UNDO, ICON_REFRESH, ICON_PLAY, ICON_PAUSE, ICON_STOP, ICON_DELETE, ICON_COPY, ICON_SAVE,
            ICON_OPEN, ICON_ADD, ICON_SETTINGS, ICON_PIN, ICON_FLASH, ICON_PULSE, ICON_WARNING, ICON_INFO,
            ICON_ERROR, ICON_CHECK, ICON_LAYERS, ICON_EYE, ICON_EDIT, ICON_WIN_MIN, ICON_WIN_MAX, ICON_WIN_RESTORE, ICON_WIN_CLOSE,
            ICON_KEYBOARD, ICON_FILTER, ICON_FINGERPRINT, ICON_POINTER, ICON_CHART, ICON_SPEED, ICON_MONITOR,
            ICON_PACKAGE, ICON_TEXT, ICON_SLIDERS, ICON_PAGE, ICON_BOOKS, ICON_BOOKMARK, ICON_CHEVRON_DOWN, ICON_BREAKPOINT,
            ICON_LOCK, ICON_ARROW_UP, ICON_ARROW_DOWN, ICON_GLOBE, ICON_FOLDER, ICON_FOLDER_OPEN,
        };
        ImFontGlyphRangesBuilder rb;
        for (const char* s : kIcons) rb.AddText(s);
        rb.BuildRanges(&iconRanges);
    }
    auto mergeIcons = [&](float size) {
        if (!haveIcons) return;
        ImFontConfig ic;
        ic.MergeMode = true;
        ic.OversampleH = 2;
        ic.GlyphMinAdvanceX = size; // fixed-width icons line up in menus and buttons
        ic.GlyphOffset = ImVec2(0, size * 0.18f);
        io.Fonts->AddFontFromFileTTF(iconPath, size * 0.92f, &ic, iconRanges.Data);
    };
    mergeIcons(uiSize);

    // Semibold for emphasis (primary buttons, brand), and a larger cut for headings.
    Glass::Fonts& gf = Glass::GetFonts();
    const char* boldPath = "C:\\Windows\\Fonts\\seguisb.ttf";
    if (GetFileAttributesA(boldPath) != INVALID_FILE_ATTRIBUTES)
    {
        gf.bold = io.Fonts->AddFontFromFileTTF(boldPath, uiSize, &ui);
        mergeIcons(uiSize);
        gf.title = io.Fonts->AddFontFromFileTTF(boldPath, uiSize * 1.3f, &ui);
        mergeIcons(uiSize * 1.3f);
    }
    if (haveIcons)
    {
        ImFontConfig big;
        big.OversampleH = 2;
        gf.iconLarge = io.Fonts->AddFontFromFileTTF(iconPath, uiSize * 2.4f, &big, iconRanges.Data);
    }

    ImFontConfig mono;
    mono.OversampleH = 3;
    mono.OversampleV = 2;
    mono.RasterizerMultiply = 1.05f;
    // Monaspace Argon (SIL OFL, res/OFL-Monaspace.txt) ships compressed inside the exe. The atlas owns
    // the unpacked copy and frees it once built (ClearInputData in RenderFrame).
    {
        std::vector<uint8_t> ttf;
        if (ResourceBytes(103 /*res/app.rc*/, ttf) && !ttf.empty())
        {
            void* copy = IM_ALLOC(ttf.size());
            memcpy(copy, ttf.data(), ttf.size());
            monoFont = io.Fonts->AddFontFromMemoryTTF(copy, (int)ttf.size(), monoSize, &mono);
        }
    }
    // Fallbacks: the Windows monospace fonts.
    const char* monoPaths[] = { "C:\\Windows\\Fonts\\CascadiaCode.ttf", "C:\\Windows\\Fonts\\CascadiaMono.ttf",
                                "C:\\Windows\\Fonts\\consola.ttf" };
    for (const char* path : monoPaths)
    {
        if (monoFont) break;
        std::wstring w(path, path + strlen(path));
        if (GetFileAttributesW(w.c_str()) != INVALID_FILE_ATTRIBUTES)
        {
            monoFont = io.Fonts->AddFontFromFileTTF(path, monoSize, &mono);
            if (monoFont) break;
        }
    }
    if (!monoFont)
    {
        ImFontConfig cfg;
        cfg.SizePixels = 13.f * atlasDpi;
        monoFont = io.Fonts->AddFontDefault(&cfg);
    }
    // Every text face carries the icons, so a menu or label drawn while the mono font is pushed
    // (address tables, disassembly) still shows them instead of '?' boxes.
    mergeIcons(monoSize);

    // Icons the icon font lacks, drawn into the atlas as custom glyphs of each face that carries icons.
    {
        std::vector<int> needles;
        auto addNeedle = [&](ImFont* f, float size) {
            if (!f) return;
            const int s = (int)(size * 0.9f + 0.5f);
            const float pad = (size - s) * 0.5f;
            needles.push_back(io.Fonts->AddCustomRectFontGlyph(f, ICON_NEEDLE_CP, s, s, size, ImVec2(pad, pad)));
        };
        addNeedle(uiFont, uiSize);
        addNeedle(gf.bold, uiSize);
        addNeedle(gf.title, uiSize * 1.3f);
        addNeedle(gf.iconLarge, uiSize * 2.4f);
        addNeedle(monoFont, monoSize);
        io.Fonts->Build();
        unsigned char* px = nullptr;
        int texW = 0, texH = 0;
        io.Fonts->GetTexDataAsAlpha8(&px, &texW, &texH);
        for (int id : needles)
            if (const ImFontAtlasCustomRect* r = io.Fonts->GetCustomRectByIndex(id); r->IsPacked())
                DrawNeedleGlyph(px + r->Y * texW + r->X, texW, r->Width);
    }

    Glass::InitDpi(dpi, atlasDpi);

    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX11_Init(g_device, g_context);

    // Panels torn out into their own windows get Windows 11 rounded corners and a soft shadow.
    static void (*createPlatformWindow)(ImGuiViewport*) = nullptr;
    ImGuiPlatformIO& pio = ImGui::GetPlatformIO();
    createPlatformWindow = pio.Platform_CreateWindow;
    pio.Platform_CreateWindow = [](ImGuiViewport* vp) {
        createPlatformWindow(vp);
        HWND h = (HWND)vp->PlatformHandleRaw;
        if (!h) return;
        BOOL dark = TRUE;
        DwmSetWindowAttribute(h, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
        DWM_WINDOW_CORNER_PREFERENCE round = DWMWCP_ROUND;
        DwmSetWindowAttribute(h, DWMWA_WINDOW_CORNER_PREFERENCE, &round, sizeof(round));
        // x90's icon on its taskbar thumbnail and in Alt+Tab (ImGui's window class has none).
        if (g_bigIcon) SendMessageW(h, WM_SETICON, ICON_BIG, (LPARAM)g_bigIcon);
        if (g_smallIcon) SendMessageW(h, WM_SETICON, ICON_SMALL, (LPARAM)g_smallIcon);
        // ImGui shows the window before its first frame is drawn, which flashed black when a panel
        // was dragged out. Keep it invisible until that frame is presented.
        BOOL cloak = TRUE;
        DwmSetWindowAttribute(h, DWMWA_CLOAK, &cloak, sizeof(cloak));
        g_uncloakAfterPresent.push_back(h);
    };
    static void (*swapBuffers)(ImGuiViewport*, void*) = nullptr;
    swapBuffers = pio.Renderer_SwapBuffers;
    pio.Renderer_SwapBuffers = [](ImGuiViewport* vp, void* arg) {
        swapBuffers(vp, arg);
        auto it = std::find(g_uncloakAfterPresent.begin(), g_uncloakAfterPresent.end(), (HWND)vp->PlatformHandleRaw);
        if (it != g_uncloakAfterPresent.end())
        {
            BOOL cloak = FALSE;
            DwmSetWindowAttribute(*it, DWMWA_CLOAK, &cloak, sizeof(cloak));
            g_uncloakAfterPresent.erase(it);
        }
    };
    // Taskbar and Alt+Tab titles: the panel's name without its icon glyph (private-use characters
    // the system font can't draw), then " - x90" so the windows read as one app.
    static void (*setWindowTitle)(ImGuiViewport*, const char*) = nullptr;
    setWindowTitle = pio.Platform_SetWindowTitle;
    pio.Platform_SetWindowTitle = [](ImGuiViewport* vp, const char* title) {
        std::string clean;
        for (const char* p = title; *p;)
        {
            unsigned int c = 0;
            const int n = ImTextCharFromUtf8(&c, p, nullptr);
            if (n <= 0) break;
            const bool icon = (c >= 0xE000 && c <= 0xF8FF) || c >= 0xF0000;
            if (!icon && !(c == ' ' && (clean.empty() || clean.back() == ' '))) clean.append(p, n);
            p += n;
        }
        while (!clean.empty() && clean.back() == ' ') clean.pop_back();
        const char* app = g_master ? "x90 master" : "x90";
        clean = clean.empty() ? std::string(app) : clean + " - " + app;
        setWindowTitle(vp, clean.c_str());
    };
    // Docking a panel back released its swap chain while the window was still on screen (black for a
    // frame before it closed): hide it first.
    static void (*destroyRendererWindow)(ImGuiViewport*) = nullptr;
    destroyRendererWindow = pio.Renderer_DestroyWindow;
    pio.Renderer_DestroyWindow = [](ImGuiViewport* vp) {
        if (vp->PlatformHandleRaw && vp != ImGui::GetMainViewport())
        {
            BOOL cloak = TRUE;
            DwmSetWindowAttribute((HWND)vp->PlatformHandleRaw, DWMWA_CLOAK, &cloak, sizeof(cloak));
            std::erase(g_uncloakAfterPresent, (HWND)vp->PlatformHandleRaw);
        }
        destroyRendererWindow(vp);
    };

    std::unique_ptr<AppShell> appPtr;
    if (g_master) appPtr = std::make_unique<MasterApp>(WideToUtf8(masterProject.c_str()));
    else appPtr = std::make_unique<App>();
    AppShell& app = *appPtr;
    app.Init(hwnd, uiFont, monoFont);
    g_app = &app;
    g_hwnd = hwnd;

    // Glass: a premultiplied, partly transparent tint over the acrylic. Otherwise opaque.
    const float glassAlpha = 0.80f;
    static const float clearGlass[4] = { 0.030f * glassAlpha, 0.030f * glassAlpha, 0.033f * glassAlpha, glassAlpha };
    static const float clearSolid[4] = { 0.030f, 0.030f, 0.033f, 1.f };
    g_clear = g_glass ? clearGlass : clearSolid;
    bool done = false;
    while (!done)
    {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0U, 0U, PM_REMOVE))
        {
            // Popped-out panels have ImGui's own window procedure: note their input here.
            if (IsInputMessage(msg.message)) g_lastInput = GetTickCount64();
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if (msg.message == WM_QUIT) done = true;
        }
        if (done) break;
        app.Background();

        if (g_swapChainOccluded && g_swapChain->Present(0, DXGI_PRESENT_TEST) == DXGI_STATUS_OCCLUDED)
        {
            Sleep(10);
            continue;
        }
        g_swapChainOccluded = false;

        // Nothing touched for a while: redraw at the idle rate, waking at once for input and every
        // 15 ms for Background() (which keeps freezes written between frames).
        const uint64_t now = GetTickCount64();
        if (now - g_lastInput >= kActiveMs && now - g_lastRender < kIdleFrameMs)
        {
            const DWORD wait = (DWORD)std::min<uint64_t>(15, kIdleFrameMs - (now - g_lastRender));
            MsgWaitForMultipleObjects(0, nullptr, FALSE, wait, QS_ALLINPUT);
            continue;
        }
        RenderFrame();
    }
    app.FlushPendingSaves(); // edits typed in the last second before closing
    g_app = nullptr;

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    CleanupDeviceD3D();
    DestroyWindow(hwnd);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
    return 0;
}
