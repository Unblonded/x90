// TestGame - a small rendered "game" (Direct3D 11) to practice with x90 where a real game would be:
// the in-game menu of script DLLs and x90's overlay draw over its frames, which the console TestTarget
// doesn't have.
//
//   WASD / arrows  move          Space  shoot (uses ammo)     R  reload
//   G              +25 gold      H      take 10 damage        Esc  quit
//
// Walk into the yellow coins for gold; the red block hurts. Every value is a plain int in the exe (static)
// or on the heap behind a static pointer, so it can be found, frozen and hooked.
#include <windows.h>
#include <d3d11.h>
#include <d3dcompiler.h>

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "d3dcompiler.lib")

// ------------------------------------------------------------------ the values to find

static volatile int32_t g_health = 100;
static volatile int32_t g_gold = 250;
static volatile int32_t g_ammo = 30;
static volatile int64_t g_score = 0;

struct Player
{
    char name[16];   // +0x00
    float x, y;      // +0x10, +0x14  position (0..1 of the arena)
    float speed;     // +0x18
    int32_t kills;   // +0x1C
};
static Player* volatile g_player = nullptr; // TestGame.exe+offset -> Player

// One function per change, never inlined: each has its own instructions to HOOK.
__declspec(noinline) void AddGold(int n) { g_gold = g_gold + n; }
__declspec(noinline) void TakeDamage(int n)
{
    g_health = g_health - n;
    if (g_health <= 0) g_health = 100; // respawn
}
__declspec(noinline) bool Shoot()
{
    if (g_ammo <= 0) return false;
    g_ammo = g_ammo - 1;
    return true;
}
__declspec(noinline) void Reload() { g_ammo = 30; }

// ------------------------------------------------------------------ drawing: coloured quads

struct Vertex { float x, y; float r, g, b, a; };
static std::vector<Vertex> g_verts;
static float g_w = 960, g_h = 600; // the window's client size, in pixels

static void Rect(float x, float y, float w, float h, uint32_t rgb, float a = 1.f)
{
    const float r = ((rgb >> 16) & 255) / 255.f, g = ((rgb >> 8) & 255) / 255.f, b = (rgb & 255) / 255.f;
    auto P = [&](float px, float py) { return Vertex{ px / g_w * 2.f - 1.f, 1.f - py / g_h * 2.f, r, g, b, a }; };
    const Vertex v0 = P(x, y), v1 = P(x + w, y), v2 = P(x, y + h), v3 = P(x + w, y + h);
    g_verts.insert(g_verts.end(), { v0, v1, v2, v2, v1, v3 });
}

// A 3x5 pixel font: digits, capitals and a few signs, each row 3 bits.
static const uint16_t* Glyph(char c)
{
    static const uint16_t digits[10][5] = {
        { 7, 5, 5, 5, 7 }, { 2, 6, 2, 2, 7 }, { 7, 1, 7, 4, 7 }, { 7, 1, 7, 1, 7 }, { 5, 5, 7, 1, 1 },
        { 7, 4, 7, 1, 7 }, { 7, 4, 7, 5, 7 }, { 7, 1, 1, 1, 1 }, { 7, 5, 7, 5, 7 }, { 7, 5, 7, 1, 7 },
    };
    static const uint16_t letters[26][5] = {
        { 2, 5, 7, 5, 5 }, { 6, 5, 6, 5, 6 }, { 7, 4, 4, 4, 7 }, { 6, 5, 5, 5, 6 }, { 7, 4, 6, 4, 7 }, { 7, 4, 6, 4, 4 },
        { 7, 4, 5, 5, 7 }, { 5, 5, 7, 5, 5 }, { 7, 2, 2, 2, 7 }, { 1, 1, 1, 5, 7 }, { 5, 5, 6, 5, 5 }, { 4, 4, 4, 4, 7 },
        { 5, 7, 7, 5, 5 }, { 6, 5, 5, 5, 5 }, { 7, 5, 5, 5, 7 }, { 7, 5, 7, 4, 4 }, { 7, 5, 5, 7, 1 }, { 6, 5, 6, 5, 5 },
        { 7, 4, 7, 1, 7 }, { 7, 2, 2, 2, 2 }, { 5, 5, 5, 5, 7 }, { 5, 5, 5, 5, 2 }, { 5, 5, 7, 7, 5 }, { 5, 5, 2, 5, 5 },
        { 5, 5, 2, 2, 2 }, { 7, 1, 2, 4, 7 },
    };
    static const uint16_t colon[5] = { 0, 2, 0, 2, 0 }, plus[5] = { 0, 2, 7, 2, 0 }, minus[5] = { 0, 0, 7, 0, 0 },
                          slash[5] = { 1, 1, 2, 4, 4 }, dot[5] = { 0, 0, 0, 0, 2 };
    if (c >= '0' && c <= '9') return digits[c - '0'];
    if (c >= 'a' && c <= 'z') c = (char)(c - 32);
    if (c >= 'A' && c <= 'Z') return letters[c - 'A'];
    switch (c)
    {
    case ':': return colon;
    case '+': return plus;
    case '-': return minus;
    case '/': return slash;
    case '.': return dot;
    default: return nullptr;
    }
}

static void Text(float x, float y, float px, uint32_t rgb, const char* s)
{
    for (; *s; s++, x += px * 4)
        if (const uint16_t* g = Glyph(*s))
            for (int row = 0; row < 5; row++)
                for (int col = 0; col < 3; col++)
                    if (g[row] & (4 >> col)) Rect(x + col * px, y + row * px, px, px, rgb);
}

// ------------------------------------------------------------------ the game

struct Coin { float x, y; bool live; };
static Coin g_coins[6];
static float g_enemyX = 0.7f, g_enemyY = 0.3f, g_enemyDX = 0.31f, g_enemyDY = 0.23f;
static float g_hurtCooldown = 0, g_flash = 0;
struct Shot { float x, y, dx, dy; };
static std::vector<Shot> g_shots;
static float g_lastDX = 1, g_lastDY = 0;

static float Rand01() { return (float)(rand() % 1000) / 1000.f; }

static void Update(float dt)
{
    Player& p = *g_player;
    float dx = 0, dy = 0;
    auto down = [](int vk) { return (GetAsyncKeyState(vk) & 0x8000) != 0; };
    if (GetForegroundWindow() && GetWindowThreadProcessId(GetForegroundWindow(), nullptr) == GetCurrentThreadId())
    {
        if (down('A') || down(VK_LEFT)) dx -= 1;
        if (down('D') || down(VK_RIGHT)) dx += 1;
        if (down('W') || down(VK_UP)) dy -= 1;
        if (down('S') || down(VK_DOWN)) dy += 1;
    }
    if (dx || dy)
    {
        const float len = std::sqrt(dx * dx + dy * dy);
        g_lastDX = dx / len;
        g_lastDY = dy / len;
        p.x = std::fmin(0.97f, std::fmax(0.03f, p.x + dx / len * p.speed * dt));
        p.y = std::fmin(0.95f, std::fmax(0.05f, p.y + dy / len * p.speed * dt));
    }
    for (Coin& c : g_coins)
    {
        if (c.live && std::fabs(c.x - p.x) < 0.04f && std::fabs(c.y - p.y) < 0.06f)
        {
            c.live = false;
            AddGold(25);
            g_score = g_score + 10;
        }
        if (!c.live && Rand01() < dt * 0.4f) c = { 0.05f + Rand01() * 0.9f, 0.08f + Rand01() * 0.84f, true };
    }
    g_enemyX += g_enemyDX * dt;
    g_enemyY += g_enemyDY * dt;
    if (g_enemyX < 0.03f || g_enemyX > 0.97f) g_enemyDX = -g_enemyDX;
    if (g_enemyY < 0.05f || g_enemyY > 0.95f) g_enemyDY = -g_enemyDY;
    g_hurtCooldown -= dt;
    g_flash -= dt;
    if (g_hurtCooldown <= 0 && std::fabs(g_enemyX - p.x) < 0.05f && std::fabs(g_enemyY - p.y) < 0.075f)
    {
        TakeDamage(10);
        g_hurtCooldown = 0.8f;
        g_flash = 0.15f;
    }
    for (size_t i = 0; i < g_shots.size();)
    {
        Shot& s = g_shots[i];
        s.x += s.dx * dt;
        s.y += s.dy * dt;
        if (std::fabs(s.x - g_enemyX) < 0.035f && std::fabs(s.y - g_enemyY) < 0.05f)
        {
            p.kills++;
            g_score = g_score + 100;
            g_enemyX = Rand01() < 0.5f ? 0.1f : 0.9f;
            g_enemyY = 0.1f + Rand01() * 0.8f;
            g_shots.erase(g_shots.begin() + i);
            continue;
        }
        if (s.x < 0 || s.x > 1 || s.y < 0 || s.y > 1) { g_shots.erase(g_shots.begin() + i); continue; }
        i++;
    }
}

static void Draw()
{
    g_verts.clear();
    // Sizes scale with the window (and so with the monitor's DPI).
    const float k = std::fmin(g_w / 960.f, g_h / 600.f);
    // The arena between the status line and the key help.
    const float top = 56 * k, ax = 16 * k, aw = g_w - 32 * k, ah = g_h - top - 40 * k;
    Rect(ax, top, aw, ah, 0x1A2030);
    for (int i = 1; i < 12; i++) Rect(ax + aw * i / 12.f, top, 1, ah, 0x232B3E);
    for (int i = 1; i < 8; i++) Rect(ax, top + ah * i / 8.f, aw, 1, 0x232B3E);
    auto at = [&](float fx, float fy, float w, float h, uint32_t c) { Rect(ax + fx * aw - w / 2, top + fy * ah - h / 2, w, h, c); };
    const float u = std::fmin(aw, ah) / 30.f; // one "unit" of size
    for (const Coin& c : g_coins)
        if (c.live) at(c.x, c.y, u * 0.9f, u * 0.9f, 0xF2C230);
    for (const Shot& s : g_shots) at(s.x, s.y, u * 0.35f, u * 0.35f, 0xE8F0FF);
    at(g_enemyX, g_enemyY, u * 1.6f, u * 1.6f, 0xD8443A);
    const Player& p = *g_player;
    at(p.x, p.y, u * 1.5f, u * 1.5f, g_flash > 0 ? 0xFFFFFF : 0x4FB3FF);
    at(p.x + g_lastDX * u * 0.5f / aw, p.y + g_lastDY * u * 0.5f / ah, u * 0.5f, u * 0.5f, 0x0B2A44); // facing

    // Status line: bars and numbers.
    char buf[64];
    const float px = 3 * k;
    Rect(16 * k, 14 * k, 160 * k, 26 * k, 0x2A1214);
    Rect(16 * k, 14 * k, 160 * k * std::fmax(0.f, std::fmin(1.f, g_health / 100.f)), 26 * k, 0xC8382E);
    snprintf(buf, sizeof(buf), "HP %d", (int)g_health);
    Text(24 * k, 20 * k, px, 0xFFFFFF, buf);
    snprintf(buf, sizeof(buf), "GOLD %d", (int)g_gold);
    Text(200 * k, 20 * k, px, 0xF2C230, buf);
    snprintf(buf, sizeof(buf), "AMMO %d/30", (int)g_ammo);
    Text(380 * k, 20 * k, px, g_ammo ? 0xE8F0FF : 0xD8443A, buf);
    snprintf(buf, sizeof(buf), "SCORE %lld", (long long)g_score);
    Text(580 * k, 20 * k, px, 0x9BE38F, buf);
    Text(16 * k, g_h - 26 * k, 2 * k, 0x7A869C, "WASD MOVE   SPACE SHOOT   R RELOAD   G +25 GOLD   H TAKE DAMAGE   ESC QUIT");
}

// ------------------------------------------------------------------ window + Direct3D 11

static ID3D11Device* g_dev;
static ID3D11DeviceContext* g_ctx;
static IDXGISwapChain* g_swap;
static ID3D11RenderTargetView* g_rtv;

static void MakeTarget()
{
    ID3D11Texture2D* back = nullptr;
    g_swap->GetBuffer(0, __uuidof(ID3D11Texture2D), (void**)&back);
    g_dev->CreateRenderTargetView(back, nullptr, &g_rtv);
    back->Release();
}

static LRESULT CALLBACK WndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg)
    {
    case WM_SIZE:
        if (g_swap && wp != SIZE_MINIMIZED)
        {
            if (g_rtv) { g_rtv->Release(); g_rtv = nullptr; }
            g_swap->ResizeBuffers(0, LOWORD(lp), HIWORD(lp), DXGI_FORMAT_UNKNOWN, 0);
            g_w = (float)LOWORD(lp);
            g_h = (float)HIWORD(lp);
            MakeTarget();
        }
        return 0;
    case WM_KEYDOWN:
        if (lp & (1 << 30)) return 0; // held: once per press
        switch (wp)
        {
        case VK_ESCAPE: DestroyWindow(h); break;
        case 'G': AddGold(25); break;
        case 'H': TakeDamage(10); g_flash = 0.15f; break;
        case 'R': Reload(); break;
        case VK_SPACE:
            if (Shoot()) g_shots.push_back({ g_player->x, g_player->y, g_lastDX * 1.2f, g_lastDY * 1.2f });
            break;
        }
        return 0;
    case WM_SYSCOMMAND:
        if ((wp & 0xFFF0) == SC_KEYMENU) return 0; // Alt alone doesn't open the window menu (and eat the next key)
        break;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static const char kShader[] = R"(
struct V { float2 pos : POSITION; float4 col : COLOR; };
struct P { float4 pos : SV_POSITION; float4 col : COLOR; };
P vs(V v) { P p; p.pos = float4(v.pos, 0, 1); p.col = v.col; return p; }
float4 ps(P p) : SV_TARGET { return p.col; }
)";

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int show)
{
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    g_player = new Player{};
    strcpy_s(g_player->name, "Hero");
    g_player->x = 0.3f;
    g_player->y = 0.5f;
    g_player->speed = 0.45f;
    srand(GetTickCount());
    for (Coin& c : g_coins) c = { 0.05f + Rand01() * 0.9f, 0.08f + Rand01() * 0.84f, true };

    WNDCLASSEXW wc{ sizeof(wc) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.lpszClassName = L"x90TestGame";
    RegisterClassExW(&wc);
    const UINT dpi = GetDpiForSystem();
    RECT r{ 0, 0, MulDiv(960, dpi, 96), MulDiv(600, dpi, 96) };
    AdjustWindowRectExForDpi(&r, WS_OVERLAPPEDWINDOW, FALSE, 0, dpi);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"TestGame (x90 practice, Direct3D 11)", WS_OVERLAPPEDWINDOW, CW_USEDEFAULT,
                                CW_USEDEFAULT, r.right - r.left, r.bottom - r.top, nullptr, nullptr, inst, nullptr);

    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hwnd;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    if (FAILED(D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, nullptr, 0, D3D11_SDK_VERSION, &sd, &g_swap, &g_dev,
                                             nullptr, &g_ctx)) &&
        FAILED(D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0, nullptr, 0, D3D11_SDK_VERSION, &sd, &g_swap, &g_dev,
                                             nullptr, &g_ctx)))
    {
        MessageBoxW(nullptr, L"Couldn't start Direct3D 11.", L"TestGame", MB_ICONERROR);
        return 1;
    }
    MakeTarget();
    RECT cr;
    GetClientRect(hwnd, &cr);
    g_w = (float)cr.right;
    g_h = (float)cr.bottom;

    ID3DBlob *vsb = nullptr, *psb = nullptr;
    D3DCompile(kShader, sizeof(kShader) - 1, nullptr, nullptr, nullptr, "vs", "vs_4_0", 0, 0, &vsb, nullptr);
    D3DCompile(kShader, sizeof(kShader) - 1, nullptr, nullptr, nullptr, "ps", "ps_4_0", 0, 0, &psb, nullptr);
    ID3D11VertexShader* vs = nullptr;
    ID3D11PixelShader* ps = nullptr;
    ID3D11InputLayout* layout = nullptr;
    g_dev->CreateVertexShader(vsb->GetBufferPointer(), vsb->GetBufferSize(), nullptr, &vs);
    g_dev->CreatePixelShader(psb->GetBufferPointer(), psb->GetBufferSize(), nullptr, &ps);
    const D3D11_INPUT_ELEMENT_DESC el[] = {
        { "POSITION", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0, D3D11_INPUT_PER_VERTEX_DATA, 0 },
        { "COLOR", 0, DXGI_FORMAT_R32G32B32A32_FLOAT, 0, 8, D3D11_INPUT_PER_VERTEX_DATA, 0 },
    };
    g_dev->CreateInputLayout(el, 2, vsb->GetBufferPointer(), vsb->GetBufferSize(), &layout);
    UINT vbCap = 0;
    ID3D11Buffer* vb = nullptr;

    ShowWindow(hwnd, show);
    LARGE_INTEGER freq, last, now;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&last);
    double titleAt = 0, clock = 0;
    for (;;)
    {
        MSG m;
        while (PeekMessageW(&m, nullptr, 0, 0, PM_REMOVE))
        {
            if (m.message == WM_QUIT) return 0;
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        QueryPerformanceCounter(&now);
        const float dt = (float)std::fmin(0.05, (double)(now.QuadPart - last.QuadPart) / freq.QuadPart);
        last = now;
        clock += dt;
        Update(dt);
        Draw();
        if (clock - titleAt > 0.25)
        {
            titleAt = clock;
            wchar_t t[160];
            swprintf_s(t, L"TestGame (x90 practice)  -  HP %d   Gold %d   Ammo %d   Score %lld   (PID %lu)", (int)g_health, (int)g_gold,
                       (int)g_ammo, (long long)g_score, GetCurrentProcessId());
            SetWindowTextW(hwnd, t);
        }

        if (!g_rtv) { Sleep(10); continue; }
        if (g_verts.size() > vbCap)
        {
            if (vb) vb->Release();
            vbCap = (UINT)g_verts.size() * 2;
            D3D11_BUFFER_DESC bd{ vbCap * (UINT)sizeof(Vertex), D3D11_USAGE_DYNAMIC, D3D11_BIND_VERTEX_BUFFER, D3D11_CPU_ACCESS_WRITE };
            g_dev->CreateBuffer(&bd, nullptr, &vb);
        }
        D3D11_MAPPED_SUBRESOURCE map;
        if (vb && SUCCEEDED(g_ctx->Map(vb, 0, D3D11_MAP_WRITE_DISCARD, 0, &map)))
        {
            memcpy(map.pData, g_verts.data(), g_verts.size() * sizeof(Vertex));
            g_ctx->Unmap(vb, 0);
        }
        const float bg[4] = { 0.07f, 0.08f, 0.11f, 1 };
        g_ctx->OMSetRenderTargets(1, &g_rtv, nullptr);
        g_ctx->ClearRenderTargetView(g_rtv, bg);
        D3D11_VIEWPORT vp{ 0, 0, g_w, g_h, 0, 1 };
        g_ctx->RSSetViewports(1, &vp);
        const UINT stride = sizeof(Vertex), offset = 0;
        g_ctx->IASetVertexBuffers(0, 1, &vb, &stride, &offset);
        g_ctx->IASetInputLayout(layout);
        g_ctx->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        g_ctx->VSSetShader(vs, nullptr, 0);
        g_ctx->PSSetShader(ps, nullptr, 0);
        g_ctx->Draw((UINT)g_verts.size(), 0);
        g_swap->Present(1, 0);
    }
}
