#pragma once
// What the window and its main loop (main.cpp) drive: x90 itself (App), or x90 master (MasterApp).
struct ImFont;

class AppShell
{
public:
    virtual ~AppShell() = default;
    virtual void Init(void* hwnd, ImFont* uiFont, ImFont* monoFont) = 0;
    virtual void Frame() = 0;
    virtual bool WantsQuit() const = 0;
    virtual void RequestQuit() = 0;      // closing: may ask about unsaved work first
    virtual void Background() = 0;       // between frames, at its own rate
    virtual void FlushPendingSaves() = 0; // on exit
};
