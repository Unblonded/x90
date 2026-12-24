---
category: Recipes
blurb: Complete, copyable solutions to the things people hook games for.
---

## Stop a value from changing
keywords: god mode freeze infinite health ammo skip write
summary: Skip the instruction that writes it.
see: ctx.Skip(), Only affect the player, Freeze a value by NOPing its write

### Details
Find what writes the value (*Find out what writes to this address*), hook that instruction and Skip it. Unlike freezing in the address list (which rewrites the value many times a second), the value never changes at all, not even for one frame, so nothing in the game reacts to the change.

### Example
```cpp
// sub dword ptr [rbx+0x18], eax
HOOK("game.exe+1A2B30") { ctx.Skip(); }
```

### Notes
The same instruction is usually shared by the player and every enemy (all of them take damage through it). See [[Only affect the player]].

## Only affect the player
keywords: player enemy filter compare pointer shared code entity team
summary: Tell the player apart from enemies that run the same code.
see: Stop a value from changing, Keep<T>("name")

### Details
Shared code works on whichever object is in the register. Ways to know it's the player:

```text
a pointer you already have      the pointer path from a pointer scan, compared with ctx.rbx
a field only the player has     a team id, an "is local player" bool, a controller pointer
capture at player-only code     input handling, the HUD update, the camera follow
the caller                      the return address on the stack, at the function's entry
```

### Example
```cpp
uint64_t g_player;
HOOK("game.exe+3000") { g_player = ctx.rcx; }   // only runs for the player (HUD update)

// sub dword ptr [rbx+0x18], eax  (everyone's damage)
HOOK("game.exe+1A2B30") {
    if (ctx.rbx == g_player) ctx.Skip();   // the player takes none, enemies still do
}
```

### Tip
Capture `g_player` with [[Keep<T>("name")]] so it is still known right after a rebuild, before the capturing HOOK runs again.

## One-hit kills
keywords: one hit kill instant kill enemy damage set health zero
summary: The opposite filter: everything that isn't the player dies on the first hit.
see: Only affect the player

### Example
```cpp
uint64_t g_player;
HOOK("game.exe+3000") { g_player = ctx.rcx; }

// sub dword ptr [rbx+0x18], eax
HOOK("game.exe+1A2B30") {
    if (ctx.rbx == g_player) ctx.Skip();          // god mode for us
    else ctx.rax = Mem<int>(ctx.rbx + 0x18);       // damage = their whole hp
}
```

## Multiply a value
keywords: multiply damage gold xp gain scale change amount
summary: Change the amount the game adds or subtracts.
see: ctx registers, Script GUI overview

### Details
When the amount is in a register (`add [rcx+0x10], edx`), change the register. When it is a constant in the instruction (`add [rcx+0x10], 0x19`), do the maths yourself and Skip.

### Example
```cpp
// add dword ptr [rcx+0x10], edx   (gold += edx)
HOOK("game.exe+2210") {
    static int& mult = SliderInt("Gold multiplier", 1, 100, 10);
    ctx.rdx = (uint32_t)((int)ctx.rdx * mult);
}

// add dword ptr [rcx+0x10], 0x19  (xp += 25, a constant)
HOOK("game.exe+2290") {
    Mem<int>(ctx.rcx + 0x10) += 25 * 4;
    ctx.Skip();
}
```

## Change a float
keywords: float speed gravity jump scale movss mulss timer cooldown
summary: Scale speed, gravity or timers.
see: ctx.xmm[], movss, mulss / mulsd

### Details
Hook where the float is loaded or used. If it is in memory (`[rcx+0x20]`), change it with `Mem<float>`; if it has just been loaded into an xmm register, change `ctx.xmm[n].f`. Hooking the *load* changes what this code sees without changing the stored value; writing the memory changes it for everyone.

### Example
```cpp
// mulss xmm1, dword ptr [rcx+0x20]   (velocity * move speed)
HOOK("game.exe+3C08") {
    static float& speed = SliderFloat("Speed x", 0.5f, 5.0f, 1.0f);
    // run the mulss ourselves with a scaled operand
    ctx.xmm[1].f *= Mem<float>(ctx.rcx + 0x20) * speed;
    ctx.Skip();
}
```

## Log what a function is called with
keywords: log arguments trace print calls spy who calls caller return address
summary: Print a function's arguments and caller, a few times a second.
see: ctx.Arg<T>(i), Print(format, ...)

### Details
Hook the function's first instruction. `[rsp]` there is the return address: the instruction right after the `call`, which tells you who called. Throttle the output so it stays readable.

### Example
```cpp
HOOK("game.exe+4A2C0") {
    static DWORD last;
    if (GetTickCount() - last < 250) return;
    last = GetTickCount();
    uint64_t from = Read<uint64_t>(ctx.rsp);
    Print("this=%p a1=%d a2=%.2f  called from game.exe+%llX\n",
          (void*)ctx.rcx, (int)ctx.rdx, ctx.xmm[2].f, from - Module("game.exe"));
}
```

### Notes
A plain `return;` just ends your HOOK; the game carries on normally.

## Count distinct callers
keywords: callers unique set map who calls frequency histogram
summary: Collect every place a function is called from, with counts.
see: Log what a function is called with, Threads and speed

### Example
```cpp
#include <map>
#include <mutex>
std::map<uint64_t, int> g_callers;
std::mutex g_lock;

HOOK("game.exe+4A2C0") {
    std::lock_guard<std::mutex> l(g_lock);
    g_callers[Read<uint64_t>(ctx.rsp)]++;
}

void OnRun(const char*) {            // F6 prints the table
    std::lock_guard<std::mutex> l(g_lock);
    for (auto& [ret, n] : g_callers)
        Print("%8d  game.exe+%llX\n", n, ret - Module("game.exe"));
}
```

### Notes
The lock is held for a map insert: fine for a function called hundreds of times a second, too slow for millions.

## Make a function return something
keywords: return true false bool always force result check
summary: Replace a check: always true, always false, always 0.
see: ctx.Return(), Original("address")

### Details
Hook the function's first instruction and Return. Good targets are small functions that answer a question: `HasItem`, `CanAfford`, `IsCooldownActive`, `IsCheatDetected`.

### Example
```cpp
// bool CanAfford(Player* p, int price)
HOOK("game.exe+7010") { ctx.Return(true); }
```

## Never / always jump
keywords: jump branch condition jne je force invert flags
summary: Control a conditional jump.
see: ctx.rflags, Condition codes, Invert a condition

### Details
Never jump: Skip the jump instruction. Always jump: set the flags its condition tests so it is true (see [[ctx.rflags]]).

### Example
```cpp
// je game.exe+1C40   (je jumps when ZF = 1)
HOOK("game.exe+1B9E") {
    ctx.rflags |= 0x40;      // always jump
    // ctx.Skip();           // never jump
}
```

## Toggle with a checkbox
keywords: toggle checkbox on off switch gui hotkey
summary: Switch a hook's effect on and off live, without rebuilding.
see: Checkbox / SliderInt / SliderFloat, Script GUI overview

### Example
```cpp
HOOK("game.exe+1A2B30") {                    // sub [rbx+18], eax
    static int& god = Checkbox("God mode", true);   // starts ticked
    if (god) ctx.Skip();
}
HOOK("game.exe+20F14") {                     // dec [rbx+24]
    if (Checkbox("Infinite ammo")) ctx.Skip();  // same label = same checkbox
}
```

### Notes
A control appears the first time your code calls it, so put the calls where they run early (or in a frequently hit HOOK), or declare them all in a HOOK on a per-frame function.

## Do something on the game thread from a button
keywords: button teleport spawn call function game thread request queue
summary: A GUI Button sets a request; a per-frame HOOK carries it out on the game's thread.
see: Button(label), Fn<Signature>(address)

### Example
```cpp
#include <atomic>
std::atomic<bool> g_heal;

// a function the game runs every frame for the player (this = player)
HOOK("game.exe+3000") {
    if (Button("Heal")) g_heal = true;
    if (g_heal.exchange(false))
        Fn<void(uint64_t, int)>(Module("game.exe") + 0x55F0)(ctx.rcx, 100);   // Player::Heal
}
```

## Teleport to a saved position
keywords: teleport position save load coordinates vec3 xyz
summary: Save the player's position with one button and go back with another.
see: Read<T> / Write<T>, Keep<T>("name")

### Example
```cpp
struct Vec3 { float x, y, z; };

// Player::Update(this) - this in rcx, position at +0x80
HOOK("game.exe+3000") {
    static Vec3& saved = Keep<Vec3>("saved pos");
    Text("Position");
    if (Button("Save here")) saved = Read<Vec3>(ctx.rcx + 0x80);
    if (Button("Go back")) Write<Vec3>(ctx.rcx + 0x80, saved);
    Watch("x", Mem<float>(ctx.rcx + 0x80));
    Watch("y", Mem<float>(ctx.rcx + 0x84));
    Watch("z", Mem<float>(ctx.rcx + 0x88));
}
```

### Notes
Many engines keep a second copy of the position (physics body, interpolation). If the player snaps back, find that copy and write both.

## Find a global with an AOB at startup
keywords: global variable aob rel32 rip startup cache onenable
summary: Locate a static variable by the code that uses it, once, and use it from every HOOK.
see: Rel32(address), Aob("pattern"), RIP-relative addressing

### Example
```cpp
uint64_t g_gameState;   // found once per build

static uint64_t GameState() {
    static uint64_t a = Rel32(Aob("48 8B 05 | ?? ?? ?? ?? 48 85 C0 74 ?? 8B 40 10", "game.exe"));
    return a;
}

void OnRun(const char*) {
    uint64_t gs = Read<uint64_t>(GameState());
    Print("GameState %p, level %d\n", (void*)gs, Mem<int>(gs + 0x10));
}
```

### Notes
A function-local `static` is initialised once, thread-safely, the first time it runs: a good place for one-time searches.

## Run code continuously (a background loop)
keywords: thread loop background timer continuous every second
summary: A thread of your own inside the game, started once and stopped cleanly on rebuild.
see: Globals and hot swap, Exceptions in your code

### Example
```cpp
#include <thread>
bool g_run = false;

void OnEnable() {                 // or main, or a global constructor
    g_run = true;
    std::thread([] {
        while (g_run) {
            uint64_t hp = Ptr(Module("game.exe") + 0x5F00, 0x18);
            if (hp && Mem<int>(hp) < 50) Mem<int>(hp) = 100;
            Sleep(100);
        }
    }).detach();
}
void OnDisable() { g_run = false; }
```

### Notes
A rebuild, Detach and unloading the DLL end the loop by themselves, even a plain `while (true)`; `g_run` is for switching a cheat-table script off.

Threads you start are guarded like HOOKs: a crash in one ends that thread with a message, not the game.
