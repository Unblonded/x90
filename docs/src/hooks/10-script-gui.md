---
category: Script GUI
blurb: Checkboxes, sliders, buttons and more, declared from your C++ and shown in x90 and in an in-game menu.
---

## Script GUI overview
keywords: gui controls widgets imgui menu overlay in game window checkbox slider
summary: Declare controls in C++; x90 draws them, in its Script GUI window and optionally over the game.
see: Checkbox / SliderInt / SliderFloat, Button(label), Toggle with a checkbox

### Details
Every Script GUI function **declares a control by its label and returns its current value**. The first call with a label creates the control; every later call with the same label returns the same control. So the natural way to use them is right where the value is needed:

```cpp
HOOK("game.exe+1A2B30") {
    if (Checkbox("God mode")) ctx.Skip();
}
```

The controls appear in x90's **Script GUI** window (*Tools > Script GUI*), grouped by script when several scripts have controls. *Show in the game* loads a small overlay DLL that draws the same controls in a menu over the game (Direct3D 11 games), toggled by a key you choose (Insert by default; Home, End, F1-F12, Pause and others are offered). Both views edit the same values.

How it works: each control is a slot in the shared memory block between x90 and your DLL. x90 renders a Dear ImGui widget for each slot and writes your edits straight into it; your code reads the slot.

Lifetime of a control:

```text
created        the first time your code calls it with that label (and the call actually runs)
order          the order they were first created
value          the initial value goes in once per game run; after that it is the user's
rebuild (F5)   controls and their values stay; your new code finds them by label
removed code   the control stays until the game restarts (it just stops doing anything)
limit          192 controls per script; labels up to 47 characters
```

If all 192 are in use, a new control isn't added (its function returns a default value) and the output says so once.

### Example
```cpp
HOOK("game.exe+3000") {                      // Player::Update, every frame
    Header("Player");
    static int&   god   = Checkbox("God mode");
    static float& speed = SliderFloat("Speed", 0.5f, 5.0f, 1.0f);
    static int&   gold  = InputInt("Gold to add", 1000);
    if (Button("Add gold")) Mem<int>(ctx.rcx + 0x40) += gold;
    Separator();
    Mem<float>(ctx.rcx + 0x20) = 7.0f * speed;
}
```

### Tip
Two controls with the same visible text need different labels: ImGui hides everything after `##`, so `"Enabled##ammo"` and `"Enabled##hp"` both show as *Enabled*.

### Notes
A control only exists once the line that declares it has run. Controls declared in a HOOK appear when the game first reaches it; declare them in `SetUpMenu` (or `OnEnable` / `OnRun`) if they should show up straight away.

## Controls tied to variables (SetUpMenu)
keywords: setupmenu bind bound variable pointer bool imgui style checkbox &x menu setup
summary: Checkbox("God mode", &god) ties a control to your own variable, ImGui style; SetUpMenu runs once at load.
see: Script GUI overview, Checkbox / SliderInt / SliderFloat

### Details
Like Dear ImGui, each control also takes a pointer to a variable of yours. The control and the variable then stay the same both ways: ticking the box sets the variable, and setting the variable in code ticks the box (x90 copies changes every few milliseconds).

```text
Checkbox(label, &b)                 bool or int
SliderInt(label, &i, min, max)      int
SliderFloat(label, &f, min, max)    float
InputInt(label, &i)                 int
InputFloat(label, &f)               float
Combo(label, &i, "A\0B\0C\0")       int: the chosen item's index
```

The variable's own value is the control's starting value. After a rebuild (F5) the variable takes the user's last choice again. The variable has to outlive the call: a global or a `static`, never a local. Each returns the current value.

Write `void SetUpMenu()` and x90 calls it once when the script loads, before `OnEnable`, so the menu is there from the start. It is optional, like `OnEnable`.

### Example
```cpp
#include "memhook.h"
using namespace memhook;

bool doubleGold = false;
int  bonus = 0;

void SetUpMenu()
{
    Header("Gold");
    Checkbox("Double gold", &doubleGold);
    SliderInt("Bonus", &bonus, 0, 500);
}

HOOK("TestGame.exe+35E6")   // add eax, ecx in AddGold: eax = gold, ecx = amount
{
    if (doubleGold) ctx.rcx = ctx.rax;   // gold + gold
    ctx.rcx += bonus;
}
```

## Checkbox / SliderInt / SliderFloat
keywords: checkbox slider int float range toggle bool
summary: A tick box, and sliders over a fixed range.
see: Script GUI overview, InputInt / InputFloat

### Syntax
```cpp
int&   Checkbox(const char* label, bool initial = false);
int&   SliderInt(const char* label, int min, int max, int initial = 0);
float& SliderFloat(const char* label, float min, float max, float initial = 0.0f);
```

### Details
Each returns a **reference** to the live value: keep it in a `static` reference and read it whenever you need it, or call the function every time (the lookup is a short string compare per control).

- `Checkbox`: 1 when ticked, 0 when not. Usable directly as a condition.
- `SliderInt` / `SliderFloat`: the value is clamped into `[min, max]` every call; changing min/max in a rebuild changes the slider (the value is clamped into the new range). Min and max given the wrong way round are swapped.

You can also **write** through the reference: the control in the window moves to match.

### Example
```cpp
HOOK("game.exe+2210") {                       // add [rcx+10], edx
    static int& mult = SliderInt("Gold x", 1, 50, 1);
    ctx.rdx = (uint32_t)((int)ctx.rdx * mult);
}
```

## InputInt / InputFloat
keywords: input number box type value text field
summary: A number box the user can type into, with no range.
see: Checkbox / SliderInt / SliderFloat

### Syntax
```cpp
int&   InputInt(const char* label, int initial = 0);
float& InputFloat(const char* label, float initial = 0.0f);
```

### Details
Like the sliders but unbounded: an exact number to type in (an amount of gold, an item id, a coordinate). `InputInt` has -/+ step buttons; `InputFloat` shows three decimals.

### Example
```cpp
void OnRun(const char*) {
    int id = InputInt("Item id", 1001);
    int n  = InputInt("Count", 1);
    Fn<void(int, int)>(Module("game.exe") + 0x9100)(id, n);   // GiveItem
}
```

## Combo(label, items)
keywords: combo dropdown list select choice enum
summary: A drop-down list; returns the selected index.
see: Script GUI overview

### Syntax
```cpp
int& Combo(const char* label, const char* items, int initial = 0);
```

### Details
`items` is every choice followed by `\0`, the list ending in one more `\0`. A string literal ends in `\0` by itself, so write it as:

```cpp
Combo("Weapon", "Pistol\0Rifle\0Shotgun\0")   // 0 = Pistol, 1 = Rifle, 2 = Shotgun
```

The item text is limited to 127 characters in total. Changing the list in a rebuild updates the drop-down; the selected index stays.

### Example
```cpp
HOOK("game.exe+7700") {                       // GetWeaponId() entry
    static int& w = Combo("Force weapon", "Off\0Pistol\0Rifle\0Shotgun\0");
    static const int ids[] = { 0, 101, 102, 103 };
    if (w) ctx.Return(ids[w]);
}
```

## ColorEdit(label, r, g, b)
keywords: color colour picker rgb float3
summary: A colour picker; returns float[3] (R, G, B from 0 to 1).
see: Script GUI overview

### Syntax
```cpp
float* ColorEdit(const char* label, float r = 1, float g = 1, float b = 1);
```

### Details
Returns a pointer to three floats that follow the user's edits: `c[0]` red, `c[1]` green, `c[2]` blue, each 0 to 1. Convert to bytes with `(uint8_t)(c[i] * 255)` when the game stores 0-255.

### Example
```cpp
HOOK("game.exe+5500") {                       // the player's outline colour is loaded here
    float* c = ColorEdit("Outline", 1, 0.2f, 0.2f);
    Mem<float>(ctx.rcx + 0x60) = c[0];
    Mem<float>(ctx.rcx + 0x64) = c[1];
    Mem<float>(ctx.rcx + 0x68) = c[2];
}
```

## Button(label)
keywords: button click press action trigger once
summary: True once for each click.
see: Do something on the game thread from a button, Script GUI overview

### Syntax
```cpp
bool Button(const char* label);
```

### Details
Each click in x90 (or in the in-game menu) increments a counter in the slot; `Button` returns `true` the next time it is called after a click, and `false` again until the next click. So the action runs **once per click, on whichever thread calls Button**.

Put the `Button` call where the action should happen: in a per-frame HOOK to act on the game thread, or in a loop on your own thread.

### Example
```cpp
HOOK("game.exe+3000") {                       // Player::Update(this)
    if (Button("Full heal"))
        Mem<int>(ctx.rcx + 0x18) = Mem<int>(ctx.rcx + 0x1C);
}
```

### Notes
If `Button` is called from two places, the first one to run after a click gets the `true`. Give each place its own label.

## Text / Header / Separator
keywords: text label header heading separator line layout
summary: Lines of text (live values too), section headings and dividing lines.
see: Script GUI overview, Watch(name, value)

### Syntax
```cpp
void Text(const char* format, ...);
void Header(const char* label);
void Separator();
```

### Details
- `Text` shows a line of text, formatted like [[Print(format, ...)]]: `Text("Kills: %d", kills)`. With no values after the text it is shown as written, so `Text("100%")` needs no `%%`. Up to 127 characters.
- `Header` shows a heading with a line (a section title).
- `Separator` draws a horizontal line.

`Text` and `Separator` are named after where they are in your code (line and column), not after their text. So each `Text` call in your code is **one line that updates in place**: calling it on every hit with a new value is fine. A `Text` inside a loop is still one line (it shows the last value); write one call per line you want.

Headers are identified by their text, like the other controls: keep their text fixed.

### Example
```cpp
void OnRun(const char*) {
    Header("Cheats");
    Text("F6 runs this again.");
    Text("Gold: %d", Mem<int>(Ptr(Module("game.exe") + 0x5F00, 0x40)));
    Checkbox("God mode");
    Checkbox("Infinite ammo");
    Separator();
    SliderFloat("Game speed", 0.1f, 4.0f, 1.0f);
}
```
