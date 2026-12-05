---
category: Output
blurb: Getting information out of the game: the output pane and the live Watch table.
---

## Print(format, ...)
keywords: print printf log output text debug format specifier
summary: printf-style text in the output pane, from any thread.
see: Watch(name, value), Threads and speed

### Syntax
```cpp
template <class... A> void Print(const char* format, A... args);
```

### Details
Formats like `printf` (it is `_vsnprintf_s` underneath):

```text
%d  %i        int                      %u          unsigned int
%lld %llu     64-bit signed/unsigned   %X / %llX   hex (32 / 64-bit)
%08X          hex padded to 8 digits   %p          pointer (64-bit hex)
%f  %.2f      float/double (2 decimals)  %g        shortest form
%s  %.32s     char string (at most 32)  %ls        wchar_t string
%c            one character            %%          a literal %
```

Add `\n` yourself at the end of a line. A `Mem<T>(...)` argument is passed as its value, and a `std::string` as its text, so `Print("%s\n", name)` works with either a `char*` or a `std::string`.

Limits: one `Print` is cut at **2047** characters. Output goes into a 64 KB buffer shared with x90, which empties it every frame; if the game prints faster than that, the rest is dropped and x90 shows `[N bytes of output dropped: printing faster than the window reads]`.

Print is safe from any thread (a small spinlock guards the buffer), but it does format text and take that lock: on a HOOK that runs thousands of times a second, print every Nth hit or only on change.

### Example
```cpp
HOOK("game.exe+1A2B30") {
    static int last = -1;
    int hp = Mem<int>(ctx.rbx + 0x18);
    if (hp != last) { Print("hp %d -> %d\n", last, hp); last = hp; }
}
```

### Notes
A 64-bit value printed with `%d` shows the wrong number: use `%lld` / `%llX`, or cast to `int`. A `float` passed to `%f` is promoted to double automatically.

## Watch(name, value)
keywords: watch live value table monitor display inspect
summary: Shows the latest value under `name` in the Watch table, live.
see: Print(format, ...), Keys and buttons

### Syntax
```cpp
template <class T> void Watch(const char* name, T value);
```

### Details
Cheap enough to call on every hit: it finds the row by name (claiming a new one the first time) and stores the value. The table keeps one row per name with the newest value and how many times it was set.

How values are shown:

```text
bool                          true / false
float, double                 %.6g (e.g. 12.5, 0.000125)
signed integers               decimal
unsigned integers             decimal
pointers (void*, any T*)      hex, as module+offset when inside a module
Mem<T>(...)                   its value
```

Up to **32** names per build, each up to 31 characters (longer names are cut). Each new build starts with an empty table; the old build stops writing to it the moment the new one loads.

### Example
```cpp
HOOK("game.exe+4A2C0") {
    Watch("player", (void*)ctx.rcx);
    Watch("hp", Mem<int>(ctx.rcx + 0x18));
    Watch("speed", Mem<float>(ctx.rcx + 0x20));
    Watch("alive", Mem<int>(ctx.rcx + 0x18) > 0);
}
```

### Tip
To watch a 64-bit address as a number rather than a pointer, pass it as `uint64_t`; to get module+offset, cast it to `(void*)`. Right-click a pointer row to add it to the address list or open it in the Memory View.
