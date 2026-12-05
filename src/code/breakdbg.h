#pragma once
// Code breakpoints with stepping: x90 attaches as a debugger, puts an int3 on each breakpoint, and
// when one is hit the whole game stops there (every thread) until Continue / Step. While stopped,
// the registers and stack of the thread that hit it can be read and its registers changed.
#include "code/tracer.h" // TraceRegs

#include <windows.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

class BreakDebugger
{
public:
    ~BreakDebugger() { Detach(); }

    // Breakpoints. Adding the first one attaches (false + `error` when that fails).
    bool AddBreakpoint(DWORD pid, bool is64, uint64_t address, std::string& error);
    void RemoveBreakpoint(uint64_t address);
    bool HasBreakpoint(uint64_t address) const;
    std::vector<uint64_t> Breakpoints() const;
    // Removes every breakpoint and lets the game go (it keeps running).
    void Detach();
    bool Attached() const { return m_running; }

    // The thread that stopped and its registers.
    struct Stop
    {
        DWORD tid = 0;
        TraceRegs regs;
        std::string reason; // "Breakpoint", "Step", ...
    };
    bool Paused() const { return m_paused; }
    Stop State() const;
    uint64_t StopCount() const { return m_stops; } // +1 every time it stops (the UI follows the ip then)

    void Continue();
    void StepInto();
    void StepOver(); // a call runs to its return
    void StepOut();  // runs until the current function returns to its caller
    // While stopped: a register of the stopped thread (index as TraceRegs::gp, 16 = ip, 17 = flags).
    bool SetRegister(int index, uint64_t value);

    // The bytes as the game's code really is: breakpoint int3s replaced by the original bytes.
    void FixBytes(uint64_t address, uint8_t* buf, size_t n) const;
    std::string Error() const;

private:
    enum class Cmd { None, Continue, StepInto, StepOver, StepOut, Detach };
    enum class Mode { Run, StepInto, StepOut }; // what the stepped thread is doing between stops

    void Run();
    void Request(Cmd cmd);
    bool WriteByte(uint64_t address, uint8_t value);
    bool ReadCode(uint64_t address, uint8_t* buf, size_t n) const;
    bool GetRegs(HANDLE thread, TraceRegs& r) const;
    bool SetRegs(HANDLE thread, const TraceRegs& r, bool trap);
    void ApplyPending();                   // int3s for breakpoints added / removed since
    void ClearTemps();                     // drops the one-off breakpoints
    void RestoreAll(std::set<uint64_t>& was); // every int3 out (their addresses added to `was`), no trap flag
    // The instruction at `ip`: its length and whether it is a call / ret (false if it can't be read).
    bool Decode(uint64_t ip, int& length, bool& isCall, bool& isRet) const;
    // Leaves a stop: the thread `tid` (whose ip is `r.ip`) does what `cmd` says. False = stop again now.
    bool Resume(Cmd cmd, DWORD tid, HANDLE thread, TraceRegs r);
    // One instruction of "step out" (the thread is at `r.ip`): false = stop here.
    bool StepOutTick(HANDLE thread, const TraceRegs& r);
    // Stops: records the thread, waits for a command, then resumes. Returns once the game may run.
    void Pause(DWORD tid, HANDLE thread, const TraceRegs& r, const char* reason);

    DWORD m_pid = 0;
    bool m_is64 = true;
    std::thread m_thread;
    std::atomic<bool> m_running{ false };
    std::atomic<bool> m_paused{ false };
    std::atomic<uint64_t> m_stops{ 0 };

    mutable std::mutex m_mutex;
    std::condition_variable m_cv;
    Cmd m_cmd = Cmd::None;
    bool m_regsDirty = false; // SetRegister changed m_stop.regs
    std::string m_error;
    Stop m_stop;

    std::set<uint64_t> m_bps;              // what the user asked for
    std::map<uint64_t, uint8_t> m_written; // int3s in memory now, with the byte each replaced
    std::set<uint64_t> m_temp;             // one-off breakpoints (step over a call)
    std::atomic<bool> m_dirty{ false };

    // Debugger-thread state.
    HANDLE m_process = nullptr;
    std::map<DWORD, HANDLE> m_threads;
    Mode m_mode = Mode::Run;
    DWORD m_stepTid = 0;         // the thread being stepped (single-step / temp breakpoints are its own)
    bool m_trapSet = false;      // m_stepTid has the trap flag on: the next single-step is ours
    uint64_t m_stepOffBp = 0;    // a breakpoint lifted so the thread can run its instruction (re-armed after)
    bool m_stopAfterStep = false;
    uint64_t m_outSp = 0;        // step out: the stack pointer it started with
    uint64_t m_outSteps = 0;
};
