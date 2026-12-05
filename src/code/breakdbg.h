#pragma once
// Breakpoints that stop the game: x90 attaches as a debugger. Code breakpoints are int3s; data
// breakpoints ("break when this is written / accessed") use the CPU's four debug registers. When one
// is hit the whole game stops there (every thread) until Continue / Step. Either kind can have a
// condition (only then does it count) and can log instead of stopping.
#include "code/bpexpr.h"
#include "code/tracer.h" // TraceRegs

#include <windows.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

class BreakDebugger
{
public:
    static constexpr int kDataSlots = 4;
    static constexpr size_t kMaxLog = 20000;

    ~BreakDebugger() { Detach(); }

    struct Options
    {
        std::string condition; // "" = every hit counts
        bool log = false;      // log the hit and keep going instead of stopping
        std::string logValue;  // also log this expression's value ("" = just the registers)
    };
    struct Info
    {
        uint64_t address = 0;
        bool data = false; // data breakpoint (slot, size, write) or code breakpoint
        int slot = -1;
        int size = 1;
        bool write = true; // data: writes only, or any access
        Options opt;
        uint64_t hits = 0;
    };
    struct LogEntry
    {
        uint64_t serial = 0;
        uint64_t time = 0;   // GetTickCount64
        DWORD tid = 0;
        uint64_t address = 0; // the breakpoint (code address or watched data)
        bool data = false;
        uint64_t insn = 0;    // the instruction (data: the one that made the access)
        TraceRegs regs;
        bool hasValue = false;
        bool valueOk = false;
        BpValue value;
    };

    // Code breakpoints. Adding the first breakpoint attaches (false + `error` when that fails).
    bool AddBreakpoint(DWORD pid, bool is64, uint64_t address, std::string& error);
    void RemoveBreakpoint(uint64_t address);
    bool HasBreakpoint(uint64_t address) const;
    std::vector<uint64_t> Breakpoints() const;
    // Data breakpoints: `size` 1/2/4/8 (aligned down to fit), writes only or any access. The slot or -1.
    int AddDataBreakpoint(DWORD pid, bool is64, uint64_t address, int size, bool write, std::string& error);
    void RemoveDataBreakpoint(int slot);
    // Condition / log settings of a code breakpoint (slot -1) or a data one. Names in the expressions
    // are looked up with `resolve`, now (on the calling thread). False + `error` when one doesn't parse.
    bool SetOptions(uint64_t address, int slot, const Options& o, const BpExpr::Resolver& resolve, std::string& error);
    std::vector<Info> List() const; // code breakpoints by address, then data ones by slot

    std::vector<LogEntry> Log() const;
    uint64_t LogTotal() const { return m_logTotal; }
    void ClearLog(); // and the hit counts

    // Removes every breakpoint and lets the game go (it keeps running).
    void Detach();
    bool Attached() const { return m_running; }

    struct Stop
    {
        DWORD tid = 0;
        TraceRegs regs;
        std::string reason; // "Breakpoint", "Step", "Written", ...
        bool data = false;   // a data breakpoint: dataAddress was touched by the instruction at accessBy
        uint64_t dataAddress = 0, accessBy = 0;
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

    struct Bp
    {
        Options opt;
        BpExpr cond, value;
        uint64_t hits = 0;
    };
    struct DataBp
    {
        bool used = false;
        uint64_t address = 0;
        int size = 4;
        bool write = true;
        Bp bp;
    };

    bool EnsureAttached(DWORD pid, bool is64, std::string& error);
    void Run();
    void Request(Cmd cmd);
    bool WriteByte(uint64_t address, uint8_t value);
    bool ReadCode(uint64_t address, uint8_t* buf, size_t n) const;
    bool GetRegs(HANDLE thread, TraceRegs& r) const;
    bool SetRegs(HANDLE thread, const TraceRegs& r, bool trap);
    void ApplyPending();                      // int3s for breakpoints added / removed since
    void ApplyDebugRegs(HANDLE thread);       // the data breakpoints into one thread's DR0-DR7
    void ApplyDebugRegsAll();                 // ... every thread's (each suspended meanwhile)
    void ClearTemps();                        // drops the one-off breakpoints
    void RestoreAll(std::set<uint64_t>& was); // every int3 and DR out (int3 addresses added to `was`)
    // Did a hit of a breakpoint (data slot, or -1 = the code one at `address`) count, its condition
    // holding? Logs it when it's a logging breakpoint; true + `stop` when it should stop the game.
    bool Hit(int slot, DWORD tid, const TraceRegs& r, uint64_t address, uint64_t insn, bool& stop);
    bool Decode(uint64_t ip, int& length, bool& isCall, bool& isRet) const;
    bool Resume(Cmd cmd, DWORD tid, HANDLE thread, TraceRegs r);
    bool StepOutTick(HANDLE thread, const TraceRegs& r);
    void Pause(DWORD tid, HANDLE thread, const TraceRegs& r, const char* reason, const Stop* extra = nullptr);

    DWORD m_pid = 0;
    bool m_is64 = true;
    std::thread m_thread;
    std::atomic<bool> m_running{ false };
    std::atomic<bool> m_paused{ false };
    std::atomic<uint64_t> m_stops{ 0 };
    std::atomic<uint64_t> m_logTotal{ 0 };

    mutable std::mutex m_mutex;
    std::condition_variable m_cv;
    Cmd m_cmd = Cmd::None;
    bool m_regsDirty = false; // SetRegister changed m_stop.regs
    std::string m_error;
    Stop m_stop;

    std::map<uint64_t, Bp> m_bps;          // code breakpoints the user set
    DataBp m_data[kDataSlots];
    std::map<uint64_t, uint8_t> m_written; // int3s in memory now, with the byte each replaced
    std::set<uint64_t> m_temp;             // one-off breakpoints (step over a call)
    std::deque<LogEntry> m_log;
    std::atomic<bool> m_dirty{ false };   // int3s to put in / take out
    std::atomic<bool> m_drDirty{ false }; // data breakpoints changed

    // Debugger-thread state.
    HANDLE m_process = nullptr;
    std::map<DWORD, HANDLE> m_threads;
    Mode m_mode = Mode::Run;
    DWORD m_stepTid = 0;                 // the thread being stepped (single-step / temp breakpoints are its own)
    bool m_trapSet = false;              // m_stepTid has the trap flag on: the next single-step is ours
    std::map<DWORD, uint64_t> m_stepOff; // threads running the instruction under a lifted int3 (re-armed after)
    bool m_stopAfterStep = false;
    uint64_t m_outSp = 0;                // step out: the stack pointer it started with
    uint64_t m_outSteps = 0;
};
