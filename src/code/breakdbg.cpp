#include "code/breakdbg.h"
#include "code/disasm.h"

#include <Zydis/Zydis.h>

#include <cstring>

#ifndef STATUS_WX86_SINGLE_STEP
#define STATUS_WX86_SINGLE_STEP ((DWORD)0x4000001EL)
#endif
#ifndef STATUS_WX86_BREAKPOINT
#define STATUS_WX86_BREAKPOINT ((DWORD)0x4000001FL)
#endif

namespace
{
constexpr uint64_t kTrapFlag = 0x100;
constexpr uint64_t kMaxStepOut = 3000000; // single steps before "step out" gives up
}

// ---- public (UI thread) ----------------------------------------------------------------------

bool BreakDebugger::EnsureAttached(DWORD pid, bool is64, std::string& error)
{
    if (m_running && pid != m_pid) Detach();
    if (m_running) return true;
    if (m_thread.joinable()) m_thread.join();
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_error.clear();
        m_cmd = Cmd::None;
    }
    m_pid = pid;
    m_is64 = is64;
    m_paused = false;
    m_running = true;
    m_thread = std::thread(&BreakDebugger::Run, this);
    // Attaching fails quickly when it fails (already debugged, no rights): wait a moment to report it.
    for (int i = 0; i < 50 && m_running; i++)
    {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_process) return true;
        }
        Sleep(10);
    }
    if (!m_running)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        error = m_error;
        return false;
    }
    return true;
}

bool BreakDebugger::AddBreakpoint(DWORD pid, bool is64, uint64_t address, std::string& error)
{
    if (!EnsureAttached(pid, is64, error)) return false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_bps.emplace(address, Bp{});
    }
    m_dirty = true;
    return true;
}

void BreakDebugger::RemoveBreakpoint(uint64_t address)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_bps.erase(address);
    m_dirty = true;
}

bool BreakDebugger::HasBreakpoint(uint64_t address) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_bps.count(address) != 0;
}

std::vector<uint64_t> BreakDebugger::Breakpoints() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<uint64_t> out;
    for (auto& [a, bp] : m_bps) out.push_back(a);
    return out;
}

int BreakDebugger::AddDataBreakpoint(DWORD pid, bool is64, uint64_t address, int size, bool write, std::string& error)
{
    // A debug register watches 1, 2, 4 or 8 bytes, aligned to that size.
    size = size >= 8 ? 8 : size >= 4 ? 4 : size >= 2 ? 2 : 1;
    while (size > 1 && (address % (uint64_t)size)) size /= 2;
    int slot = -1;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (int i = 0; i < kDataSlots; i++)
            if (m_data[i].used && m_data[i].address == address && m_data[i].size == size && m_data[i].write == write) return i;
        for (int i = 0; i < kDataSlots && slot < 0; i++)
            if (!m_data[i].used) slot = i;
    }
    if (slot < 0)
    {
        error = "All 4 data breakpoints are in use (the CPU has four debug registers). Remove one first.";
        return -1;
    }
    if (!EnsureAttached(pid, is64, error)) return -1;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        DataBp& d = m_data[slot];
        d = DataBp{};
        d.used = true;
        d.address = address;
        d.size = size;
        d.write = write;
    }
    m_drDirty = true;
    return slot;
}

void BreakDebugger::RemoveDataBreakpoint(int slot)
{
    if (slot < 0 || slot >= kDataSlots) return;
    std::lock_guard<std::mutex> lock(m_mutex);
    m_data[slot] = DataBp{};
    m_drDirty = true;
}

bool BreakDebugger::SetOptions(uint64_t address, int slot, const Options& o, const BpExpr::Resolver& resolve, std::string& error)
{
    BpExpr cond, value;
    if (!cond.Parse(o.condition, m_is64, resolve, error))
    {
        error = "Condition: " + error;
        return false;
    }
    if (!value.Parse(o.logValue, m_is64, resolve, error))
    {
        error = "Logged value: " + error;
        return false;
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    Bp* bp = nullptr;
    if (slot >= 0 && slot < kDataSlots && m_data[slot].used) bp = &m_data[slot].bp;
    else if (slot < 0)
    {
        auto it = m_bps.find(address);
        if (it != m_bps.end()) bp = &it->second;
    }
    if (!bp)
    {
        error = "That breakpoint is gone";
        return false;
    }
    bp->opt = o;
    bp->cond = cond;
    bp->value = value;
    return true;
}

std::vector<BreakDebugger::Info> BreakDebugger::List() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<Info> out;
    for (auto& [a, bp] : m_bps)
    {
        Info i;
        i.address = a;
        i.opt = bp.opt;
        i.hits = bp.hits;
        out.push_back(i);
    }
    for (int s = 0; s < kDataSlots; s++)
    {
        const DataBp& d = m_data[s];
        if (!d.used) continue;
        Info i;
        i.address = d.address;
        i.data = true;
        i.slot = s;
        i.size = d.size;
        i.write = d.write;
        i.opt = d.bp.opt;
        i.hits = d.bp.hits;
        out.push_back(i);
    }
    return out;
}

std::vector<BreakDebugger::LogEntry> BreakDebugger::Log() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return std::vector<LogEntry>(m_log.begin(), m_log.end());
}

void BreakDebugger::ClearLog()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_log.clear();
    m_logTotal = 0;
    for (auto& [a, bp] : m_bps) bp.hits = 0;
    for (auto& d : m_data) d.bp.hits = 0;
}

void BreakDebugger::Detach()
{
    Request(Cmd::Detach);
    if (m_thread.joinable()) m_thread.join();
    std::lock_guard<std::mutex> lock(m_mutex);
    m_bps.clear();
    for (auto& d : m_data) d = DataBp{};
    m_temp.clear();
    m_written.clear();
    m_cmd = Cmd::None;
}

BreakDebugger::Stop BreakDebugger::State() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_stop;
}

void BreakDebugger::Request(Cmd cmd)
{
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_cmd = cmd;
    }
    m_cv.notify_all();
}

void BreakDebugger::Continue() { if (m_paused) Request(Cmd::Continue); }
void BreakDebugger::StepInto() { if (m_paused) Request(Cmd::StepInto); }
void BreakDebugger::StepOver() { if (m_paused) Request(Cmd::StepOver); }
void BreakDebugger::StepOut() { if (m_paused) Request(Cmd::StepOut); }

bool BreakDebugger::SetRegister(int index, uint64_t value)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_paused || index < 0 || index > 17) return false;
    if (!m_is64) value &= 0xFFFFFFFF;
    if (index < 16) m_stop.regs.gp[index] = value;
    else if (index == 16) m_stop.regs.ip = value;
    else m_stop.regs.flags = value;
    m_regsDirty = true;
    return true;
}

void BreakDebugger::FixBytes(uint64_t address, uint8_t* buf, size_t n) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto it = m_written.lower_bound(address); it != m_written.end() && it->first < address + n; ++it)
        buf[it->first - address] = it->second;
}

std::string BreakDebugger::Error() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_error;
}

// ---- debugger thread -------------------------------------------------------------------------

bool BreakDebugger::WriteByte(uint64_t address, uint8_t value)
{
    DWORD old = 0;
    if (!VirtualProtectEx(m_process, (void*)address, 1, PAGE_EXECUTE_READWRITE, &old)) return false;
    SIZE_T done = 0;
    bool ok = WriteProcessMemory(m_process, (void*)address, &value, 1, &done) && done == 1;
    VirtualProtectEx(m_process, (void*)address, 1, old, &old);
    FlushInstructionCache(m_process, (void*)address, 1);
    return ok;
}

bool BreakDebugger::ReadCode(uint64_t address, uint8_t* buf, size_t n) const
{
    SIZE_T done = 0;
    if (!ReadProcessMemory(m_process, (void*)address, buf, n, &done) || done == 0) return false;
    if (done < n) memset(buf + done, 0xCC, n - done);
    FixBytes(address, buf, n);
    return true;
}

bool BreakDebugger::Decode(uint64_t ip, int& length, bool& isCall, bool& isRet) const
{
    uint8_t code[16];
    if (!ReadCode(ip, code, sizeof(code))) return false;
    ZydisDecoder dec = MakeDecoder(m_is64);
    ZydisDecodedInstruction ins;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&dec, nullptr, code, sizeof(code), &ins))) return false;
    length = ins.length;
    isCall = ins.mnemonic == ZYDIS_MNEMONIC_CALL;
    isRet = ins.mnemonic == ZYDIS_MNEMONIC_RET;
    return true;
}

bool BreakDebugger::GetRegs(HANDLE thread, TraceRegs& r) const
{
    r = TraceRegs{};
    r.is64 = m_is64;
    if (m_is64)
    {
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_FULL;
        if (!GetThreadContext(thread, &ctx)) return false;
        const DWORD64 gp[16] = { ctx.Rax, ctx.Rcx, ctx.Rdx, ctx.Rbx, ctx.Rsp, ctx.Rbp, ctx.Rsi, ctx.Rdi,
                                 ctx.R8,  ctx.R9,  ctx.R10, ctx.R11, ctx.R12, ctx.R13, ctx.R14, ctx.R15 };
        memcpy(r.gp, gp, sizeof(gp));
        r.ip = ctx.Rip;
        r.flags = ctx.EFlags;
        return true;
    }
    WOW64_CONTEXT w{};
    w.ContextFlags = WOW64_CONTEXT_FULL;
    if (!Wow64GetThreadContext(thread, &w)) return false;
    const DWORD gp[8] = { w.Eax, w.Ecx, w.Edx, w.Ebx, w.Esp, w.Ebp, w.Esi, w.Edi };
    for (int i = 0; i < 8; i++) r.gp[i] = gp[i];
    r.ip = w.Eip;
    r.flags = w.EFlags;
    return true;
}

bool BreakDebugger::SetRegs(HANDLE thread, const TraceRegs& r, bool trap)
{
    const uint64_t flags = trap ? (r.flags | kTrapFlag) : (r.flags & ~kTrapFlag);
    if (m_is64)
    {
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_FULL;
        if (!GetThreadContext(thread, &ctx)) return false;
        DWORD64* gp[16] = { &ctx.Rax, &ctx.Rcx, &ctx.Rdx, &ctx.Rbx, &ctx.Rsp, &ctx.Rbp, &ctx.Rsi, &ctx.Rdi,
                            &ctx.R8,  &ctx.R9,  &ctx.R10, &ctx.R11, &ctx.R12, &ctx.R13, &ctx.R14, &ctx.R15 };
        for (int i = 0; i < 16; i++) *gp[i] = r.gp[i];
        ctx.Rip = r.ip;
        ctx.EFlags = (DWORD)flags;
        return SetThreadContext(thread, &ctx) != 0;
    }
    WOW64_CONTEXT w{};
    w.ContextFlags = WOW64_CONTEXT_FULL;
    if (!Wow64GetThreadContext(thread, &w)) return false;
    DWORD* gp[8] = { &w.Eax, &w.Ecx, &w.Edx, &w.Ebx, &w.Esp, &w.Ebp, &w.Esi, &w.Edi };
    for (int i = 0; i < 8; i++) *gp[i] = (DWORD)r.gp[i];
    w.Eip = (DWORD)r.ip;
    w.EFlags = (DWORD)flags;
    return Wow64SetThreadContext(thread, &w) != 0;
}

void BreakDebugger::ApplyPending()
{
    if (!m_process) return;
    m_dirty = false;
    std::set<uint64_t> want;
    std::map<uint64_t, uint8_t> written;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto& [a, bp] : m_bps) want.insert(a);
        want.insert(m_temp.begin(), m_temp.end());
        written = m_written;
    }
    // Breakpoints a thread is stepping off stay lifted until its step is done.
    for (auto& [tid, a] : m_stepOff) want.erase(a);

    for (auto& [addr, orig] : written)
        if (!want.count(addr))
        {
            WriteByte(addr, orig);
            std::lock_guard<std::mutex> lock(m_mutex);
            m_written.erase(addr);
        }
    for (uint64_t addr : want)
    {
        if (written.count(addr)) continue;
        uint8_t orig = 0;
        SIZE_T done = 0;
        if (!ReadProcessMemory(m_process, (void*)addr, &orig, 1, &done) || done != 1) continue;
        if (!WriteByte(addr, 0xCC)) continue;
        std::lock_guard<std::mutex> lock(m_mutex);
        m_written[addr] = orig;
    }
}

void BreakDebugger::ApplyDebugRegs(HANDLE thread)
{
    // The native context holds the debug registers for 32-bit (WOW64) threads too.
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(thread, &ctx)) return;
    DWORD64 dr[4] = {};
    DWORD64 dr7 = 0;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (int i = 0; i < kDataSlots; i++)
        {
            const DataBp& d = m_data[i];
            if (!d.used) continue;
            dr[i] = d.address;
            const DWORD64 rw = d.write ? 1 : 3; // 01 = write, 11 = read or write
            const DWORD64 len = d.size == 1 ? 0 : d.size == 2 ? 1 : d.size == 8 ? 2 : 3;
            dr7 |= 1ull << (i * 2); // local enable
            dr7 |= (rw << (16 + i * 4)) | (len << (18 + i * 4));
        }
    }
    ctx.Dr0 = dr[0];
    ctx.Dr1 = dr[1];
    ctx.Dr2 = dr[2];
    ctx.Dr3 = dr[3];
    ctx.Dr6 = 0;
    ctx.Dr7 = dr7;
    SetThreadContext(thread, &ctx);
}

void BreakDebugger::ApplyDebugRegsAll()
{
    m_drDirty = false;
    for (auto& [tid, h] : m_threads)
    {
        // A thread's context can only be changed safely while it's stopped. During a debug event every
        // thread is already frozen; suspending again is harmless.
        if (SuspendThread(h) == (DWORD)-1) continue;
        ApplyDebugRegs(h);
        ResumeThread(h);
    }
}

void BreakDebugger::RestoreAll(std::set<uint64_t>& was)
{
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto& [addr, orig] : m_written) was.insert(addr);
        m_bps.clear();
        m_temp.clear();
        for (auto& d : m_data) d.used = false;
    }
    m_stepOff.clear();
    ApplyPending();
    ApplyDebugRegsAll();
    // No stray trap flag left on the stepped thread.
    auto it = m_threads.find(m_stepTid);
    if (it != m_threads.end() && m_trapSet)
    {
        TraceRegs r;
        if (GetRegs(it->second, r)) SetRegs(it->second, r, false);
    }
    m_trapSet = false;
}

void BreakDebugger::ClearTemps()
{
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_temp.empty()) return;
        m_temp.clear();
    }
    ApplyPending();
}

bool BreakDebugger::Hit(int slot, DWORD tid, const TraceRegs& r, uint64_t address, uint64_t insn, bool& stop)
{
    stop = false;
    const bool data = slot >= 0;
    // The UI may change or remove the breakpoint meanwhile: look it up under the lock, evaluate a copy.
    auto find = [&]() -> Bp* {
        if (data) return m_data[slot].used ? &m_data[slot].bp : nullptr;
        auto it = m_bps.find(address);
        return it != m_bps.end() ? &it->second : nullptr;
    };
    Bp bp;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        Bp* live = find();
        if (!live) return false;
        bp = *live;
    }
    auto read = [this](uint64_t a, void* out, size_t n) { return ReadCode(a, (uint8_t*)out, n); };
    if (!bp.cond.Empty())
    {
        BpValue v;
        if (!bp.cond.Eval(r, read, v) || !v.Truthy()) return false; // unreadable memory counts as false
    }
    LogEntry e;
    if (bp.opt.log)
    {
        e.time = GetTickCount64();
        e.tid = tid;
        e.address = address;
        e.data = data;
        e.insn = insn;
        e.regs = r;
        e.hasValue = !bp.value.Empty();
        if (e.hasValue) e.valueOk = bp.value.Eval(r, read, e.value);
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    if (Bp* live = find()) live->hits++;
    if (bp.opt.log)
    {
        e.serial = ++m_logTotal;
        m_log.push_back(e);
        while (m_log.size() > kMaxLog) m_log.pop_front();
    }
    else stop = true;
    return true;
}

bool BreakDebugger::StepOutTick(HANDLE thread, const TraceRegs& r)
{
    if (m_stopAfterStep) return false; // the function's ret just ran: we're back in the caller
    if (++m_outSteps > kMaxStepOut) return false;
    int len = 0;
    bool isCall = false, isRet = false;
    if (!Decode(r.ip, len, isCall, isRet)) return false;
    if (isCall)
    {
        // Run the call at full speed: a one-off breakpoint where it returns to.
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_temp.insert(r.ip + len);
        }
        ApplyPending();
        SetRegs(thread, r, false);
        m_trapSet = false;
        return true;
    }
    // A ret at (or above) the stack depth it started from is this function's own return.
    if (isRet && r.gp[4] >= m_outSp) m_stopAfterStep = true;
    SetRegs(thread, r, true);
    m_trapSet = true;
    return true;
}

bool BreakDebugger::Resume(Cmd cmd, DWORD tid, HANDLE thread, TraceRegs r)
{
    m_stepTid = tid;
    m_stopAfterStep = false;
    m_trapSet = false;
    m_mode = Mode::Run;

    // Sitting on one of our int3s: lift it for one instruction, put it back on the single-step.
    bool onBp = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        onBp = m_written.count(r.ip) != 0;
    }
    if (onBp)
    {
        m_stepOff[tid] = r.ip;
        ApplyPending();
    }

    switch (cmd)
    {
    case Cmd::StepInto:
        m_mode = Mode::StepInto;
        m_stopAfterStep = true;
        break;
    case Cmd::StepOver:
    {
        int len = 0;
        bool isCall = false, isRet = false;
        if (Decode(r.ip, len, isCall, isRet) && isCall)
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_temp.insert(r.ip + len);
            m_dirty = true;
        }
        else
        {
            m_mode = Mode::StepInto;
            m_stopAfterStep = true;
        }
        break;
    }
    case Cmd::StepOut:
        m_mode = Mode::StepOut;
        m_outSp = r.gp[4];
        m_outSteps = 0;
        if (!onBp) return StepOutTick(thread, r);
        {
            // The step off the breakpoint runs this instruction first: plan for it as StepOutTick would.
            int len = 0;
            bool isCall = false, isRet = false;
            if (Decode(r.ip, len, isCall, isRet))
            {
                if (isCall)
                {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    m_temp.insert(r.ip + len);
                    m_dirty = true;
                }
                else if (isRet) m_stopAfterStep = true;
            }
        }
        break;
    default:
        break;
    }
    if (m_dirty) ApplyPending();
    const bool trap = onBp || m_mode == Mode::StepInto;
    SetRegs(thread, r, trap);
    m_trapSet = trap;
    return true;
}

void BreakDebugger::Pause(DWORD tid, HANDLE thread, const TraceRegs& regs, const char* reason, const Stop* extra)
{
    TraceRegs r = regs;
    for (;;)
    {
        ClearTemps();
        m_mode = Mode::Run;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_stop = extra ? *extra : Stop{};
            m_stop.tid = tid;
            m_stop.regs = r;
            m_stop.reason = reason;
            m_regsDirty = false;
            m_cmd = Cmd::None;
        }
        extra = nullptr; // a step from here is a plain step
        m_paused = true;
        m_stops++;

        Cmd cmd = Cmd::None;
        for (;;)
        {
            std::unique_lock<std::mutex> lock(m_mutex);
            m_cv.wait_for(lock, std::chrono::milliseconds(30), [&] { return m_cmd != Cmd::None; });
            cmd = m_cmd;
            m_cmd = Cmd::None;
            if (m_regsDirty)
            {
                r = m_stop.regs;
                m_regsDirty = false;
                lock.unlock();
                SetRegs(thread, r, false);
                lock.lock();
            }
            lock.unlock();
            if (m_dirty) ApplyPending(); // breakpoints toggled while stopped
            if (m_drDirty) ApplyDebugRegsAll();
            if (cmd != Cmd::None) break;
        }
        m_paused = false;
        if (cmd == Cmd::Detach)
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_cmd = Cmd::Detach; // seen again by Run's loop
            return;
        }
        if (Resume(cmd, tid, thread, r)) return;
        GetRegs(thread, r);
        reason = m_outSteps > kMaxStepOut ? "Step out: still not back after 3,000,000 instructions" : "Step";
    }
}

void BreakDebugger::Run()
{
    if (!DebugActiveProcess(m_pid))
    {
        DWORD e = GetLastError();
        std::lock_guard<std::mutex> lock(m_mutex);
        m_error = "Could not attach the debugger (error " + std::to_string(e) +
                  "). The game may already be debugged (stop Find what accesses traces, or switch them to the VEH debugger in Settings).";
        m_running = false;
        return;
    }
    DebugSetProcessKillOnExit(FALSE); // never take the game down with us

    bool exited = false, sawNativeBreak = false, sawWowBreak = false;
    std::set<uint64_t> wasBp; // where int3s were, once RestoreAll took them out
    auto detachRequested = [&] {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_cmd == Cmd::Detach;
    };
    while (!exited && !detachRequested())
    {
        DEBUG_EVENT ev{};
        if (!WaitForDebugEvent(&ev, 30))
        {
            if (m_dirty) ApplyPending();
            if (m_drDirty) ApplyDebugRegsAll();
            continue;
        }
        DWORD status = DBG_CONTINUE;
        switch (ev.dwDebugEventCode)
        {
        case CREATE_PROCESS_DEBUG_EVENT:
            if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_process = ev.u.CreateProcessInfo.hProcess;
            }
            m_threads[ev.dwThreadId] = ev.u.CreateProcessInfo.hThread;
            ApplyDebugRegs(ev.u.CreateProcessInfo.hThread);
            break;
        case CREATE_THREAD_DEBUG_EVENT:
            m_threads[ev.dwThreadId] = ev.u.CreateThread.hThread;
            ApplyDebugRegs(ev.u.CreateThread.hThread);
            break;
        case EXIT_THREAD_DEBUG_EVENT:
            m_threads.erase(ev.dwThreadId);
            m_stepOff.erase(ev.dwThreadId);
            if (ev.dwThreadId == m_stepTid) m_stepTid = 0;
            break;
        case EXIT_PROCESS_DEBUG_EVENT:
            exited = true;
            break;
        case LOAD_DLL_DEBUG_EVENT:
            if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
            break;
        case EXCEPTION_DEBUG_EVENT:
        {
            const DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
            const uint64_t at = (uint64_t)ev.u.Exception.ExceptionRecord.ExceptionAddress;
            auto it = m_threads.find(ev.dwThreadId);
            HANDLE thread = it != m_threads.end() ? it->second : nullptr;
            const DWORD tid = ev.dwThreadId;

            if (code == EXCEPTION_BREAKPOINT || code == STATUS_WX86_BREAKPOINT)
            {
                bool ours = false, user = false, temp = false;
                {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    ours = m_written.count(at) != 0;
                    user = m_bps.count(at) != 0;
                    temp = m_temp.count(at) != 0;
                }
                if (!ours || !thread)
                {
                    if (code == EXCEPTION_BREAKPOINT && !sawNativeBreak) sawNativeBreak = true; // the attach break-in
                    else if (code == STATUS_WX86_BREAKPOINT && !sawWowBreak) sawWowBreak = true;
                    else status = DBG_EXCEPTION_NOT_HANDLED; // the game's own int3
                    break;
                }
                TraceRegs r;
                GetRegs(thread, r);
                r.ip = at; // back onto the int3's instruction
                SetRegs(thread, r, false);

                bool stop = false;
                if (user) Hit(-1, tid, r, at, at, stop);
                if (stop)
                {
                    Pause(tid, thread, r, "Breakpoint");
                    break;
                }
                if (temp && tid == m_stepTid)
                {
                    if (m_mode == Mode::StepOut)
                    {
                        // Back from a call while stepping out: keep going one instruction at a time.
                        ClearTemps();
                        if (!StepOutTick(thread, r)) Pause(tid, thread, r, "Step out");
                    }
                    else Pause(tid, thread, r, "Step");
                    break;
                }
                // Not stopping here (condition false, a logging breakpoint, another thread at a one-off
                // breakpoint): lift the int3 for this thread's one instruction, re-armed on its single-step.
                m_stepOff[tid] = at;
                ApplyPending();
                SetRegs(thread, r, true);
                break;
            }
            if (code == EXCEPTION_SINGLE_STEP || code == STATUS_WX86_SINGLE_STEP)
            {
                // Which data breakpoints fired (DR6 bits 0-3), cleared for next time.
                DWORD64 fired = 0;
                if (thread)
                {
                    CONTEXT ctx{};
                    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                    if (GetThreadContext(thread, &ctx))
                    {
                        fired = ctx.Dr6 & 0xF;
                        if (fired)
                        {
                            std::lock_guard<std::mutex> lock(m_mutex);
                            for (int i = 0; i < kDataSlots; i++)
                                if (!m_data[i].used) fired &= ~(1ull << i);
                        }
                        if (ctx.Dr6 & 0xF)
                        {
                            ctx.Dr6 = 0;
                            SetThreadContext(thread, &ctx);
                        }
                    }
                }
                auto so = m_stepOff.find(tid);
                const bool stepOff = so != m_stepOff.end();
                const bool stepping = tid == m_stepTid && m_trapSet;
                if (!thread || (!fired && !stepOff && !stepping))
                {
                    status = DBG_EXCEPTION_NOT_HANDLED; // the game's own trap or hardware breakpoint
                    break;
                }
                if (stepOff)
                {
                    m_stepOff.erase(so);
                    ApplyPending(); // put the lifted int3 back
                }
                TraceRegs r;
                GetRegs(thread, r);

                // Data breakpoints fire after the instruction: find the one that made the access.
                bool stopData = false;
                Stop extra;
                for (int i = 0; i < kDataSlots; i++)
                {
                    if (!(fired & (1ull << i))) continue;
                    uint64_t addr = 0;
                    int size = 4;
                    bool write = true;
                    {
                        std::lock_guard<std::mutex> lock(m_mutex);
                        addr = m_data[i].address;
                        size = m_data[i].size;
                        write = m_data[i].write;
                    }
                    const uint64_t by = DecodeTraceHit(m_process, m_is64, r.ip, r, addr, size).address;
                    bool stop = false;
                    if (Hit(i, tid, r, addr, by, stop) && stop && !stopData)
                    {
                        stopData = true;
                        extra.data = true;
                        extra.dataAddress = addr;
                        extra.accessBy = by;
                        extra.reason = write ? "Written" : "Accessed";
                    }
                }
                if (stopData)
                {
                    m_trapSet = false;
                    Pause(tid, thread, r, extra.reason == "Written" ? "Written" : "Accessed", &extra);
                    break;
                }

                if (!stepping)
                {
                    if (stepOff) SetRegs(thread, r, false); // stepped past a lifted int3: run on
                    break;
                }
                m_trapSet = false;
                if (m_mode == Mode::StepInto && m_stopAfterStep)
                {
                    Pause(tid, thread, r, "Step");
                }
                else if (m_mode == Mode::StepOut)
                {
                    bool callPending = false;
                    {
                        std::lock_guard<std::mutex> lock(m_mutex);
                        callPending = !m_temp.empty();
                    }
                    if (callPending) SetRegs(thread, r, false); // inside a call: run to its return breakpoint
                    else if (!StepOutTick(thread, r))
                        Pause(tid, thread, r, m_outSteps > kMaxStepOut ? "Step out: gave up after 3,000,000 instructions" : "Step out");
                }
                else
                {
                    SetRegs(thread, r, false); // just stepped off a breakpoint: run on
                }
                break;
            }
            status = DBG_EXCEPTION_NOT_HANDLED; // the game's own exceptions
            break;
        }
        default:
            break;
        }
        // Letting go: every int3 comes out while the game is still frozen, or a thread would run into
        // one nobody answers any more (and the game would crash on it).
        if (!exited && detachRequested()) RestoreAll(wasBp);
        if (m_dirty) ApplyPending(); // every thread is frozen while an event is pending
        if (m_drDirty) ApplyDebugRegsAll();
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status);
    }

    if (!exited)
    {
        RestoreAll(wasBp);
        // Threads that hit an int3 (or a data breakpoint) just before it came out have an event on the
        // way: answer each one so none reaches the game as a crash.
        DEBUG_EVENT ev{};
        while (WaitForDebugEvent(&ev, 60))
        {
            DWORD status = DBG_CONTINUE;
            if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev.u.CreateProcessInfo.hFile)
                CloseHandle(ev.u.CreateProcessInfo.hFile);
            else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile)
                CloseHandle(ev.u.LoadDll.hFile);
            else if (ev.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT)
                m_threads[ev.dwThreadId] = ev.u.CreateThread.hThread;
            else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT)
            {
                exited = true;
                break;
            }
            else if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT)
            {
                const DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
                const uint64_t at = (uint64_t)ev.u.Exception.ExceptionRecord.ExceptionAddress;
                auto it = m_threads.find(ev.dwThreadId);
                if ((code == EXCEPTION_BREAKPOINT || code == STATUS_WX86_BREAKPOINT) && wasBp.count(at) && it != m_threads.end())
                {
                    TraceRegs r;
                    if (GetRegs(it->second, r))
                    {
                        r.ip = at;
                        SetRegs(it->second, r, false);
                    }
                }
                else if (code == EXCEPTION_SINGLE_STEP || code == STATUS_WX86_SINGLE_STEP)
                {
                    // Ours (a step, a lifted int3, a data breakpoint) unless DR6 and the trap flag say otherwise;
                    // swallowing one stray single-step is harmless.
                    if (it != m_threads.end())
                    {
                        TraceRegs r;
                        if (GetRegs(it->second, r)) SetRegs(it->second, r, false);
                    }
                }
                else status = DBG_EXCEPTION_NOT_HANDLED;
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status);
        }
        if (!exited) DebugActiveProcessStop(m_pid);
    }
    if (exited)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_error = "The game exited";
        m_bps.clear();
        m_temp.clear();
        for (auto& d : m_data) d = DataBp{};
    }
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_written.clear();
        m_process = nullptr;
    }
    m_threads.clear();
    m_stepOff.clear();
    m_stepTid = 0;
    m_trapSet = false;
    m_paused = false;
    m_running = false;
}
