#include "code/detour.h"
#include "code/disasm.h"
#include "core/strutil.h"

#include "code/decompiler.h"

#include <Zydis/Zydis.h>

#include <windows.h>
#include <tlhelp32.h>

namespace
{
// Stolen instructions get copied into the cave at a new address, so any RIP-relative
// memory access or relative branch inside them would now point somewhere else and
// crash the target. Rewrite those displacements/offsets so they still refer to the
// same absolute target from the cave. Returns false (with a reason) for anything we
// can't safely relocate, rather than letting the game fault on a bad cave.
bool RelocateStolen(bool x64, uint64_t origAddr, uint64_t caveAddr,
                    std::vector<uint8_t>& bytes, std::string& error)
{
    ZydisDecoder dec = MakeDecoder(x64);

    size_t off = 0;
    while (off < bytes.size())
    {
        // Absolute branches with their target inline (EncodeBranch's far forms, and the same idiom
        // in game code): the qword moves along with the instruction, so the [rip+N] already points at
        // it from any address. Skip the pair; relocating the disp, or decoding the address bytes as
        // code, would break it.
        if (x64)
        {
            static const uint8_t kJmpAbs[6] = { 0xFF, 0x25, 0, 0, 0, 0 };                  // jmp [rip+0]; dq
            static const uint8_t kCallAbs[8] = { 0xFF, 0x15, 0x02, 0, 0, 0, 0xEB, 0x08 };  // call [rip+2]; jmp +8; dq
            const size_t left = bytes.size() - off;
            if (left >= 14 && memcmp(bytes.data() + off, kJmpAbs, sizeof(kJmpAbs)) == 0) { off += 14; continue; }
            if (left >= 16 && memcmp(bytes.data() + off, kCallAbs, sizeof(kCallAbs)) == 0) { off += 16; continue; }
        }
        ZydisDecodedInstruction ins;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, bytes.data() + off, bytes.size() - off, &ins, ops)))
        {
            error = "Could not decode a stolen instruction to relocate it.";
            return false;
        }

        const uint64_t oldInsn = origAddr + off;
        const uint64_t newInsn = caveAddr + off;

        // RIP-relative memory operand: keep the same absolute target from the new address.
        if (ins.raw.disp.size == 32)
        {
            bool ripRel = false;
            for (int i = 0; i < ins.operand_count; i++)
                if (ops[i].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[i].mem.base == ZYDIS_REGISTER_RIP)
                    ripRel = true;
            if (ripRel)
            {
                int64_t nd = ins.raw.disp.value + (int64_t)oldInsn - (int64_t)newInsn;
                if (nd < INT32_MIN || nd > INT32_MAX)
                {
                    error = "A stolen RIP-relative instruction lands too far from the cave to relocate.";
                    return false;
                }
                int32_t d32 = (int32_t)nd;
                memcpy(bytes.data() + off + ins.raw.disp.offset, &d32, 4);
            }
        }

        // Relative branch/call: retarget to the same absolute destination.
        if (ins.attributes & ZYDIS_ATTRIB_IS_RELATIVE)
        {
            for (int i = 0; i < 2; i++)
            {
                if (!ins.raw.imm[i].is_relative || ins.raw.imm[i].size == 0) continue;
                uint64_t target = oldInsn + ins.length + (uint64_t)ins.raw.imm[i].value.s;
                int64_t newRel = (int64_t)target - (int64_t)(newInsn + ins.length);
                if (ins.raw.imm[i].size == 32)
                {
                    if (newRel < INT32_MIN || newRel > INT32_MAX)
                    {
                        error = "A stolen branch lands too far from the cave to relocate.";
                        return false;
                    }
                    int32_t r32 = (int32_t)newRel;
                    memcpy(bytes.data() + off + ins.raw.imm[i].offset, &r32, 4);
                }
                else
                {
                    error = "A stolen short branch can't be relocated into the cave.\n"
                            "Pick an entry whose first bytes have no short jump.";
                    return false;
                }
            }
        }

        off += ins.length;
    }
    return true;
}

// A RIP-relative instruction stolen into the cave can only reach its global if the
// cave sits within +/-2GB of it, so allocate the cave near the hook site rather than
// wherever the OS picks. Scans free pages outward from `near`; returns null if none fit.
LPVOID AllocNear(HANDLE h, uint64_t anchor, size_t size)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    const uint64_t gran = si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000;
    const uint64_t minA = (uint64_t)si.lpMinimumApplicationAddress;
    const uint64_t maxA = (uint64_t)si.lpMaximumApplicationAddress;
    const uint64_t range = 0x7FFF0000ull; // a touch under 2GB for margin
    const uint64_t base0 = anchor & ~(gran - 1);

    for (uint64_t delta = 0; delta <= range; delta += gran)
    {
        for (int dir = 0; dir < 2; dir++)
        {
            if (dir == 1 && delta == 0) continue;
            uint64_t cand = dir == 0 ? base0 + delta : base0 - delta;
            if (cand < minA || cand + size > maxA) continue;

            MEMORY_BASIC_INFORMATION mbi;
            if (!VirtualQueryEx(h, (LPVOID)cand, &mbi, sizeof(mbi))) continue;
            if (mbi.State != MEM_FREE) continue;
            uint64_t freeFrom = (uint64_t)mbi.BaseAddress + mbi.RegionSize;
            if (cand + size > freeFrom) continue;

            LPVOID p = VirtualAllocEx(h, (LPVOID)cand, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (p) return p;
        }
    }
    return nullptr;
}
} // namespace

bool DescribeStolen(const std::vector<uint8_t>& code, std::vector<StolenFixup>& fixups, bool& fallsThrough,
                    std::string& error)
{
    fixups.clear();
    fallsThrough = true;
    ZydisDecoder dec = MakeDecoder(true);
    static const uint8_t kJmpAbs[6] = { 0xFF, 0x25, 0, 0, 0, 0 };
    static const uint8_t kCallAbs[8] = { 0xFF, 0x15, 0x02, 0, 0, 0, 0xEB, 0x08 };
    size_t off = 0;
    while (off < code.size())
    {
        // The same inline-address pairs RelocateStolen leaves alone.
        const size_t left = code.size() - off;
        if (left >= 14 && memcmp(code.data() + off, kJmpAbs, sizeof(kJmpAbs)) == 0) { off += 14; fallsThrough = false; continue; }
        if (left >= 16 && memcmp(code.data() + off, kCallAbs, sizeof(kCallAbs)) == 0) { off += 16; fallsThrough = true; continue; }
        ZydisDecodedInstruction ins;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, code.data() + off, left, &ins, ops)))
        {
            error = "Could not decode a stolen instruction.";
            return false;
        }
        const uint32_t next = (uint32_t)(off + ins.length);
        if (ins.raw.disp.size == 32)
            for (int i = 0; i < ins.operand_count; i++)
                if (ops[i].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[i].mem.base == ZYDIS_REGISTER_RIP)
                {
                    fixups.push_back({ (uint32_t)(off + ins.raw.disp.offset), next, (int64_t)next + ins.raw.disp.value });
                    break;
                }
        if (ins.attributes & ZYDIS_ATTRIB_IS_RELATIVE)
            for (int i = 0; i < 2; i++)
            {
                if (!ins.raw.imm[i].is_relative || ins.raw.imm[i].size == 0) continue;
                if (ins.raw.imm[i].size != 32) { error = "A stolen short branch can't be relocated."; return false; }
                fixups.push_back({ (uint32_t)(off + ins.raw.imm[i].offset), next, (int64_t)next + ins.raw.imm[i].value.s });
            }
        fallsThrough = !(ins.mnemonic == ZYDIS_MNEMONIC_JMP || ins.mnemonic == ZYDIS_MNEMONIC_RET);
        off = next;
    }
    return true;
}

void* AllocateNear(void* process, uint64_t anchor, size_t size) { return AllocNear((HANDLE)process, anchor, size); }

size_t JumpSize(bool x64) { return x64 ? 14 : 5; }

namespace
{
bool Rel32Reaches(uint64_t from, uint64_t to)
{
    const int64_t d = (int64_t)to - (int64_t)(from + 5);
    return d >= INT32_MIN && d <= INT32_MAX;
}

// The cave for a detour at `entry` (at most `maxSize` bytes) and the size of the jump that reaches
// it: 5 bytes when it landed within +/-2GB, as AllocNear aims for, else the 14-byte absolute jump.
// A shorter jump steals fewer instructions, so it is less likely to cover a loop or branch target.
LPVOID AllocCave(HANDLE h, uint64_t entry, size_t maxSize, bool x64, size_t& jumpSize)
{
    LPVOID cave = AllocNear(h, entry, maxSize);
    if (!cave) cave = VirtualAllocEx(h, nullptr, maxSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    const uint64_t c = (uint64_t)cave;
    jumpSize = !x64 || (Rel32Reaches(entry, c) && Rel32Reaches(c + maxSize, entry)) ? 5 : JumpSize(true);
    return cave;
}

// Most bytes StealLength can return for a jump of JumpSize(true): the jump plus one more instruction.
constexpr size_t kMaxStolen = 14 + 15;
} // namespace

std::vector<uint8_t> MakeJump(uint64_t from, uint64_t to, bool x64)
{
    std::vector<uint8_t> j;
    if (x64 && !Rel32Reaches(from, to))
    {
        // jmp qword ptr [rip+0]; dq <to>   (absolute, clobbers nothing, any range)
        j = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
        for (int i = 0; i < 8; i++) j.push_back((uint8_t)((to >> (i * 8)) & 0xFF));
    }
    else
    {
        // E9 rel32
        int32_t rel = (int32_t)((int64_t)to - (int64_t)(from + 5));
        j = { 0xE9 };
        for (int i = 0; i < 4; i++) j.push_back((uint8_t)(((uint32_t)rel >> (i * 8)) & 0xFF));
    }
    return j;
}

bool DetourManager::PlanHook(const Process& proc, uint64_t entry, size_t minLen, std::vector<uint8_t>& original,
                             size_t& firstLen, std::string& error)
{
    if (!proc.IsOpen() || !proc.Is64()) { error = "Scripts need a 64-bit game."; return false; }
    DetourManager none; // no detours of its own: nothing to overlap
    size_t len = 0;
    if (!none.StealLength(proc, entry, minLen, len, error)) return false;
    original.resize(len);
    if (!proc.ReadExact(entry, original.data(), len)) { error = "Could not read the code at " + Hex(entry); return false; }
    ZydisDecoder dec = MakeDecoder(true);
    ZydisDecodedInstruction ins;
    firstLen = ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&dec, nullptr, original.data(), len, &ins)) ? ins.length : len;
    return true;
}

bool SkipMovesStack(const std::vector<uint8_t>& code)
{
    if (code.empty()) return false;
    ZydisDecoder dec = MakeDecoder(true);
    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, code.data(), code.size(), &ins, ops))) return false;
    if (ins.meta.category == ZYDIS_CATEGORY_CALL) return false; // it pushes and the callee's ret pops
    for (int i = 0; i < ins.operand_count; i++)
        if (ops[i].type == ZYDIS_OPERAND_TYPE_REGISTER && (ops[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) &&
            (ops[i].reg.value == ZYDIS_REGISTER_RSP || ops[i].reg.value == ZYDIS_REGISTER_ESP ||
             ops[i].reg.value == ZYDIS_REGISTER_SP))
            return true;
    return false;
}

bool DetourManager::StealLength(const Process& proc, uint64_t addr, size_t min, size_t& len, std::string& error)
{
    ZydisDecoder dec = MakeDecoder(proc.Is64());

    uint8_t buf[64];
    size_t got = proc.Read(addr, buf, sizeof(buf));
    if (got == 0)
    {
        error = "Could not read code at " + Hex(addr);
        return false;
    }

    size_t off = 0;
    while (off < min)
    {
        ZydisDecodedInstruction ins;
        if (off >= got || !ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&dec, nullptr, buf + off, got - off, &ins)))
        {
            error = "Could not decode enough instructions at the entry to place a " + std::to_string(min) +
                    "-byte jump.";
            return false;
        }
        off += ins.length;
        // A function that ends (ret / jmp) inside the jump would have its neighbour overwritten,
        // unless what follows is only alignment padding.
        if (off < min && (ins.mnemonic == ZYDIS_MNEMONIC_RET || ins.mnemonic == ZYDIS_MNEMONIC_JMP))
        {
            for (size_t k = off; k < min && k < got; k++)
                if (buf[k] != 0xCC && buf[k] != 0x90)
                {
                    error = "The function at " + Hex(addr) + " is shorter than the " + std::to_string(min) +
                            "-byte jump a detour needs; hooking it would overwrite the code after it.";
                    return false;
                }
        }
    }
    len = off;

    // The new jump must not share bytes with another detour's jump (either way round): its jump
    // back would land mid-instruction, and removing one would write its original bytes over the
    // other's jump. (An exact re-hook of the same entry is handled by the callers.)
    for (const auto& d : m_detours)
        if (addr < d.entry + d.stolenLen && d.entry < addr + len)
        {
            error = "Those bytes overlap the detour at " + Hex(d.entry) + " (" + d.kind +
                    "). Remove it first, or pick an instruction outside it.";
            return false;
        }

    // A loop that starts inside the patched bytes would jump into the middle of the jump and crash
    // the target. Look at the code that follows (where a loop's backward branch would be).
    uint8_t after[512];
    const size_t n = proc.Read(addr + len, after, sizeof(after));
    for (size_t o = 0; o < n;)
    {
        ZydisDecodedInstruction ins;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, after + o, n - o, &ins, ops))) break;
        const uint64_t at = addr + len + o;
        for (int i = 0; i < ins.operand_count_visible; i++)
        {
            if (ops[i].type != ZYDIS_OPERAND_TYPE_IMMEDIATE || !ops[i].imm.is_relative) continue;
            ZyanU64 target = 0;
            if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins, &ops[i], at, &target))) continue;
            if (target > addr && target < addr + len)
            {
                error = "The code at " + Hex(at) + " jumps to " + Hex(target) + ", inside the " + std::to_string(len) +
                        " bytes a detour at " + Hex(addr) + " would overwrite (a loop starts there). Hook an "
                        "instruction a little earlier or later.";
                return false;
            }
        }
        if (ins.mnemonic == ZYDIS_MNEMONIC_INT3) break; // padding: the function ended
        o += ins.length;
    }
    return true;
}

Detour* DetourManager::FindMutable(uint64_t entry)
{
    for (auto& d : m_detours)
        if (d.entry == entry) return &d;
    return nullptr;
}

const Detour* DetourManager::Find(uint64_t entry) const
{
    for (const auto& d : m_detours)
        if (d.entry == entry) return &d;
    return nullptr;
}

const Detour* DetourManager::CaveForAddress(uint64_t addr) const
{
    // Anywhere inside the whole cave allocation - so we never hook a cave address by mistake.
    for (const auto& d : m_detours)
        if (d.cave && addr >= d.cave && addr < d.cave + d.caveSize) return &d;
    return nullptr;
}

bool DetourManager::Redirect(const Process& proc, uint64_t entry, uint64_t target, std::string& error)
{
    if (!proc.IsOpen()) { error = "No process attached"; return false; }
    if (Find(entry)) { error = "This address is already detoured. Remove it first."; return false; }

    const bool x64 = proc.Is64();
    const size_t jsz = JumpSize(x64);
    size_t stolen = 0;
    if (!StealLength(proc, entry, jsz, stolen, error)) return false;

    std::vector<uint8_t> original(stolen);
    if (!proc.ReadExact(entry, original.data(), original.size()))
    {
        error = "Could not read the original bytes at " + Hex(entry);
        return false;
    }

    std::vector<uint8_t> hook = MakeJump(entry, target, x64);
    hook.resize(stolen, 0x90); // pad the rest of the stolen bytes with NOPs
    if (!proc.Write(entry, hook.data(), hook.size()))
    {
        error = "Write failed at " + Hex(entry) + " (page protected?)";
        return false;
    }

    Detour d;
    d.entry = entry;
    d.original = original;
    d.hook = hook;
    d.target = target;
    d.stolenLen = stolen;
    d.kind = "redirect";
    d.location = proc.Symbolize(entry);
    m_detours.push_back(std::move(d));
    return true;
}

bool DetourManager::InstallTrampoline(const Process& proc, uint64_t entry, size_t userBytes, std::string& error)
{
    if (!proc.IsOpen()) { error = "No process attached"; return false; }
    if (Find(entry)) { error = "This address is already detoured. Remove it first."; return false; }

    const bool x64 = proc.Is64();
    // Prefer a cave within +/-2GB of the entry: stolen RIP-relative accesses still reach, and the
    // entry needs only a 5-byte jump.
    size_t jsz = 0;
    LPVOID cave = AllocCave(proc.Handle(), entry, kMaxStolen + userBytes + JumpSize(x64), x64, jsz);
    if (!cave) { error = "VirtualAllocEx failed (code cave could not be allocated)."; return false; }
    auto fail = [&]() { VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE); return false; };
    size_t stolen = 0;
    if (!StealLength(proc, entry, jsz, stolen, error)) return fail();

    std::vector<uint8_t> original(stolen);
    if (!proc.ReadExact(entry, original.data(), original.size()))
    {
        error = "Could not read the original bytes at " + Hex(entry);
        return fail();
    }

    std::vector<uint8_t> relocated = original;

    // If the stolen block ENDS in an unconditional transfer (jmp/ret), control leaves there and
    // never falls through, so the free bytes must go BEFORE that trailing instruction. Otherwise
    // the block falls through and we append a jump back to entry+stolen after the free bytes.
    //   trailing transfer : [head stolen][free NOPs][trailing jmp/ret]
    //   falls through      : [stolen     ][free NOPs][jump back]
    size_t headLen = stolen;        // bytes that fall through; free region goes right after them
    size_t tailLen = 0;             // trailing unconditional transfer kept after the free region
    {
        ZydisDecoder ddec = MakeDecoder(x64);
        size_t off = 0, lastOff = 0, lastLen = 0;
        ZydisMnemonic lastM = ZYDIS_MNEMONIC_INVALID;
        while (off < original.size())
        {
            ZydisDecodedInstruction ins;
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&ddec, nullptr, original.data() + off,
                                                            original.size() - off, &ins)))
                break;
            // Alignment padding after a ret/jmp (StealLength lets a short function be stolen with
            // it) is not the block's last instruction: the transfer before it is.
            if (ins.mnemonic != ZYDIS_MNEMONIC_INT3 && ins.mnemonic != ZYDIS_MNEMONIC_NOP)
            {
                lastOff = off; lastLen = ins.length; lastM = ins.mnemonic;
            }
            off += ins.length;
        }
        // An unconditional jmp or a ret transfers control away (conditional jccs still fall through).
        // The tail runs to the end of the stolen bytes, so any padding after it stays behind it.
        if (lastLen && (lastM == ZYDIS_MNEMONIC_JMP || lastM == ZYDIS_MNEMONIC_RET))
        {
            headLen = lastOff;
            tailLen = stolen - lastOff;
        }
    }
    const bool fallsThrough = (tailLen == 0);

    size_t jmpBack = fallsThrough ? jsz : 0;
    size_t caveSize = stolen + userBytes + jmpBack;
    uint64_t caveAddr = (uint64_t)cave;

    // Relocate the stolen bytes against their real position: head stays at the cave start, the
    // trailing transfer moves down past the free region to caveAddr + headLen + userBytes.
    if (!RelocateStolen(x64, entry, caveAddr, relocated, error))
    {
        VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE);
        return false;
    }
    if (tailLen)
    {
        // Re-relocate just the trailing instruction for its shifted address (it moved by userBytes).
        std::vector<uint8_t> tail(original.begin() + headLen, original.end());
        if (!RelocateStolen(x64, entry + headLen, caveAddr + headLen + userBytes, tail, error))
        {
            VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE);
            return false;
        }
        memcpy(relocated.data() + headLen, tail.data(), tail.size());
    }

    std::vector<uint8_t> caveBytes(caveSize, 0x90);
    memcpy(caveBytes.data(), relocated.data(), headLen);                 // head (falls through)
    // free region: [headLen, headLen + userBytes) stays NOP for your code
    if (tailLen)
        memcpy(caveBytes.data() + headLen + userBytes, relocated.data() + headLen, tailLen);
    if (fallsThrough)
    {
        std::vector<uint8_t> back = MakeJump(caveAddr + stolen + userBytes, entry + stolen, x64);
        memcpy(caveBytes.data() + stolen + userBytes, back.data(), back.size());
    }
    if (!proc.Write(caveAddr, caveBytes.data(), caveBytes.size()))
    {
        error = "Could not write the code cave.";
        VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE);
        return false;
    }

    std::vector<uint8_t> hook = MakeJump(entry, caveAddr, x64);
    hook.resize(stolen, 0x90);
    if (!proc.Write(entry, hook.data(), hook.size()))
    {
        error = "Write failed at " + Hex(entry) + " (page protected?)";
        VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE);
        return false;
    }

    Detour d;
    d.entry = entry;
    d.original = original;
    d.hook = hook;
    d.target = caveAddr;
    d.cave = caveAddr;
    d.caveSize = caveSize;
    d.caveUserSize = userBytes;
    d.caveFreeOff = headLen;   // free region starts here (after fall-through code, before any trailing jmp)
    d.stolenLen = stolen;
    d.kind = "trampoline";
    d.location = proc.Symbolize(entry);
    m_detours.push_back(std::move(d));
    return true;
}

bool DetourManager::ReplaceInstruction(const Process& proc, uint64_t addr, const std::vector<uint8_t>& newInsn,
                                       std::string& error)
{
    if (!proc.IsOpen()) { error = "No process attached"; return false; }
    if (newInsn.empty()) { error = "Nothing to assemble"; return false; }

    // Already hooked here? Don't stack a second trampoline - undo the old one (restoring the
    // original bytes and freeing its cave) and build a fresh one in its place.
    if (Find(addr)) Remove(proc, addr);

    const bool x64 = proc.Is64();

    // Length of the instruction we're replacing.
    ZydisDecoder dec = MakeDecoder(x64);
    uint8_t cb[32];
    size_t cg = proc.Read(addr, cb, sizeof(cb));
    ZydisDecodedInstruction ci;
    if (cg == 0 || !ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&dec, nullptr, cb, cg, &ci)))
    { error = "Could not decode the instruction to replace."; return false; }
    const size_t replLen = ci.length;

    size_t jsz = 0;
    LPVOID cave = AllocCave(proc.Handle(), addr, newInsn.size() + kMaxStolen + JumpSize(x64), x64, jsz);
    if (!cave) { error = "Could not allocate a cave for the larger instruction."; return false; }
    const uint64_t caveAddr = (uint64_t)cave;

    // Steal whole instructions to make room for the jump, keep the originals to restore.
    size_t stolen = 0;
    if (!StealLength(proc, addr, std::max(jsz, replLen), stolen, error)) { VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE); return false; }
    std::vector<uint8_t> original(stolen);
    if (!proc.ReadExact(addr, original.data(), original.size()))
    { error = "Could not read the original bytes at " + Hex(addr); VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE); return false; }

    // The instructions the jump clobbers after the one we're replacing must still run.
    std::vector<uint8_t> remaining(original.begin() + replLen, original.end());
    const size_t caveSize = newInsn.size() + remaining.size() + jsz;

    // cave = [new instruction][remaining stolen instructions][jump back], all RIP-fixed.
    std::vector<uint8_t> n = newInsn;
    if (!RelocateStolen(x64, addr, caveAddr, n, error)) { VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE); return false; }
    std::vector<uint8_t> rem = remaining;
    if (!RelocateStolen(x64, addr + replLen, caveAddr + n.size(), rem, error))
    { VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE); return false; }

    std::vector<uint8_t> caveBytes;
    caveBytes.insert(caveBytes.end(), n.begin(), n.end());
    caveBytes.insert(caveBytes.end(), rem.begin(), rem.end());
    std::vector<uint8_t> back = MakeJump(caveAddr + n.size() + rem.size(), addr + stolen, x64);
    caveBytes.insert(caveBytes.end(), back.begin(), back.end());
    if (!proc.Write(caveAddr, caveBytes.data(), caveBytes.size()))
    { error = "Could not write the cave."; VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE); return false; }

    std::vector<uint8_t> hook = MakeJump(addr, caveAddr, x64);
    hook.resize(stolen, 0x90);
    if (!proc.Write(addr, hook.data(), hook.size()))
    { error = "Write failed at " + Hex(addr) + " (page protected?)"; VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE); return false; }

    Detour d;
    d.entry = addr;
    d.original = original;
    d.hook = hook;
    d.target = caveAddr;
    d.cave = caveAddr;
    d.caveSize = caveSize;
    d.caveUserSize = newInsn.size();
    d.caveFreeOff = 0;   // the replaced instruction sits at the cave start
    d.stolenLen = stolen;
    d.kind = "assemble";
    d.location = proc.Symbolize(addr);
    m_detours.push_back(std::move(d));
    return true;
}

bool DetourManager::SetCaveImmediate(const Process& proc, uint64_t entry, uint64_t value, std::string& error)
{
    if (!proc.IsOpen()) { error = "No process attached"; return false; }
    Detour* d = FindMutable(entry);
    if (!d || !d->cave) { error = "This entry has no cave."; return false; }
    // The layout below ([stolen head][free][back]) is a trampoline's. An "assemble" cave starts with
    // the user's replacement instruction instead, and hooks/redirects have no free bytes.
    if (d->kind != "trampoline") { error = "Only a trampoline cave has free bytes for a new value."; return false; }

    const bool x64 = proc.Is64();
    ZydisDecoder dec = MakeDecoder(x64);

    // Locate the first stolen instruction that carries a plain (non-branch) immediate.
    size_t ao = 0, al = 0;
    bool found = false;
    for (size_t off = 0; off < d->original.size();)
    {
        ZydisDecodedInstruction ins;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, d->original.data() + off, d->original.size() - off, &ins, ops)))
            break;
        for (int i = 0; i < ins.operand_count_visible; i++)
            if (ops[i].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !ops[i].imm.is_relative) { found = true; break; }
        if (found) { ao = off; al = ins.length; break; }
        off += ins.length;
    }
    if (!found) { error = "No immediate instruction was stolen into this cave."; return false; }
    if (ao + al > d->caveFreeOff)
    {
        // It is the trailing jmp/ret kept after the free bytes, not a copy in the head.
        error = "The stolen instruction with a value isn't in the cave's head; edit the cave instead.";
        return false;
    }

    // Free region sits after the fall-through stolen bytes (before any trailing jmp/ret).
    const uint64_t freeStart = d->cave + d->caveFreeOff;

    std::vector<uint8_t> insn(d->original.begin() + ao, d->original.begin() + ao + al);
    std::vector<uint8_t> encoded;
    if (!EncodeImmediateReloc(insn, x64, value, entry + ao, freeStart, encoded, error)) return false;
    if (encoded.size() > d->caveUserSize)
    {
        error = "Not enough free bytes (" + std::to_string(encoded.size()) + " needed, " +
                std::to_string(d->caveUserSize) + " free). Reinstall the cave with more free bytes.";
        return false;
    }

    // Free region = the widened instruction followed by NOPs.
    std::vector<uint8_t> freeBytes(d->caveUserSize, 0x90);
    memcpy(freeBytes.data(), encoded.data(), encoded.size());
    if (!proc.Write(freeStart, freeBytes.data(), freeBytes.size())) { error = "Could not write the cave."; return false; }

    // NOP the stolen copy of that instruction (at the start of the cave) so it isn't applied twice.
    std::vector<uint8_t> nops(al, 0x90);
    proc.Write(d->cave + ao, nops.data(), nops.size());
    return true;
}

bool DetourManager::EditCaveCode(const Process& proc, uint64_t addr, const std::vector<uint8_t>& newInsn,
                                 std::string& error)
{
    if (!proc.IsOpen()) { error = "No process attached"; return false; }
    if (newInsn.empty()) { error = "Nothing to assemble"; return false; }

    const Detour* d = CaveForAddress(addr);
    if (!d) { error = "That address isn't inside a cave."; return false; }

    const bool x64 = proc.Is64();
    // Editable span = the stolen head plus the free bytes; the jump back / trailing jmp after it
    // has to stay last, so it is pinned and excluded. Growth and shrink are absorbed by the free
    // NOP slack, wherever the edit is (a stolen instruction can grow into it just like a new one).
    const uint64_t regionStart = d->cave;
    const size_t regionSize = d->caveFreeOff + d->caveUserSize;
    if (addr < regionStart || addr >= regionStart + regionSize)
    {
        error = "That's the cave's jump back - it has to stay last. Edit an instruction above it.";
        return false;
    }

    // Snapshot the editable span so we can reflow the instructions after the edit point.
    std::vector<uint8_t> region(regionSize);
    if (!proc.ReadExact(regionStart, region.data(), region.size()))
    { error = "Could not read the cave."; return false; }

    const size_t editOff = (size_t)(addr - regionStart);

    // Length of the instruction currently at the edit point (a lone NOP when writing into padding).
    ZydisDecoder dec = MakeDecoder(x64);
    ZydisDecodedInstruction oldIns;
    size_t oldLen = 1;
    if (ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&dec, nullptr, region.data() + editOff,
                                                   region.size() - editOff, &oldIns)))
        oldLen = oldIns.length;

    // Used content ends after the last instruction that isn't a one-byte NOP; the rest is free
    // padding. Decoded, not byte-trimmed: a real instruction can end in 0x90 (lea rcx,[rbp-70h]).
    size_t used = region.size();
    while (used > 0 && region[used - 1] == 0x90) --used; // fallback if the region doesn't decode
    {
        size_t off = 0, lastEnd = 0;
        bool clean = true;
        while (off < region.size())
        {
            ZydisDecodedInstruction ins;
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&dec, nullptr, region.data() + off, region.size() - off, &ins)))
            {
                clean = false;
                break;
            }
            if (!(ins.length == 1 && region[off] == 0x90)) lastEnd = off + ins.length;
            off += ins.length;
        }
        if (clean) used = lastEnd;
    }

    // The real instructions after the one being edited (none if we're editing in the padding).
    const size_t tailStart = editOff + oldLen;
    std::vector<uint8_t> tail;
    if (tailStart < used) tail.assign(region.begin() + tailStart, region.begin() + used);

    const size_t newUsed = editOff + newInsn.size() + tail.size();
    if (newUsed > regionSize)
    {
        error = "Not enough free bytes (" + std::to_string(newUsed) + " needed, " +
                std::to_string(regionSize) + " in the cave). Reinstall the cave with more room.";
        return false;
    }

    // The tail moves by (newLen - oldLen); fix its RIP-relative / relative operands for the shift.
    const size_t newTailStart = editOff + newInsn.size();
    if (!tail.empty() && newTailStart != tailStart)
    {
        if (!RelocateStolen(x64, regionStart + tailStart, regionStart + newTailStart, tail, error))
            return false;
    }

    // Rebuild: [bytes before edit][new instruction][shifted tail][NOP padding].
    std::vector<uint8_t> out(regionSize, 0x90);
    memcpy(out.data(), region.data(), editOff);
    memcpy(out.data() + editOff, newInsn.data(), newInsn.size());
    if (!tail.empty()) memcpy(out.data() + newTailStart, tail.data(), tail.size());

    if (!proc.Write(regionStart, out.data(), out.size()))
    { error = "Write failed (page protected?)"; return false; }
    return true;
}

bool DetourManager::InstallHook(const Process& proc, uint64_t entry, uint64_t hookFn, uint64_t& trampoline,
                                std::string& error, const char* kind)
{
    if (!proc.IsOpen()) { error = "No process attached"; return false; }
    if (!proc.Is64()) { error = "Scripts need a 64-bit target."; return false; }
    if (Find(entry)) { error = "This address is already detoured. Remove it first."; return false; }

    // 16-byte dispatch: FF 25 02 00 00 00 (jmp [rip+2]), two int3s, then the 8-byte aligned slot.
    constexpr size_t kDispatch = 16;
    size_t jsz = 0;
    LPVOID cave = AllocCave(proc.Handle(), entry, kDispatch + kMaxStolen + JumpSize(true), true, jsz);
    if (!cave) { error = "VirtualAllocEx failed (code cave could not be allocated)."; return false; }
    size_t stolen = 0;
    if (!StealLength(proc, entry, jsz, stolen, error)) { VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE); return false; }

    std::vector<uint8_t> original(stolen);
    if (!proc.ReadExact(entry, original.data(), original.size()))
    {
        error = "Could not read the original bytes at " + Hex(entry);
        VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE);
        return false;
    }

    // Does the stolen block end in a jmp/ret? Then it never falls through and needs no jump back.
    bool fallsThrough = true;
    size_t firstLen = 0; // the hooked instruction itself
    {
        ZydisDecoder ddec = MakeDecoder(true);
        size_t off = 0;
        ZydisMnemonic lastM = ZYDIS_MNEMONIC_INVALID;
        while (off < original.size())
        {
            ZydisDecodedInstruction ins;
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&ddec, nullptr, original.data() + off,
                                                            original.size() - off, &ins)))
                break;
            if (!firstLen) firstLen = ins.length;
            lastM = ins.mnemonic;
            off += ins.length;
        }
        fallsThrough = !(lastM == ZYDIS_MNEMONIC_JMP || lastM == ZYDIS_MNEMONIC_RET);
    }
    if (!firstLen) firstLen = stolen;

    const size_t caveSize = kDispatch + stolen + (fallsThrough ? jsz : 0);
    const uint64_t caveAddr = (uint64_t)cave;
    const uint64_t tramp = caveAddr + kDispatch;

    std::vector<uint8_t> relocated = original;
    if (!RelocateStolen(true, entry, tramp, relocated, error))
    {
        VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE);
        return false;
    }

    std::vector<uint8_t> caveBytes(caveSize, 0xCC);
    const uint8_t dispatch[8] = { 0xFF, 0x25, 0x02, 0x00, 0x00, 0x00, 0xCC, 0xCC };
    memcpy(caveBytes.data(), dispatch, sizeof(dispatch));
    // hookFn == 0 means "passthrough": point the slot at the trampoline so the hook runs the
    // original unchanged until a build with a HOOK for this address publishes a thunk to swap in.
    uint64_t slot = hookFn ? hookFn : tramp;
    memcpy(caveBytes.data() + 8, &slot, 8);
    memcpy(caveBytes.data() + kDispatch, relocated.data(), stolen);
    if (fallsThrough)
    {
        std::vector<uint8_t> back = MakeJump(tramp + stolen, entry + stolen, true);
        memcpy(caveBytes.data() + kDispatch + stolen, back.data(), back.size());
    }
    if (!proc.Write(caveAddr, caveBytes.data(), caveBytes.size()))
    {
        error = "Could not write the code cave.";
        VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE);
        return false;
    }

    std::vector<uint8_t> hook = MakeJump(entry, caveAddr, true);
    hook.resize(stolen, 0x90);
    if (!proc.Write(entry, hook.data(), hook.size()))
    {
        error = "Write failed at " + Hex(entry) + " (page protected?)";
        VirtualFreeEx(proc.Handle(), cave, 0, MEM_RELEASE);
        return false;
    }

    Detour d;
    d.entry = entry;
    d.original = original;
    d.hook = hook;
    d.target = slot;
    d.cave = caveAddr;
    d.caveSize = caveSize;
    d.stolenLen = stolen;
    d.kind = kind;
    d.slotHook = true;
    d.trampoline = tramp;
    // Leaving out the hooked instruction: carry on with the stolen code after it, or, when it was the
    // only one stolen, with the untouched original code right after the patch.
    d.skipTo = firstLen < stolen ? tramp + firstLen : entry + stolen;
    d.location = proc.Symbolize(entry);
    m_detours.push_back(std::move(d));
    trampoline = tramp;
    return true;
}

bool DetourManager::SetHookTarget(const Process& proc, uint64_t entry, uint64_t hookFn)
{
    Detour* d = FindMutable(entry);
    if (!d || !d->slotHook) return false;
    // One aligned 8-byte store, so a thread passing through the dispatch sees the old or new target.
    if (!proc.Write(d->cave + 8, &hookFn, 8)) return false;
    d->target = hookFn;
    return true;
}

void DetourManager::SetEnabled(const Process& proc, uint64_t entry, bool enabled)
{
    Detour* d = FindMutable(entry);
    if (!d || d->enabled == enabled) return;
    const std::vector<uint8_t>& bytes = enabled ? d->hook : d->original;
    if (proc.Write(entry, bytes.data(), bytes.size())) d->enabled = enabled;
}

namespace
{
// The target's threads, suspended while a detour is taken out (resumed by the destructor).
struct SuspendedThreads
{
    std::vector<HANDLE> threads;
    bool is64 = true;
    SuspendedThreads(DWORD pid, bool x64) : is64(x64)
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) return;
        THREADENTRY32 te{ sizeof(te) };
        for (BOOL ok = Thread32First(snap, &te); ok; ok = Thread32Next(snap, &te))
        {
            if (te.th32OwnerProcessID != pid) continue;
            HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE,
                                  te.th32ThreadID);
            if (!h) continue;
            if (SuspendThread(h) == (DWORD)-1) { CloseHandle(h); continue; }
            threads.push_back(h);
        }
        CloseHandle(snap);
    }
    ~SuspendedThreads()
    {
        for (HANDLE h : threads) { ResumeThread(h); CloseHandle(h); }
    }
    // Is any thread's instruction pointer inside one of the ranges?
    bool AnyIn(uint64_t a0, uint64_t a1, uint64_t b0, uint64_t b1) const
    {
        for (HANDLE h : threads)
        {
            uint64_t ip = 0;
            if (is64)
            {
                CONTEXT c{};
                c.ContextFlags = CONTEXT_CONTROL;
                if (!GetThreadContext(h, &c)) continue;
                ip = c.Rip;
            }
            else
            {
                WOW64_CONTEXT c{};
                c.ContextFlags = WOW64_CONTEXT_CONTROL;
                if (!Wow64GetThreadContext(h, &c)) continue;
                ip = c.Eip;
            }
            if ((ip >= a0 && ip < a1) || (ip >= b0 && ip < b1)) return true;
        }
        return false;
    }
};
} // namespace

void DetourManager::Remove(const Process& proc, uint64_t entry)
{
    for (auto it = m_detours.begin(); it != m_detours.end(); ++it)
        if (it->entry == entry)
        {
            // Put the original bytes back and free the cave with the game's threads stopped, and
            // only while none of them is executing the patched bytes or the cave: a thread on the
            // 2nd stolen instruction would run jump bytes mid-instruction, one in a freed cave faults.
            const uint64_t caveEnd = it->cave + std::max<size_t>(it->caveSize, 1);
            if (it->slotHook && it->cave)
            {
                // A C++ hook's cave is never freed. The script's hook body runs outside the cave (in the
                // script DLL, where no IP check can see it) and may still jump to the trampoline or
                // skipTo, or call Original(), after this returns; a thread may also be parked in the
                // dispatch. So point the slot at the trampoline (the dispatch becomes a passthrough),
                // put the original bytes back, and leave the cave allocated: its trampoline replays the
                // stolen instructions and jumps back to entry + stolen, which is correct original code
                // again. Costs one small allocation per removed hook, in exchange for no crash.
                const uint64_t tramp = it->trampoline ? it->trampoline : it->cave + 16;
                proc.Write(it->cave + 8, &tramp, 8);
                for (int attempt = 0; attempt < 20; attempt++)
                {
                    if (attempt) Sleep(1);
                    SuspendedThreads st(proc.Pid(), proc.Is64());
                    // Only the patched entry bytes matter now: a thread mid-way through them would run
                    // the tail of the jump instruction. Threads in the cave are fine, it stays.
                    if (st.AnyIn(entry + 1, entry + it->original.size(), 0, 0) && attempt < 19) continue;
                    proc.Write(entry, it->original.data(), it->original.size());
                    break;
                }
                m_detours.erase(it);
                return;
            }
            bool restored = false, idle = false;
            for (int attempt = 0; attempt < 20 && !idle; attempt++)
            {
                if (attempt) Sleep(1);
                SuspendedThreads st(proc.Pid(), proc.Is64());
                idle = !st.AnyIn(entry, entry + it->original.size(), it->cave, it->cave ? caveEnd : 0);
                if (idle || attempt == 19) restored = proc.Write(entry, it->original.data(), it->original.size());
                // Freed only once nothing can be in it (or come back into it through the entry).
                if (idle && restored && it->cave) VirtualFreeEx(proc.Handle(), (LPVOID)it->cave, 0, MEM_RELEASE);
            }
            m_detours.erase(it);
            return;
        }
}

void DetourManager::RestoreAll(const Process& proc)
{
    for (auto& d : m_detours)
    {
        proc.Write(d.entry, d.original.data(), d.original.size());
        d.enabled = false;
    }
}

void DetourManager::Clear() { m_detours.clear(); }

bool DetourManager::Adopt(const Detour& d)
{
    if (Find(d.entry)) return false;
    m_detours.push_back(d);
    return true;
}
