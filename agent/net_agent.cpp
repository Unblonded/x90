// net_agent.dll - injected by x90's Packets window. Records what the program sends and receives through
// Winsock, and the plaintext of its Schannel (TLS) traffic. See src/code/netsniff_ipc.h.
//
// Hooks: inline, on the functions themselves (not import slots), so calls through GetProcAddress, from
// other system DLLs (WinHTTP, WinINet, .NET) and from inside ws2_32 are all seen. The first 5+ bytes
// of each function are copied to a trampoline next to it (RIP-relative operands re-aimed with Zydis)
// and replaced by a jmp to a relay that jumps to our hook. A thread-local depth keeps calls made
// inside a hooked call (send -> WSASend inside ws2_32) from being recorded twice.
//
// Overlapped receives: the buffers are remembered by OVERLAPPED when the call is made, and recorded
// when the program takes the completion from its port (NtRemoveIoCompletion[Ex],
// NtWaitForWorkViaWorkerFactory) or, failing that (an event, a completion routine), when a watcher
// thread sees the OVERLAPPED finish.
//
// Unloading: hooks are restored only where they are still ours. The DLL waits for calls still inside
// its hooks (a blocking recv can sit there for a long time), then frees itself; until then it stays
// loaded doing nothing.
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#define SECURITY_WIN32
#include <sspi.h>
#include <psapi.h>

#include <Zydis/Zydis.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

#include "code/netsniff_ipc.h"

using namespace netipc;

namespace
{
HMODULE g_self;
Block* g_block;
HANDLE g_mapping;
std::atomic<long> g_inflight{ 0 };  // threads inside one of our hooks
std::atomic<bool> g_unhooked{ false };
std::atomic<uint32_t> g_seq{ 0 };
SRWLOCK g_ringLock = SRWLOCK_INIT;

struct Inflight
{
    Inflight() { g_inflight.fetch_add(1); }
    ~Inflight() { g_inflight.fetch_sub(1); }
};

// Calls made from inside a hooked call (ws2_32's send uses its own WSASend) are not recorded again.
thread_local int t_depth = 0;
thread_local SOCKET t_lastSocket = 0; // for TLS records: Schannel doesn't say which socket
struct Depth
{
    bool outer;
    Depth() : outer(t_depth++ == 0) {}
    ~Depth() { t_depth--; }
};

// Keeps the program's last error across our own work after the real call.
struct KeepError
{
    DWORD e;
    int wsa;
    KeepError() : e(GetLastError()), wsa(WSAGetLastError()) {}
    ~KeepError() { SetLastError(e); WSASetLastError(wsa); }
};

// ------------------------------------------------------------------------------- ring
bool Capturing() { return !g_unhooked.load(std::memory_order_relaxed) && g_block && g_block->capture && !g_block->stop; }

// A copy that survives the program's buffer having gone (a completion seen late).
bool SafeCopy(void* dst, const void* src, size_t n)
{
    __try
    {
        memcpy(dst, src, n);
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return false;
    }
}

struct Piece
{
    const void* p;
    size_t n;
};

void Write(uint8_t kind, uint8_t flags, uint16_t api, SOCKET s, uint64_t tls, const Addr& local, const Addr& remote,
           const Piece* pieces, size_t count, size_t full)
{
    const uint32_t snap = std::max<uint32_t>(64, std::min<uint32_t>(g_block->snap ? g_block->snap : kDefaultSnap, kRingSize / 4));
    const uint32_t len = (uint32_t)std::min<size_t>(full, snap);
    if (len < full) flags |= kFlagTruncated;
    const uint32_t size = (uint32_t)((sizeof(Rec) + len + 7) & ~7ull);

    AcquireSRWLockExclusive(&g_ringLock);
    uint64_t head = g_block->head;
    const uint64_t tail = g_block->tail;
    uint32_t pos = (uint32_t)(head % kRingSize);
    const uint32_t toEnd = kRingSize - pos;
    const uint64_t need = size + (toEnd < size ? toEnd : 0);
    if (head - tail + need > kRingSize)
    {
        g_block->dropped = g_block->dropped + 1;
        ReleaseSRWLockExclusive(&g_ringLock);
        return;
    }
    if (toEnd < size)
    {
        Rec* pad = (Rec*)(g_block->ring + pos);
        pad->size = toEnd;
        pad->kind = kPad;
        head += toEnd;
        pos = 0;
    }
    Rec* r = (Rec*)(g_block->ring + pos);
    memset(r, 0, sizeof(Rec));
    r->size = size;
    r->kind = kind;
    r->flags = flags;
    r->api = api;
    r->tid = GetCurrentThreadId();
    r->len = len;
    r->full = (uint32_t)std::min<size_t>(full, 0xFFFFFFFFu);
    r->seq = g_seq.fetch_add(1);
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    r->time = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    r->socket = (uint64_t)s;
    r->tls = tls;
    r->local = local;
    r->remote = remote;
    uint8_t* out = (uint8_t*)(r + 1);
    size_t left = len;
    for (size_t i = 0; i < count && left; i++)
    {
        const size_t n = std::min(left, pieces[i].n);
        if (n && !SafeCopy(out, pieces[i].p, n)) memset(out, 0, n);
        out += n;
        left -= n;
    }
    MemoryBarrier();
    g_block->head = head + size;
    ReleaseSRWLockExclusive(&g_ringLock);
}

// ------------------------------------------------------------------------------- sockets
void ToAddr(const sockaddr* sa, int salen, Addr& a)
{
    memset(&a, 0, sizeof(a));
    if (!sa) return;
    __try
    {
        if (sa->sa_family == AF_INET && salen >= (int)sizeof(sockaddr_in))
        {
            const auto* in = (const sockaddr_in*)sa;
            a.family = AF_INET;
            a.port = ntohs(in->sin_port);
            memcpy(a.ip, &in->sin_addr, 4);
        }
        else if (sa->sa_family == AF_INET6 && salen >= (int)sizeof(sockaddr_in6))
        {
            const auto* in6 = (const sockaddr_in6*)sa;
            a.family = AF_INET6;
            a.port = ntohs(in6->sin6_port);
            memcpy(a.ip, &in6->sin6_addr, 16);
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        memset(&a, 0, sizeof(a));
    }
}

struct SockInfo
{
    Addr local{}, remote{};
    bool udp = false;
    bool haveRemote = false;
};
SRWLOCK g_sockLock = SRWLOCK_INIT;
std::unordered_map<SOCKET, SockInfo> g_socks;

// The real getsockname / getpeername / getsockopt: not hooked, so safe to call from a hook.
SockInfo Info(SOCKET s)
{
    AcquireSRWLockShared(&g_sockLock);
    auto it = g_socks.find(s);
    if (it != g_socks.end() && it->second.haveRemote)
    {
        SockInfo i = it->second;
        ReleaseSRWLockShared(&g_sockLock);
        return i;
    }
    ReleaseSRWLockShared(&g_sockLock);

    SockInfo i;
    sockaddr_storage ss{};
    int n = sizeof(ss);
    if (getsockname(s, (sockaddr*)&ss, &n) == 0) ToAddr((sockaddr*)&ss, n, i.local);
    n = sizeof(ss);
    if (getpeername(s, (sockaddr*)&ss, &n) == 0)
    {
        ToAddr((sockaddr*)&ss, n, i.remote);
        i.haveRemote = true;
    }
    int type = 0, tl = sizeof(type);
    if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&type, &tl) == 0) i.udp = type == SOCK_DGRAM;
    AcquireSRWLockExclusive(&g_sockLock);
    if (g_socks.size() > 65536) g_socks.clear();
    g_socks[s] = i;
    ReleaseSRWLockExclusive(&g_sockLock);
    return i;
}

void Forget(SOCKET s)
{
    AcquireSRWLockExclusive(&g_sockLock);
    g_socks.erase(s);
    ReleaseSRWLockExclusive(&g_sockLock);
}

// TLS context -> the socket it was last seen with.
SRWLOCK g_tlsLock = SRWLOCK_INIT;
std::unordered_map<uint64_t, SOCKET> g_tlsSock;

void RecordData(uint8_t kind, uint16_t api, SOCKET s, const Piece* pieces, size_t count, size_t full, uint8_t flags = 0,
                const sockaddr* peer = nullptr, int peerLen = 0)
{
    t_lastSocket = s; // always track for TLS hooks (Schannel and OpenSSL) even when raw is off
    if (!full || !g_block->raw) return;
    SockInfo i = Info(s);
    if (peer) ToAddr(peer, peerLen, i.remote);
    if (i.udp) flags |= kFlagUdp;
    Write(kind, flags, api, s, 0, i.local, i.remote, pieces, count, full);
}

// The buffers of a WSABUF array, up to `bytes` in all.
size_t Pieces(const WSABUF* bufs, DWORD count, size_t bytes, std::vector<Piece>& out)
{
    size_t total = 0;
    __try
    {
        for (DWORD i = 0; i < count && total < bytes; i++)
        {
            const size_t n = std::min<size_t>(bufs[i].len, bytes - total);
            out.push_back({ bufs[i].buf, n });
            total += n;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
    }
    return total;
}

// ------------------------------------------------------------------------------- overlapped receives
struct Pending
{
    SOCKET s;
    uint16_t api;
    std::vector<WSABUF> bufs;
    sockaddr* from;
    LPINT fromLen;
    ULONGLONG since;
};
SRWLOCK g_pendLock = SRWLOCK_INIT;
std::unordered_map<LPWSAOVERLAPPED, Pending> g_pending;
std::atomic<long> g_pendCount{ 0 };

void AddPending(LPWSAOVERLAPPED ov, Pending&& p)
{
    AcquireSRWLockExclusive(&g_pendLock);
    if (g_pending.insert_or_assign(ov, std::move(p)).second) g_pendCount.fetch_add(1);
    ReleaseSRWLockExclusive(&g_pendLock);
}

bool TakePending(LPWSAOVERLAPPED ov, Pending& out)
{
    if (!g_pendCount.load(std::memory_order_relaxed)) return false;
    AcquireSRWLockExclusive(&g_pendLock);
    auto it = g_pending.find(ov);
    const bool found = it != g_pending.end();
    if (found)
    {
        out = std::move(it->second);
        g_pending.erase(it);
        g_pendCount.fetch_sub(1);
    }
    ReleaseSRWLockExclusive(&g_pendLock);
    return found;
}

void Completed(const Pending& p, size_t bytes)
{
    if (!bytes || !Capturing()) return;
    std::vector<Piece> pieces;
    const size_t n = Pieces(p.bufs.data(), (DWORD)p.bufs.size(), bytes, pieces);
    int fromLen = 0;
    if (p.from && p.fromLen) SafeCopy(&fromLen, p.fromLen, sizeof(int));
    RecordData(kRecv, p.api, p.s, pieces.data(), pieces.size(), n, kFlagAsync, p.from, fromLen);
}

// A completion packet came out of a port: is it one of ours?
void OnCompletion(void* apc, LONG status, ULONG_PTR info)
{
    Pending p;
    if (!apc || !TakePending((LPWSAOVERLAPPED)apc, p)) return;
    if (status >= 0) Completed(p, info);
}

// The watcher: receives whose completion we didn't see (an event, GetOverlappedResult, a completion routine).
void SweepPending()
{
    if (!g_pendCount.load(std::memory_order_relaxed)) return;
    std::vector<std::pair<Pending, size_t>> done;
    const ULONGLONG now = GetTickCount64();
    AcquireSRWLockExclusive(&g_pendLock);
    for (auto it = g_pending.begin(); it != g_pending.end();)
    {
        ULONG_PTR internal = 0, high = 0;
        const bool readable = SafeCopy(&internal, &it->first->Internal, sizeof(internal)) &&
                              SafeCopy(&high, &it->first->InternalHigh, sizeof(high));
        const bool finished = readable && internal != 0x103 /*STATUS_PENDING*/;
        if (finished || !readable || now - it->second.since > 120000)
        {
            if (finished && (LONG)internal >= 0) done.push_back({ std::move(it->second), (size_t)high });
            it = g_pending.erase(it);
            g_pendCount.fetch_sub(1);
        }
        else ++it;
    }
    ReleaseSRWLockExclusive(&g_pendLock);
    for (auto& d : done) Completed(d.first, d.second);
}

// ------------------------------------------------------------------------------- inline hooks
struct Hook
{
    const char* module;
    const char* name;
    void* detour;
    void** original;
    uint8_t* target = nullptr;
    uint8_t saved[8] = {};
    uint8_t* slot = nullptr; // relay (+0) and trampoline (+16)
};

// Trampoline memory within +-2 GB of the hooked code (rel32 jumps and re-aimed RIP operands).
struct Pool
{
    uint8_t* base;
    size_t used;
};
std::vector<Pool> g_pools;
constexpr size_t kPoolSize = 64 * 1024;
constexpr size_t kSlot = 64;

uint8_t* AllocNear(uint8_t* target)
{
    for (Pool& p : g_pools)
        if (p.used + kSlot <= kPoolSize && std::llabs((long long)(p.base - target)) < 0x70000000LL)
        {
            uint8_t* s = p.base + p.used;
            p.used += kSlot;
            return s;
        }
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    const uintptr_t gran = si.dwAllocationGranularity;
    const uintptr_t t = (uintptr_t)target;
    const uintptr_t lo = t > 0x70000000ull ? t - 0x70000000ull : (uintptr_t)si.lpMinimumApplicationAddress;
    const uintptr_t hi = t + 0x70000000ull;
    // Search downwards first (below a DLL is usually free), then upwards.
    for (int dir = -1; dir <= 1; dir += 2)
        for (uintptr_t a = (t & ~(gran - 1)) + dir * gran; a > lo && a < hi; a += dir * gran)
        {
            MEMORY_BASIC_INFORMATION mbi;
            if (!VirtualQuery((void*)a, &mbi, sizeof(mbi))) break;
            if (mbi.State != MEM_FREE) continue;
            if (void* p = VirtualAlloc((void*)a, kPoolSize, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE))
            {
                g_pools.push_back({ (uint8_t*)p, kSlot });
                return (uint8_t*)p;
            }
        }
    return nullptr;
}

void PutAbsJmp(uint8_t* at, const void* to)
{
    at[0] = 0xFF;
    at[1] = 0x25;
    memset(at + 2, 0, 4); // jmp [rip+0]
    memcpy(at + 6, &to, 8);
}

// Writes the first 8 bytes of `at`: one interlocked store when they are one aligned qword.
void Patch8(uint8_t* at, const uint8_t* bytes)
{
    DWORD old;
    VirtualProtect(at, 8, PAGE_EXECUTE_READWRITE, &old);
    if (((uintptr_t)at & 7) == 0)
    {
        int64_t v;
        memcpy(&v, bytes, 8);
        InterlockedExchange64((volatile LONG64*)at, v);
    }
    else memcpy(at, bytes, 8);
    VirtualProtect(at, 8, old, &old);
    FlushInstructionCache(GetCurrentProcess(), at, 8);
}

ZydisDecoder g_dec;

// Where the code really starts: follows the jmp a function may begin with (a forwarder, a hot patch).
uint8_t* Resolve(uint8_t* p)
{
    for (int hop = 0; hop < 4; hop++)
    {
        ZydisDecodedInstruction in;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&g_dec, p, 16, &in, ops))) return p;
        if (in.mnemonic != ZYDIS_MNEMONIC_JMP) return p;
        if (ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[0].imm.is_relative)
            p = p + in.length + ops[0].imm.value.s;
        else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[0].mem.base == ZYDIS_REGISTER_RIP)
        {
            uint8_t* to = nullptr;
            if (!SafeCopy(&to, p + in.length + ops[0].mem.disp.value, 8) || !to) return p;
            p = to;
        }
        else return p;
    }
    return p;
}

std::string Install(Hook& h)
{
    HMODULE m = GetModuleHandleA(h.module);
    if (!m) return "not loaded";
    uint8_t* fn = (uint8_t*)GetProcAddress(m, h.name);
    if (!fn) return "not exported";
    fn = Resolve(fn);
    uint8_t* slot = AllocNear(fn);
    if (!slot) return "no memory nearby";
    uint8_t* tramp = slot + 16;

    // Copy whole instructions until at least 5 bytes are covered.
    size_t stolen = 0;
    while (stolen < 5)
    {
        ZydisDecodedInstruction in;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&g_dec, fn + stolen, 16, &in, ops))) return "undecodable";
        if (in.meta.category == ZYDIS_CATEGORY_RET || in.meta.category == ZYDIS_CATEGORY_INTERRUPT ||
            in.meta.category == ZYDIS_CATEGORY_UNCOND_BR || in.meta.category == ZYDIS_CATEGORY_COND_BR ||
            in.meta.category == ZYDIS_CATEGORY_CALL)
            return "too short to hook";
        if (stolen + in.length > 32) return "prologue too long";
        memcpy(tramp + stolen, fn + stolen, in.length);
        if (in.attributes & ZYDIS_ATTRIB_IS_RELATIVE)
        {
            // Only RIP-relative memory operands can move: re-aim the 32-bit displacement.
            if (in.raw.disp.size != 32) return "relative code in the prologue";
            const int64_t target = (int64_t)(fn + stolen + in.length) + in.raw.disp.value;
            const int64_t disp = target - (int64_t)(tramp + stolen + in.length);
            if (disp != (int32_t)disp) return "trampoline too far";
            const int32_t d32 = (int32_t)disp;
            memcpy(tramp + stolen + in.raw.disp.offset, &d32, 4);
        }
        stolen += in.length;
    }
    PutAbsJmp(tramp + stolen, fn + stolen);
    PutAbsJmp(slot, h.detour);
    FlushInstructionCache(GetCurrentProcess(), slot, kSlot);

    *h.original = tramp;
    h.target = fn;
    h.slot = slot;
    memcpy(h.saved, fn, 8);
    uint8_t patch[8];
    memcpy(patch, fn, 8);
    patch[0] = 0xE9;
    const int32_t rel = (int32_t)(slot - (fn + 5));
    memcpy(patch + 1, &rel, 4);
    Patch8(fn, patch);
    return {};
}

// Puts the bytes back if the jmp there is still ours. false: something hooked on top since.
bool Uninstall(Hook& h)
{
    if (!h.target) return true;
    uint8_t now[5];
    memcpy(now, h.target, 5);
    const int32_t rel = (int32_t)(h.slot - (h.target + 5));
    if (now[0] != 0xE9 || memcmp(now + 1, &rel, 4) != 0) return false;
    uint8_t restore[8];
    memcpy(restore, h.target, 8);
    memcpy(restore, h.saved, 5);
    Patch8(h.target, restore);
    h.target = nullptr;
    return true;
}

// ------------------------------------------------------------------------------- Winsock hooks
using SendFn = int(WSAAPI*)(SOCKET, const char*, int, int);
using RecvFn = int(WSAAPI*)(SOCKET, char*, int, int);
using SendToFn = int(WSAAPI*)(SOCKET, const char*, int, int, const sockaddr*, int);
using RecvFromFn = int(WSAAPI*)(SOCKET, char*, int, int, sockaddr*, int*);
using WSASendFn = int(WSAAPI*)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
using WSARecvFn = int(WSAAPI*)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
using WSASendToFn = int(WSAAPI*)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const sockaddr*, int, LPWSAOVERLAPPED,
                                 LPWSAOVERLAPPED_COMPLETION_ROUTINE);
using WSARecvFromFn = int(WSAAPI*)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD, sockaddr*, LPINT, LPWSAOVERLAPPED,
                                   LPWSAOVERLAPPED_COMPLETION_ROUTINE);
using ConnectFn = int(WSAAPI*)(SOCKET, const sockaddr*, int);
using WSAConnectFn = int(WSAAPI*)(SOCKET, const sockaddr*, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS);
using CloseFn = int(WSAAPI*)(SOCKET);
using EncryptFn = SECURITY_STATUS(SEC_ENTRY*)(PCtxtHandle, ULONG, PSecBufferDesc, ULONG);
using DecryptFn = SECURITY_STATUS(SEC_ENTRY*)(PCtxtHandle, PSecBufferDesc, ULONG, PULONG);
// ntdll: forwarded with every argument slot, so the exact prototypes don't matter beyond what we read.
using NtRemoveFn = LONG(NTAPI*)(HANDLE, PVOID*, PVOID*, PVOID, PVOID);
using NtRemoveExFn = LONG(NTAPI*)(HANDLE, PVOID, ULONG, PULONG, PVOID, BOOLEAN);
using NtWorkFn = LONG(NTAPI*)(HANDLE, PVOID, ULONG, PULONG, PVOID, PVOID);

SendFn o_send;
RecvFn o_recv;
SendToFn o_sendto;
RecvFromFn o_recvfrom;
WSASendFn o_WSASend;
WSARecvFn o_WSARecv;
WSASendToFn o_WSASendTo;
WSARecvFromFn o_WSARecvFrom;
ConnectFn o_connect;
WSAConnectFn o_WSAConnect;
CloseFn o_closesocket;
EncryptFn o_Encrypt;
DecryptFn o_Decrypt;
NtRemoveFn o_NtRemove;
NtRemoveExFn o_NtRemoveEx;
NtWorkFn o_NtWork;

// OpenSSL / LibreSSL: SSL_write / SSL_read, and the _ex forms OpenSSL 1.1.1+ also exports.
using SslWriteFn = int (*)(void*, const void*, int);
using SslReadFn = int (*)(void*, void*, int);
using SslWriteExFn = int (*)(void*, const void*, size_t, size_t*);
using SslReadExFn = int (*)(void*, void*, size_t, size_t*);
using SslGetFdFn = int (*)(const void*);
SslWriteFn o_SSL_write;
SslReadFn o_SSL_read;
SslWriteExFn o_SSL_write_ex;
SslReadExFn o_SSL_read_ex;
SslGetFdFn g_SSL_get_fd; // not hooked: asks a connection for its socket

int WSAAPI Hk_send(SOCKET s, const char* buf, int len, int flags)
{
    Inflight in;
    Depth d;
    const int r = o_send(s, buf, len, flags);
    if (d.outer && r > 0 && Capturing())
    {
        KeepError keep;
        Piece p{ buf, (size_t)r };
        RecordData(kSend, kApiSend, s, &p, 1, (size_t)r);
    }
    return r;
}

int WSAAPI Hk_recv(SOCKET s, char* buf, int len, int flags)
{
    Inflight in;
    Depth d;
    const int r = o_recv(s, buf, len, flags);
    if (d.outer && r > 0 && Capturing())
    {
        KeepError keep;
        Piece p{ buf, (size_t)r };
        RecordData(kRecv, kApiRecv, s, &p, 1, (size_t)r);
    }
    return r;
}

int WSAAPI Hk_sendto(SOCKET s, const char* buf, int len, int flags, const sockaddr* to, int tolen)
{
    Inflight in;
    Depth d;
    const int r = o_sendto(s, buf, len, flags, to, tolen);
    if (d.outer && r > 0 && Capturing())
    {
        KeepError keep;
        Piece p{ buf, (size_t)r };
        RecordData(kSend, kApiSendTo, s, &p, 1, (size_t)r, 0, to, tolen);
    }
    return r;
}

int WSAAPI Hk_recvfrom(SOCKET s, char* buf, int len, int flags, sockaddr* from, int* fromlen)
{
    Inflight in;
    Depth d;
    const int r = o_recvfrom(s, buf, len, flags, from, fromlen);
    if (d.outer && r > 0 && Capturing())
    {
        KeepError keep;
        Piece p{ buf, (size_t)r };
        int fl = 0;
        if (from && fromlen) SafeCopy(&fl, fromlen, sizeof(int));
        RecordData(kRecv, kApiRecvFrom, s, &p, 1, (size_t)r, 0, from, fl);
    }
    return r;
}

// Sends: the bytes are in the buffers at the call, overlapped or not.
int SendCommon(uint16_t api, SOCKET s, LPWSABUF bufs, DWORD count, const sockaddr* to, int tolen,
               const std::function<int()>& call)
{
    Inflight in;
    Depth d;
    const bool rec = d.outer && Capturing();
    std::vector<Piece> pieces;
    size_t total = 0;
    if (rec) total = Pieces(bufs, count, SIZE_MAX, pieces);
    const int r = call();
    if (rec && total)
    {
        KeepError keep;
        if (r == 0 || keep.wsa == WSA_IO_PENDING)
        {
            // Copy now: an overlapped send's buffers belong to the program again once it completes.
            RecordData(kSend, api, s, pieces.data(), pieces.size(), total, 0, to, tolen);
        }
    }
    return r;
}

int WSAAPI Hk_WSASend(SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD sent, DWORD flags, LPWSAOVERLAPPED ov,
                      LPWSAOVERLAPPED_COMPLETION_ROUTINE cr)
{
    return SendCommon(kApiWSASend, s, bufs, count, nullptr, 0, [&] { return o_WSASend(s, bufs, count, sent, flags, ov, cr); });
}

int WSAAPI Hk_WSASendTo(SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD sent, DWORD flags, const sockaddr* to, int tolen,
                        LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cr)
{
    return SendCommon(kApiWSASendTo, s, bufs, count, to, tolen,
                      [&] { return o_WSASendTo(s, bufs, count, sent, flags, to, tolen, ov, cr); });
}

// Receives: synchronous ones are recorded on return. Overlapped ones are remembered before the call
// (the completion can be taken on another thread before this one returns) and recorded on completion.
int RecvCommon(uint16_t api, SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD recvd, sockaddr* from, LPINT fromLen,
               LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cr, const std::function<int()>& call)
{
    Inflight in;
    Depth d;
    const bool rec = d.outer && Capturing() && g_block->raw;
    if (!rec) return call();
    if (!ov)
    {
        const int r = call();
        if (r == 0 && recvd)
        {
            KeepError keep;
            DWORD n = 0;
            SafeCopy(&n, recvd, sizeof(n));
            std::vector<Piece> pieces;
            const size_t got = Pieces(bufs, count, n, pieces);
            int fl = 0;
            if (from && fromLen) SafeCopy(&fl, fromLen, sizeof(int));
            RecordData(kRecv, api, s, pieces.data(), pieces.size(), got, 0, from, fl);
        }
        return r;
    }

    Pending p;
    p.s = s;
    p.api = api;
    p.bufs.resize(count);
    if (count && !SafeCopy(p.bufs.data(), bufs, count * sizeof(WSABUF))) return call();
    p.from = from;
    p.fromLen = fromLen;
    p.since = GetTickCount64();
    AddPending(ov, std::move(p));
    const int r = call();
    KeepError keep;
    if (r == 0)
    {
        // Done already. A completion packet (or routine) may still be queued: whoever takes the entry
        // records it, once.
        Pending mine;
        if (TakePending(ov, mine))
        {
            DWORD n = 0;
            if (recvd) SafeCopy(&n, recvd, sizeof(n));
            else
            {
                ULONG_PTR high = 0;
                SafeCopy(&high, &ov->InternalHigh, sizeof(high));
                n = (DWORD)high;
            }
            Completed(mine, n);
        }
    }
    else if (r != 0 && keep.wsa != WSA_IO_PENDING)
    {
        Pending gone;
        TakePending(ov, gone);
    }
    return r;
}

int WSAAPI Hk_WSARecv(SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD recvd, LPDWORD flags, LPWSAOVERLAPPED ov,
                      LPWSAOVERLAPPED_COMPLETION_ROUTINE cr)
{
    return RecvCommon(kApiWSARecv, s, bufs, count, recvd, nullptr, nullptr, ov, cr,
                      [&] { return o_WSARecv(s, bufs, count, recvd, flags, ov, cr); });
}

int WSAAPI Hk_WSARecvFrom(SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD recvd, LPDWORD flags, sockaddr* from,
                          LPINT fromLen, LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cr)
{
    return RecvCommon(kApiWSARecvFrom, s, bufs, count, recvd, from, fromLen, ov, cr,
                      [&] { return o_WSARecvFrom(s, bufs, count, recvd, flags, from, fromLen, ov, cr); });
}

void Event(uint8_t kind, uint16_t api, SOCKET s, const sockaddr* peer, int peerLen)
{
    SockInfo i = Info(s);
    if (peer) ToAddr(peer, peerLen, i.remote);
    Write(kind, i.udp ? kFlagUdp : 0, api, s, 0, i.local, i.remote, nullptr, 0, 0);
}

int WSAAPI Hk_connect(SOCKET s, const sockaddr* name, int len)
{
    Inflight in;
    Depth d;
    const int r = o_connect(s, name, len);
    if (d.outer && Capturing() && g_block->raw)
    {
        KeepError keep;
        if (r == 0 || keep.wsa == WSAEWOULDBLOCK)
        {
            Forget(s); // a reused handle: look its addresses up again
            Event(kConnect, kApiConnect, s, name, len);
        }
    }
    return r;
}

int WSAAPI Hk_WSAConnect(SOCKET s, const sockaddr* name, int len, LPWSABUF callerData, LPWSABUF calleeData, LPQOS sq, LPQOS gq)
{
    Inflight in;
    Depth d;
    const int r = o_WSAConnect(s, name, len, callerData, calleeData, sq, gq);
    if (d.outer && Capturing() && g_block->raw)
    {
        KeepError keep;
        if (r == 0 || keep.wsa == WSAEWOULDBLOCK)
        {
            Forget(s);
            Event(kConnect, kApiWSAConnect, s, name, len);
        }
    }
    return r;
}

int WSAAPI Hk_closesocket(SOCKET s)
{
    Inflight in;
    Depth d;
    if (d.outer && Capturing() && g_block->raw)
    {
        KeepError keep;
        AcquireSRWLockShared(&g_sockLock);
        const bool known = g_socks.count(s) != 0;
        ReleaseSRWLockShared(&g_sockLock);
        if (known) Event(kClose, kApiCloseSocket, s, nullptr, 0);
    }
    const int r = o_closesocket(s);
    {
        KeepError keep;
        Forget(s);
    }
    return r;
}

// ------------------------------------------------------------------------------- Schannel hooks
SOCKET TlsSocket(PCtxtHandle ctx, bool learn, uint8_t& flags)
{
    const uint64_t key = ctx ? (uint64_t)ctx->dwLower : 0;
    if (learn && t_lastSocket)
    {
        AcquireSRWLockExclusive(&g_tlsLock);
        if (g_tlsSock.size() > 16384) g_tlsSock.clear();
        g_tlsSock[key] = t_lastSocket;
        ReleaseSRWLockExclusive(&g_tlsLock);
    }
    AcquireSRWLockShared(&g_tlsLock);
    auto it = g_tlsSock.find(key);
    SOCKET s = it != g_tlsSock.end() ? it->second : t_lastSocket;
    ReleaseSRWLockShared(&g_tlsLock);
    if (s) flags |= kFlagGuessed;
    return s;
}

// The SECBUFFER_DATA buffers of a message: the plaintext.
size_t TlsPieces(PSecBufferDesc desc, std::vector<Piece>& out)
{
    size_t total = 0;
    __try
    {
        for (ULONG i = 0; desc && i < desc->cBuffers; i++)
        {
            const SecBuffer& b = desc->pBuffers[i];
            if ((b.BufferType & ~SECBUFFER_ATTRMASK) == SECBUFFER_DATA && b.pvBuffer && b.cbBuffer)
            {
                out.push_back({ b.pvBuffer, b.cbBuffer });
                total += b.cbBuffer;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return 0;
    }
    return total;
}

void RecordTls(uint8_t kind, uint16_t api, PCtxtHandle ctx, PSecBufferDesc desc, bool learn)
{
    std::vector<Piece> pieces;
    const size_t total = TlsPieces(desc, pieces);
    if (!total) return;
    uint8_t flags = kFlagTls;
    const SOCKET s = TlsSocket(ctx, learn, flags);
    SockInfo i = s ? Info(s) : SockInfo{};
    Write(kind, flags, api, s, ctx ? (uint64_t)ctx->dwLower : 0, i.local, i.remote, pieces.data(), pieces.size(), total);
}

SECURITY_STATUS SEC_ENTRY Hk_Encrypt(PCtxtHandle ctx, ULONG qop, PSecBufferDesc desc, ULONG seq)
{
    Inflight in;
    Depth d;
    // The plaintext is encrypted in place: copy it first.
    if (d.outer && Capturing() && g_block->tls)
    {
        KeepError keep;
        RecordTls(kSend, kApiEncryptMessage, ctx, desc, false);
    }
    return o_Encrypt(ctx, qop, desc, seq);
}

SECURITY_STATUS SEC_ENTRY Hk_Decrypt(PCtxtHandle ctx, PSecBufferDesc desc, ULONG seq, PULONG qop)
{
    Inflight in;
    Depth d;
    const SECURITY_STATUS r = o_Decrypt(ctx, desc, seq, qop);
    if (d.outer && r == SEC_E_OK && Capturing() && g_block->tls)
    {
        KeepError keep;
        RecordTls(kRecv, kApiDecryptMessage, ctx, desc, true); // the record was just received on this thread
    }
    return r;
}

// ------------------------------------------------------------------------------- OpenSSL hooks
// The plaintext of a program's own OpenSSL (curl, Python, many games). No Depth guard: the encrypted
// send / recv inside SSL_write / SSL_read is still recorded as socket data, as with Schannel.
// SSL_read and SSL_read_ex don't call each other (both use an internal function), so nothing is
// recorded twice.

void RecordSsl(uint8_t kind, uint16_t api, void* ssl, const void* buf, size_t n)
{
    KeepError keep;
    // The connection's own socket when it has one (a socket BIO); else this thread's last socket.
    uint8_t flags = kFlagTls | kFlagForceDecrypted;
    SOCKET s = 0;
    if (g_SSL_get_fd)
    {
        const int fd = g_SSL_get_fd(ssl);
        if (fd > 0) s = (SOCKET)(uintptr_t)(unsigned)fd;
    }
    if (!s && t_lastSocket)
    {
        s = t_lastSocket;
        flags |= kFlagGuessed;
    }
    SockInfo i = s ? Info(s) : SockInfo{};
    Piece p{ buf, n };
    Write(kind, flags, api, s, (uint64_t)ssl, i.local, i.remote, &p, 1, n);
}

int Hk_SSL_write(void* ssl, const void* buf, int num)
{
    Inflight in;
    const int r = o_SSL_write(ssl, buf, num);
    if (r > 0 && Capturing() && g_block->tls) RecordSsl(kSend, kApiSSLWrite, ssl, buf, (size_t)r);
    return r;
}

int Hk_SSL_read(void* ssl, void* buf, int num)
{
    Inflight in;
    const int r = o_SSL_read(ssl, buf, num);
    if (r > 0 && Capturing() && g_block->tls) RecordSsl(kRecv, kApiSSLRead, ssl, buf, (size_t)r);
    return r;
}

int Hk_SSL_write_ex(void* ssl, const void* buf, size_t num, size_t* written)
{
    Inflight in;
    const int r = o_SSL_write_ex(ssl, buf, num, written);
    if (r == 1 && written && *written && Capturing() && g_block->tls) RecordSsl(kSend, kApiSSLWrite, ssl, buf, *written);
    return r;
}

int Hk_SSL_read_ex(void* ssl, void* buf, size_t num, size_t* readbytes)
{
    Inflight in;
    const int r = o_SSL_read_ex(ssl, buf, num, readbytes);
    if (r == 1 && readbytes && *readbytes && Capturing() && g_block->tls) RecordSsl(kRecv, kApiSSLRead, ssl, buf, *readbytes);
    return r;
}

// Apart from g_hooks: the DLL is found by what it exports (libssl-3-x64.dll, libssl-1_1.dll, a
// renamed copy next to a game...). The first module exporting SSL_write and SSL_read is hooked.
Hook g_ssl[] = {
    { nullptr, "SSL_write", (void*)&Hk_SSL_write, (void**)&o_SSL_write },
    { nullptr, "SSL_read", (void*)&Hk_SSL_read, (void**)&o_SSL_read },
    { nullptr, "SSL_write_ex", (void*)&Hk_SSL_write_ex, (void**)&o_SSL_write_ex },
    { nullptr, "SSL_read_ex", (void*)&Hk_SSL_read_ex, (void**)&o_SSL_read_ex },
};
HMODULE g_sslModule = nullptr;
char g_sslName[MAX_PATH] = {};
std::string g_sslNote; // why a hook didn't go in

// A loaded OpenSSL-like module, or null.
HMODULE FindSsl()
{
    HMODULE mods[1024];
    DWORD bytes = 0;
    if (!K32EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &bytes)) return nullptr;
    for (DWORD i = 0; i < std::min<DWORD>(bytes / sizeof(HMODULE), 1024); i++)
        if (mods[i] != g_self && GetProcAddress(mods[i], "SSL_write") && GetProcAddress(mods[i], "SSL_read") &&
            GetProcAddress(mods[i], "SSL_CTX_new"))
            return mods[i];
    return nullptr;
}

// Hooks OpenSSL once a module with it is loaded; each function is tried once (a failure leaves a note).
void InstallSsl()
{
    if (g_sslModule) return;
    HMODULE m = FindSsl();
    if (!m) return;
    g_sslModule = m;
    char path[MAX_PATH] = {};
    GetModuleFileNameA(m, path, MAX_PATH);
    const char* base = strrchr(path, '\\');
    strncpy_s(g_sslName, base ? base + 1 : path, _TRUNCATE);
    g_SSL_get_fd = (SslGetFdFn)GetProcAddress(m, "SSL_get_fd");
    for (Hook& h : g_ssl)
    {
        h.module = g_sslName;
        if (h.target || !GetProcAddress(m, h.name)) continue; // still in from before; _ex is 1.1.1+ only
        const std::string err = Install(h);
        if (!err.empty()) g_sslNote += (g_sslNote.empty() ? "" : ", ") + std::string(h.name) + ": " + err;
    }
}

// ------------------------------------------------------------------------------- completion hooks
struct IoStatus
{
    LONG_PTR status; // NTSTATUS, padded
    ULONG_PTR info;
};
struct CompletionInfo // FILE_IO_COMPLETION_INFORMATION
{
    PVOID key;
    PVOID apc;
    IoStatus iosb;
};

LONG NTAPI Hk_NtRemove(HANDLE port, PVOID* key, PVOID* apc, PVOID iosb, PVOID timeout)
{
    Inflight in;
    const LONG r = o_NtRemove(port, key, apc, iosb, timeout);
    if (r == 0 && g_pendCount.load(std::memory_order_relaxed) && apc && iosb)
    {
        KeepError keep;
        IoStatus st{};
        PVOID a = nullptr;
        if (SafeCopy(&a, apc, sizeof(a)) && SafeCopy(&st, iosb, sizeof(st))) OnCompletion(a, (LONG)st.status, st.info);
    }
    return r;
}

void OnPackets(PVOID info, PULONG count)
{
    ULONG n = 0;
    if (!info || !count || !SafeCopy(&n, count, sizeof(n))) return;
    const auto* e = (const CompletionInfo*)info;
    for (ULONG i = 0; i < n && i < 1024; i++)
    {
        CompletionInfo c{};
        if (!SafeCopy(&c, e + i, sizeof(c))) break;
        OnCompletion(c.apc, (LONG)c.iosb.status, c.iosb.info);
    }
}

LONG NTAPI Hk_NtRemoveEx(HANDLE port, PVOID info, ULONG count, PULONG removed, PVOID timeout, BOOLEAN alertable)
{
    Inflight in;
    const LONG r = o_NtRemoveEx(port, info, count, removed, timeout, alertable);
    if (r == 0 && g_pendCount.load(std::memory_order_relaxed))
    {
        KeepError keep;
        OnPackets(info, removed);
    }
    return r;
}

LONG NTAPI Hk_NtWork(HANDLE factory, PVOID packets, ULONG count, PULONG returned, PVOID deferred, PVOID extra)
{
    Inflight in;
    const LONG r = o_NtWork(factory, packets, count, returned, deferred, extra);
    if (r >= 0 && g_pendCount.load(std::memory_order_relaxed))
    {
        KeepError keep;
        OnPackets(packets, returned);
    }
    return r;
}

// ------------------------------------------------------------------------------- setup
#define HOOK(mod, name, fn, orig) Hook{ mod, name, (void*)&fn, (void**)&orig }
Hook g_hooks[] = {
    HOOK("ws2_32.dll", "send", Hk_send, o_send),
    HOOK("ws2_32.dll", "recv", Hk_recv, o_recv),
    HOOK("ws2_32.dll", "sendto", Hk_sendto, o_sendto),
    HOOK("ws2_32.dll", "recvfrom", Hk_recvfrom, o_recvfrom),
    HOOK("ws2_32.dll", "WSASend", Hk_WSASend, o_WSASend),
    HOOK("ws2_32.dll", "WSARecv", Hk_WSARecv, o_WSARecv),
    HOOK("ws2_32.dll", "WSASendTo", Hk_WSASendTo, o_WSASendTo),
    HOOK("ws2_32.dll", "WSARecvFrom", Hk_WSARecvFrom, o_WSARecvFrom),
    HOOK("ws2_32.dll", "connect", Hk_connect, o_connect),
    HOOK("ws2_32.dll", "WSAConnect", Hk_WSAConnect, o_WSAConnect),
    HOOK("ws2_32.dll", "closesocket", Hk_closesocket, o_closesocket),
    HOOK("sspicli.dll", "EncryptMessage", Hk_Encrypt, o_Encrypt),
    HOOK("sspicli.dll", "DecryptMessage", Hk_Decrypt, o_Decrypt),
    HOOK("ntdll.dll", "NtRemoveIoCompletion", Hk_NtRemove, o_NtRemove),
    HOOK("ntdll.dll", "NtRemoveIoCompletionEx", Hk_NtRemoveEx, o_NtRemoveEx),
    HOOK("ntdll.dll", "NtWaitForWorkViaWorkerFactory", Hk_NtWork, o_NtWork),
};
std::string g_notes[std::size(g_hooks)];

// Hooks what isn't hooked yet (ws2_32 / sspicli may load after us).
void InstallAll()
{
    bool missing = false;
    for (const Hook& h : g_hooks) missing |= !h.target && GetModuleHandleA(h.module);

    // OpenSSL: looked for until a module with it shows up.
    if (!g_sslModule && FindSsl()) missing = true;
    if (!missing) return;

    // Other threads keep running: the jmp goes in with one aligned 8-byte store where the function is
    // 8-aligned, which exported functions are.
    uint32_t hooked = 0, count = 0;
    std::string status;
    for (size_t i = 0; i < std::size(g_hooks); i++)
    {
        Hook& h = g_hooks[i];
        if (!h.target && GetModuleHandleA(h.module))
        {
            g_notes[i] = Install(h);
            if (!g_notes[i].empty()) g_notes[i] = std::string(h.name) + ": " + g_notes[i];
        }
        if (h.target)
        {
            count++;
            hooked |= !strcmp(h.module, "ws2_32.dll") ? kHookedWinsock
                      : !strcmp(h.module, "sspicli.dll") ? kHookedSchannel
                                                          : kHookedCompletion;
        }
        else if (!g_notes[i].empty())
            status += (status.empty() ? "" : ", ") + g_notes[i];
    }

    InstallSsl();
    for (const Hook& h : g_ssl)
        if (h.target)
        {
            count++;
            hooked |= kHookedOpenSSL;
        }
    if (!g_sslNote.empty()) status += (status.empty() ? "" : ", ") + g_sslNote;

    g_block->hooked = hooked;
    g_block->hookCount = count;
    std::string line = (hooked & kHookedWinsock) ? "Winsock" : "Winsock not loaded yet";
    if (hooked & kHookedSchannel) line += ", Schannel";
    if (hooked & kHookedOpenSSL) line += std::string(", OpenSSL (") + g_sslName + ")";
    if (hooked & kHookedCompletion) line += ", completion ports";
    if (!status.empty()) line += " (not hooked: " + status + ")";
    strncpy_s(g_block->status, line.c_str(), _TRUNCATE);
}

DWORD WINAPI Main(LPVOID)
{
    wchar_t name[64];
    MappingName(GetCurrentProcessId(), name, 64);
    g_mapping = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name);
    if (g_mapping) g_block = (Block*)MapViewOfFile(g_mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(Block));
    if (!g_block || g_block->magic != kMagic || g_block->version != kVersion)
    {
        if (g_block) UnmapViewOfFile(g_block);
        if (g_mapping) CloseHandle(g_mapping);
        FreeLibraryAndExitThread(g_self, 0);
    }
    ZydisDecoderInit(&g_dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

    for (;;)
    {
        g_unhooked = false;
        InstallAll();
        g_block->ready = 1;
        ULONGLONG lastCheck = GetTickCount64();
        while (!g_block->stop)
        {
            Sleep(10);
            SweepPending();
            g_block->pending = (uint32_t)g_pendCount.load();
            if (GetTickCount64() - lastCheck > 2000)
            {
                lastCheck = GetTickCount64();
                InstallAll(); // a DLL loaded since
            }
        }

        // Unhook, then wait for the calls still inside our hooks: a blocking receive, or a thread waiting
        // on its completion port, can sit in one until something arrives. The block stays mapped until
        // then (they still read the settings).
        bool clean = true;
        for (Hook& h : g_hooks) clean &= Uninstall(h);
        for (Hook& h : g_ssl) clean &= Uninstall(h);
        g_sslModule = nullptr; // looked for again on the next start
        g_sslNote.clear();
        g_unhooked = true;
        AcquireSRWLockExclusive(&g_pendLock);
        g_pending.clear();
        g_pendCount = 0;
        ReleaseSRWLockExclusive(&g_pendLock);
        g_block->gone = 1;
        if (!clean) return 0; // something hooked on top of us: our code must stay

        bool rearmed = false;
        for (;;)
        {
            // x90 started a new capture meanwhile (it lays the block out afresh): loading this DLL again
            // wouldn't run it a second time, so pick the block up from here and hook again.
            if (g_block->magic == kMagic && g_block->version == kVersion && !g_block->stop && !g_block->gone)
            {
                rearmed = true;
                break;
            }
            if (g_inflight.load() == 0)
            {
                Sleep(200); // the instructions between a hook's jmp and its counter
                if (g_inflight.load() == 0) break;
            }
            Sleep(100);
        }
        if (!rearmed) break;
    }
    UnmapViewOfFile(g_block);
    CloseHandle(g_mapping);
    FreeLibraryAndExitThread(g_self, 0);
}
} // namespace

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        g_self = module;
        DisableThreadLibraryCalls(module);
        if (HANDLE t = CreateThread(nullptr, 0, Main, nullptr, 0, nullptr)) CloseHandle(t);
    }
    return TRUE;
}
