#pragma once
// Shared memory between x90 and net_agent.dll, the packet sniffer that runs inside the target.
//
// The agent hooks the target's own Winsock calls (send / recv, WSASend / WSARecv and their To / From
// forms, connect, closesocket) and Schannel's EncryptMessage / DecryptMessage, so it sees exactly the
// bytes the program sends and receives, per socket, and the plaintext of its TLS traffic before it is
// encrypted / after it is decrypted. Overlapped receives are caught when they complete: when the
// program takes the completion from its port (NtRemoveIoCompletion[Ex], the thread pool's worker
// factory), in its completion routine, or by the agent watching the OVERLAPPED.
//
// The agent appends a record per call to a ring buffer here; x90 reads them from `tail` up to `head`
// and moves `tail` on. When the ring is full new records are dropped and counted, never overwritten.
#include <cstdint>
#include <cwchar>

namespace netipc
{
constexpr uint32_t kMagic = 0x54454E58; // 'XNET'
constexpr uint32_t kVersion = 1;
constexpr uint32_t kRingSize = 16u << 20; // bytes; a multiple of 8
constexpr uint32_t kDefaultSnap = 64u << 10;

// Rec::kind
enum Kind : uint8_t
{
    kPad = 0,     // filler to the end of the ring: skip to its start
    kSend = 1,    // bytes the program sent
    kRecv = 2,    // bytes the program received
    kConnect = 3, // the program connected a socket (no data)
    kClose = 4,   // the program closed a socket (no data)
};

// Rec::flags
enum Flag : uint8_t
{
    kFlagTls = 1u << 0,       // TLS plaintext (Schannel), not the bytes on the wire
    kFlagUdp = 1u << 1,       // a datagram socket
    kFlagTruncated = 1u << 2, // only the first `snap` bytes are kept (Rec::full has the real size)
    kFlagAsync = 1u << 3,     // an overlapped receive, recorded when it completed
    kFlagGuessed = 1u << 4,        // TLS: the socket is the one this thread last used (Schannel doesn't say)
    kFlagForceDecrypted = 1u << 5, // plaintext captured from a non-Schannel TLS library (OpenSSL, BoringSSL)
};

// Rec::api: which function the program called.
enum Api : uint16_t
{
    kApiNone, kApiSend, kApiRecv, kApiSendTo, kApiRecvFrom, kApiWSASend, kApiWSARecv, kApiWSASendTo,
    kApiWSARecvFrom, kApiConnect, kApiWSAConnect, kApiCloseSocket, kApiEncryptMessage, kApiDecryptMessage,
    kApiSSLWrite, kApiSSLRead,
    kApiCount
};
inline const char* ApiName(uint16_t a)
{
    static const char* const n[] = { "?", "send", "recv", "sendto", "recvfrom", "WSASend", "WSARecv", "WSASendTo",
                                     "WSARecvFrom", "connect", "WSAConnect", "closesocket", "EncryptMessage",
                                     "DecryptMessage", "SSL_write", "SSL_read" };
    return a < kApiCount ? n[a] : "?";
}

// An endpoint. family: 0 unknown, 2 IPv4 (ip[0..3]), 23 IPv6. port in host byte order.
struct Addr
{
    uint16_t family;
    uint16_t port;
    uint8_t ip[16];
};

// One record; `len` bytes of data follow it, then padding to a multiple of 8.
struct Rec
{
    uint32_t size;    // whole record: header + data + padding
    uint8_t kind;     // Kind
    uint8_t flags;    // Flag bits
    uint16_t api;     // Api
    uint32_t tid;     // calling thread
    uint32_t len;     // bytes kept
    uint32_t full;    // bytes the call actually moved
    uint32_t seq;     // per-agent counter
    uint64_t time;    // FILETIME (UTC)
    uint64_t socket;  // SOCKET; 0 when unknown (TLS before any socket use on the thread)
    uint64_t tls;     // Schannel context (CtxtHandle.dwLower), 0 for plain socket data
    Addr local;
    Addr remote;
};
static_assert(sizeof(Rec) % 8 == 0, "records stay 8-aligned");

// Block::hooked bits
enum Hooked : uint32_t { kHookedWinsock = 1, kHookedSchannel = 2, kHookedCompletion = 4, kHookedOpenSSL = 8 };

struct Block
{
    uint32_t magic;
    uint32_t version;
    volatile uint32_t ready; // agent: 1 once its hooks are in
    volatile uint32_t stop;  // host: 1 asks the agent to unhook and unload
    volatile uint32_t gone;  // agent: 1 once unhooked (it may stay loaded until calls inside it return)

    // host -> agent
    volatile uint32_t capture; // 0: hooks stay in but nothing is recorded
    volatile uint32_t snap;    // most bytes kept per record
    volatile uint32_t tls;     // 1: record Schannel plaintext
    volatile uint32_t raw;     // 1: record socket data (TLS traffic as it goes on the wire)

    // agent -> host
    volatile uint32_t hooked;    // Hooked bits
    volatile uint32_t hookCount; // functions hooked
    volatile uint32_t dropped;   // records lost to a full ring
    volatile uint32_t pending;   // overlapped receives not completed yet
    char status[256];            // one line: what is hooked, or why not

    volatile uint64_t head; // agent: bytes ever written (ring position = head % kRingSize)
    volatile uint64_t tail; // host: bytes ever read
    uint8_t ring[kRingSize];
};

inline void MappingName(uint32_t pid, wchar_t* out, size_t n)
{
    swprintf(out, n, L"Local\\x90_net_%u", pid);
}
} // namespace netipc
