#pragma once
// The packet sniffer, x90's side: injects net_agent.dll (embedded in x90.exe) into the target, reads
// what it records from the shared ring in netsniff_ipc.h, and keeps the packets for the Packets window.
// Also looks up host names for the remote addresses and resends packets on a fresh connection, both
// with netcpp.
#include "code/netsniff_ipc.h"

#include <atomic>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

struct NetPacket
{
    uint64_t id;      // x90's own counter (stable across Clear)
    uint64_t time;    // FILETIME (UTC)
    uint8_t kind;     // netipc::Kind
    uint8_t flags;    // netipc::Flag bits
    uint16_t api;     // netipc::Api
    uint32_t tid;
    uint32_t full;    // bytes the call moved (data may be shorter: truncated)
    uint64_t socket;
    uint64_t tls;
    netipc::Addr local;
    netipc::Addr remote;
    std::string data;
};

class NetSniffer
{
public:
    enum class State { Off, Starting, On, Stopping };

    ~NetSniffer() { Detach(); }

    // Injects the agent into `pid` (64-bit only), or reconnects to one already running there.
    bool Start(uint32_t pid, std::string& error);
    // Asks the agent to unhook and unload.
    void Stop();
    // Lets go of the block (the agent keeps running until stopped).
    void Detach();

    // Call every frame: follows the agent and moves new records into Packets(). Returns the state.
    State Poll();
    State GetState() const { return m_state; }
    uint32_t Pid() const { return m_pid; }
    const std::string& Error() const { return m_error; }
    netipc::Block* Block() const { return m_block; }

    const std::deque<NetPacket>& Packets() const { return m_packets; }
    void Clear();
    uint64_t Evicted() const { return m_evicted; }     // dropped here to stay under the memory cap
    uint64_t KeptBytes() const { return m_keptBytes; }
    // Since the last Clear (packets dropped for memory still count).
    struct Totals
    {
        uint64_t sent = 0, recvd = 0;   // bytes the calls moved
        uint64_t sends = 0, recvs = 0;  // packets
        uint64_t connects = 0;
    };
    const Totals& GetTotals() const { return m_totals; }
    size_t MaxPackets = 200000;
    size_t MaxBytes = 512u << 20;

private:
    void Unmap();
    void Drain();

    netipc::Block* m_block = nullptr;
    void* m_mapping = nullptr;
    uint32_t m_pid = 0;
    State m_state = State::Off;
    unsigned long long m_since = 0;
    std::string m_error;
    std::deque<NetPacket> m_packets;
    uint64_t m_nextId = 1;
    uint64_t m_evicted = 0;
    uint64_t m_keptBytes = 0;
    Totals m_totals;
};

namespace netfmt
{
std::string Ip(const netipc::Addr& a);       // "93.184.215.14", "2606:2800::1", "" when unknown
std::string Endpoint(const netipc::Addr& a); // "93.184.215.14:443", "[::1]:80", "?" when unknown
std::string Time(uint64_t filetime);         // local "12:34:56.789"
}

// Reverse DNS (netcpp::dns::reverse) on a background thread, cached. The thread shares its state, so
// it can be left to finish a slow lookup after this object is gone.
class HostNames
{
public:
    HostNames();
    ~HostNames();
    // The name for `ip` if known; queues a lookup otherwise. "" while unknown or when there is none.
    std::string Get(const std::string& ip);

private:
    struct Shared
    {
        std::mutex lock;
        std::map<std::string, std::string> names; // ip -> name ("" = looked up, nothing)
        std::deque<std::string> queue;
        std::atomic<bool> quit{ false };
        std::atomic<bool> running{ false };
    };
    std::shared_ptr<Shared> m_s;
};

// Sends bytes again from x90 on a new TCP / TLS connection or UDP socket (netcpp), and collects what
// comes back for a few seconds.
class Resender
{
public:
    enum class Proto { Tcp, Tls, Udp };
    Resender();
    // `host` is what to connect to (an IP or a name); for TLS it is also the name checked when `verify`.
    bool Start(Proto proto, const std::string& host, uint16_t port, const std::string& data, bool verify);
    bool Busy() const { return m_s->busy; }
    // A snapshot: one status line and the reply bytes.
    void Result(std::string& status, std::string& reply);

private:
    struct Shared
    {
        std::atomic<bool> busy{ false };
        std::mutex lock;
        std::string status;
        std::string reply;
    };
    std::shared_ptr<Shared> m_s;
};
