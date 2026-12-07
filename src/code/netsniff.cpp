#include "code/netsniff.h"
#include "code/embedded.h"

#include <netcpp/dns.hpp>
#include <netcpp/socket.hpp>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <chrono>
#include <cstdio>
#include <cstring>

using namespace netipc;

namespace
{
constexpr unsigned long long kStartTimeoutMs = 10000;
constexpr unsigned long long kStopTimeoutMs = 5000;
constexpr size_t kDrainPerPoll = 32u << 20; // bytes read from the ring per frame at most
} // namespace

// ------------------------------------------------------------------------------- NetSniffer
void NetSniffer::Unmap()
{
    if (m_block) UnmapViewOfFile(m_block);
    if (m_mapping) CloseHandle((HANDLE)m_mapping);
    m_block = nullptr;
    m_mapping = nullptr;
}

void NetSniffer::Detach()
{
    Unmap();
    m_pid = 0;
    m_state = State::Off;
}

bool NetSniffer::Start(uint32_t pid, std::string& error)
{
    if (m_block && m_pid == pid && (m_state == State::On || m_state == State::Starting)) return true;
    Detach();
    m_error.clear();

    HANDLE proc = (HANDLE)OpenForInjection(pid, error);
    if (!proc) return false;
    BOOL wow = FALSE;
    IsWow64Process(proc, &wow);
    if (wow)
    {
        CloseHandle(proc);
        error = "The packet sniffer supports 64-bit programs only.";
        return false;
    }

    wchar_t name[64];
    MappingName(pid, name, 64);
    bool created = false;
    auto* b = (netipc::Block*)MapSharedBlock(name, sizeof(netipc::Block), m_mapping, created, error);
    if (!b)
    {
        CloseHandle(proc);
        return false;
    }
    m_block = b;
    m_pid = pid;

    // An agent from earlier (this x90 or another) is still running in there: carry on reading.
    if (!created && b->magic == kMagic && b->version == kVersion && b->ready && !b->gone && !b->stop)
    {
        CloseHandle(proc);
        m_state = State::On;
        return true;
    }

    memset(b, 0, offsetof(netipc::Block, ring));
    b->magic = kMagic;
    b->version = kVersion;
    b->capture = 1;
    b->snap = kDefaultSnap;
    b->tls = 1;
    b->raw = 1;

    std::wstring dll;
    const bool ok = EmbeddedDllPath(107 /*res/app.rc*/, L"net_agent.dll", L"net_agent", dll, error) &&
                    InjectDll(proc, dll, 10000, error);
    CloseHandle(proc);
    if (!ok)
    {
        Detach();
        return false;
    }
    m_state = State::Starting;
    m_since = GetTickCount64();
    return true;
}

void NetSniffer::Stop()
{
    if (!m_block || m_state == State::Off) return;
    m_block->stop = 1;
    m_state = State::Stopping;
    m_since = GetTickCount64();
}

void NetSniffer::Clear()
{
    m_packets.clear();
    m_keptBytes = 0;
    m_evicted = 0;
    m_totals = Totals{};
}

void NetSniffer::Drain()
{
    netipc::Block& b = *m_block;
    uint64_t tail = b.tail;
    const uint64_t head = b.head;
    MemoryBarrier();
    if (head - tail > kRingSize) tail = head; // a damaged block: start over
    size_t read = 0;
    while (tail < head && read < kDrainPerPoll)
    {
        const uint32_t pos = (uint32_t)(tail % kRingSize);
        const Rec* r = (const Rec*)(b.ring + pos);
        const uint32_t size = r->size;
        if (size < 8 || size > kRingSize - pos || (size & 7)) { tail = head; break; } // damaged: skip all
        if (r->kind != kPad && size >= sizeof(Rec) && sizeof(Rec) + r->len <= size)
        {
            NetPacket p;
            p.id = m_nextId++;
            p.time = r->time;
            p.kind = r->kind;
            p.flags = r->flags;
            p.api = r->api;
            p.tid = r->tid;
            p.full = r->full;
            p.socket = r->socket;
            p.tls = r->tls;
            p.local = r->local;
            p.remote = r->remote;
            p.data.assign((const char*)(r + 1), r->len);
            m_keptBytes += p.data.size();
            if (p.kind == kSend) { m_totals.sent += p.full; m_totals.sends++; }
            else if (p.kind == kRecv) { m_totals.recvd += p.full; m_totals.recvs++; }
            else if (p.kind == kConnect) m_totals.connects++;
            m_packets.push_back(std::move(p));
        }
        tail += size;
        read += size;
    }
    MemoryBarrier();
    b.tail = tail;

    while (!m_packets.empty() && (m_packets.size() > MaxPackets || m_keptBytes > MaxBytes))
    {
        m_keptBytes -= m_packets.front().data.size();
        m_packets.pop_front();
        m_evicted++;
    }
}

NetSniffer::State NetSniffer::Poll()
{
    if (!m_block) return m_state = State::Off;
    const unsigned long long now = GetTickCount64();
    switch (m_state)
    {
    case State::Starting:
        if (m_block->ready) m_state = State::On;
        else if (now - m_since > kStartTimeoutMs)
        {
            // Most likely the agent from an earlier capture is still unloading (a receive was still
            // waiting inside it): loading the same DLL again doesn't start it a second time.
            m_error = "The sniffer didn't start in the program. If it was stopped a moment ago it may still "
                      "be unloading (it waits for receives in progress): try again shortly.";
            Detach();
            return m_state;
        }
        break;
    case State::On:
        if (m_block->gone) { Drain(); Detach(); return m_state; }
        break;
    case State::Stopping:
        if (m_block->gone || now - m_since > kStopTimeoutMs) { Drain(); Detach(); return m_state; }
        break;
    case State::Off:
        return m_state;
    }
    Drain();
    return m_state;
}

// ------------------------------------------------------------------------------- formatting
namespace netfmt
{
std::string Ip(const Addr& a)
{
    char buf[64] = {};
    if (a.family == AF_INET) inet_ntop(AF_INET, a.ip, buf, sizeof(buf));
    else if (a.family == AF_INET6) inet_ntop(AF_INET6, a.ip, buf, sizeof(buf));
    return buf;
}

std::string Endpoint(const Addr& a)
{
    const std::string ip = Ip(a);
    if (ip.empty()) return "?";
    return (a.family == AF_INET6 ? "[" + ip + "]" : ip) + ":" + std::to_string(a.port);
}

std::string Time(uint64_t t)
{
    FILETIME ft{ (DWORD)t, (DWORD)(t >> 32) }, local;
    SYSTEMTIME st;
    if (!FileTimeToLocalFileTime(&ft, &local) || !FileTimeToSystemTime(&local, &st)) return "?";
    char buf[32];
    snprintf(buf, sizeof(buf), "%02u:%02u:%02u.%03u", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    return buf;
}
} // namespace netfmt

// ------------------------------------------------------------------------------- HostNames
HostNames::HostNames() : m_s(std::make_shared<Shared>()) {}

HostNames::~HostNames()
{
    m_s->quit = true; // the thread holds its own reference: a lookup in progress just finishes
}

std::string HostNames::Get(const std::string& ip)
{
    if (ip.empty()) return {};
    std::lock_guard<std::mutex> l(m_s->lock);
    auto it = m_s->names.find(ip);
    if (it != m_s->names.end()) return it->second;
    m_s->names[ip] = ""; // queued once
    m_s->queue.push_back(ip);
    if (!m_s->running.exchange(true))
    {
        std::thread([s = m_s] {
            while (!s->quit)
            {
                std::string ip;
                {
                    std::lock_guard<std::mutex> l(s->lock);
                    if (!s->queue.empty())
                    {
                        ip = s->queue.front();
                        s->queue.pop_front();
                    }
                }
                if (ip.empty())
                {
                    Sleep(100);
                    continue;
                }
                std::string name;
                try
                {
                    name = netcpp::dns::reverse(ip);
                    if (name == ip) name.clear();
                }
                catch (const std::exception&)
                {
                }
                std::lock_guard<std::mutex> l(s->lock);
                s->names[ip] = name;
            }
        }).detach();
    }
    return {};
}

// ------------------------------------------------------------------------------- Resender
Resender::Resender() : m_s(std::make_shared<Shared>()) {}

void Resender::Result(std::string& status, std::string& reply)
{
    std::lock_guard<std::mutex> l(m_s->lock);
    status = m_s->status;
    reply = m_s->reply;
}

bool Resender::Start(Proto proto, const std::string& host, uint16_t port, const std::string& data, bool verify)
{
    if (m_s->busy.exchange(true)) return false;
    {
        std::lock_guard<std::mutex> l(m_s->lock);
        m_s->status = "Connecting to " + host + ":" + std::to_string(port) + "...";
        m_s->reply.clear();
    }
    std::thread([sh = m_s, proto, host, port, data, verify] {
        using namespace std::chrono;
        auto set = [&](const std::string& s) {
            std::lock_guard<std::mutex> l(sh->lock);
            sh->status = s;
        };
        auto add = [&](const std::string& bytes) {
            std::lock_guard<std::mutex> l(sh->lock);
            if (sh->reply.size() < (1u << 20)) sh->reply += bytes;
        };
        const auto started = steady_clock::now();
        try
        {
            if (proto == Proto::Udp)
            {
                auto u = netcpp::udp::open();
                u->send_to(host, port, data);
                set("Sent " + std::to_string(data.size()) + " bytes; waiting for a reply...");
                int got = 0;
                while (auto d = u->receive_from(milliseconds(got ? 500 : 3000)))
                {
                    add(d->data);
                    got++;
                }
                set("Sent " + std::to_string(data.size()) + " bytes, " + std::to_string(got) + " datagram(s) back.");
            }
            else
            {
                std::shared_ptr<netcpp::Stream> s;
                if (proto == Proto::Tls)
                {
                    netcpp::tls::Options o;
                    o.verify = verify;
                    s = netcpp::tls::connect(host, port, o);
                }
                else s = netcpp::tcp::connect(host, port);
                s->send(data);
                set("Sent " + std::to_string(data.size()) + " bytes; reading the reply...");
                s->set_timeout(milliseconds(3000));
                size_t total = 0;
                try
                {
                    for (;;)
                    {
                        const std::string chunk = s->receive(65536);
                        if (chunk.empty()) break; // closed by the peer
                        add(chunk);
                        total += chunk.size();
                        if (total >= (1u << 20)) break;
                        s->set_timeout(milliseconds(800)); // after the first bytes, stop at a pause
                    }
                }
                catch (const netcpp::Error& e)
                {
                    if (!e.is_timeout()) throw;
                }
                const long long ms = duration_cast<milliseconds>(steady_clock::now() - started).count();
                set("Sent " + std::to_string(data.size()) + " bytes, got " + std::to_string(total) + " back (" +
                    std::to_string(ms) + " ms).");
            }
        }
        catch (const std::exception& e)
        {
            set(std::string("Failed: ") + e.what());
        }
        sh->busy = false;
    }).detach();
    return true;
}
