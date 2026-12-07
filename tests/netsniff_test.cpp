// Runs the packet sniffer (net_agent.dll + NetSniffer) against a process and prints what it captures.
//
//   netsniff_test.exe <pid> [seconds] [-q]
//
// net_agent.dll must be next to this exe (the build script copies it). Prints one line per record and
// a summary; -q prints only the summary. Exit code 0 when anything was captured.
#include "code/netsniff.h"

#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>

int main(int argc, char** argv)
{
    if (argc < 2)
    {
        printf("usage: netsniff_test <pid> [seconds] [-q]\n");
        return 2;
    }
    const uint32_t pid = (uint32_t)strtoul(argv[1], nullptr, 10);
    const int seconds = argc > 2 ? atoi(argv[2]) : 10;
    const bool quiet = argc > 3 && !strcmp(argv[3], "-q");

    NetSniffer sn;
    std::string err;
    if (!sn.Start(pid, err))
    {
        printf("start failed: %s\n", err.c_str());
        return 1;
    }
    const ULONGLONG until = GetTickCount64() + seconds * 1000ull;
    size_t shown = 0;
    bool reported = false;
    while (GetTickCount64() < until)
    {
        const NetSniffer::State st = sn.Poll();
        if (st == NetSniffer::State::Off)
        {
            printf("agent went away: %s\n", sn.Error().c_str());
            return 1;
        }
        if (st == NetSniffer::State::On && !reported)
        {
            reported = true;
            printf("hooked: %s (%u functions)\n", sn.Block()->status, sn.Block()->hookCount);
        }
        const auto& ps = sn.Packets();
        for (; shown < ps.size(); shown++)
        {
            if (quiet) continue;
            const NetPacket& p = ps[shown];
            std::string preview;
            for (char c : p.data.substr(0, 70)) preview += (c >= 32 && c < 127) ? c : '.';
            const char* kind = p.kind == netipc::kSend ? "SEND" : p.kind == netipc::kRecv ? "RECV"
                             : p.kind == netipc::kConnect ? "CONN" : p.kind == netipc::kClose ? "CLOS" : "????";
            printf("%s %s %-14s %s%s%s sock=%llx %s -> %s len=%u/%u  %s\n", netfmt::Time(p.time).c_str(), kind,
                   netipc::ApiName(p.api), (p.flags & netipc::kFlagTls) ? "TLS " : "", (p.flags & netipc::kFlagUdp) ? "UDP " : "",
                   (p.flags & netipc::kFlagAsync) ? "async " : "", (unsigned long long)p.socket,
                   netfmt::Endpoint(p.local).c_str(), netfmt::Endpoint(p.remote).c_str(), (unsigned)p.data.size(), p.full,
                   preview.c_str());
        }
        Sleep(20);
    }

    std::map<std::string, int> byApi;
    size_t tls = 0, bytes = 0;
    for (const NetPacket& p : sn.Packets())
    {
        byApi[std::string(p.kind == netipc::kSend ? "send:" : p.kind == netipc::kRecv ? "recv:" : "event:") + netipc::ApiName(p.api) +
              ((p.flags & netipc::kFlagTls) ? " (tls)" : "")]++;
        if (p.flags & netipc::kFlagTls) tls++;
        bytes += p.data.size();
    }
    printf("--- %zu records, %zu bytes, %zu TLS plaintext, dropped in agent %u, pending %u\n", sn.Packets().size(), bytes, tls,
           sn.Block() ? sn.Block()->dropped : 0, sn.Block() ? sn.Block()->pending : 0);
    for (auto& [k, v] : byApi) printf("    %-30s %d\n", k.c_str(), v);

    // Unhook and check the agent says it's gone.
    sn.Stop();
    const ULONGLONG stopBy = GetTickCount64() + 6000;
    while (sn.Poll() != NetSniffer::State::Off && GetTickCount64() < stopBy) Sleep(20);
    printf("stopped: %s\n", sn.GetState() == NetSniffer::State::Off ? "yes" : "no (timed out)");
    return sn.Packets().empty() ? 1 : 0;
}
