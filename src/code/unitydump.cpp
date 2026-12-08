#include "code/unitydump.h"
#include "code/embedded.h"
#include "code/unity_ipc.h"
#include "app/structs.h"
#include "core/paths.h"

#include <windows.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>

using namespace unityipc;

std::string DetectUnityRuntime(const Process& proc)
{
    ModuleInfo m;
    if (proc.FindModule("GameAssembly.dll", m)) return "IL2CPP";
    for (const char* n : { "mono-2.0-bdwgc.dll", "mono-2.0-sgen.dll", "mono-2.0.dll", "mono.dll" })
        if (proc.FindModule(n, m)) return "Mono";
    return "";
}

// ---------------------------------------------------------------- layout for the dissector

namespace
{
struct Prim { const char* name; FieldKind kind; };
const Prim kPrims[] = {
    { "System.Boolean", FieldKind::UInt8 }, { "System.Byte", FieldKind::UInt8 },   { "System.SByte", FieldKind::Int8 },
    { "System.Int16", FieldKind::Int16 },   { "System.UInt16", FieldKind::UInt16 }, { "System.Char", FieldKind::UInt16 },
    { "System.Int32", FieldKind::Int32 },   { "System.UInt32", FieldKind::UInt32 }, { "System.Int64", FieldKind::Int64 },
    { "System.UInt64", FieldKind::UInt64 }, { "System.Single", FieldKind::Float },  { "System.Double", FieldKind::Double },
    { "System.IntPtr", FieldKind::Pointer }, { "System.UIntPtr", FieldKind::Pointer },
};

// Unity value types made of floats / ints, split into named components.
struct Composite { const char* name; FieldKind kind; const char* parts; };
const Composite kComposites[] = {
    { "UnityEngine.Vector2", FieldKind::Float, "x y" },
    { "UnityEngine.Vector3", FieldKind::Float, "x y z" },
    { "UnityEngine.Vector4", FieldKind::Float, "x y z w" },
    { "UnityEngine.Quaternion", FieldKind::Float, "x y z w" },
    { "UnityEngine.Color", FieldKind::Float, "r g b a" },
    { "UnityEngine.Rect", FieldKind::Float, "x y width height" },
    { "UnityEngine.Vector2Int", FieldKind::Int32, "x y" },
    { "UnityEngine.Vector3Int", FieldKind::Int32, "x y z" },
    { "UnityEngine.Color32", FieldKind::UInt8, "r g b a" },
};
} // namespace

bool UnityFieldToStruct(const UnityField& f, bool is64, std::vector<StructField>& out)
{
    auto add = [&](uint32_t off, FieldKind k, const std::string& name) {
        StructField sf;
        sf.offset = off;
        sf.kind = k;
        sf.name = name;
        sf.user = true;
        out.push_back(sf);
    };
    for (const auto& p : kPrims)
        if (f.type == p.name) { add(f.offset, p.kind, f.name); return true; }
    if (f.kind == 'v')
    {
        for (const auto& c : kComposites)
            if (f.type == c.name)
            {
                uint32_t off = f.offset;
                const uint32_t step = FieldSize(c.kind, 0, is64);
                std::string parts = c.parts;
                size_t i = 0;
                while (i < parts.size())
                {
                    size_t j = parts.find(' ', i);
                    if (j == std::string::npos) j = parts.size();
                    add(off, c.kind, f.name + "." + parts.substr(i, j - i));
                    off += step;
                    i = j + 1;
                }
                return true;
            }
        return false; // an unknown struct: let the guesser lay it out
    }
    if (f.kind == 'e') return false; // enum with an unusual base type
    add(f.offset, FieldKind::Pointer, f.name); // reference types (classes, strings, arrays)
    return true;
}

std::vector<StructField> UnityClassLayout(const UnityClass& c, bool is64)
{
    std::vector<StructField> out;
    const bool value = (c.flags & 1) != 0;
    if (!value)
    {
        StructField k;
        k.offset = 0;
        k.kind = FieldKind::Pointer;
        k.name = "klass";
        k.user = true;
        out.push_back(k);
        k.offset = is64 ? 8 : 4;
        k.name = "monitor";
        out.push_back(k);
    }
    for (const auto& f : c.fields)
        if (!f.IsStatic() && !f.IsConst()) UnityFieldToStruct(f, is64, out);
    std::stable_sort(out.begin(), out.end(), [](const StructField& a, const StructField& b) { return a.offset < b.offset; });
    // Drop anything that would overlap the field before it (unions, explicit layouts).
    std::vector<StructField> clean;
    uint32_t end = 0;
    for (const auto& f : out)
    {
        if (f.offset < end) continue;
        clean.push_back(f);
        end = f.offset + FieldSize(f.kind, f.len, is64);
    }
    return clean;
}

// ---------------------------------------------------------------- dumper

UnityDumper::~UnityDumper() { Reset(); }

void UnityDumper::SetStatus(const std::string& s)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_status = s;
}

std::string UnityDumper::Status() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_status;
}

std::shared_ptr<const UnityDump> UnityDumper::Result() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_result;
}

void UnityDumper::Progress(uint32_t& done, uint32_t& total) const
{
    done = total = 0;
    std::lock_guard<std::mutex> lock(m_mutex);
    if (auto* b = (const Block*)m_block)
    {
        done = b->progress;
        total = b->total;
    }
}

void UnityDumper::Start(DWORD pid)
{
    if (m_state == State::Working) return;
    if (m_worker.joinable()) m_worker.join();
    if (pid != m_pid) Disconnect();
    m_cancel = false;
    m_state = State::Working;
    SetStatus("Starting...");
    m_worker = std::thread([this, pid]() { Run(pid); });
}

void UnityDumper::Cancel() { m_cancel = true; }

void UnityDumper::Reset()
{
    m_cancel = true;
    if (m_worker.joinable()) m_worker.join();
    Disconnect();
    std::lock_guard<std::mutex> lock(m_mutex);
    m_result.reset();
    m_status.clear();
    m_state = State::Idle;
}

void UnityDumper::Disconnect()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    // The agent stays loaded and keeps its own view of the block, so a later dump reconnects to it.
    if (m_block) { UnmapViewOfFile(m_block); m_block = nullptr; }
    if (m_mapping) { CloseHandle((HANDLE)m_mapping); m_mapping = nullptr; }
    if (m_process) { CloseHandle((HANDLE)m_process); m_process = nullptr; }
    m_pid = 0;
}

bool UnityDumper::Connect(DWORD pid, std::string& error)
{
    if (m_block && m_pid == pid) return true;
    Disconnect();
    HANDLE proc = OpenForInjection(pid, error);
    if (!proc) return false;
    BOOL wow = FALSE;
    IsWow64Process(proc, &wow);
    if (wow)
    {
        CloseHandle(proc);
        error = "The Unity dumper supports 64-bit games only.";
        return false;
    }

    wchar_t name[64];
    MappingName(pid, name, 64);
    bool created = false;
    void* map = nullptr;
    auto* b = (Block*)MapSharedBlock(name, sizeof(Block), map, created, error);
    if (!b) { CloseHandle(proc); return false; }
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_process = proc;
        m_mapping = map;
        m_block = b;
        m_pid = pid;
    }
    if (created)
    {
        memset(b, 0, sizeof(Block));
        b->magic = kMagic;
        std::wstring dll;
        SetStatus("Loading the agent into the game...");
        if (!EmbeddedDllPath(102 /*res/app.rc*/, L"unity_agent.dll", L"unity_agent", dll, error) ||
            !InjectDll(proc, dll, 10000, error))
        {
            Disconnect();
            return false;
        }
    }
    return true;
}

void UnityDumper::Run(DWORD pid)
{
    std::string error;
    auto fail = [&](const std::string& e) {
        SetStatus(e);
        m_state = State::Failed;
    };
    if (!Connect(pid, error)) return fail(error);
    auto* b = (Block*)m_block;

    std::wstring dir = DataDir() + L"\\unity";
    CreateDirectoryW(dir.c_str(), nullptr);
    wchar_t file[96];
    swprintf(file, 96, L"\\unity_%lu_%llu.txt", pid, (unsigned long long)GetTickCount64());
    std::wstring out = dir + file;
    if (out.size() >= 520) return fail("The x90 data folder path is too long.");
    wcscpy_s(b->outPath, out.c_str());
    b->cancel = 0;
    b->progress = 0;
    b->total = 0;
    b->status = kRunning; // not the previous dump's kDone: "handled == req" alone must not look finished
    MemoryBarrier();
    const uint32_t req = b->request + 1;
    b->request = req;

    SetStatus("Waiting for the agent...");
    const ULONGLONG asked = GetTickCount64();
    bool started = false;
    ULONGLONG cancelAt = 0;
    for (;;)
    {
        if (WaitForSingleObject((HANDLE)m_process, 0) == WAIT_OBJECT_0)
        {
            Disconnect();
            return fail("The game exited.");
        }
        if (m_cancel)
        {
            if (!cancelAt) cancelAt = GetTickCount64();
            b->cancel = 1;
            if (GetTickCount64() - cancelAt > 3000) return fail("Cancelled (the agent did not stop in time)."); // frozen game
        }
        if (!started)
        {
            started = b->handled == req;
            if (!started && GetTickCount64() - asked > 8000)
            {
                if (m_cancel) return fail("Cancelled.");
                return fail("The agent did not answer (it may have been blocked by the game).");
            }
        }
        else if (b->status == kDone || b->status == kError)
            break;
        else
            SetStatus(b->total ? "Reading classes..." : "Counting classes...");
        Sleep(30);
    }
    if (b->status == kError)
    {
        DeleteFileW(out.c_str());
        return fail(b->message[0] ? b->message : "The dump failed.");
    }

    SetStatus("Parsing...");
    auto dump = std::make_shared<UnityDump>();
    dump->file = WideToUtf8(out.c_str());
    std::ifstream in(out, std::ios::binary);
    if (!in) return fail("Could not read the dump file.");
    std::string line, assembly;
    UnityClass* cur = nullptr;
    std::vector<std::string> parts;
    auto split = [&](const std::string& s) {
        parts.clear();
        size_t i = 0;
        for (;;)
        {
            size_t j = s.find('|', i);
            parts.push_back(s.substr(i, j == std::string::npos ? std::string::npos : j - i));
            if (j == std::string::npos) break;
            i = j + 1;
        }
    };
    auto num = [](const std::string& s, int base = 10) { return s.empty() ? 0ull : strtoull(s.c_str(), nullptr, base); };
    const uint32_t header = 16; // object header on x64 (klass + monitor)
    while (std::getline(in, line))
    {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.size() < 2 || line[1] != '|') continue;
        split(line.substr(2));
        switch (line[0])
        {
        case 'R': dump->runtime = parts[0]; break;
        case 'A': assembly = parts[0]; break;
        case 'C':
            if (parts.size() >= 6)
            {
                UnityClass c;
                c.ns = parts[0];
                c.name = parts[1];
                c.parent = parts[2];
                c.flags = (uint32_t)num(parts[3]);
                c.klass = num(parts[4], 16);
                c.size = (int)strtol(parts[5].c_str(), nullptr, 10);
                c.assembly = assembly;
                dump->classes.push_back(std::move(c));
                cur = &dump->classes.back();
            }
            break;
        case 'F':
            if (cur && parts.size() >= 6)
            {
                UnityField f;
                f.name = parts[0];
                f.type = parts[1];
                f.offset = (uint32_t)num(parts[2]);
                f.attrs = (uint32_t)num(parts[3]);
                f.kind = parts[4].empty() ? 'r' : parts[4][0];
                f.valueSize = (int)num(parts[5]);
                // Value-type field offsets count the boxed object header; show them from the struct's start.
                if ((cur->flags & 1) && !f.IsStatic() && f.offset >= header) f.offset -= header;
                cur->fields.push_back(std::move(f));
            }
            break;
        case 'M':
            if (cur && parts.size() >= 5)
            {
                UnityMethod m;
                m.name = parts[0];
                m.ret = parts[1];
                m.params = (uint32_t)num(parts[2]);
                m.address = num(parts[3], 16);
                m.flags = (uint32_t)num(parts[4]);
                cur->methods.push_back(std::move(m));
            }
            break;
        case 'E': dump->errors.push_back(parts[0]); break;
        }
    }
    // Value types report their boxed size; show the struct's own size.
    for (auto& c : dump->classes)
        if ((c.flags & 1) && c.size >= (int)header) c.size -= header;

    char msg[128];
    snprintf(msg, sizeof(msg), "%zu classes from the %s runtime.", dump->classes.size(),
             dump->runtime == "mono" ? "Mono" : "IL2CPP");
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_result = dump;
        m_status = msg;
    }
    m_state = State::Done;
}

std::vector<uint64_t> UnityDumper::FindInstances(const Process& proc, const UnityDump& dump, uint64_t klass,
                                                 size_t max, std::atomic<bool>* cancel)
{
    // Scans private read-write memory (the GC heap lives there) for 8-byte values in `wanted`,
    // calling `hit(address, next qword)`.
    std::vector<RegionInfo> regions;
    for (const auto& r : proc.QueryRegions(true))
        if (r.type == MEM_PRIVATE && (r.protect & 0xFF) == PAGE_READWRITE && !(r.protect & PAGE_GUARD)) regions.push_back(r);
    std::vector<uint64_t> buf(1 << 17); // 1 MB
    auto scan = [&](const std::vector<uint64_t>& wanted, size_t limit, auto&& accept) {
        std::vector<uint64_t> found;
        for (const auto& r : regions)
        {
            for (uint64_t a = r.base; a < r.base + r.size; a += buf.size() * 8)
            {
                if (cancel && *cancel) return found;
                size_t bytes = (size_t)std::min<uint64_t>(buf.size() * 8, r.base + r.size - a);
                size_t got = proc.Read(a, buf.data(), bytes) / 8;
                for (size_t i = 0; i < got; i++)
                {
                    const uint64_t v = buf[i];
                    if (std::find(wanted.begin(), wanted.end(), v) == wanted.end()) continue;
                    const uint64_t at = a + i * 8;
                    uint64_t next = i + 1 < got ? buf[i + 1] : 0;
                    if (!accept(at, next)) continue;
                    found.push_back(at);
                    if (found.size() >= limit) return found;
                }
            }
        }
        return found;
    };

    if (dump.runtime == "mono")
    {
        // MonoObject.vtable -> MonoVTable, whose first field is the class. Find the vtables first
        // (one per domain, usually one), then the objects pointing at them.
        auto vtables = scan({ klass }, 16, [&](uint64_t at, uint64_t) { return at - klass > 0x400; });
        if (vtables.empty()) return {};
        return scan(vtables, max, [](uint64_t, uint64_t) { return true; });
    }
    // Il2CppObject.klass. Skip the class's own self-references (element_class, cast_class), and
    // pairs where the next word is the class again.
    return scan({ klass }, max, [&](uint64_t at, uint64_t next) { return at - klass > 0x400 && next != klass; });
}
