#pragma once
// Breakpoint conditions and logged values: a small expression language over the stopped thread's
// registers and the game's memory, e.g.
//     rcx == 5
//     float[rbx+30] < #50 && rdx != 0
//     [[game.exe+1F00]+18]
// Numbers are hex like everywhere in x90 (#100 is decimal, 1.5 or #1.5 a float). [x] reads a pointer,
// byte[x] word[x] dword[x] qword[x] float[x] double[x] read that type. Registers: rax..r15, eax..r15d,
// ax..r15w, al..r15b, rip / eip, flags. Operators: + - * / % & | ^ ~ << >> == != < > <= >= && || ! and
// parentheses. Module and symbol names (game.exe, kernel32!Sleep) are looked up once, when parsed.
#include "code/tracer.h" // TraceRegs

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

struct BpValue
{
    bool isFloat = false;
    uint64_t i = 0;
    double f = 0;
    double AsDouble() const { return isFloat ? f : (double)(int64_t)i; }
    bool Truthy() const { return isFloat ? f != 0 : i != 0; }
    std::string Text() const; // "1F4 (500)" or "12.5"
};

class BpExpr
{
public:
    using Resolver = std::function<bool(const std::string& name, uint64_t& out)>;
    using Reader = std::function<bool(uint64_t address, void* out, size_t size)>;

    // Empty text = no expression (Empty() true). False with `error` on a mistake.
    bool Parse(const std::string& text, bool is64, const Resolver& resolve, std::string& error);
    bool Empty() const { return m_nodes.empty(); }
    // False when memory it reads can't be read.
    bool Eval(const TraceRegs& regs, const Reader& read, BpValue& out) const;

    struct Node
    {
        enum Kind { Num, Float, Reg, Read, Unary, Binary } kind = Num;
        uint64_t num = 0;
        double fnum = 0;
        int reg = 0;     // 0-15 gp, 16 ip, 17 flags
        int width = 64;  // register bits used (8 / 16 / 32 / 64)
        int readType = 0; // Read: 1 byte, 2 word, 4 dword, 8 qword, -4 float, -8 double, 0 pointer
        std::string op;
        int a = -1, b = -1; // child node indexes
    };

private:
    bool EvalNode(int n, const TraceRegs& regs, const Reader& read, BpValue& out) const;
    std::vector<Node> m_nodes;
    int m_root = -1;
    bool m_is64 = true;
};
