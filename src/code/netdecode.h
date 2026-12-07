// Turns a captured packet into something a person can read: HTTP with its headers and body, JSON
// pretty-printed, WebSocket frames unmasked, DNS questions and answers, the TLS handshake (server name),
// text as text, and binary as strings between runs of hex. The result is lines of coloured spans (a role
// per span; the UI picks the colours), plus a one-line summary for the packet list.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace netdecode
{
enum class Role : uint8_t
{
    Plain,
    Dim,
    Punct,
    Key,     // JSON keys, header names, field labels
    Str,     // strings
    Num,     // numbers
    Kw,      // true / false / null
    Method,  // HTTP method (drawn as a tag)
    Path,    // URL path
    Ok,      // 2xx, NOERROR (drawn as a tag)
    Redirect,// 3xx
    Warn,    // 4xx, NXDOMAIN, notes
    Bad,     // 5xx, errors
    Heading, // section titles ("HEADERS", "BODY")
    Hex,     // raw bytes
    Accent,  // protocol names, record types
};

struct Span
{
    Role role;
    std::string text; // UTF-8, no control characters
};

struct Line
{
    std::vector<Span> spans;
    int indent = 0; // columns a wrapped continuation starts at
};

struct Decoded
{
    std::string kind; // "HTTP request", "JSON", "WebSocket", "DNS", "TLS", "Text", "Binary", "Empty"
    std::vector<Line> lines;
    bool forceDecrypted = false; // plaintext was captured from a non-Schannel TLS library
};

struct Hint
{
    uint16_t port = 0;      // the remote port
    bool udp = false;
    bool plaintext = false;      // TLS plaintext (from the program's TLS calls), so not a raw TLS record
    bool forceDecrypted = false; // plaintext captured from a non-Schannel TLS library (OpenSSL, BoringSSL)
};

Decoded Decode(const std::string& data, const Hint& hint);
// One line for the packet list, at most about `maxChars` characters.
std::vector<Span> Summary(const std::string& data, const Hint& hint, size_t maxChars = 180);
// The decoded lines as plain text (for the clipboard).
std::string PlainText(const Decoded& d);
// Code points in UTF-8 `s`, and the byte offset of code point `n`.
size_t CodePoints(const std::string& s);
size_t ByteOffset(const std::string& s, size_t n);
} // namespace netdecode
