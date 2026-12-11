// src/snapshot.cpp
#include "knot/snapshot.hpp"

#include <cerrno>
#include <cstdlib>
#include <sstream>

namespace knot {

const ThreadSnap* Snapshot::find(pid_t host_tid) const {
    for (const auto& t : threads)
        if (t.tid == host_tid) return &t;
    return nullptr;
}

// Formats (x86-64):
//   "running"
//   "-1 <sp> <pc>"                             blocked, but not in a syscall
//   "<nr> <a0> <a1> <a2> <a3> <a4> <a5> <sp> <pc>"
// The kernel fills this only while the thread is off-CPU, and never stops it to do so.
SyscallInfo parse_syscall_file(const std::string& content) {
    SyscallInfo s;
    if (content.compare(0, 7, "running") == 0) {
        s.known = true;
        s.running = true;
        return s;
    }
    std::istringstream in(content);
    std::string tok;
    if (!(in >> tok)) return s;
    s.nr = std::strtol(tok.c_str(), nullptr, 10);
    s.known = true;
    if (s.nr < 0) return s;
    for (auto& a : s.args) {
        if (!(in >> tok)) break;
        a = std::strtoull(tok.c_str(), nullptr, 16);   // "0x..." parsed as hex
    }
    return s;
}

namespace {
std::uint64_t to_u64(const std::optional<std::string>& v) {
