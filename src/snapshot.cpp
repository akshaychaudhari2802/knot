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
    return v ? std::strtoull(v->c_str(), nullptr, 10) : 0;
}
}  // namespace

Snapshot take_snapshot(pid_t pid) {
    Snapshot snap;
    snap.pid = pid;
    snap.taken_at = std::chrono::steady_clock::now();

    int err = 0;
    auto comm = proc::read_file(proc::path(pid, "comm"), &err);
    if (!comm) {
        if (err == EACCES || err == EPERM)
            throw KnotError(ErrorKind::PermissionDenied, "cannot read /proc/" + std::to_string(pid));
        throw KnotError(ErrorKind::NoSuchProcess, "no process " + std::to_string(pid));
    }
    snap.process_name = proc::trim(*comm);

    for (pid_t tid : proc::list_numeric_dir(proc::path(pid, "task"))) {
        auto stat_c = proc::read_file(proc::task_path(pid, tid, "stat"));
        auto status = proc::read_file(proc::task_path(pid, tid, "status"));
        if (!stat_c || !status) continue;   // thread exited while we looked: normal
        auto st = proc::parse_stat(*stat_c);
        if (!st) continue;

        ThreadSnap t;
        t.tid = tid;
        t.name = st->comm;
        t.state = st->state;
        t.policy = st->policy;
        t.rt_priority = st->rt_priority;
        t.cpu_ticks = st->utime + st->stime;
        t.vol_ctxt = to_u64(proc::status_field(*status, "voluntary_ctxt_switches"));
        t.nonvol_ctxt = to_u64(proc::status_field(*status, "nonvoluntary_ctxt_switches"));

        // NSpid: "48223\t12" = host TID first, innermost namespace TID last.
        t.ns_tid = tid;
        if (auto ns = proc::status_field(*status, "NSpid")) {
            std::istringstream in(*ns);
            std::vector<pid_t> ids;
            for (long v; in >> v;) ids.push_back(static_cast<pid_t>(v));
            if (!ids.empty()) t.ns_tid = ids.back();
            if (ids.size() > 1) snap.in_container = true;
        }

        // /syscall needs PTRACE_MODE_ATTACH (Yama applies). Denied is not fatal:
        // Knot degrades to states, names and CPU only.
        int serr = 0;
        if (auto sc = proc::read_file(proc::task_path(pid, tid, "syscall"), &serr)) {
            t.sc = parse_syscall_file(*sc);
        } else if (serr == EACCES || serr == EPERM) {
            snap.syscalls_denied = true;
        }
        snap.ns_to_host[t.ns_tid] = t.tid;
        snap.threads.push_back(std::move(t));
    }
    if (snap.threads.empty())
        throw KnotError(ErrorKind::NoSuchProcess, "process " + std::to_string(pid) + " has no readable threads");
    return snap;
}

}  // namespace knot
