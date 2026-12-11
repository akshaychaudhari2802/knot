// src/report.cpp — text and JSON rendering.
#include "knot/report.hpp"

#include "knot/analysis.hpp"
#include "knot/stacks.hpp"

#include <algorithm>
#include <cstdio>
#include <iomanip>
#include <map>
#include <ostream>
#include <set>
#include <sstream>

namespace knot {

namespace {

std::string tname(const Report& r, pid_t tid) {
    const ThreadSnap* t = r.thread(tid);
    std::ostringstream os;
    os << "T" << tid;
    if (t) os << " \"" << t->name << "\"";
    return os.str();
}

// "worker-0 .. worker-7" style summary: 8 threads worker-*
std::string group_names(const Report& r, const std::vector<pid_t>& tids) {
    std::map<std::string, int> by_pool;
    for (pid_t t : tids)
        if (const ThreadSnap* s = r.thread(t)) by_pool[pool_key(s->name)]++;
    std::ostringstream os;
    bool first = true;
    for (const auto& [pool, n] : by_pool) {
        if (!first) os << ", ";
        first = false;
        os << n << " x " << pool << (n > 1 ? "-*" : "");
    }
    return os.str();
}

void wrap(std::ostream& os, const std::string& text, const char* indent, std::size_t width = 74) {
    std::istringstream in(text);
    std::string word, line;
    while (in >> word) {
        if (!line.empty() && line.size() + 1 + word.size() > width) { os << indent << line << "\n"; line.clear(); }
        line += (line.empty() ? "" : " ") + word;
    }
    if (!line.empty()) os << indent << line << "\n";
}

void verdict_box(std::ostream& os, const std::string& s) {
    const std::size_t w = std::max<std::size_t>(s.size() + 4, 60);
    os << "+" << std::string(w, '-') << "+\n"
       << "|  " << s << std::string(w - s.size() - 2, ' ') << "|\n"
       << "+" << std::string(w, '-') << "+\n\n";
}

void cause_and_fix(std::ostream& os, const Finding& f) {
    if (!f.likely_cause.empty()) wrap(os, f.likely_cause, "    ");
    if (!f.fix_hint.empty()) wrap(os, "Fix: " + f.fix_hint, "    ");
}

}  // namespace

// std::function / std::thread / std::invoke frames: true, but they carry no
// information for a reader. Hidden in text; the JSON bundle keeps everything.
static bool is_plumbing(const Frame& f) {
    static const char* const prefixes[] = {
        "std::__invoke", "void std::__invoke", "std::_Function_handler", "std::function<",
        "std::enable_if<is_invocable", "std::thread::_Invoker", "void std::thread::_Invoker",
        "std::thread::_State_impl"};
    if (f.function.empty()) return f.module.rfind("libstdc++", 0) == 0;
    for (const char* p : prefixes)
        if (f.function.rfind(p, 0) == 0) return true;
    return false;
}

// Identical stacks printed once: 200 threads parked in 3 places = 3 stacks.
static void render_stacks(const Report& r, std::ostream& os) {
    const auto groups = group_identical(r.stacks);
    os << "STACKS   " << r.stacks.size() << " threads, " << groups.size() << " distinct (identical stacks printed once)\n";
    for (const auto& g : groups) {
        std::set<std::string> keys;
        for (pid_t t : g.tids) if (const auto* ts = r.thread(t)) keys.insert(pool_key(ts->name));
        os << "  ";
        if (g.tids.size() > 1 && keys.size() == 1 && !r.from_core) {
            os << g.tids.size() << " x " << *keys.begin() << "-*";
        } else {
            for (std::size_t i = 0; i < g.tids.size() && i < 6; ++i) os << (i ? ", " : "") << tname(r, g.tids[i]);
            if (g.tids.size() > 6) os << " +" << g.tids.size() - 6 << " more";
        }
        os << "\n";
        // Original frame numbers are kept, so a gap (#6 -> #11) shows where frames were hidden.
        std::size_t printed = 0;
        for (std::size_t i = 0; i < g.stack.size(); ++i) {
            if (is_plumbing(g.stack[i])) continue;
            if (printed == 14) { os << "      ... " << g.stack.size() - i << " more frames\n"; break; }
            os << "      #" << std::left << std::setw(3) << i << std::right << g.stack[i].label() << "\n";
            ++printed;
        }
    }
    os << "  (std::function / std::thread plumbing frames hidden; the --json bundle has full stacks)\n";
    if (!r.stacks_note.empty()) os << "  (some stacks unavailable: " << r.stacks_note << ")\n";
}

void render_text(const Report& r, std::ostream& os, const RenderOptions& opt) {
    os << "Knot - pid " << r.snap.pid << " (" << r.snap.process_name << ")   " << r.snap.threads.size() << " threads";
    if (r.snap.in_container) os << "   container: yes";
    if (r.samples > 1) os << "   " << r.samples << " samples over " << std::fixed << std::setprecision(1) << r.window_s << " s";
    os << "\n\n";
    verdict_box(os, r.verdict.summary);

    for (const auto& f : r.findings) {
        switch (f.type) {
            case FindingType::Deadlock: {
                os << "DEADLOCK CYCLE\n";
                for (std::size_t i = 0; i < f.threads.size(); ++i) {
                    const pid_t t = f.threads[i];
                    const pid_t next = f.threads[(i + 1) % f.threads.size()];
                    std::string wants;
                    for (const auto& e : r.graph.out(t))
                        if (e.holder == next)
                            for (const auto& l : r.locks) if (l.lock.addr == e.lock_addr) wants = l.label();
                    os << "  " << std::left << std::setw(28) << tname(r, t) << " wants " << wants
                       << "   held by T" << next << "\n";
                }
                os << "  Cycle: ";
                for (pid_t t : f.threads) os << "T" << t << " -> ";
                os << "T" << f.threads.front() << "\n";
                if (!f.behind.empty())
                    os << "  Also stuck behind it: " << f.behind.size() << " thread(s) (" << group_names(r, f.behind) << ")\n";
                cause_and_fix(os, f);
                os << "\n";
                break;
            }
            case FindingType::SelfDeadlock: {
                const LockInfo& l = r.locks[static_cast<std::size_t>(f.locks.front())];
                os << "SELF-DEADLOCK\n  " << tname(r, f.threads[0]) << " waits for " << l.label()
                   << ", which it already holds (mutex kind 0x" << std::hex << l.lock.kind_flags << std::dec << ")\n";
                cause_and_fix(os, f);
                os << "\n";
                break;
            }
            case FindingType::Orphaned: {
                const LockInfo& l = r.locks[static_cast<std::size_t>(f.locks.front())];
                os << "ORPHANED LOCK   " << l.label() << "\n"
                   << "  Owner TID " << l.lock.owner_ns_tid << " no longer exists. " << f.threads.size()
                   << " thread(s) wait on a lock that will never be released: " << group_names(r, f.threads) << "\n";
                cause_and_fix(os, f);
                os << "\n";
                break;
            }
            case FindingType::CrossProcess: {
                const LockInfo& l = r.locks[static_cast<std::size_t>(f.locks.front())];
                os << "CROSS-PROCESS LOCK   " << l.label() << "\n  held by thread " << l.owner.host_tid << " \""
                   << l.owner.other_thread << "\" of process " << l.owner.other_pid << " (" << l.owner.other_name << "); "
                   << f.threads.size() << " waiter(s) here\n";
                cause_and_fix(os, f);
                os << "\n";
                break;
            }
            case FindingType::Chain: {
                os << (f.persistent ? "ROOT CAUSE\n" : "WAITING ON ONE THREAD\n");
                std::string holds;
                for (int li : f.sink_holds) holds += (holds.empty() ? "" : ", ") + r.locks[static_cast<std::size_t>(li)].label();
                os << "  " << tname(r, f.sink) << (holds.empty() ? "" : "  holds  " + holds) << "\n"
                   << "      " << f.sink_state << "\n";
                if (r.no_wakeups.count(f.sink)) os << "      no wake-ups across " << r.samples << " samples ("
                                                   << std::fixed << std::setprecision(1) << r.window_s << " s)\n";
                os << "  Waiting behind it: " << f.threads.size() << " thread(s) (" << group_names(r, f.threads)
                   << ")" << (f.depth > 1 ? ", chain depth " + std::to_string(f.depth) : "") << "\n";
                cause_and_fix(os, f);
                os << "\n";
                break;
            }
            case FindingType::PriorityInversion: {
                const ThreadSnap* w = r.thread(f.threads[0]);
                const ThreadSnap* h = r.thread(f.threads[1]);
                const LockInfo& l = r.locks[static_cast<std::size_t>(f.locks.front())];
                auto pol = [](int p) { return p == 1 ? "SCHED_FIFO" : p == 2 ? "SCHED_RR" : "SCHED_OTHER"; };
                os << "PRIORITY INVERSION\n  " << tname(r, f.threads[0]) << " (" << pol(w ? w->policy : 0) << " "
                   << (w ? w->rt_priority : 0) << ") waits on " << l.label() << ", held by " << tname(r, f.threads[1])
                   << " (" << pol(h ? h->policy : 0) << "). Not priority-inheriting.\n";
                cause_and_fix(os, f);
                os << "\n";
                break;
            }
            case FindingType::PoolExhausted:
                os << "POOL EXHAUSTED   " << f.pool << "-*  " << static_cast<int>(f.value) << "/"
                   << static_cast<int>(f.value) << " threads blocked on locks\n";
                cause_and_fix(os, f);
                os << "\n";
                break;
            case FindingType::HotLock:
            case FindingType::Busy:
            case FindingType::Livelock:
                break;   // rendered in their own tables below
        }
    }

    if (!r.hot_locks.empty()) {
        os << "HOT LOCKS (" << r.samples << " samples)\n"
           << "  " << std::left << std::setw(34) << "lock" << std::right << std::setw(12) << "avg waiters"
           << std::setw(6) << "max" << std::setw(12) << "contended" << "\n";
        for (const auto& h : r.hot_locks)
            os << "  " << std::left << std::setw(34) << r.locks[static_cast<std::size_t>(h.lock)].label() << std::right
               << std::setw(12) << std::fixed << std::setprecision(1) << h.avg_waiters << std::setw(6) << h.max_waiters
               << std::setw(9) << h.contended_samples << "/" << r.samples << "\n";
        for (const auto& f : r.findings) if (f.type == FindingType::HotLock) cause_and_fix(os, f);
        os << "\n";
    }
    for (const auto& f : r.findings)
        if (f.type == FindingType::Busy)
            os << "BUSY   " << tname(r, f.threads[0]) << " at " << static_cast<int>(f.value + 0.5) << "% CPU in every sample\n";
    for (const auto& f : r.findings)
        if (f.type == FindingType::Livelock) {
            os << "LIVELOCK?   " << tname(r, f.threads[0]) << " at " << static_cast<int>(f.value + 0.5)
               << "% CPU, same function on top in every sample:\n      " << f.sink_state << "\n";
            cause_and_fix(os, f);
            os << "\n";
        }

    // Pools and everything else, collapsed.
    if (!r.pools.empty()) {
        os << "THREADS BY POOL\n";
        for (const auto& p : r.pools) {
            os << "  " << std::left << std::setw(16) << (p.name + "-*") << std::right << std::setw(3) << p.total << " threads   ";
            if (p.lock_blocked) os << p.lock_blocked << " blocked on locks  ";
            if (p.idle) os << p.idle << " idle  ";
            if (p.busy) os << p.busy << " running";
            os << "\n";
        }
    }
    std::set<std::string> pooled;
    for (const auto& p : r.pools) pooled.insert(p.name);
    os << "OTHER THREADS\n";
    for (std::size_t i = 0; i < r.snap.threads.size(); ++i) {
        const auto& t = r.snap.threads[i];
        if (!opt.all_threads && pooled.count(pool_key(t.name))) continue;
        const auto& ti = r.threads[i];
        os << "  " << std::left << std::setw(28) << tname(r, t.tid) << " ";
        if (ti.lock >= 0) os << "waits on " << r.locks[static_cast<std::size_t>(ti.lock)].label();
        else if (ti.condvar_or_unknown_futex) os << "futex wait (condition variable or similar: not a lock)";
        else if (ti.why.kind == Wait::EventLoopIdle) os << "idle in " << syscall_name(ti.why.nr) << " (normal)";
        else if (ti.why.kind == Wait::Running) os << "running";
        else if (ti.why.kind == Wait::Unknown) os << "state " << t.state;
        else os << to_string(ti.why.kind) << " in " << syscall_name(ti.why.nr);
        if (auto it = r.cpu_pct.find(t.tid); it != r.cpu_pct.end() && it->second >= 1.0)
            os << "   " << static_cast<int>(it->second + 0.5) << "% CPU";
        os << "\n";
    }
    if (!r.stacks.empty()) render_stacks(r, os);
    if (r.from_core)
        os << "\nVerdict from core file in " << r.elapsed.count() / 1000 << " ms (post-mortem: thread names are not stored in cores).\n";
    else if (r.stacks.empty())
        os << "\nVerdict from /proc in " << r.elapsed.count() / 1000 << " ms"
           << (r.samples > 1 ? " (incl. sampling)" : "") << ", without stopping the process.\n";
    else   // --stacks: be exact about the one intrusive thing Knot did
        os << "\nVerdict from /proc in " << r.elapsed.count() / 1000 << " ms. Stacks: each thread paused at most "
           << std::fixed << std::setprecision(1) << r.max_pause_ms << " ms, one thread at a time.\n";
}

std::string json_escape(const std::string& s) {
    std::string out;
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", c);
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

void render_json(const Report& r, std::ostream& os) {
    auto q = [](const std::string& s) { return "\"" + json_escape(s) + "\""; };
    auto tids = [](const std::vector<pid_t>& v) {
        std::string s = "[";
        for (std::size_t i = 0; i < v.size(); ++i) s += (i ? "," : "") + std::to_string(v[i]);
        return s + "]";
    };
    os << "{\n  \"knot_version\": \"2.1\",\n"
       << "  \"target\": {\"pid\": " << r.snap.pid << ", \"name\": " << q(r.snap.process_name)
       << ", \"threads\": " << r.snap.threads.size() << ", \"container\": " << (r.snap.in_container ? "true" : "false") << "},\n"
       << "  \"samples\": " << r.samples << ",\n"
       << "  \"verdict\": {\"kind\": " << q(to_string(r.verdict.kind)) << ", \"summary\": " << q(r.verdict.summary)
       << ", \"exit_code\": " << r.verdict.exit_code << "},\n  \"threads\": [\n";
    for (std::size_t i = 0; i < r.snap.threads.size(); ++i) {
        const auto& t = r.snap.threads[i];
        const auto& ti = r.threads[i];
        os << "    {\"tid\": " << t.tid << ", \"ns_tid\": " << t.ns_tid << ", \"name\": " << q(t.name)
           << ", \"state\": \"" << t.state << "\", \"wait\": " << q(to_string(ti.why.kind))
           << ", \"syscall\": " << q(t.sc.running ? "running" : syscall_name(t.sc.nr)) << ", \"lock\": " << ti.lock << "}"
           << (i + 1 < r.snap.threads.size() ? ",\n" : "\n");
    }
    os << "  ],\n  \"locks\": [\n";
    for (std::size_t i = 0; i < r.locks.size(); ++i) {
        const auto& l = r.locks[i];
        os << "    {\"index\": " << i << ", \"addr\": \"0x" << std::hex << l.lock.addr << std::dec << "\", \"name\": " << q(l.name)
           << ", \"location\": " << q(l.location) << ", \"kind\": "
           << q(l.lock.kind == LockKind::Mutex ? "mutex" : "rwlock-write")
           << ", \"owner_ns_tid\": " << l.lock.owner_ns_tid << ", \"owner\": " << q(to_string(l.owner.status))
           << ", \"owner_tid\": " << l.owner.host_tid << ", \"flags\": " << l.lock.kind_flags
           << ", \"waiters\": " << tids(l.waiters) << "}" << (i + 1 < r.locks.size() ? ",\n" : "\n");
    }
    os << "  ],\n  \"findings\": [\n";
    for (std::size_t i = 0; i < r.findings.size(); ++i) {
        const auto& f = r.findings[i];
        std::string locks = "[";
        for (std::size_t k = 0; k < f.locks.size(); ++k) locks += (k ? "," : "") + std::to_string(f.locks[k]);
        locks += "]";
        os << "    {\"type\": " << q(to_string(f.type)) << ", \"threads\": " << tids(f.threads) << ", \"locks\": " << locks
           << ", \"sink\": " << f.sink << ", \"sink_state\": " << q(f.sink_state) << ", \"behind\": " << tids(f.behind)
           << ", \"persistent\": " << (f.persistent ? "true" : "false") << ", \"likely_cause\": " << q(f.likely_cause)
           << ", \"fix_hint\": " << q(f.fix_hint) << "}" << (i + 1 < r.findings.size() ? ",\n" : "\n");
    }
    // Identical stacks stored ONCE with the list of threads that share them: 200
    // idle workers are one entry, not 200 (first version: 789 KB for 201 threads,
    // over the 100 KB bundle budget; grouped: a few KB).
    os << "  ],\n  \"stack_groups\": [\n";
    const auto groups = group_identical(r.stacks);
    for (std::size_t g = 0; g < groups.size(); ++g) {
        os << "    {\"tids\": " << tids(groups[g].tids) << ", \"frames\": [";
        const Stack& st = groups[g].stack;
        for (std::size_t k = 0; k < st.size(); ++k) {
            const auto& f = st[k];
            os << (k ? ", " : "") << "{\"pc\": \"0x" << std::hex << f.pc << std::dec << "\", \"function\": " << q(f.function)
               << ", \"file\": " << q(f.file) << ", \"line\": " << f.line << ", \"module\": " << q(f.module) << "}";
        }
        os << "]}" << (g + 1 < groups.size() ? ",\n" : "\n");
    }
    std::ostringstream text;
    render_text(r, text);
    os << "  ],\n  \"report_text\": " << q(text.str()) << "\n}\n";
}

}  // namespace knot
