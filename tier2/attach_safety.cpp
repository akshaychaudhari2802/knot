// tier2/attach_safety.cpp
#include "attach_safety.hpp"

#include "knot/proc.hpp"

#include <signal.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>

namespace knot::tier2 {

namespace {
// Plain lock-free atomics: safe to read from a signal handler.
std::atomic<pid_t> g_pid{0};
std::atomic<pid_t> g_tid{0};
std::atomic<bool> g_was_stopped{false};
static_assert(std::atomic<pid_t>::is_always_lock_free, "signal handler needs lock-free atomics");

void on_fatal_signal(int sig) {
    const pid_t tid = g_tid.load(std::memory_order_relaxed);
    const pid_t pid = g_pid.load(std::memory_order_relaxed);
    if (tid > 0) {
        // Raw syscalls only: no allocation, no locks, no stdio.
        ::syscall(SYS_ptrace, PTRACE_DETACH, tid, nullptr, nullptr);   // fails harmlessly if not attached
        if (!g_was_stopped.load(std::memory_order_relaxed)) ::kill(pid, SIGCONT);
    }
    // SA_RESETHAND restored the default action: die the way we were asked to.
    ::raise(sig);
}
}  // namespace

void install_detach_handlers() {
