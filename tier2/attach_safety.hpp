// tier2/attach_safety.hpp — Knot must never leave the target stopped.
//
// libdwfl ptrace-attaches one thread at a time, inside dwfl_getthread_frames(),
// and detaches before returning. The danger is Knot dying INSIDE that window
// (Ctrl-C, SIGTERM from a supervisor, a crash in a DWARF parser):
//   - the kernel auto-detaches tracees when the tracer exits, BUT
//   - if Knot dies after PTRACE_ATTACH queued its SIGSTOP and before waitpid()
//     consumed it, that SIGSTOP is delivered normally after the auto-detach and
//     the WHOLE production process ends up in state T (stopped). The on-call
//     engineer who ran a "safe diagnostic" has just made the outage worse.
// The handler below closes that window: PTRACE_DETACH the current thread, then
// SIGCONT the process (SIGCONT also discards a still-pending SIGSTOP) unless the
// process was already stopped before Knot arrived. Only async-signal-safe calls.
#pragma once

#include <sys/types.h>

namespace knot::tier2 {

// Installs handlers for SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGSEGV, SIGBUS, SIGABRT,
// SIGFPE, SIGILL. Idempotent. Handlers run once (SA_RESETHAND) and re-raise.
void install_detach_handlers();

// Scope of one unwind: while alive, `tid` of `pid` may be ptrace-attached.
class AttachWindow {
public:
    AttachWindow(pid_t pid, pid_t tid, bool target_was_stopped) noexcept;
    ~AttachWindow();
    AttachWindow(const AttachWindow&) = delete;
    AttachWindow& operator=(const AttachWindow&) = delete;
};

// True when /proc/<pid>/stat says 'T' (stopped by someone else, e.g. an operator's SIGSTOP).
bool process_is_stopped(pid_t pid);

}  // namespace knot::tier2
