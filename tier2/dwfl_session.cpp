// tier2/dwfl_session.cpp — stacks for a live process or a core file, via elfutils libdwfl.
//
// libdwfl already does the hard parts (CFI unwinding, build-id and .gnu_debuglink
// lookup, DWARF line tables), for live processes AND cores, behind one API. v1 of
// the design hand-wrote ~1,500 lines of that; this file is the whole replacement.
#include "knot/stacks.hpp"
#include "knot/proc.hpp"
#include "knot/symbols.hpp"

#include "attach_safety.hpp"

#include <elfutils/libdwfl.h>

#include <fcntl.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <unordered_map>
#include <utility>
#include <vector>

namespace knot {

namespace {

// libdwfl's find_elf callback has no user pointer that reaches the session, so the
// target pid is a process-wide value. Knot unwinds one target at a time.
std::atomic<pid_t> g_find_pid{0};

// Container-correct ELF lookup. /proc/<pid>/maps paths are in the TARGET's mount
// namespace: "/usr/lib64/libc.so.6" inside a container is not the host's libc.
// /proc/<pid>/root/<path> is the target's file, whatever namespace it lives in.
int find_elf_in_target_root(Dwfl_Module* mod, void** userdata, const char* modname, Dwarf_Addr base,
                            char** file_name, Elf** elfp) {
    const pid_t pid = g_find_pid.load(std::memory_order_relaxed);
    if (pid > 0 && modname && modname[0] == '/') {
        const std::string p = "/proc/" + std::to_string(pid) + "/root" + modname;
        const int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            *file_name = ::strdup(p.c_str());   // libdwfl frees it
            return fd;                          // libdwfl takes the fd and does elf_begin itself
        }
    }
    // [vdso], deleted binaries (map_files fallback), everything else: stock behaviour.
    return dwfl_linux_proc_find_elf(mod, userdata, modname, base, file_name, elfp);
}

std::string dwfl_error() { return dwfl_errmsg(dwfl_errno()); }

class DwflSession final : public StackProvider {
public:
    static std::unique_ptr<DwflSession> live(pid_t pid) {
        static char* debuginfo_path = nullptr;   // nullptr = libdwfl's default search path
        static const Dwfl_Callbacks cbs = {find_elf_in_target_root, dwfl_standard_find_debuginfo, nullptr,
                                           &debuginfo_path};
        std::unique_ptr<DwflSession> s(new DwflSession);
        s->pid_ = pid;
        s->live_ = true;
        s->was_stopped_ = tier2::process_is_stopped(pid);
        g_find_pid.store(pid);
        s->dwfl_ = dwfl_begin(&cbs);
        if (!s->dwfl_) throw KnotError(ErrorKind::Internal, "dwfl_begin: " + dwfl_error());
        if (dwfl_linux_proc_report(s->dwfl_, pid) != 0)
            throw KnotError(ErrorKind::PermissionDenied, "dwfl_linux_proc_report: " + dwfl_error());
        if (dwfl_report_end(s->dwfl_, nullptr, nullptr) != 0)
            throw KnotError(ErrorKind::Internal, "dwfl_report_end: " + dwfl_error());
        // Nothing is stopped yet: libdwfl attaches lazily, per thread, inside
        // dwfl_getthread_frames(), and detaches before it returns.
        if (dwfl_linux_proc_attach(s->dwfl_, pid, false) != 0)
