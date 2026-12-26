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
