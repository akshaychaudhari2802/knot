// src/source.cpp — LiveProcess and CoreFile.
#include "knot/source.hpp"

#include <elf.h>
#include <fcntl.h>
#include <sys/procfs.h>
#include <sys/user.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <sstream>

namespace knot {

// ---------------------------------------------------------------- live ----
LiveProcess::LiveProcess(pid_t pid) : pid_(pid), mem_fd_(::open(proc::path(pid, "mem").c_str(), O_RDONLY | O_CLOEXEC)) {
    if (!mem_fd_) {
        // Opening /proc/<pid>/mem is a PTRACE_MODE_ATTACH check: Yama applies.
        if (errno == EACCES || errno == EPERM)
            throw KnotError(ErrorKind::PermissionDenied, "cannot open /proc/" + std::to_string(pid) + "/mem");
        throw KnotError(ErrorKind::NoSuchProcess, "no process " + std::to_string(pid));
    }
    // A 32-bit (i386 / x32) target on this x86-64 host reports i386 syscall
    // numbers in /proc/.../syscall and uses different lock layouts: refuse it
    // rather than misread it.
    const Fd exe(::open(proc::path(pid, "exe").c_str(), O_RDONLY | O_CLOEXEC));
    if (exe) {
        Elf64_Ehdr eh{};
        const bool ok = ::pread(exe.get(), &eh, sizeof eh, 0) == static_cast<ssize_t>(sizeof eh);
        if (ok && std::memcmp(eh.e_ident, ELFMAG, SELFMAG) == 0 &&
            (eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_machine != EM_X86_64))
            throw KnotError(ErrorKind::NotSupported, "process " + std::to_string(pid) +
                                                         " is not an x86-64 program; Knot supports x86-64 only");
    }
}

bool LiveProcess::read_memory(std::uint64_t addr, void* out, std::size_t len) const {
    const ssize_t n = ::pread(mem_fd_.get(), out, len, static_cast<off_t>(addr));
    return n == static_cast<ssize_t>(len);   // unmapped address -> EIO -> false
}

std::vector<Mapping> LiveProcess::mappings() const {
    auto c = proc::read_file(proc::path(pid_, "maps"));
    return c ? parse_maps(*c) : std::vector<Mapping>{};
}
