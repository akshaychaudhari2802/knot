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

std::vector<Mapping> parse_maps(const std::string& content) {
    // 55d1...-55d1... rw-p 00003000 08:02 1234   /usr/bin/app
    std::vector<Mapping> out;
    std::istringstream in(content);
    for (std::string line; std::getline(in, line);) {
        std::istringstream ls(line);
        std::string range, perms, offset, dev, inode, path;
        if (!(ls >> range >> perms >> offset >> dev >> inode)) continue;
        std::getline(ls, path);
        Mapping m;
        const auto dash = range.find('-');
        m.start = std::strtoull(range.substr(0, dash).c_str(), nullptr, 16);
        m.end = std::strtoull(range.substr(dash + 1).c_str(), nullptr, 16);
        m.offset = std::strtoull(offset.c_str(), nullptr, 16);
        m.writable = perms.size() > 1 && perms[1] == 'w';
        m.shared = perms.size() > 3 && perms[3] == 's';
        m.path = proc::trim(path);
        if (!m.path.empty() && m.path[0] == '[') m.path.clear();   // [heap], [stack], [vdso]
        if (m.path.size() > 10 && m.path.compare(m.path.size() - 10, 10, " (deleted)") == 0)
            m.path.resize(m.path.size() - 10);
        out.push_back(std::move(m));
    }
    return out;
}

// ---------------------------------------------------------------- core ----
