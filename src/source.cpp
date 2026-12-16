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
namespace {
bool pread_all(int fd, void* out, std::size_t len, std::uint64_t off) {
    return ::pread(fd, out, len, static_cast<off_t>(off)) == static_cast<ssize_t>(len);
}
std::size_t align4(std::size_t n) { return (n + 3) & ~std::size_t{3}; }
}  // namespace

CoreFile::CoreFile(const std::string& core_path) : path_(core_path), fd_(::open(core_path.c_str(), O_RDONLY | O_CLOEXEC)) {
    if (!fd_) throw KnotError(ErrorKind::BadCore, "cannot open " + core_path);

    Elf64_Ehdr eh{};
    if (!pread_all(fd_.get(), &eh, sizeof eh, 0) || std::memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_type != ET_CORE || eh.e_machine != EM_X86_64)
        throw KnotError(ErrorKind::BadCore, core_path + " is not an x86-64 ELF core file");

    snap_.taken_at = std::chrono::steady_clock::now();
    for (int i = 0; i < eh.e_phnum; ++i) {
        Elf64_Phdr ph{};
        if (!pread_all(fd_.get(), &ph, sizeof ph, eh.e_phoff + static_cast<std::uint64_t>(i) * eh.e_phentsize))
            throw KnotError(ErrorKind::BadCore, "truncated program headers");
        if (ph.p_type == PT_LOAD) {
            segments_.push_back({ph.p_vaddr, ph.p_memsz, ph.p_filesz, ph.p_offset});
            continue;
        }
        if (ph.p_type != PT_NOTE) continue;

        std::vector<char> notes(ph.p_filesz);
        if (!pread_all(fd_.get(), notes.data(), notes.size(), ph.p_offset)) continue;
        for (std::size_t off = 0; off + sizeof(Elf64_Nhdr) <= notes.size();) {
            Elf64_Nhdr nh;
            std::memcpy(&nh, notes.data() + off, sizeof nh);
            const char* desc = notes.data() + off + sizeof nh + align4(nh.n_namesz);
            const std::size_t next = off + sizeof nh + align4(nh.n_namesz) + align4(nh.n_descsz);
            if (next > notes.size()) break;

            if (nh.n_type == NT_PRSTATUS && nh.n_descsz >= sizeof(prstatus_t)) {
                // One per thread. orig_rax = syscall number; rdi, rsi, rdx, r10, r8, r9 = args.
                prstatus_t ps;
                std::memcpy(&ps, desc, sizeof ps);
                user_regs_struct regs;
                std::memcpy(&regs, &ps.pr_reg, sizeof regs);
                ThreadSnap t;
                t.tid = t.ns_tid = ps.pr_pid;
                t.state = 'S';   // a core has no scheduler state; threads in a syscall were blocked
                t.sc.known = true;
                t.sc.nr = static_cast<long>(regs.orig_rax);
                t.sc.args = {regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9};
                snap_.ns_to_host[t.tid] = t.tid;
                snap_.threads.push_back(t);
            } else if (nh.n_type == NT_PRPSINFO && nh.n_descsz >= sizeof(prpsinfo_t)) {
                prpsinfo_t pi;
                std::memcpy(&pi, desc, sizeof pi);
                snap_.pid = pi.pr_pid;
                snap_.process_name.assign(pi.pr_fname, strnlen(pi.pr_fname, sizeof pi.pr_fname));
            } else if (nh.n_type == NT_FILE) {
                // count, page_size, then {start, end, file_page_offset} x count, then paths.
                // Note descriptors are only 4-byte aligned: read u64s with memcpy, never
                // through a cast pointer (UBSan caught the misaligned loads).
                auto word = [&](std::uint64_t idx) {
                    std::uint64_t v;
                    std::memcpy(&v, desc + idx * 8, sizeof v);
                    return v;
                };
                if (nh.n_descsz < 16) { off = next; continue; }
                const std::uint64_t count = word(0), page = word(1);
                if (count > (nh.n_descsz - 16) / 24) { off = next; continue; }   // corrupt count
                const char* names = desc + 16 + count * 24;
                const char* const end = desc + nh.n_descsz;
                for (std::uint64_t k = 0; k < count && names < end; ++k) {
                    Mapping m;
                    m.start = word(2 + k * 3);
                    m.end = word(3 + k * 3);
                    m.offset = word(4 + k * 3) * page;
                    m.path.assign(names, strnlen(names, static_cast<std::size_t>(end - names)));
                    names += m.path.size() + 1;
                    maps_.push_back(std::move(m));
                }
            }
            off = next;
        }
    }
    // Thread names are NOT in a core (no per-thread comm note): name them by TID.
    for (auto& t : snap_.threads) t.name = "tid-" + std::to_string(t.tid);
    if (snap_.threads.empty()) throw KnotError(ErrorKind::BadCore, "core has no thread notes");
}

bool CoreFile::read_memory(std::uint64_t addr, void* out, std::size_t len) const {
    for (const auto& s : segments_) {
        if (addr >= s.vaddr && addr + len <= s.vaddr + s.memsz) {
            // Pages beyond filesz were not dumped (coredump_filter): reading them
            // would return bytes of the NEXT segment. Refuse instead of lying.
            if (addr + len > s.vaddr + s.filesz) return false;
            return pread_all(fd_.get(), out, len, s.offset + (addr - s.vaddr));
        }
    }
    return false;
}

}  // namespace knot
