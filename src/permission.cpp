// src/permission.cpp
#include "knot/permission.hpp"

#include "knot/proc.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <sstream>

namespace knot {

namespace {
bool has_cap(int cap) {
    // CapEff in /proc/self/status is a hex bitmask.
    auto st = proc::read_file("/proc/self/status");
    if (!st) return false;
    auto eff = proc::status_field(*st, "CapEff");
    if (!eff) return false;
    const unsigned long long mask = std::strtoull(eff->c_str(), nullptr, 16);
    return (mask >> cap) & 1ull;
}
constexpr int kCapSysPtrace = 19;
}  // namespace

AccessReport check_access(pid_t pid) {
    AccessReport a;
    if (auto y = proc::read_file("/proc/sys/kernel/yama/ptrace_scope")) a.yama_scope = std::atoi(y->c_str());
    a.have_cap_sys_ptrace = has_cap(kCapSysPtrace);
    struct stat st{};
    if (::stat(proc::path(pid, "").c_str(), &st) == 0) a.same_uid = st.st_uid == ::geteuid();
    // A non-dumpable process (setuid, or prctl(PR_SET_DUMPABLE, 0)) has /proc files owned by root.
    a.target_dumpable = st.st_uid == 0 ? ::geteuid() == 0 : true;
    a.in_container = proc::read_file("/.dockerenv").has_value() || proc::read_file("/run/.containerenv").has_value();

    // The real test: can we open /proc/<pid>/mem? (PTRACE_MODE_ATTACH, Yama applies.)
    const int fd = ::open(proc::path(pid, "mem").c_str(), O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { ::close(fd); a.can_read_syscalls = true; return a; }
    const int err = errno;

    std::ostringstream os;
    const std::string p = std::to_string(pid);
    if (err == ENOENT) {
        os << "No process " << p << ".";
    } else if (!a.same_uid && !a.have_cap_sys_ptrace) {
        os << "Process " << p << " belongs to another user.\n  Fix:  sudo knot " << p;
    } else if (a.yama_scope == 1 && !a.have_cap_sys_ptrace) {
        os << "Yama ptrace_scope=1: only a process's parent may inspect it (Ubuntu's default).\n"
           << "  Fix:  sudo knot " << p << "\n"
           << "  or, temporarily for everyone:  sudo sysctl kernel.yama.ptrace_scope=0";
    } else if (a.yama_scope >= 2 && !a.have_cap_sys_ptrace) {
        os << "Yama ptrace_scope=" << a.yama_scope << ": inspection requires CAP_SYS_PTRACE.\n  Fix:  sudo knot " << p;
    } else if (a.in_container && !a.have_cap_sys_ptrace) {
        os << "Running in a container without CAP_SYS_PTRACE.\n"
           << "  Fix:  add the SYS_PTRACE capability to this container (Kubernetes: securityContext.capabilities.add)";
    } else if (!a.target_dumpable) {
        os << "Target is non-dumpable (setuid binary, or prctl(PR_SET_DUMPABLE, 0)).\n  Fix:  run knot as root";
    } else {
        os << "Access to /proc/" << p << "/mem denied for an unrecognised reason (SELinux or AppArmor?).";
    }
    a.explanation = os.str();
    return a;
}

}  // namespace knot
