// src/proc.cpp
#include "knot/proc.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <memory>
#include <sstream>

namespace knot::proc {

std::string path(pid_t pid, const std::string& leaf) {
    return "/proc/" + std::to_string(pid) + "/" + leaf;
}

std::string task_path(pid_t pid, pid_t tid, const std::string& leaf) {
    return "/proc/" + std::to_string(pid) + "/task/" + std::to_string(tid) + "/" + leaf;
}

std::optional<std::string> read_file(const std::string& p, int* errno_out) {
    const Fd fd(::open(p.c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd) {
        if (errno_out) *errno_out = errno;
        return std::nullopt;
    }
    std::string out;
    char buf[8192];
    for (;;) {
        const ssize_t n = ::read(fd.get(), buf, sizeof buf);
        if (n > 0) { out.append(buf, static_cast<std::size_t>(n)); continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {   // e.g. EACCES on /syscall happens at read time, not open time
            if (errno_out) *errno_out = errno;
            return std::nullopt;
        }
        break;
    }
