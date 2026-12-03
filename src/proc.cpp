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
    return out;
}

std::optional<std::string> read_link(const std::string& p) {
    char buf[4096];
    const ssize_t n = ::readlink(p.c_str(), buf, sizeof buf - 1);
    if (n < 0) return std::nullopt;
    return std::string(buf, static_cast<std::size_t>(n));
}

std::vector<pid_t> list_numeric_dir(const std::string& dir) {
    std::vector<pid_t> out;
    const std::unique_ptr<DIR, int (*)(DIR*)> d(::opendir(dir.c_str()), ::closedir);   // closed even if push_back throws
    if (!d) return out;
    while (dirent* e = ::readdir(d.get())) {
        char* end = nullptr;
        const long v = std::strtol(e->d_name, &end, 10);
        if (end != e->d_name && *end == '\0') out.push_back(static_cast<pid_t>(v));
    }
    return out;
}

std::optional<Stat> parse_stat(const std::string& c) {
    const auto open = c.find('(');
    const auto close = c.rfind(')');   // LAST ')': a thread may be named "a) b"
    if (open == std::string::npos || close == std::string::npos || close < open) return std::nullopt;
    if (close + 2 > c.size()) return std::nullopt;   // truncated read: substr(close + 2) would throw
    Stat s;
    s.comm = c.substr(open + 1, close - open - 1);

    // Tokens after ") " start at field 3 (state), so field k is tokens[k - 3].
    std::istringstream in(c.substr(close + 2));
    std::vector<std::string> t;
    for (std::string tok; in >> tok;) t.push_back(tok);
    if (t.size() < 39) return std::nullopt;
    s.state = t[0].empty() ? '?' : t[0][0];
    s.utime = std::strtoull(t[14 - 3].c_str(), nullptr, 10);
    s.stime = std::strtoull(t[15 - 3].c_str(), nullptr, 10);
    s.starttime = std::strtoull(t[22 - 3].c_str(), nullptr, 10);
    s.rt_priority = std::atoi(t[40 - 3].c_str());
    s.policy = std::atoi(t[41 - 3].c_str());
    return s;
}

std::string trim(std::string s) {
    const auto b = s.find_first_not_of(" \t\n");
    if (b == std::string::npos) return {};
    const auto e = s.find_last_not_of(" \t\n");
    return s.substr(b, e - b + 1);
}

std::optional<std::string> status_field(const std::string& status, const std::string& key) {
    const std::string needle = key + ":";
    std::size_t pos = 0;
    while (pos < status.size()) {
        const auto eol = status.find('\n', pos);
        const auto line = status.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
        if (line.compare(0, needle.size(), needle) == 0) return trim(line.substr(needle.size()));
        if (eol == std::string::npos) break;
        pos = eol + 1;
    }
    return std::nullopt;
}

long clock_ticks_per_second() {
    static const long hz = ::sysconf(_SC_CLK_TCK);
    return hz > 0 ? hz : 100;
}

}  // namespace knot::proc
