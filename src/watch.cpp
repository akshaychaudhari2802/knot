// src/watch.cpp
#include "knot/watch.hpp"

#include "knot/analysis.hpp"
#include "knot/proc.hpp"
#include "knot/report.hpp"
#include "knot/symbols.hpp"

#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <map>
#include <thread>
#include <vector>

extern char** environ;

namespace knot {

std::string safe_file_name(const std::string& name) {
    std::string out = name.empty() ? "unnamed" : name;
    for (char& c : out)
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '.' && c != '_' && c != '-') c = '_';
    return out;
}

namespace {
// Liveness from /proc, not kill(pid, 0): even a signal-0 probe is a signal
// syscall, and Tier 1 promises none. (A zombie still has /proc/<pid>, but its
// stat state is 'Z' and it has no threads left to diagnose.)
bool alive(pid_t pid) {
    auto st = proc::parse_stat(proc::read_file(proc::path(pid, "stat")).value_or(""));
    return st && st->state != 'Z' && st->state != 'X';
}

// For the operator's OWN commands (--probe, --on-hang): shell syntax is the point.
// Data about the target reaches them only through environment variables.
int run_shell(const std::string& cmd) {
    const int rc = std::system(cmd.c_str());
    return WIFEXITED(rc) ? WEXITSTATUS(rc) : 1;
}

// For commands Knot builds itself: no shell, so no argument is ever parsed as
// shell syntax. (The first version ran "gcore -o <out>/knot-<NAME>..." through
// std::system, and NAME is chosen by the target process.) Output goes to /dev/null.
int run_argv(const std::vector<std::string>& argv) {
    std::vector<char*> a;
    for (const auto& s : argv) a.push_back(const_cast<char*>(s.c_str()));
    a.push_back(nullptr);
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_adddup2(&fa, STDOUT_FILENO, STDERR_FILENO);
    pid_t child = 0;
    const int rc = ::posix_spawnp(&child, a[0], &fa, nullptr, a.data(), environ);
    posix_spawn_file_actions_destroy(&fa);
    if (rc != 0) return 127;
    int st = 0;
    while (::waitpid(child, &st, 0) < 0)
        if (errno != EINTR) return 127;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}

std::string timestamp() {
    char buf[32];
    std::time_t now = std::time(nullptr);
    std::strftime(buf, sizeof buf, "%Y%m%d-%H%M%S", std::localtime(&now));
    return buf;
