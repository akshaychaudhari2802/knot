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
