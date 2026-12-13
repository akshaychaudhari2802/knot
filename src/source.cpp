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
