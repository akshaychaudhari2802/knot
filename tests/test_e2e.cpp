// tests/test_e2e.cpp — Knot against live processes that are really stuck.
#include "knot/analysis.hpp"
#include "knot/report.hpp"
#include "knot/symbols.hpp"
#include "knot/watch.hpp"

#include <gtest/gtest.h>

#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <thread>

using namespace knot;
using namespace std::chrono_literals;

namespace {

// Starts a victim, waits for "READY", kills its whole process group on destruction.
// Programs that don't print READY (order_pipeline) pass wait_ready = false.
class Victim {
public:
    explicit Victim(std::vector<std::string> argv, bool wait_ready = true) {
        int p[2];
        EXPECT_EQ(::pipe(p), 0);
        pid_ = ::fork();
        if (pid_ == 0) {
            ::setpgid(0, 0);
            ::dup2(p[1], STDOUT_FILENO);
            std::vector<char*> a;
            for (auto& s : argv) a.push_back(s.data());
            a.push_back(nullptr);
            ::execv(a[0], a.data());
            ::_exit(127);
        }
        ::close(p[1]);
        if (!wait_ready) {
            // Wait for exec() to land: right after fork() /proc/<pid>/exe is still
            // the TEST binary, and a SymbolResolver built then indexes the wrong ELF.
