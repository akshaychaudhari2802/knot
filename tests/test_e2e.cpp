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
            // (Found the hard way: the pipeline tests first failed exactly like that.)
            char want[PATH_MAX], got[PATH_MAX];
            EXPECT_TRUE(::realpath(argv[0].c_str(), want));
            const std::string exe = "/proc/" + std::to_string(pid_) + "/exe";
            for (int i = 0; i < 500; ++i) {
                const ssize_t n = ::readlink(exe.c_str(), got, sizeof got - 1);
                if (n > 0 && std::string(got, static_cast<std::size_t>(n)) == want) break;
                std::this_thread::sleep_for(10ms);
            }
            std::this_thread::sleep_for(1s);   // let it start its threads
            ready_fd_ = p[0];                   // keep open: no SIGPIPE if it prints
            return;
        }
        std::string out;
        char c;
        while (::read(p[0], &c, 1) == 1 && c != '\n') out += c;
        ::close(p[0]);
        EXPECT_EQ(out.rfind("READY", 0), 0u) << "victim did not start: " << out;
    }
    ~Victim() {
        ::kill(-pid_, SIGKILL);
        ::waitpid(pid_, nullptr, 0);
        if (ready_fd_ >= 0) ::close(ready_fd_);
    }
    pid_t pid() const { return pid_; }

private:
