// src/report.cpp — text and JSON rendering.
#include "knot/report.hpp"

#include "knot/analysis.hpp"
#include "knot/stacks.hpp"

#include <algorithm>
#include <cstdio>
#include <iomanip>
#include <map>
#include <ostream>
#include <set>
#include <sstream>

namespace knot {

namespace {

std::string tname(const Report& r, pid_t tid) {
    const ThreadSnap* t = r.thread(tid);
    std::ostringstream os;
    os << "T" << tid;
    if (t) os << " \"" << t->name << "\"";
    return os.str();
}

// "worker-0 .. worker-7" style summary: 8 threads worker-*
std::string group_names(const Report& r, const std::vector<pid_t>& tids) {
    std::map<std::string, int> by_pool;
    for (pid_t t : tids)
        if (const ThreadSnap* s = r.thread(t)) by_pool[pool_key(s->name)]++;
    std::ostringstream os;
    bool first = true;
    for (const auto& [pool, n] : by_pool) {
        if (!first) os << ", ";
        first = false;
        os << n << " x " << pool << (n > 1 ? "-*" : "");
    }
