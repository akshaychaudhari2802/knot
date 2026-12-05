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
    return os.str();
}

void wrap(std::ostream& os, const std::string& text, const char* indent, std::size_t width = 74) {
    std::istringstream in(text);
    std::string word, line;
    while (in >> word) {
        if (!line.empty() && line.size() + 1 + word.size() > width) { os << indent << line << "\n"; line.clear(); }
        line += (line.empty() ? "" : " ") + word;
    }
    if (!line.empty()) os << indent << line << "\n";
}

void verdict_box(std::ostream& os, const std::string& s) {
    const std::size_t w = std::max<std::size_t>(s.size() + 4, 60);
    os << "+" << std::string(w, '-') << "+\n"
       << "|  " << s << std::string(w - s.size() - 2, ' ') << "|\n"
       << "+" << std::string(w, '-') << "+\n\n";
}

void cause_and_fix(std::ostream& os, const Finding& f) {
    if (!f.likely_cause.empty()) wrap(os, f.likely_cause, "    ");
    if (!f.fix_hint.empty()) wrap(os, "Fix: " + f.fix_hint, "    ");
}

}  // namespace

