// src/stacks.cpp — Tier-1 half of stacks: formatting and grouping (no libdw needed).
#include "knot/stacks.hpp"

#include <algorithm>
#include <sstream>

namespace knot {

std::string Frame::label(std::size_t max_function) const {
    std::ostringstream os;
    if (function.empty()) {
        os << "0x" << std::hex << pc << std::dec;
    } else if (function.size() > max_function) {
        // std::thread internals demangle to 400-character templates; the head is enough.
        os << function.substr(0, max_function - 3) << "...";
    } else {
        os << function;
    }
    if (!file.empty()) {
        const auto slash = file.find_last_of('/');
        os << "  " << (slash == std::string::npos ? file : file.substr(slash + 1)) << ":" << line;
    } else if (!module.empty()) {
        os << "  (" << module << ")";
    }
    return os.str();
}

std::vector<StackGroup> group_identical(const std::map<pid_t, Stack>& stacks) {
    // Identity = the PC sequence. Two threads parked in the same place have the
    // same return addresses all the way down, so this is exact, not a heuristic.
    std::map<std::vector<std::uint64_t>, StackGroup> by_pcs;
    for (const auto& [tid, st] : stacks) {
        std::vector<std::uint64_t> key;
        key.reserve(st.size());
        for (const auto& f : st) key.push_back(f.pc);
        StackGroup& g = by_pcs[key];
        if (g.tids.empty()) g.stack = st;
        g.tids.push_back(tid);   // std::map iteration: TIDs arrive sorted
    }
    std::vector<StackGroup> out;
    out.reserve(by_pcs.size());
    for (auto& [key, g] : by_pcs) out.push_back(std::move(g));
    std::sort(out.begin(), out.end(), [](const StackGroup& a, const StackGroup& b) {
        return a.tids.size() != b.tids.size() ? a.tids.size() > b.tids.size() : a.tids.front() < b.tids.front();
    });
    return out;
}

std::string top_function(const Stack& s) {
    for (const auto& f : s)
        if (!f.function.empty()) return f.function;
    return {};
}

}  // namespace knot
