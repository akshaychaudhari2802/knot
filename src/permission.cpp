// src/permission.cpp
#include "knot/permission.hpp"

#include "knot/proc.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <sstream>

namespace knot {

namespace {
bool has_cap(int cap) {
    // CapEff in /proc/self/status is a hex bitmask.
    auto st = proc::read_file("/proc/self/status");
    if (!st) return false;
    auto eff = proc::status_field(*st, "CapEff");
    if (!eff) return false;
    const unsigned long long mask = std::strtoull(eff->c_str(), nullptr, 16);
    return (mask >> cap) & 1ull;
}
constexpr int kCapSysPtrace = 19;
}  // namespace
