// src/snapshot.cpp
#include "knot/snapshot.hpp"

#include <cerrno>
#include <cstdlib>
#include <sstream>

namespace knot {

const ThreadSnap* Snapshot::find(pid_t host_tid) const {
    for (const auto& t : threads)
        if (t.tid == host_tid) return &t;
    return nullptr;
}

