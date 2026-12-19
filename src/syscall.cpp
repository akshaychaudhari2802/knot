// src/syscall.cpp
#include "knot/syscall.hpp"

#include <string>

#if !defined(__x86_64__)
#error "Knot decodes x86-64 syscall numbers and glibc x86-64 lock layouts"
#endif

namespace knot {

namespace sys {   // x86-64 numbers (arch/x86/entry/syscalls/syscall_64.tbl)
constexpr long read = 0, write = 1, poll = 7, pread64 = 17, pwrite64 = 18, readv = 19, writev = 20,
               select = 23, nanosleep = 35, connect = 42, accept = 43, sendto = 44, recvfrom = 45,
               sendmsg = 46, recvmsg = 47, wait4 = 61, futex = 202, epoll_wait = 232,
               clock_nanosleep = 230, pselect6 = 270, ppoll = 271, epoll_pwait = 281,
               accept4 = 288, epoll_pwait2 = 441;
}  // namespace sys

BlockReason classify(const ThreadSnap& t) {
    BlockReason r;
    r.nr = t.sc.nr;
    if (!t.sc.known) return r;                                   // Unknown
    if (t.sc.running) { r.kind = Wait::Running; return r; }
    switch (t.sc.nr) {
        case sys::futex: {
            // arg1 = op | FUTEX_PRIVATE_FLAG(128) | FUTEX_CLOCK_REALTIME(256).
            // Mask the flags or nothing matches (seen live: 0x80 and 0x189).
            const auto op = static_cast<std::uint32_t>(t.sc.args[1]) & 0x7F;
            if (op == 0 /*WAIT*/ || op == 9 /*WAIT_BITSET*/ || op == 6 /*LOCK_PI*/ ||
                op == 11 /*WAIT_REQUEUE_PI*/ || op == 13 /*LOCK_PI2*/) {
                r.kind = Wait::FutexWait;
                r.futex_addr = t.sc.args[0];
            } else {
                r.kind = Wait::Other;
            }
