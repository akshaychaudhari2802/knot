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
            return r;
        }
        case sys::read: case sys::write: case sys::pread64: case sys::pwrite64:
        case sys::readv: case sys::writev: case sys::connect: case sys::accept:
        case sys::accept4: case sys::sendto: case sys::recvfrom: case sys::sendmsg:
        case sys::recvmsg:
            r.kind = Wait::FdIo;
            r.fd = static_cast<int>(t.sc.args[0]);
            return r;
        case sys::nanosleep: case sys::clock_nanosleep:
            r.kind = Wait::Sleep;
            return r;
        case sys::epoll_wait: case sys::epoll_pwait: case sys::epoll_pwait2: case sys::poll:
        case sys::ppoll: case sys::select: case sys::pselect6:
            r.kind = Wait::EventLoopIdle;
            return r;
        default:
            r.kind = t.sc.nr < 0 ? Wait::Unknown : Wait::Other;
            return r;
    }
}

const char* syscall_name(long nr) {
    switch (nr) {
        case sys::read: return "read";           case sys::write: return "write";
        case sys::poll: return "poll";           case sys::pread64: return "pread64";
        case sys::pwrite64: return "pwrite64";   case sys::readv: return "readv";
