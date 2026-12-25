// tier2/attach_safety.cpp
#include "attach_safety.hpp"

#include "knot/proc.hpp"

#include <signal.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
