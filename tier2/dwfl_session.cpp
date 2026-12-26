// tier2/dwfl_session.cpp — stacks for a live process or a core file, via elfutils libdwfl.
//
// libdwfl already does the hard parts (CFI unwinding, build-id and .gnu_debuglink
// lookup, DWARF line tables), for live processes AND cores, behind one API. v1 of
// the design hand-wrote ~1,500 lines of that; this file is the whole replacement.
#include "knot/stacks.hpp"
#include "knot/proc.hpp"
#include "knot/symbols.hpp"

#include "attach_safety.hpp"

#include <elfutils/libdwfl.h>

#include <fcntl.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
