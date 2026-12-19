// src/syscall.cpp
#include "knot/syscall.hpp"

#include <string>

#if !defined(__x86_64__)
#error "Knot decodes x86-64 syscall numbers and glibc x86-64 lock layouts"
#endif

