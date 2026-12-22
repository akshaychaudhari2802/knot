// src/watch.cpp
#include "knot/watch.hpp"

#include "knot/analysis.hpp"
#include "knot/proc.hpp"
#include "knot/report.hpp"
#include "knot/symbols.hpp"

#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <map>
#include <thread>
#include <vector>
