// src/stacks.cpp — Tier-1 half of stacks: formatting and grouping (no libdw needed).
#include "knot/stacks.hpp"

#include <algorithm>
#include <sstream>

namespace knot {

std::string Frame::label(std::size_t max_function) const {
