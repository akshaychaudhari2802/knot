add_executable(victims victims/victims.cpp)
target_compile_options(victims PRIVATE -O0 -g)   # exact frames and file:line for the Tier-2 tests (globals are named from .symtab either way)
target_link_libraries(victims PRIVATE pthread)

add_executable(knot_unit_tests test_unit.cpp)
target_link_libraries(knot_unit_tests PRIVATE knot_tier1 GTest::gtest_main)

add_executable(knot_e2e_tests test_e2e.cpp)
target_link_libraries(knot_e2e_tests PRIVATE knot_tier1 GTest::gtest_main)
target_compile_definitions(knot_e2e_tests PRIVATE KNOT_VICTIMS="$<TARGET_FILE:victims>" KNOT_BIN="$<TARGET_FILE:knot>")
add_dependencies(knot_e2e_tests victims knot)
