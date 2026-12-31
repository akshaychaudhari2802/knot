add_executable(victims victims/victims.cpp)
target_compile_options(victims PRIVATE -O0 -g)   # exact frames and file:line for the Tier-2 tests (globals are named from .symtab either way)
target_link_libraries(victims PRIVATE pthread)

add_executable(knot_unit_tests test_unit.cpp)
target_link_libraries(knot_unit_tests PRIVATE knot_tier1 GTest::gtest_main)

add_executable(knot_e2e_tests test_e2e.cpp)
target_link_libraries(knot_e2e_tests PRIVATE knot_tier1 GTest::gtest_main)
target_compile_definitions(knot_e2e_tests PRIVATE KNOT_VICTIMS="$<TARGET_FILE:victims>" KNOT_BIN="$<TARGET_FILE:knot>")
add_dependencies(knot_e2e_tests victims knot)

# The realistic victim lives in the Linkway repository.
set(KNOT_ORDER_PIPELINE "" CACHE FILEPATH "path to Linkway's order_pipeline binary (optional)")
if(KNOT_ORDER_PIPELINE)
    target_compile_definitions(knot_e2e_tests PRIVATE KNOT_ORDER_PIPELINE="${KNOT_ORDER_PIPELINE}")
endif()

include(GoogleTest)
gtest_discover_tests(knot_unit_tests)
# Process-level tests measure CPU % and timing: run them one at a time
# (on a 2-CPU box, 4 parallel ASan tests starve a "busy" victim below 80%).
gtest_discover_tests(knot_e2e_tests DISCOVERY_TIMEOUT 30 PROPERTIES TIMEOUT 120 RUN_SERIAL TRUE)

if(TARGET knot_tier2)
    add_executable(knot_tier2_tests test_tier2.cpp)
    target_link_libraries(knot_tier2_tests PRIVATE knot_tier2 GTest::gtest_main)
    target_compile_definitions(knot_tier2_tests PRIVATE KNOT_VICTIMS="$<TARGET_FILE:victims>"
                                                        KNOT_BIN="$<TARGET_FILE:knot>")
    add_dependencies(knot_tier2_tests victims knot)
    gtest_discover_tests(knot_tier2_tests DISCOVERY_TIMEOUT 30 PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE
                         ENVIRONMENT "LSAN_OPTIONS=suppressions=${CMAKE_CURRENT_SOURCE_DIR}/lsan.supp")
endif()
