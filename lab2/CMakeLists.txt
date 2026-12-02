cmake_minimum_required(VERSION 4.1)
project(gf2m LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# ---------------------------------------------------------------------------
# Executable
# ---------------------------------------------------------------------------
add_executable(gf2m
        main.cpp
        gf2m.cpp
        selftest.cpp
)

target_include_directories(gf2m PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

target_compile_options(gf2m PRIVATE
        $<$<CXX_COMPILER_ID:AppleClang,Clang,GNU>:
        -Wall -Wextra -Wpedantic -Wshadow>
)

# ---------------------------------------------------------------------------
# Default working files for manual runs
# ---------------------------------------------------------------------------
# The program reads polynomial.txt and input.txt from the current working
# directory and writes output.txt. If we invoke ./gf2m from the build
# directory, these files must be present there. Create sample files on first
# configuration only, so user edits are not overwritten.
if(NOT EXISTS "${CMAKE_CURRENT_BINARY_DIR}/polynomial.txt")
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/polynomial.txt" "1101\n")
endif()
if(NOT EXISTS "${CMAKE_CURRENT_BINARY_DIR}/input.txt")
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/input.txt" "01 + 001\n")
endif()

# ---------------------------------------------------------------------------
# CTest integration
# ---------------------------------------------------------------------------
enable_testing()

# Helper script that runs the executable and compares output.txt to a string.
set(CHECK_SCRIPT "${CMAKE_CURRENT_BINARY_DIR}/check_output.cmake")
file(WRITE "${CHECK_SCRIPT}" [=[
if(NOT DEFINED EXE OR NOT DEFINED WORKDIR OR NOT DEFINED EXPECTED)
    message(FATAL_ERROR "Missing -D arguments")
endif()
execute_process(
    COMMAND "${EXE}"
    WORKING_DIRECTORY "${WORKDIR}"
    RESULT_VARIABLE result
    OUTPUT_QUIET
    ERROR_QUIET
)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "gf2m failed with code ${result}")
endif()
file(READ "${WORKDIR}/output.txt" actual)
string(STRIP "${actual}" actual)
string(STRIP "${EXPECTED}" expected)
if(NOT actual STREQUAL expected)
    message(FATAL_ERROR "expected '${expected}', got '${actual}'")
endif()
]=])

function(gf2m_test name modulus input expected)
    set(workdir "${CMAKE_CURRENT_BINARY_DIR}/tests/${name}")
    file(MAKE_DIRECTORY "${workdir}")
    file(WRITE "${workdir}/polynomial.txt" "${modulus}\n")
    file(WRITE "${workdir}/input.txt" "${input}\n")
    add_test(
            NAME ${name}
            COMMAND ${CMAKE_COMMAND}
            -DEXE=$<TARGET_FILE:gf2m>
            -DWORKDIR=${workdir}
            -DEXPECTED=${expected}
            -P ${CHECK_SCRIPT}
    )
endfunction()

# Examples from the lab statement: polynomial.txt = 1101,
# i.e. f(x) = x^3 + x + 1.
gf2m_test(add_01_001      "1101" "01 + 001"  "011")
gf2m_test(mul_01_001      "1101" "01 * 001"  "11")
gf2m_test(div_11_01       "1101" "11 / 01"   "001")
gf2m_test(pow_01_4        "1101" "01 ^ 4"    "011")
gf2m_test(inv_01          "1101" "01 ^ -1"   "101")
gf2m_test(ord_01          "1101" "ord 01"    "7")
gf2m_test(tr_01           "1101" "tr 01"     "0")

# Special cases required by the statement.
gf2m_test(div_by_zero     "1101" "01 / 0"    "ERROR: DIVISION_BY_0")
gf2m_test(inv_zero        "1101" "0 ^ -1"    "ERROR: DIVISION_BY_0")
gf2m_test(ord_zero        "1101" "ord 0"     "ERROR: 0_HAS_NO_ORDER")
gf2m_test(pow_zero_zero   "1101" "0 ^ 0"     "1")
gf2m_test(div_reduced_to_zero "1101" "01 / 1101" "ERROR: DIVISION_BY_0")