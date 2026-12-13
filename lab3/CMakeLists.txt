cmake_minimum_required(VERSION 3.31)
project(lab3 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(LAB3_BUILD_TESTS "Build the GoogleTest suite" ON)
option(LAB3_BUILD_EXPERIMENTS "Build the experiment driver" ON)

# ---------------------------------------------------------------------------
# Core library: cipher, padding, modes, self-test
# ---------------------------------------------------------------------------
add_library(lab3_core STATIC
        src/camellia.cpp
        src/modes.cpp
        src/padding.cpp
        src/selftest.cpp
        src/cli.cpp
)

target_include_directories(lab3_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

target_compile_options(lab3_core PRIVATE
        $<$<CXX_COMPILER_ID:AppleClang,Clang,GNU>:
        -Wall -Wextra -Wpedantic -Wshadow>
)

# ---------------------------------------------------------------------------
# Command-line program
# ---------------------------------------------------------------------------
add_executable(lab3 src/main.cpp)
target_link_libraries(lab3 PRIVATE lab3_core)
target_compile_options(lab3 PRIVATE
        $<$<CXX_COMPILER_ID:AppleClang,Clang,GNU>:
        -Wall -Wextra -Wpedantic -Wshadow>
)

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
if(LAB3_BUILD_TESTS)
    enable_testing()

    find_package(GTest QUIET)
    if(NOT GTest_FOUND)
        include(FetchContent)
        FetchContent_Declare(
                googletest
                URL https://github.com/google/googletest/archive/5376968f6948923e2411081fd9372e71a59d8e77.zip
        )
        set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
        FetchContent_MakeAvailable(googletest)
        set(GTest_FOUND TRUE)
    endif()

    find_package(Threads REQUIRED)

    function(lab3_add_test name source)
        add_executable(${name} ${source})
        target_link_libraries(${name} PRIVATE lab3_core GTest::gtest_main Threads::Threads)
        target_compile_options(${name} PRIVATE
                $<$<CXX_COMPILER_ID:AppleClang,Clang,GNU>:
                -Wall -Wextra -Wpedantic -Wshadow>
        )
        include(GoogleTest)
        gtest_discover_tests(${name} DISCOVERY_TIMEOUT 30)
    endfunction()

    lab3_add_test(lab3_tests_cipher tests/test_camellia.cpp)
    lab3_add_test(lab3_tests_modes tests/test_modes.cpp)
    lab3_add_test(lab3_tests_padding tests/test_padding.cpp)
    lab3_add_test(lab3_tests_selftest tests/test_selftest.cpp)
    lab3_add_test(lab3_tests_cli tests/test_cli.cpp)

    # The independent-reference test is enabled when OpenSSL development
    # headers/libraries are available.  Conan or the system package provides them.
    find_package(OpenSSL QUIET)
    if(OpenSSL_FOUND)
        find_package(ZLIB QUIET)
        add_executable(lab3_tests_reference tests/test_reference_openssl.cpp)
        target_link_libraries(lab3_tests_reference PRIVATE
                lab3_core GTest::gtest_main OpenSSL::Crypto Threads::Threads ${CMAKE_DL_LIBS})
        if(ZLIB_FOUND)
            target_link_libraries(lab3_tests_reference PRIVATE ZLIB::ZLIB)
        endif()
        target_compile_options(lab3_tests_reference PRIVATE
                $<$<CXX_COMPILER_ID:AppleClang,Clang,GNU>:
                -Wall -Wextra -Wpedantic -Wshadow>
        )
        target_compile_definitions(lab3_tests_reference PRIVATE LAB3_HAVE_OPENSSL=1)
        gtest_discover_tests(lab3_tests_reference DISCOVERY_TIMEOUT 30)
        message(STATUS "OpenSSL ${OpenSSL_VERSION} found: independent reference tests enabled")
    else()
        message(WARNING "OpenSSL not found: independent-reference tests will not be built")
    endif()
endif()

if(LAB3_BUILD_EXPERIMENTS)
    add_executable(lab3_experiments experiments/experiments.cpp)
    target_link_libraries(lab3_experiments PRIVATE lab3_core)
    target_compile_options(lab3_experiments PRIVATE
            $<$<CXX_COMPILER_ID:AppleClang,Clang,GNU>:
            -Wall -Wextra -Wpedantic -Wshadow>
    )
endif()
