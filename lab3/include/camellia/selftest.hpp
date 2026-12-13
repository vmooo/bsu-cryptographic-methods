#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace camellia {

struct SelfTestReport {
    bool passed = false;
    std::size_t total = 0;
    std::size_t failed = 0;
    std::size_t dynamicTrials = 0;
    std::uint64_t seed = 0;
    std::vector<std::string> failures;
};

/// Runs the mandatory self-test suite: static known-answer tests, dynamic
/// round-trip trials, boundary cases, negative cases and CTR counter tests.
/// The suite is deterministic; `seed` identifies the fixed random sequence.
SelfTestReport runSelfTests(bool verbose = false);

}  // namespace camellia
