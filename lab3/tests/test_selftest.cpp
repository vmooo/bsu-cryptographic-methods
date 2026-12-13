#include "camellia/selftest.hpp"

#include <gtest/gtest.h>

TEST(SelfTest, FullSuitePasses) {
    const camellia::SelfTestReport report = camellia::runSelfTests(false);
    EXPECT_TRUE(report.passed) << (report.failures.empty() ? "" : report.failures.front());
    EXPECT_EQ(report.failed, 0u);
    EXPECT_GT(report.total, 80u);
    EXPECT_GE(report.dynamicTrials, 1100u);
    EXPECT_NE(report.seed, 0u);
}
