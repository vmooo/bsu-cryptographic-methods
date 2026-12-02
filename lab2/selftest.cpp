#include "gf2m.h"

#include <algorithm>
#include <iterator>
#include <random>
#include <sstream>
#include <string>
#include <vector>

namespace gf2m {

namespace {

template <typename T, typename U>
void checkEq(const T& actual, const U& expected, const std::string& msg) {
    if (!(actual == expected)) {
        std::ostringstream oss;
        oss << msg << ": expected " << expected << ", got " << actual;
        throw SelfTestFailure(oss.str());
    }
}

template <typename Exc, typename F>
void checkThrows(F&& f, const std::string& msg) {
    try {
        f();
    } catch (const Exc&) {
        return;
    } catch (...) {
        throw SelfTestFailure(msg + ": wrong exception type");
    }
    throw SelfTestFailure(msg + ": no exception thrown");
}

// ---------------------------------------------------------------------------
// Static tests with known answers (f = x^3 + x + 1).
// ---------------------------------------------------------------------------

void staticTests() {
    const Field f(0b1011);  // x^3 + x + 1, m = 3

    checkEq(f.degree(), 3u, "degree");
    checkEq(f.modulus(), std::uint64_t{0b1011}, "modulus");

    // Reference table from the statement.
    checkEq(f.toString(f.add(f.parse("01"), f.parse("001"))),
            std::string("011"), "01 + 001");
    checkEq(f.toString(f.multiply(f.parse("01"), f.parse("001"))),
            std::string("11"), "01 * 001");
    checkEq(f.toString(f.divide(f.parse("11"), f.parse("01"))),
            std::string("001"), "11 / 01");
    checkEq(f.toString(f.power(f.parse("01"), 4)),
            std::string("011"), "01 ^ 4");
    checkEq(f.toString(f.inverse(f.parse("01"))),
            std::string("101"), "01 ^ -1");
    checkEq(f.order(f.parse("01")), std::uint64_t{7}, "ord 01");
    checkEq(f.trace(f.parse("01")), Element{0}, "tr 01");

    // Special cases.
    checkEq(f.toString(f.add(f.parse("0"), f.parse("0"))),
            std::string("0"), "0 + 0");
    checkEq(f.toString(f.add(f.parse("0"), f.parse("1"))),
            std::string("1"), "0 + 1");
    checkEq(f.toString(f.multiply(f.parse("0"), f.parse("1"))),
            std::string("0"), "0 * 1");
    checkEq(f.toString(f.multiply(f.parse("1"), f.parse("1"))),
            std::string("1"), "1 * 1");
    checkEq(f.toString(f.divide(f.parse("0"), f.parse("1"))),
            std::string("0"), "0 / 1");

    // a^0 = 1, including 0^0 = 1.
    checkEq(f.toString(f.power(f.parse("0"), 0)), std::string("1"), "0 ^ 0");
    checkEq(f.toString(f.power(f.parse("1"), 0)), std::string("1"), "1 ^ 0");
    checkEq(f.toString(f.power(f.parse("01"), 0)), std::string("1"), "01 ^ 0");
    checkEq(f.toString(f.power(f.parse("0"), 5)), std::string("0"), "0 ^ 5");

    checkEq(f.toString(f.inverse(f.parse("1"))),
            std::string("1"), "inverse(1)");
    checkEq(f.order(f.parse("1")), std::uint64_t{1}, "ord 1");
    checkEq(f.trace(f.parse("0")), Element{0}, "tr 0");

    // Reduced inputs of degree greater than m - 1.
    checkEq(f.parse("0001"), Element{3}, "reduce x^3");
    checkEq(f.parse("1101"), Element{0}, "reduce f to zero");
    checkEq(f.parse("1011"), Element{6}, "reduce 1011");

    // Undefined operations.
    checkThrows<DivisionByZero>(
        [&] { f.divide(f.parse("01"), f.parse("0")); },
        "division by zero");
    checkThrows<DivisionByZero>(
        [&] { f.divide(f.parse("01"), f.parse("1101")); },
        "division by reduced zero");
    checkThrows<DivisionByZero>(
        [&] { f.inverse(f.parse("0")); }, "inverse of zero");
    checkThrows<ZeroHasNoOrder>(
        [&] { f.order(f.parse("0")); }, "order of zero");
}

// ---------------------------------------------------------------------------
// Algebraic property tests.
// ---------------------------------------------------------------------------

std::vector<Element> pickSample(unsigned m, unsigned sampleCount) {
    const std::uint32_t limit = std::uint32_t{1} << m;
    std::vector<Element> all;
    all.reserve(limit);
    for (std::uint32_t e = 0; e < limit; ++e)
        all.push_back(static_cast<Element>(e));

    if (sampleCount == 0 || sampleCount >= all.size())
        return all;

    std::mt19937 rng(0xC0FFEEu);
    std::vector<Element> sample;
    sample.reserve(sampleCount);
    std::sample(all.begin(), all.end(),
                std::back_inserter(sample), sampleCount, rng);
    return sample;
}

void propertyTests(const std::uint64_t modulus, const unsigned sampleCount) {
    const Field f(modulus);
    const auto sample = pickSample(f.degree(), sampleCount);

    for (const auto a : sample) {
        checkEq(f.add(a, Element{0}), a, "(a + 0) = a");
        checkEq(f.multiply(a, Element{1}), a, "(a * 1) = a");
        checkEq(f.toString(f.add(a, a)), std::string("0"), "a + a = 0");
    }

    for (const auto a : sample) {
        for (const auto b : sample) {
            checkEq(f.add(f.add(a, b), b), a, "(a + b) + b = a");
            checkEq(f.trace(f.add(a, b)),
                    f.add(f.trace(a), f.trace(b)),
                    "Tr(a + b) = Tr(a) + Tr(b)");
        }
    }

    // Distributivity, restricted to a subset for speed on large fields.
    const std::size_t triples = std::min<std::size_t>(sample.size(), 12);
    for (std::size_t i = 0; i < triples; ++i) {
        const auto a = sample[i];
        for (std::size_t j = 0; j < triples; ++j) {
            const auto b = sample[j];
            for (std::size_t k = 0; k < triples; ++k) {
                const auto c = sample[k];
                checkEq(f.multiply(a, f.add(b, c)),
                        f.add(f.multiply(a, b), f.multiply(a, c)),
                        "a(b + c) = ab + ac");
            }
        }
    }

    for (const auto a : sample) {
        if (a == 0) continue;
        checkEq(f.multiply(a, f.inverse(a)), Element{1}, "a * a^-1 = 1");
        const auto r = f.order(a);
        checkEq(f.power(a, r), Element{1}, "a^ord(a) = 1");
    }
}

}  // namespace

void runSelfTests(std::ostream& log) {
    staticTests();

    // Several distinct irreducible moduli of different degrees.
    propertyTests(0b1011, 0);          // m = 3, exhaustive (8 elements)
    propertyTests(0b10011, 0);         // m = 4, exhaustive (16 elements)
    propertyTests(0b100101, 25);       // m = 5, sampled
    propertyTests(0b100011011, 25);    // m = 8, AES modulus, sampled

    log << "Self-test passed\n";
}

}  // namespace gf2m