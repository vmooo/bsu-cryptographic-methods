#include "gf2m.h"

#include <algorithm>
#include <bit>
#include <cctype>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace gf2m {

// ============================================================================
// Internal polynomial helpers
// ============================================================================

namespace {

/// Returns the number of significant bits of \p v (0 for zero).
inline unsigned bitLength(std::uint64_t v) noexcept {
    return v == 0 ? 0u : 64u - static_cast<unsigned>(std::countl_zero(v));
}

/// Returns the polynomial degree of \p v (0 for zero by convention).
inline unsigned polyDegree(std::uint64_t v) noexcept {
    return bitLength(v) - 1u;
}

/// Carry-less (GF(2)[x]) multiplication of two bit polynomials.
inline std::uint64_t polyMulRaw(std::uint64_t a, std::uint64_t b) noexcept {
    std::uint64_t result = 0;
    while (b != 0) {
        if (b & 1u) result ^= a;
        a <<= 1;
        b >>= 1;
    }
    return result;
}

/// Polynomial division with remainder: a = q*b + r.
inline void polyDivMod(std::uint64_t a, std::uint64_t b,
                       std::uint64_t& q, std::uint64_t& r) noexcept {
    q = 0;
    r = a;
    if (b == 0) return;
    const unsigned db = polyDegree(b);
    while (r != 0) {
        const unsigned dr = polyDegree(r);
        if (dr < db) break;
        const unsigned shift = dr - db;
        q |= std::uint64_t{1} << shift;
        r ^= b << shift;
    }
}

/// Reduces \p p modulo \p f (deg f = m).
inline std::uint64_t reduceMod(std::uint64_t p, std::uint64_t f,
                               unsigned m) noexcept {
    while (p != 0) {
        const unsigned dp = polyDegree(p);
        if (dp < m) break;
        p ^= f << (dp - m);
    }
    return p;
}

/// Prime factorization of \p n with multiplicities.
std::vector<std::pair<std::uint64_t, unsigned>>
factorize(std::uint64_t n) {
    std::vector<std::pair<std::uint64_t, unsigned>> factors;
    for (std::uint64_t p = 2; p * p <= n; ++p) {
        if (n % p != 0) continue;
        unsigned e = 0;
        while (n % p == 0) { n /= p; ++e; }
        factors.emplace_back(p, e);
    }
    if (n > 1) factors.emplace_back(n, 1);
    return factors;
}

std::string_view trim(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())))
        s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())))
        s.remove_suffix(1);
    return s;
}

std::uint64_t parseUInt(std::string_view s) {
    std::uint64_t value = 0;
    auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), value);
    if (ec != std::errc{} || ptr != s.data() + s.size())
        throw std::invalid_argument("invalid decimal integer");
    return value;
}

}  // namespace

// ============================================================================
// Field
// ============================================================================

Field::Field(std::uint64_t modulus) : modulus_(modulus), degree_(0) {
    if (modulus == 0)
        throw std::invalid_argument("modulus polynomial must be non-zero");
    degree_ = polyDegree(modulus);
    if (degree_ < 1 || degree_ > 32)
        throw std::invalid_argument("modulus degree must be in [1, 32]");
}

std::uint64_t Field::modulus() const noexcept { return modulus_; }
unsigned Field::degree() const noexcept { return degree_; }

Element Field::parse(std::string_view bits) const {
    if (bits.empty())
        throw std::invalid_argument("empty polynomial string");
    const std::uint64_t highBit = std::uint64_t{1} << degree_;
    std::uint64_t result = 0;
    for (auto it = bits.rbegin(); it != bits.rend(); ++it) {
        const char c = *it;
        if (c != '0' && c != '1')
            throw std::invalid_argument("invalid character in polynomial");
        result = (result << 1) | (c == '1' ? 1u : 0u);
        if (result & highBit) result ^= modulus_;
    }
    return static_cast<Element>(result);
}

std::string Field::toString(Element value) const {
    if (value == 0) return "0";
    const unsigned nbits = bitLength(value);
    std::string s(nbits, '0');
    for (unsigned i = 0; i < nbits; ++i)
        if (value & (Element{1} << i)) s[i] = '1';
    return s;
}

Element Field::add(Element a, Element b) const noexcept { return a ^ b; }

Element Field::multiply(Element a, Element b) const noexcept {
    return static_cast<Element>(
        reduceMod(polyMulRaw(a, b), modulus_, degree_));
}

Element Field::divide(Element a, Element b) const {
    if (b == 0) throw DivisionByZero("division by zero");
    return multiply(a, inverse(b));
}

Element Field::power(Element a, std::uint64_t exponent) const noexcept {
    Element result = 1;
    Element base = a;
    while (exponent != 0) {
        if (exponent & 1u) result = multiply(result, base);
        exponent >>= 1;
        if (exponent != 0) base = multiply(base, base);
    }
    return result;
}

Element Field::inverse(Element a) const {
    if (a == 0) throw DivisionByZero("inverse of zero");

    // Extended Euclidean algorithm over GF(2)[x]:
    // a * t + f * s = r, invariant maintained in (r0, r1), (t0, t1).
    std::uint64_t r0 = modulus_, r1 = a;
    std::uint64_t t0 = 0, t1 = 1;

    while (r1 != 0) {
        std::uint64_t q = 0, r = 0;
        polyDivMod(r0, r1, q, r);
        const std::uint64_t t2 = t0 ^ polyMulRaw(q, t1);
        r0 = r1; r1 = r;
        t0 = t1; t1 = t2;
    }

    // Since f is irreducible and 0 < deg(a) < m, gcd(a, f) = 1.
    return static_cast<Element>(reduceMod(t0, modulus_, degree_));
}

std::uint64_t Field::order(Element a) const {
    if (a == 0) throw ZeroHasNoOrder("order of zero is undefined");
    if (a == 1) return 1;

    const std::uint64_t groupOrder =
        (std::uint64_t{1} << degree_) - 1;
    const auto factors = factorize(groupOrder);

    std::uint64_t ord = groupOrder;
    for (const auto& [p, e] : factors) {
        (void)e;
        while (ord % p == 0 && power(a, ord / p) == 1)
            ord /= p;
    }
    return ord;
}

Element Field::trace(Element a) const noexcept {
    Element result = 0;
    Element cur = a;
    for (unsigned i = 0; i < degree_; ++i) {
        result ^= cur;
        cur = multiply(cur, cur);
    }
    return result;
}

// ============================================================================
// Command parsing / execution
// ============================================================================

std::uint64_t parseModulusBits(std::string_view bits) {
    if (bits.empty())
        throw std::invalid_argument("empty modulus string");
    std::uint64_t result = 0;
    for (std::size_t i = 0; i < bits.size(); ++i) {
        const char c = bits[i];
        if (c != '0' && c != '1')
            throw std::invalid_argument("invalid character in modulus");
        if (i >= 64)
            throw std::invalid_argument("modulus polynomial too long");
        if (c == '1') result |= std::uint64_t{1} << i;
    }
    return result;
}

Command parseCommand(std::string_view line) {
    line = trim(line);
    Command cmd{};

    // Unary prefixes
    if (line.size() >= 4 && line.substr(0, 4) == "ord ") {
        cmd.operation = Operation::Order;
        cmd.operand_a = std::string(trim(line.substr(4)));
        return cmd;
    }
    if (line.size() >= 3 && line.substr(0, 3) == "tr ") {
        cmd.operation = Operation::Trace;
        cmd.operand_a = std::string(trim(line.substr(3)));
        return cmd;
    }

    // Binary infix operators (spaces around them are mandatory)
    const auto plus  = line.find(" + ");
    const auto star  = line.find(" * ");
    const auto slash = line.find(" / ");
    const auto caret = line.find(" ^ ");

    if (plus != std::string_view::npos) {
        cmd.operation = Operation::Add;
        cmd.operand_a = std::string(trim(line.substr(0, plus)));
        cmd.operand_b = std::string(trim(line.substr(plus + 3)));
        return cmd;
    }
    if (star != std::string_view::npos) {
        cmd.operation = Operation::Multiply;
        cmd.operand_a = std::string(trim(line.substr(0, star)));
        cmd.operand_b = std::string(trim(line.substr(star + 3)));
        return cmd;
    }
    if (slash != std::string_view::npos) {
        cmd.operation = Operation::Divide;
        cmd.operand_a = std::string(trim(line.substr(0, slash)));
        cmd.operand_b = std::string(trim(line.substr(slash + 3)));
        return cmd;
    }
    if (caret != std::string_view::npos) {
        const auto left  = trim(line.substr(0, caret));
        const auto right = trim(line.substr(caret + 3));
        if (right == "-1") {
            cmd.operation = Operation::Inverse;
            cmd.operand_a = std::string(left);
        } else {
            cmd.operation = Operation::Power;
            cmd.operand_a = std::string(left);
            cmd.exponent  = parseUInt(right);
        }
        return cmd;
    }

    throw std::invalid_argument("unrecognized command format");
}

std::string executeCommand(const Field& field, const Command& command) {
    switch (command.operation) {
        case Operation::Add: {
            const auto a = field.parse(command.operand_a);
            const auto b = field.parse(command.operand_b);
            return field.toString(field.add(a, b));
        }
        case Operation::Multiply: {
            const auto a = field.parse(command.operand_a);
            const auto b = field.parse(command.operand_b);
            return field.toString(field.multiply(a, b));
        }
        case Operation::Divide: {
            const auto a = field.parse(command.operand_a);
            const auto b = field.parse(command.operand_b);
            return field.toString(field.divide(a, b));
        }
        case Operation::Power: {
            const auto a = field.parse(command.operand_a);
            return field.toString(field.power(a, command.exponent));
        }
        case Operation::Inverse: {
            const auto a = field.parse(command.operand_a);
            return field.toString(field.inverse(a));
        }
        case Operation::Order: {
            const auto a = field.parse(command.operand_a);
            return std::to_string(field.order(a));
        }
        case Operation::Trace: {
            const auto a = field.parse(command.operand_a);
            return std::to_string(field.trace(a));
        }
    }
    throw std::invalid_argument("unknown operation");
}

// ============================================================================
// Top-level driver
// ============================================================================

int run(const std::filesystem::path& polynomialPath,
        const std::filesystem::path& inputPath,
        const std::filesystem::path& outputPath) {
    // 1. Self-test.
    try {
        runSelfTests(std::cerr);
    } catch (const SelfTestFailure& e) {
        std::cerr << "SELF-TEST FAILED: " << e.what() << '\n';
        std::error_code ec;
        std::filesystem::remove(outputPath, ec);
        return 1;
    }

    // 2. Read polynomial.txt.
    std::string modulusLine;
    {
        std::ifstream in(polynomialPath);
        if (!in) {
            std::cerr << "Cannot open " << polynomialPath << '\n';
            return 2;
        }
        if (!std::getline(in, modulusLine)) {
            std::cerr << "Empty " << polynomialPath << '\n';
            return 2;
        }
    }

    Field field(parseModulusBits(trim(modulusLine)));

    // 3. Read input.txt.
    std::string inputLine;
    {
        std::ifstream in(inputPath);
        if (!in) {
            std::cerr << "Cannot open " << inputPath << '\n';
            return 2;
        }
        if (!std::getline(in, inputLine)) {
            std::cerr << "Empty " << inputPath << '\n';
            return 2;
        }
    }

    // 4. Execute.
    const Command cmd = parseCommand(inputLine);

    std::string output;
    try {
        output = executeCommand(field, cmd);
    } catch (const DivisionByZero&) {
        output = "ERROR: DIVISION_BY_0";
    } catch (const ZeroHasNoOrder&) {
        output = "ERROR: 0_HAS_NO_ORDER";
    }

    // 5. Write output.txt.
    std::ofstream out(outputPath);
    if (!out) {
        std::cerr << "Cannot write " << outputPath << '\n';
        return 2;
    }
    out << output << '\n';
    return 0;
}

}  // namespace gf2m