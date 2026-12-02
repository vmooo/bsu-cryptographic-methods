/**
 * \file gf2m.h
 * \brief Public interface for arithmetic in finite fields GF(2^m).
 *
 * The field is represented as F2[x] / (f(x)), where f(x) is an irreducible
 * polynomial over F2 of degree m, 1 <= m <= 32.
 *
 * Polynomials are encoded as binary strings of coefficients from the least
 * significant degree to the most significant degree. For example, the string
 * "1011" represents 1 + x^2 + x^3.
 */

#pragma once

#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <stdexcept>
#include <string>
#include <string_view>

namespace gf2m {

/**
 * \brief Field element type.
 *
 * Since the modulus degree is at most 32, every reduced field element fits
 * into 32 bits. Intermediate computations may use wider integer types.
 */
using Element = std::uint32_t;

/**
 * \brief Exception thrown for division by zero or inversion of zero.
 */
class DivisionByZero final : public std::domain_error {
public:
    using std::domain_error::domain_error;
};

/**
 * \brief Exception thrown when the multiplicative order of zero is requested.
 */
class ZeroHasNoOrder final : public std::domain_error {
public:
    using std::domain_error::domain_error;
};

/**
 * \brief Exception thrown when the built-in self-test fails.
 */
class SelfTestFailure final : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/**
 * \brief Arithmetic in the field F2[x] / (f(x)).
 *
 * The class stores the modulus polynomial f(x) and provides the seven
 * mandatory field operations. All public operations accept and return reduced
 * field elements. Input strings are reduced modulo f(x) by parse().
 */
class Field {
public:
    /**
     * \brief Constructs a field with the given modulus polynomial.
     *
     * \param modulus Binary encoding of the irreducible modulus polynomial f(x).
     *                The polynomial degree must be between 1 and 32 inclusive.
     *
     * \throws std::invalid_argument If the modulus is zero or has invalid degree.
     */
    explicit Field(std::uint64_t modulus);

    /**
     * \brief Returns the modulus polynomial as a bit mask.
     *
     * \return The modulus polynomial f(x).
     */
    [[nodiscard]] std::uint64_t modulus() const noexcept;

    /**
     * \brief Returns the degree m of the modulus polynomial.
     *
     * \return The field extension degree m.
     */
    [[nodiscard]] unsigned degree() const noexcept;

    /**
     * \brief Parses a polynomial string and reduces it modulo f(x).
     *
     * The input string may contain leading high-degree zero coefficients and
     * may represent a polynomial of degree greater than m - 1. The returned
     * value is always reduced modulo f(x).
     *
     * \param bits Binary string of coefficients from low degree to high degree.
     *
     * \return The reduced field element.
     *
     * \throws std::invalid_argument If the string contains characters other
     *         than '0' and '1', or if the string is empty.
     */
    [[nodiscard]] Element parse(std::string_view bits) const;

    /**
     * \brief Converts a reduced field element to its canonical binary string.
     *
     * Trailing high-degree zero coefficients are removed. The zero element is
     * represented as "0". A non-zero result always ends with '1'.
     *
     * \param value Reduced field element.
     *
     * \return Canonical binary string representation.
     */
    [[nodiscard]] std::string toString(Element value) const;

    /**
     * \brief Adds two field elements.
     *
     * Addition in characteristic 2 is bitwise XOR.
     *
     * \param a First reduced field element.
     * \param b Second reduced field element.
     *
     * \return a + b in the field.
     */
    [[nodiscard]] Element add(Element a, Element b) const noexcept;

    /**
     * \brief Multiplies two field elements and reduces modulo f(x).
     *
     * \param a First reduced field element.
     * \param b Second reduced field element.
     *
     * \return a * b in the field.
     */
    [[nodiscard]] Element multiply(Element a, Element b) const noexcept;

    /**
     * \brief Divides one field element by another.
     *
     * Division is implemented as multiplication by the multiplicative inverse
     * of the divisor.
     *
     * \param a Dividend.
     * \param b Divisor.
     *
     * \return a / b in the field.
     *
     * \throws DivisionByZero If b is zero.
     */
    [[nodiscard]] Element divide(Element a, Element b) const;

    /**
     * \brief Raises a field element to a non-negative integer power.
     *
     * Binary exponentiation is used. The convention a^0 = 1 is applied for
     * every element, including zero.
     *
     * \param a Base field element.
     * \param exponent Non-negative exponent.
     *
     * \return a^exponent in the field.
     */
    [[nodiscard]] Element power(Element a, std::uint64_t exponent) const noexcept;

    /**
     * \brief Computes the multiplicative inverse of a non-zero element.
     *
     * The extended Euclidean algorithm for polynomials over F2 is used. For a
     * non-zero element a, the implementation obtains polynomials u(x) and v(x)
     * such that a(x)u(x) + f(x)v(x) = 1. The returned value is u mod f.
     *
     * \param a Non-zero field element.
     *
     * \return Multiplicative inverse of a.
     *
     * \throws DivisionByZero If a is zero.
     */
    [[nodiscard]] Element inverse(Element a) const;

    /**
     * \brief Computes the multiplicative order of a non-zero element.
     *
     * The multiplicative order is the smallest positive integer r such that
     * a^r = 1. The order of the zero element is undefined. The order of one is
     * equal to one.
     *
     * \param a Non-zero field element.
     *
     * \return Multiplicative order of a.
     *
     * \throws ZeroHasNoOrder If a is zero.
     */
    [[nodiscard]] std::uint64_t order(Element a) const;

    /**
     * \brief Computes the trace of a field element from GF(2^m) to GF(2).
     *
     * The trace is defined as
     * Tr(a) = a + a^2 + a^(2^2) + ... + a^(2^(m-1)).
     *
     * \param a Field element.
     *
     * \return 0 or 1.
     */
    [[nodiscard]] Element trace(Element a) const noexcept;

private:
    std::uint64_t modulus_;
    unsigned degree_;
};

/**
 * \brief Supported input operations.
 */
enum class Operation {
    Add,       ///< a + b
    Multiply,  ///< a * b
    Divide,    ///< a / b
    Power,     ///< a ^ k
    Inverse,   ///< a ^ -1
    Order,     ///< ord a
    Trace      ///< tr a
};

/**
 * \brief Parsed input command.
 */
struct Command {
    Operation operation;      ///< Operation kind.
    std::string operand_a;    ///< First operand as a binary string.
    std::string operand_b;    ///< Second operand for binary operations.
    std::uint64_t exponent;   ///< Exponent for the Power operation.
};

/**
 * \brief Parses one line from input.txt.
 *
 * The expected formats are:
 * - "a + b"
 * - "a * b"
 * - "a / b"
 * - "a ^ k"
 * - "a ^ -1"
 * - "ord a"
 * - "tr a"
 *
 * \param line Input line.
 *
 * \return Parsed command.
 *
 * \throws std::invalid_argument If the line does not match a supported format.
 */
[[nodiscard]] Command parseCommand(std::string_view line);

/**
 * \brief Executes a parsed command and returns the output line content.
 *
 * The returned string is already formatted according to output.txt rules.
 * Mathematical undefined cases are reported by throwing the corresponding
 * exception from Field.
 *
 * \param field Field instance.
 * \param command Parsed command.
 *
 * \return Text to write into output.txt.
 *
 * \throws DivisionByZero If division by zero or inversion of zero is requested.
 * \throws ZeroHasNoOrder If the order of zero is requested.
 */
[[nodiscard]] std::string executeCommand(const Field& field,
                                         const Command& command);

/**
 * \brief Parses the modulus polynomial from polynomial.txt.
 *
 * \param bits Binary string of the modulus polynomial.
 *
 * \return Modulus polynomial as a bit mask.
 *
 * \throws std::invalid_argument If the string is empty, contains invalid
 *         characters, or does not fit into std::uint64_t.
 */
[[nodiscard]] std::uint64_t parseModulusBits(std::string_view bits);

/**
 * \brief Runs the built-in self-test.
 *
 * The self-test includes static tests for all seven operations and algebraic
 * property checks on several irreducible moduli. Diagnostics are written to
 * the provided stream.
 *
 * \param log Diagnostic output stream.
 *
 * \throws SelfTestFailure If at least one self-test fails.
 */
void runSelfTests(std::ostream& log);

/**
 * \brief Runs the application.
 *
 * The function performs the following steps:
 * 1. Runs the self-test.
 * 2. Reads polynomial.txt.
 * 3. Constructs the field.
 * 4. Reads input.txt.
 * 5. Executes the command.
 * 6. Writes output.txt.
 *
 * If the self-test fails, the old output.txt is removed and a non-zero value
 * is returned. If a mathematically undefined operation is requested, the
 * corresponding ERROR string is written to output.txt.
 *
 * \param polynomialPath Path to polynomial.txt.
 * \param inputPath Path to input.txt.
 * \param outputPath Path to output.txt.
 *
 * \return Zero on success, non-zero on failure.
 */
int run(const std::filesystem::path& polynomialPath = "polynomial.txt",
        const std::filesystem::path& inputPath = "input.txt",
        const std::filesystem::path& outputPath = "output.txt");

}  // namespace gf2m