#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace camellia {

constexpr std::size_t kBlockSize = 16;
using Block = std::array<std::uint8_t, kBlockSize>;
using Bytes = std::vector<std::uint8_t>;

/// Error categories reported by the library and the command-line tool.
enum class ErrorCode {
    invalid_key_length,
    invalid_iv_length,
    invalid_mode,
    invalid_padding,
    invalid_combination,
    invalid_ciphertext_length,
    empty_ciphertext,
    padding_error,
    io_error,
    selftest_failed,
    internal_error,
};

/// All expected failures are reported with this exception.  `code()` is
/// stable and is used by tests; `what()` is a human-readable description.
class Error : public std::runtime_error {
public:
    Error(ErrorCode code, std::string message);
    [[nodiscard]] ErrorCode code() const noexcept { return code_; }

private:
    ErrorCode code_;
};

/// Block-cipher modes required by the assignment.
enum class Mode { ecb, cbc, cfb, ofb, ctr };

/// Padding methods required for ECB and CBC.
enum class Padding { none, pkcs7, ansi_x923, iso10126, iso7816_4 };

enum class Direction { encrypt, decrypt };

[[nodiscard]] Mode parseMode(std::string_view text);
[[nodiscard]] Padding parsePadding(std::string_view text);
[[nodiscard]] Direction parseDirection(std::string_view text);
[[nodiscard]] std::string_view modeName(Mode mode) noexcept;
[[nodiscard]] std::string_view paddingName(Padding padding) noexcept;
[[nodiscard]] std::string_view directionName(Direction direction) noexcept;
[[nodiscard]] bool modeUsesIv(Mode mode) noexcept;
/// ECB and CBC require one of the four paddings; the stream-like modes reject it.
[[nodiscard]] bool modeRequiresPadding(Mode mode) noexcept;

/// Fills a buffer with cryptographically strong random bytes from the OS.
using RandomFiller = std::function<void(std::span<std::uint8_t>)>;
[[nodiscard]] RandomFiller systemRandomFiller();

/// Camellia block cipher (128-bit block, 128/192/256-bit keys).
///
/// Byte order follows RFC 3713: the first key/plaintext byte is the most
/// significant byte of the 128-bit value.  The class implements the full
/// 18-round (128-bit key) or 24-round (192/256-bit key) cipher; no rounds
/// can be disabled.
class Camellia {
public:
    static constexpr std::size_t blockSize = kBlockSize;
    static constexpr std::size_t minKeySize = 16;
    static constexpr std::size_t maxKeySize = 32;

    /// @throws Error(ErrorCode::invalid_key_length) unless the key is 16, 24 or 32 bytes.
    explicit Camellia(std::span<const std::uint8_t> key);

    [[nodiscard]] Block encryptBlock(const Block& plaintext) const;
    [[nodiscard]] Block decryptBlock(const Block& ciphertext) const;

    void encryptBlock(const std::uint8_t* plaintext, std::uint8_t* ciphertext) const;
    void decryptBlock(const std::uint8_t* ciphertext, std::uint8_t* plaintext) const;

    [[nodiscard]] std::size_t keySize() const noexcept { return keySize_; }
    [[nodiscard]] std::size_t rounds() const noexcept { return encrypt_.rounds; }

private:
    struct U128 {
        std::uint64_t hi = 0;
        std::uint64_t lo = 0;
    };

    struct Schedule {
        std::array<std::uint64_t, 4> kw{};
        std::array<std::uint64_t, 24> k{};
        std::array<std::uint64_t, 6> ke{};
        std::size_t rounds = 0;
        std::size_t flLayers = 0;
    };

    [[nodiscard]] static U128 rotl128(U128 value, unsigned bits) noexcept;
    [[nodiscard]] static std::uint64_t f(std::uint64_t input, std::uint64_t key) noexcept;
    [[nodiscard]] static std::uint64_t fl(std::uint64_t input, std::uint64_t key) noexcept;
    [[nodiscard]] static std::uint64_t flinv(std::uint64_t input, std::uint64_t key) noexcept;
    [[nodiscard]] Block crypt(const Block& input, const Schedule& schedule) const;

    std::size_t keySize_ = 0;
    Schedule encrypt_{};
    Schedule decrypt_{};
};

}  // namespace camellia
