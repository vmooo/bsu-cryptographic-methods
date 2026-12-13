#pragma once

#include "camellia/camellia.hpp"

#include <optional>
#include <span>

namespace camellia {

/// Processes a mode without padding.  This is the building block used by the
/// assignment-level API and by the independent-reference tests.
///
/// ECB/CBC consume whole blocks only; CFB/OFB/CTR accept a final short
/// segment exactly as required by the assignment.
class ModeProcessor {
public:
    /// @throws Error(invalid_iv_length) for a missing/incorrect IV.
    ModeProcessor(const Camellia& cipher, Mode mode, Direction direction,
                  std::span<const std::uint8_t> iv);

    void update(std::span<const std::uint8_t> input, Bytes& output);
    void finish(Bytes& output);

private:
    void processBlock(const std::uint8_t* input, std::uint8_t* output);
    void processPartial(const std::uint8_t* input, std::size_t length, Bytes& output);

    const Camellia& cipher_;
    Mode mode_;
    Direction direction_;
    Block state_{};
    Bytes buffer_;
    bool finished_ = false;
};

/// Assignment-level streaming interface: mode + optional padding.
///
/// ECB and CBC require one of the four paddings; CFB, OFB and CTR reject any
/// padding.  The same object can process a file in arbitrary chunks: block
/// boundaries do not depend on I/O chunk boundaries.
class StreamProcessor {
public:
    /// @throws Error for an invalid mode/padding/IV combination.
    StreamProcessor(const Camellia& cipher, Mode mode, Direction direction, Padding padding,
                    std::span<const std::uint8_t> iv, RandomFiller filler = {});

    void update(std::span<const std::uint8_t> input, Bytes& output);
    void finish(Bytes& output);

private:
    void updatePaddedDecrypt(std::span<const std::uint8_t> input, Bytes& output);

    ModeProcessor mode_;
    Mode modeKind_;
    Padding padding_;
    Direction direction_;
    RandomFiller filler_;
    Bytes buffer_;
    Bytes decrypted_;
    bool finished_ = false;
};

/// Convenience wrapper for an in-memory message, including padding rules.
Bytes encrypt(const Camellia& cipher, Mode mode, Padding padding,
              std::span<const std::uint8_t> plaintext, std::span<const std::uint8_t> iv,
              RandomFiller filler = {});

/// Convenience wrapper for an in-memory ciphertext, including padding removal.
Bytes decrypt(const Camellia& cipher, Mode mode, Padding padding,
              std::span<const std::uint8_t> ciphertext, std::span<const std::uint8_t> iv);

/// Low-level in-memory helpers without padding.  ECB/CBC require the input to
/// be a whole number of blocks; the other modes accept any length.
namespace raw {
Bytes encrypt(const Camellia& cipher, Mode mode, std::span<const std::uint8_t> plaintext,
              std::span<const std::uint8_t> iv);
Bytes decrypt(const Camellia& cipher, Mode mode, std::span<const std::uint8_t> ciphertext,
              std::span<const std::uint8_t> iv);
}  // namespace raw

/// Increments a b-bit little-endian counter in place, discarding the carry out
/// of the most significant byte.  Exposed for the required CTR counter tests.
void incrementCounterLe(std::span<std::uint8_t> counter) noexcept;

}  // namespace camellia
