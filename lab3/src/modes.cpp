#include "camellia/modes.hpp"

#include "camellia/padding.hpp"

#include <algorithm>
#include <cstddef>
#include <string>
#include <utility>

namespace camellia {
namespace {

Block loadBlock(const std::uint8_t* data) {
    Block block{};
    std::copy_n(data, kBlockSize, block.begin());
    return block;
}

void appendBlock(Bytes& output, const Block& block) {
    output.insert(output.end(), block.begin(), block.end());
}

void xorInPlace(Block& target, const Block& other) {
    for (std::size_t i = 0; i < kBlockSize; ++i) target[i] ^= other[i];
}

void validateCombination(Mode mode, Padding padding) {
    if (modeRequiresPadding(mode)) {
        if (padding == Padding::none) {
            throw Error(ErrorCode::invalid_combination,
                        std::string(modeName(mode)) +
                            " requires padding PKCS7, ANSI-X923, ISO10126 or ISO7816-4");
        }
    } else if (padding != Padding::none) {
        throw Error(ErrorCode::invalid_combination,
                    std::string(modeName(mode)) + " does not use padding (got " +
                        std::string(paddingName(padding)) + ")");
    }
}

}  // namespace

void incrementCounterLe(std::span<std::uint8_t> counter) noexcept {
    for (std::uint8_t& byte : counter) {
        byte = static_cast<std::uint8_t>(byte + 1);
        if (byte != 0) return;
    }
}

ModeProcessor::ModeProcessor(const Camellia& cipher, Mode mode, Direction direction,
                             std::span<const std::uint8_t> iv)
    : cipher_(cipher), mode_(mode), direction_(direction) {
    if (modeUsesIv(mode)) {
        if (iv.size() != kBlockSize) {
            throw Error(ErrorCode::invalid_iv_length,
                        std::string(modeName(mode)) + " requires an IV of exactly " +
                            std::to_string(kBlockSize) + " bytes, got " + std::to_string(iv.size()));
        }
        if (mode == Mode::ctr) {
            // STB 34.101.31-2020: s0 = E_K(IV).  The first keystream block
            // uses s1, so the counter is advanced before every block.
            const Block ivBlock = loadBlock(iv.data());
            state_ = cipher_.encryptBlock(ivBlock);
        } else {
            state_ = loadBlock(iv.data());
        }
    }
}

void ModeProcessor::processBlock(const std::uint8_t* input, std::uint8_t* output) {
    const Block in = loadBlock(input);

    switch (mode_) {
        case Mode::ecb: {
            const Block out = direction_ == Direction::encrypt ? cipher_.encryptBlock(in)
                                                               : cipher_.decryptBlock(in);
            std::copy(out.begin(), out.end(), output);
            return;
        }
        case Mode::cbc: {
            if (direction_ == Direction::encrypt) {
                Block mixed = in;
                xorInPlace(mixed, state_);
                const Block out = cipher_.encryptBlock(mixed);
                state_ = out;
                std::copy(out.begin(), out.end(), output);
            } else {
                Block out = cipher_.decryptBlock(in);
                xorInPlace(out, state_);
                state_ = in;
                std::copy(out.begin(), out.end(), output);
            }
            return;
        }
        case Mode::cfb: {
            const Block keystream = cipher_.encryptBlock(state_);
            Block out = in;
            xorInPlace(out, keystream);
            // CFB feedback is always the ciphertext block, for both directions.
            state_ = direction_ == Direction::encrypt ? out : in;
            std::copy(out.begin(), out.end(), output);
            return;
        }
        case Mode::ofb: {
            state_ = cipher_.encryptBlock(state_);
            Block out = in;
            xorInPlace(out, state_);
            std::copy(out.begin(), out.end(), output);
            return;
        }
        case Mode::ctr: {
            incrementCounterLe(state_);
            const Block keystream = cipher_.encryptBlock(state_);
            Block out = in;
            xorInPlace(out, keystream);
            std::copy(out.begin(), out.end(), output);
            return;
        }
    }
    throw Error(ErrorCode::internal_error, "unreachable mode in processBlock");
}

void ModeProcessor::processPartial(const std::uint8_t* input, std::size_t length, Bytes& output) {
    if (length == 0) return;
    Block keystream{};
    switch (mode_) {
        case Mode::cfb:
            keystream = cipher_.encryptBlock(state_);
            break;
        case Mode::ofb:
            state_ = cipher_.encryptBlock(state_);
            keystream = state_;
            break;
        case Mode::ctr:
            incrementCounterLe(state_);
            keystream = cipher_.encryptBlock(state_);
            break;
        case Mode::ecb:
        case Mode::cbc:
            throw Error(ErrorCode::internal_error, "partial block reached ECB/CBC");
    }
    for (std::size_t i = 0; i < length; ++i) {
        output.push_back(static_cast<std::uint8_t>(input[i] ^ keystream[i]));
    }
}

void ModeProcessor::update(std::span<const std::uint8_t> input, Bytes& output) {
    if (finished_) {
        throw Error(ErrorCode::internal_error, "update() called after finish()");
    }
    buffer_.insert(buffer_.end(), input.begin(), input.end());

    std::size_t offset = 0;
    while (buffer_.size() - offset >= kBlockSize) {
        Block block{};
        processBlock(buffer_.data() + offset, block.data());
        appendBlock(output, block);
        offset += kBlockSize;
    }
    if (offset != 0) {
        buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(offset));
    }
}

void ModeProcessor::finish(Bytes& output) {
    if (finished_) {
        throw Error(ErrorCode::internal_error, "finish() called more than once");
    }
    if (modeRequiresPadding(mode_)) {
        if (!buffer_.empty()) {
            throw Error(ErrorCode::invalid_ciphertext_length,
                        std::string(modeName(mode_)) + " input length is not a multiple of the 16-byte block size (" +
                            std::to_string(buffer_.size()) + " trailing bytes)");
        }
    } else {
        processPartial(buffer_.data(), buffer_.size(), output);
        buffer_.clear();
    }
    finished_ = true;
}

StreamProcessor::StreamProcessor(const Camellia& cipher, Mode mode, Direction direction,
                                 Padding padding, std::span<const std::uint8_t> iv,
                                 RandomFiller filler)
    : mode_(cipher, mode, direction, iv),
      modeKind_(mode),
      padding_(padding),
      direction_(direction),
      filler_(std::move(filler)) {
    validateCombination(mode, padding);
    if (padding == Padding::iso10126 && !filler_) {
        filler_ = systemRandomFiller();
    }
}

void StreamProcessor::update(std::span<const std::uint8_t> input, Bytes& output) {
    if (finished_) {
        throw Error(ErrorCode::internal_error, "update() called after finish()");
    }

    if (padding_ == Padding::none) {
        mode_.update(input, output);
        return;
    }

    if (direction_ == Direction::decrypt) {
        updatePaddedDecrypt(input, output);
        return;
    }

    buffer_.insert(buffer_.end(), input.begin(), input.end());
    std::size_t offset = 0;
    while (buffer_.size() - offset >= kBlockSize) {
        mode_.update(std::span<const std::uint8_t>(buffer_.data() + offset, kBlockSize), output);
        offset += kBlockSize;
    }
    if (offset != 0) {
        buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(offset));
    }
}

void StreamProcessor::updatePaddedDecrypt(std::span<const std::uint8_t> input, Bytes& output) {
    Bytes plain;
    mode_.update(input, plain);
    decrypted_.insert(decrypted_.end(), plain.begin(), plain.end());

    std::size_t offset = 0;
    while (decrypted_.size() - offset > kBlockSize) {
        output.insert(output.end(), decrypted_.begin() + static_cast<std::ptrdiff_t>(offset),
                      decrypted_.begin() + static_cast<std::ptrdiff_t>(offset + kBlockSize));
        offset += kBlockSize;
    }
    if (offset != 0) {
        decrypted_.erase(decrypted_.begin(), decrypted_.begin() + static_cast<std::ptrdiff_t>(offset));
    }
}

void StreamProcessor::finish(Bytes& output) {
    if (finished_) {
        throw Error(ErrorCode::internal_error, "finish() called more than once");
    }

    if (padding_ != Padding::none) {
        if (direction_ == Direction::encrypt) {
            const Bytes padded = pad(buffer_, padding_, filler_);
            mode_.update(padded, output);
            mode_.finish(output);
            buffer_.clear();
        } else {
            mode_.finish(output);
            if (decrypted_.empty()) {
                throw Error(ErrorCode::empty_ciphertext,
                            "empty ciphertext is not a valid padded ECB/CBC message");
            }
            if (decrypted_.size() != kBlockSize) {
                throw Error(ErrorCode::internal_error,
                            "padded decryption did not retain exactly one final block");
            }
            const Bytes plain = unpad(decrypted_, padding_);
            output.insert(output.end(), plain.begin(), plain.end());
            decrypted_.clear();
        }
    } else {
        mode_.finish(output);
    }
    finished_ = true;
}

Bytes encrypt(const Camellia& cipher, Mode mode, Padding padding,
              std::span<const std::uint8_t> plaintext, std::span<const std::uint8_t> iv,
              RandomFiller filler) {
    StreamProcessor processor(cipher, mode, Direction::encrypt, padding, iv, std::move(filler));
    Bytes output;
    output.reserve(plaintext.size() + kBlockSize);
    processor.update(plaintext, output);
    processor.finish(output);
    return output;
}

Bytes decrypt(const Camellia& cipher, Mode mode, Padding padding,
              std::span<const std::uint8_t> ciphertext, std::span<const std::uint8_t> iv) {
    StreamProcessor processor(cipher, mode, Direction::decrypt, padding, iv);
    Bytes output;
    output.reserve(ciphertext.size());
    processor.update(ciphertext, output);
    processor.finish(output);
    return output;
}

namespace raw {
Bytes encrypt(const Camellia& cipher, Mode mode, std::span<const std::uint8_t> plaintext,
              std::span<const std::uint8_t> iv) {
    ModeProcessor processor(cipher, mode, Direction::encrypt, iv);
    Bytes output;
    output.reserve(plaintext.size() + kBlockSize);
    processor.update(plaintext, output);
    processor.finish(output);
    return output;
}

Bytes decrypt(const Camellia& cipher, Mode mode, std::span<const std::uint8_t> ciphertext,
              std::span<const std::uint8_t> iv) {
    ModeProcessor processor(cipher, mode, Direction::decrypt, iv);
    Bytes output;
    output.reserve(ciphertext.size());
    processor.update(ciphertext, output);
    processor.finish(output);
    return output;
}
}  // namespace raw

}  // namespace camellia
