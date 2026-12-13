#include "camellia/padding.hpp"

#include <algorithm>
#include <cstddef>
#include <string>

namespace camellia {
namespace {

std::size_t paddingLength(std::size_t length) noexcept {
    const std::size_t remainder = length % kBlockSize;
    return remainder == 0 ? kBlockSize : kBlockSize - remainder;
}

[[noreturn]] void invalidPadding(std::string message) {
    throw Error(ErrorCode::padding_error, std::move(message));
}

}  // namespace

Bytes pad(std::span<const std::uint8_t> data, Padding padding, const RandomFiller& filler) {
    if (padding == Padding::none) {
        throw Error(ErrorCode::invalid_padding, "padding NONE cannot be applied to ECB/CBC");
    }

    const std::size_t p = paddingLength(data.size());
    Bytes result(data.begin(), data.end());
    result.resize(data.size() + p);

    const std::size_t start = data.size();
    switch (padding) {
        case Padding::pkcs7:
            std::fill(result.begin() + static_cast<std::ptrdiff_t>(start), result.end(),
                      static_cast<std::uint8_t>(p));
            break;
        case Padding::ansi_x923:
            std::fill(result.begin() + static_cast<std::ptrdiff_t>(start),
                      result.end() - 1, std::uint8_t{0});
            result.back() = static_cast<std::uint8_t>(p);
            break;
        case Padding::iso10126: {
            if (!filler) {
                throw Error(ErrorCode::internal_error,
                            "ISO 10126 padding requires a random byte source");
            }
            const std::span<std::uint8_t> randomPart(result.data() + start, p - 1);
            filler(randomPart);
            result.back() = static_cast<std::uint8_t>(p);
            break;
        }
        case Padding::iso7816_4:
            result[start] = 0x80;
            std::fill(result.begin() + static_cast<std::ptrdiff_t>(start) + 1, result.end(),
                      std::uint8_t{0});
            break;
        case Padding::none:
            break;
    }
    return result;
}

Bytes unpad(std::span<const std::uint8_t> data, Padding padding) {
    if (padding == Padding::none) {
        throw Error(ErrorCode::invalid_padding, "padding NONE has nothing to remove");
    }
    if (data.empty() || data.size() % kBlockSize != 0) {
        invalidPadding("padded data must be a positive multiple of " + std::to_string(kBlockSize) +
                       " bytes, got " + std::to_string(data.size()));
    }

    const std::uint8_t last = data.back();
    std::size_t p = 0;

    switch (padding) {
        case Padding::pkcs7:
            if (last == 0 || last > kBlockSize) {
                invalidPadding("PKCS#7 length byte " + std::to_string(last) + " is outside 1.." +
                               std::to_string(kBlockSize));
            }
            p = last;
            for (std::size_t i = data.size() - p; i < data.size(); ++i) {
                if (data[i] != last) {
                    invalidPadding("PKCS#7 padding byte " + std::to_string(i - (data.size() - p)) +
                                   " is not equal to the length byte");
                }
            }
            break;
        case Padding::ansi_x923:
            if (last == 0 || last > kBlockSize) {
                invalidPadding("ANSI X.923 length byte " + std::to_string(last) +
                               " is outside 1.." + std::to_string(kBlockSize));
            }
            p = last;
            for (std::size_t i = data.size() - p; i + 1 < data.size(); ++i) {
                if (data[i] != 0) {
                    invalidPadding("ANSI X.923 filler byte " + std::to_string(i - (data.size() - p)) +
                                   " is not zero");
                }
            }
            break;
        case Padding::iso10126:
            if (last == 0 || last > kBlockSize) {
                invalidPadding("ISO 10126 length byte " + std::to_string(last) + " is outside 1.." +
                               std::to_string(kBlockSize));
            }
            p = last;
            break;
        case Padding::iso7816_4: {
            const std::size_t blockStart = data.size() - kBlockSize;
            std::size_t marker = data.size();
            for (std::size_t i = data.size(); i > blockStart; --i) {
                if (data[i - 1] == 0x80) {
                    marker = i - 1;
                    break;
                }
            }
            if (marker == data.size()) {
                invalidPadding("ISO/IEC 7816-4 marker 0x80 was not found in the last block");
            }
            for (std::size_t i = marker + 1; i < data.size(); ++i) {
                if (data[i] != 0) {
                    invalidPadding("ISO/IEC 7816-4 byte after marker is not zero");
                }
            }
            p = data.size() - marker;
            break;
        }
        case Padding::none:
            break;
    }

    return Bytes(data.begin(), data.end() - static_cast<std::ptrdiff_t>(p));
}

}  // namespace camellia
