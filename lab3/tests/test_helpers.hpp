#pragma once

#include "camellia/camellia.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <random>
#include <sstream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace testutil {

inline std::vector<std::uint8_t> fromHex(std::string_view text) {
    if (text.size() % 2 != 0) throw std::runtime_error("odd hex string");
    std::vector<std::uint8_t> result;
    result.reserve(text.size() / 2);
    const auto nibble = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<unsigned>(c - 'A' + 10);
        throw std::runtime_error("invalid hex digit");
    };
    for (std::size_t i = 0; i < text.size(); i += 2) {
        result.push_back(static_cast<std::uint8_t>((nibble(text[i]) << 4) | nibble(text[i + 1])));
    }
    return result;
}

inline std::string toHex(std::span<const std::uint8_t> bytes) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (std::uint8_t byte : bytes) out << std::setw(2) << static_cast<unsigned>(byte);
    return out.str();
}

inline std::vector<std::uint8_t> randomBytes(std::mt19937_64& rng, std::size_t count) {
    std::vector<std::uint8_t> result(count);
    for (auto& byte : result) byte = static_cast<std::uint8_t>(rng());
    return result;
}

inline std::vector<std::uint8_t> makePattern(std::size_t length, std::size_t variant) {
    std::vector<std::uint8_t> result(length);
    for (std::size_t i = 0; i < length; ++i) {
        switch (variant % 4) {
            case 0: result[i] = 0x00; break;
            case 1: result[i] = 0xff; break;
            case 2: result[i] = static_cast<std::uint8_t>(i % 16); break;
            case 3: result[i] = static_cast<std::uint8_t>((i * 37 + (i % 2 == 0 ? 0x00 : 0x80)) & 0xff); break;
        }
    }
    if (length > 0 && variant % 4 == 3) result.back() = (variant / 4) % 2 == 0 ? 0x00 : 0x80;
    return result;
}

inline camellia::RandomFiller constantFiller(std::uint8_t value) {
    return [value](std::span<std::uint8_t> bytes) { std::fill(bytes.begin(), bytes.end(), value); };
}

}  // namespace testutil
